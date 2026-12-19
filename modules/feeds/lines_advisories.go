package feeds

import (
	"context"
	"strings"

	"github.com/knt048/vedette/core/advisoryfacts"
)

// Device makers' advisories (vendor-advisories): the versions of a product a maker's security advisory states affected by an
// exploited CVE, read by the project from the makers' CSAF documents (Siemens, Schneider Electric, ABB, SICK, Palo Alto Networks,
// Trend Micro, CISA's advisories of every industrial maker) and from bulletin pages that list affected products (HPE's), into a facts
// file (core/advisoryfacts, written by cmd/vedette-feed) published signed with the release key in the GitHub releases of the feed
// repository, next to the bulletin facts. A box never reads the makers' sites: it downloads the file and its signature, checks the
// signature with the release keys pinned in its build before it reads the file as anything but bytes, and refuses a version older
// than the one it applied.
//
// A fact names its product as the maker does ("hp|integrated lights-out 4"), never a catalogue product, so the source lists no
// products (line-sources.json by_name) and every statement is kept: findings reads one for each software line whose maker is the
// fact's and whose name shares a name key with it. Each fact is one row of affected versions (listed ranges: from Introduced, up to
// Fixed or LastAffected), and the source is raise-only: its rows open findings and close none. A version outside every row is told
// nothing: a maker may list a product under another name, or not every version it supports.

const (
	advisoriesFeedID = "vendor-advisories"

	// DecoderAdvisories is the decoder of the device makers' advisory facts (buildAdvisoryLines).
	DecoderAdvisories Decoder = "vendor-advisories"

	// advisoriesURL is the facts file of the latest release of the feed repository; its signature is advisoriesURL + ".minisig".
	advisoriesURL    = "https://github.com/KNT048/vedette-feed/releases/latest/download/" + advisoryfacts.File
	advisoriesNotice = "Facts from device makers' security advisories (CSAF documents of Siemens, Schneider Electric, ABB, SICK, Palo Alto " +
		"Networks, Trend Micro and CISA's industrial and IT advisories; HPE's security bulletins), read by the Vedette project and published signed in its " +
		"feed releases on GitHub; the box never reads the makers' sites. Facts only: CVE ids, product names, affected and fixed versions " +
		"and the link to the original advisory; never the advisory's text."

	// advisoriesUnpublished is the Feeds page note of a pull that found no facts in the latest feed release before any were applied.
	advisoriesUnpublished = "The Vedette project has not published the device makers' advisory facts yet; Vedette checks again at the next pull."
)

// buildAdvisoryLines pulls the advisory facts: the file and its signature (signedFacts), the signature checked over the file's
// statement (advisoryfacts.Statement) before the file is parsed, the file read whole or refused (advisoryfacts.Parse), a version older
// than the one applied refused. Any failure fails the pull: the stored statements stay and the Feeds page shows why. The file is read
// whatever the devices run: its facts name products by the makers' names, which only findings matches to software lines.
func (s *Service) buildAdvisoryLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	data, sig, published, err := s.signedFacts(ctx, src, advisoryfacts.MaxBytes, "advisory facts")
	if err != nil {
		return p, err
	}
	if !published {
		p.out = outcome{OK: true, Note: advisoriesUnpublished}
		return p, nil
	}
	stmts, st, version, err := advisoriesRead(data, sig, s.VerifyRelease, orEmpty(src.CatalogVersion))
	if err != nil {
		return p, err
	}
	p.lines, p.hasLines = stmts, true
	p.factsHash = factsHash(data, sig) // what the hold judges: the file as published, not this build's reading of it (guard.go)
	p.out = outcome{OK: true, Bytes: len(data) + len(sig), CatalogVersion: version}
	p.out.fill(st, len(stmts))
	return p, nil
}

// advisoriesRead reads a downloaded facts file and its signature: the signature checked with verify over the file's statement before
// the file is parsed, the file read whole (advisoryfacts.Parse), a version older than applied refused, then its line statements
// (advisoryStatements). version is the file's.
func advisoriesRead(data, sig []byte, verify func(msg, sig []byte) error, applied string) (stmts []lineStatement, st Stats, version string, err error) {
	stmt, err := advisoryfacts.Statement(advisoryfacts.VersionOf(data), data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The advisory facts have no valid version, so they were refused; the stored statements were kept.")
	}
	if err := verify(stmt, sig); err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The advisory facts' signature does not verify with the release keys, so they were refused; the stored statements were kept.")
	}
	f, err := advisoryfacts.Parse(data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The signed advisory facts are not well formed, so they were refused; the stored statements were kept.")
	}
	if advisoryfacts.NewerVersion(applied, f.Version) {
		return nil, Stats{}, "", fail(ErrBadSample, "The advisory facts offered (%s) are older than the ones already applied (%s), so they were refused.", f.Version, applied)
	}
	tl := newTally()
	stmts = advisoryStatements(f, tl)
	st = tl.stats()
	if err := accepted(st); err != nil {
		return nil, Stats{}, "", err
	}
	return stmts, st, f.Version, nil
}

// advisoryStatements is the line statements of the facts: per product and CVE one statement, linking the advisory of its newest
// fact and dated by it, with one explicit affected row per range. A row's line is the range's first affected release ("0" from the
// first release): two facts of one product and CVE from the same first release keep the wider one (the higher end, compared as
// dotted numbers; the first when they do not compare), so a raise is never narrowed by a second advisory. Every product is kept:
// the facts name the CVEs every box keeps (applyLines stores them whether or not the catalogue holds the CVE yet: keepsCVEs).
func advisoryStatements(f advisoryfacts.Facts, tl *tally) []lineStatement {
	var out []lineStatement
	var cur *lineStatement
	newest := advisoryfacts.Fact{}
	byLine := map[string]int{}
	flush := func() {
		if cur != nil && len(cur.Rows) > 0 {
			cur.Ref, cur.StatedAt = newest.URL, newest.Date
			tl.Accepted++
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, x := range f.Facts {
		if cur == nil || cur.Product != x.Product || cur.CVE != x.CVE {
			flush()
			cur, newest, byLine = &lineStatement{CVE: x.CVE, Product: x.Product}, x, map[string]int{}
		}
		if x.Date > newest.Date || x.Date == newest.Date && x.URL > newest.URL {
			newest = x
		}
		row := lineRow{Line: cmpOrStr(x.Introduced, "0"), Status: "affected", Introduced: x.Introduced, LastAffected: x.LastAffected, Fixed: x.Fixed, Explicit: true}
		if i, ok := byLine[row.Line]; ok {
			if wider(row, cur.Rows[i]) {
				cur.Rows[i] = row
			}
			continue
		}
		byLine[row.Line] = len(cur.Rows)
		cur.Rows = append(cur.Rows, row)
	}
	flush()
	return out
}

// wider says row a's end is above b's: no end is above any; an excluded end equal to an included one is not.
func wider(a, b lineRow) bool {
	ea, eb := cmpOrStr(a.Fixed, a.LastAffected), cmpOrStr(b.Fixed, b.LastAffected)
	switch {
	case ea == "" || eb == "":
		return ea == "" && eb != ""
	}
	c, ok := compareDots(ea, eb)
	return ok && (c > 0 || c == 0 && a.Fixed == "" && b.Fixed != "")
}

// compareDots compares two releases number by number (a missing number is 0); false when a part is not a number.
func compareDots(a, b string) (int, bool) {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		okX, okY := true, true
		if i < len(pa) {
			x, okX = smallNumber(pa[i])
		}
		if i < len(pb) {
			y, okY = smallNumber(pb[i])
		}
		if !okX || !okY {
			return 0, false
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func smallNumber(s string) (int, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}
