package feeds

import (
	"context"

	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Device makers' security bulletins (vendor-bulletins): the release of a product that fixes a CVE, as the maker's security notice,
// bulletin or a release's changelog states it (MikroTik's RouterOS notices and changelogs). A box never reads the makers' sites: the
// project reads the pages its fetch step saves into a facts file (core/bulletinfacts, written by cmd/vedette-feed) and publishes it
// signed with the release key in the GitHub releases of the feed repository, next to the OpenJDK facts. A box downloads the file and
// its signature only while a device runs a product the source is read for, checks the signature with the release keys pinned in its
// build before it reads the file as anything but bytes, and refuses a version older than the one it applied.
//
// What a fact says is narrow (bulletinfacts' package comment): Fixed is a release that fixes the CVE. So the source states, per fact,
// one row on the release line of Fixed: affected below Fixed (from From when the page names a first affected release of that line),
// never a row on another line and never a row "not affected". "7.25 includes the fix" does not say whether 7.24 ever shipped the flaw,
// and a raise-only row there would open a finding nothing could close; every line without a fact of its own is left to the other
// sources. The source is raise-only (line-sources.json raise_only): its rows open findings and close none.

const (
	bulletinsFeedID = "vendor-bulletins"

	// DecoderBulletins is the decoder of the device makers' bulletin facts (buildBulletinLines).
	DecoderBulletins Decoder = "vendor-bulletins"

	// bulletinsURL is the facts file of the latest release of the feed repository; its signature is bulletinsURL + ".minisig".
	bulletinsURL    = "https://github.com/KNT048/vedette-feed/releases/latest/download/" + bulletinfacts.File
	bulletinsNotice = "Facts from device makers' security notices and release changelogs (MikroTik's for RouterOS), read by the Vedette project " +
		"and published signed in its feed releases on GitHub; the box never reads the makers' sites. Facts only: CVE ids, the release that fixes " +
		"each and the page that states it; no text is kept."

	// bulletinsUnpublished is the Feeds page note of a pull that found no facts in the latest feed release before any were applied.
	bulletinsUnpublished = "The Vedette project has not published the device makers' bulletin facts yet; Vedette checks again at the next pull."
)

// buildBulletinLines pulls the bulletin facts while a device runs a product the source is read for, as buildOpenJDKLines pulls the
// OpenJDK facts: the file and its signature (signedFacts), the signature checked over the file's statement (bulletinfacts.Statement)
// before the file is parsed, the file read whole or refused (bulletinfacts.Parse), a version older than the one applied refused. Any
// failure fails the pull: the stored statements stay and the Feeds page shows why.
func (s *Service) buildBulletinLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	if src.ID == officeFeedID { // Microsoft's facts are a file of their own (lines_channels.go)
		return s.buildChannelLines(ctx, src, p)
	}
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	need := s.osvNeeds(ctx, cat.keys[src.ID])
	s.setDistroIdle(src.ID, !need)
	if !need {
		return p, errDistroNoDevice
	}
	data, sig, published, err := s.signedFacts(ctx, src, bulletinfacts.MaxBytes, "bulletin facts")
	if err != nil {
		return p, err
	}
	if !published {
		p.out = outcome{OK: true, Note: bulletinsUnpublished}
		return p, nil
	}
	stmts, st, version, err := bulletinsRead(data, sig, s.VerifyRelease, orEmpty(src.CatalogVersion), src.ID)
	if err != nil {
		return p, err
	}
	p.lines, p.hasLines = stmts, true
	p.factsHash = factsHash(data, sig) // what the hold judges: the file as published, not this build's reading of it (guard.go)
	p.out = outcome{OK: true, Bytes: len(data) + len(sig), CatalogVersion: version}
	p.out.fill(st, len(stmts))
	return p, nil
}

// bulletinsRead reads a downloaded facts file and its signature for source id: the signature checked with verify over the file's
// statement before the file is parsed, the file read whole (bulletinfacts.Parse), a version older than applied refused, then the line
// statements of every product line-sources.json names for the source. version is the file's.
func bulletinsRead(data, sig []byte, verify func(msg, sig []byte) error, applied, id string) (stmts []lineStatement, st Stats, version string, err error) {
	cat, err := lineCat()
	if err != nil {
		return nil, Stats{}, "", err
	}
	stmt, err := bulletinfacts.Statement(bulletinfacts.VersionOf(data), data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The bulletin facts have no valid version, so they were refused; the stored statements were kept.")
	}
	if err := verify(stmt, sig); err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The bulletin facts' signature does not verify with the release keys, so they were refused; the stored statements were kept.")
	}
	f, err := bulletinfacts.Parse(data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The signed bulletin facts are not well formed, so they were refused; the stored statements were kept.")
	}
	if bulletinfacts.NewerVersion(applied, f.Version) {
		return nil, Stats{}, "", fail(ErrBadSample, "The bulletin facts offered (%s) are older than the ones already applied (%s), so they were refused.", f.Version, applied)
	}
	tl := newTally()
	for _, key := range cat.keys[id] {
		stmts = append(stmts, bulletinStatements(f, key, cat.sources[id].Line, tl)...)
	}
	st = tl.stats()
	if err := accepted(st); err != nil {
		return nil, Stats{}, "", err
	}
	return stmts, st, f.Version, nil
}

// ruleLine is the release line of version ver of product p as findings reads it for a line source with rule (line-sources.json line,
// findings sourceLine): the product's trains, else the rule; "" when neither gives one.
func ruleLine(p productid.Product, rule, ver string) string {
	if p.Trains != productid.TrainsNone || rule == "" {
		return p.Line(ver)
	}
	return productid.Product{Trains: productid.Trains(rule)}.Line(ver)
}

// bulletinFix is a fact read for a product: its release line, the release that fixes the CVE there, and the first affected release
// of that line when the page names one before the fix.
type bulletinFix struct {
	line, fixed, from string
	v                 versionscheme.Version
	fact              bulletinfacts.Fact
}

// bulletinStatements is the line statements of the facts for catalogue product key: per CVE one statement, linking the page of its
// newest fact and dated by it, with one explicit affected row per release line a fact fixes the CVE on (Fixed the fact's release,
// Introduced its From when From reads as a release of that line before Fixed). Two facts on one line keep the lower fix (the vendor's
// first release with it). A fact whose Fixed does not read as a release of the product (bulletinfacts.Release: this build's catalogue
// and scheme), or reads on no line, is left out and counted. A line no fact of the CVE fixes gets no row: not affected is never stated.
func bulletinStatements(f bulletinfacts.Facts, key, rule string, tl *tally) []lineStatement {
	p, ok := productid.ByKey(key)
	if !ok {
		return nil
	}
	var out []lineStatement
	flush := func(cve string, fixes []bulletinFix) {
		if len(fixes) == 0 {
			return
		}
		newest := fixes[0].fact
		byLine := map[string]bulletinFix{}
		var order []string
		for _, x := range fixes {
			if x.fact.Date > newest.Date || x.fact.Date == newest.Date && x.fact.URL > newest.URL {
				newest = x.fact
			}
			old, seen := byLine[x.line]
			if !seen {
				order = append(order, x.line)
			}
			if c, ok := versionscheme.Compare(x.v, old.v); !seen || ok && c < 0 {
				byLine[x.line] = x
			}
		}
		st := lineStatement{CVE: cve, Product: key, Ref: newest.URL, StatedAt: newest.Date}
		for _, l := range order {
			x := byLine[l]
			st.Rows = append(st.Rows, lineRow{Line: l, Status: "affected", Introduced: x.from, Fixed: x.fixed, Explicit: true})
		}
		tl.Accepted++
		out = append(out, st)
	}
	cve, row := "", 0
	var fixes []bulletinFix
	for _, x := range f.Facts {
		row++
		if x.Product != key {
			continue
		}
		if x.CVE != cve {
			flush(cve, fixes)
			cve, fixes = x.CVE, nil
		}
		v, ok := bulletinfacts.Release(key, x.Fixed)
		line := ruleLine(p, rule, p.Canonical(x.Fixed))
		if !ok || line == "" || p.Scheme == "" && v.Train != line {
			tl.reject(row, "the release %s that fixes %s is not a release of a line of the product in this build's catalogue", x.Fixed, x.CVE)
			continue
		}
		fix := bulletinFix{line: line, fixed: x.Fixed, v: v, fact: x}
		if fv, ok := bulletinfacts.Release(key, x.From); ok && x.From != "" && ruleLine(p, rule, p.Canonical(x.From)) == line && bulletinfacts.SameLine(fv, v) {
			if c, ok := versionscheme.Compare(fv, v); ok && c < 0 {
				fix.from = x.From
			}
		}
		fixes = append(fixes, fix)
	}
	flush(cve, fixes)
	return out
}
