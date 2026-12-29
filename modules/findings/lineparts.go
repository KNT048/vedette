package findings

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// Parts of a product's family (M-13, ListedParts). NVD and the CVE records file the flaws of several products under one name and one
// version: ".NET" stands for the runtime, ASP.NET Core, the Windows Desktop runtime and the SDK, on Windows, Linux and macOS, so a
// machine with the runtime alone would get the flaws of all of them. The vendor's own announcements say which part a flaw is in and on
// which systems (LineCover.In, LineRow.Platforms), and the device's list says which parts it has beside the version
// (Software.Meta.Parts). Read together they decide the pair before any range of the family's one name.

// partsVerdict is what cover c (Listed ListedParts) says of version ver of product p, on software line s: every part the statement
// places the CVE in that is the product, or installed beside it on this device, is read by its own row of the version's release line
// (partRow).
//   - One of them affected: affected, with the release that fixes it.
//   - Otherwise one that says nothing (no row for the line, an unread name among the parts, a part the device's list does not tell of):
//     nothing, and the other sources decide.
//   - Otherwise at or past the fix: fixed, held while NVD's or the record's rows cover the version, as a fix of any one-way list is.
//   - Otherwise not affected: the flaw is on other systems than the one the device's agent reports, or in no part the device has. NVD's
//     row of the family's name does not contradict it: that row has no word for the part. It never decides an exploited CVE, nor from a
//     source that was not read lately (the vendor may have named more parts since).
func partsVerdict(s Software, in swInfo, v Vuln, p productid.Product, ver string, c LineCover) lineRead {
	out := lineRead{product: p, line: p.Line(ver), ver: ver, cover: c}
	if out.line == "" || len(c.In) == 0 {
		return lineRead{}
	}
	has := strings.Fields(s.Meta.Parts)
	silent := false
	var fixed, apart *lineRead
	for _, part := range c.In {
		if part.ID == "" { // a name the source's data does not place: it may be the product
			silent = true
			continue
		}
		if part.Kind != PartOwn && part.Kind != PartBeside || part.Kind == PartBeside && len(has) > 0 && !slices.Contains(has, part.ID) {
			continue // another product, or a part this device does not have
		}
		r := out
		r.verdict, r.row, r.listedBy = partRow(in, v, p, ver, out.line, c, part)
		if part.Kind == PartBeside {
			r.part = part.Name
		}
		switch {
		case r.verdict == lineAffected && (part.Kind == PartOwn || len(has) > 0):
			return r
		case r.verdict == lineFixed:
			fixed = &r
		case r.verdict == lineUnaffected:
			r.systems = slices.Sorted(slices.Values(r.row.Platforms))
			apart = &r
		default: // no word for the line, or a version affected in a part the device may not have
			silent = true
		}
	}
	switch {
	case silent:
		return lineRead{}
	case fixed != nil:
		if nvdCovers(in, v) {
			return lineRead{product: p, line: out.line, ver: ver, clash: clashNote(lineWho(*fixed), v.rangesBy(false), ver, v.CVE)}
		}
		return *fixed
	case c.Stale || v.exploited():
		return lineRead{}
	case apart != nil:
		return *apart
	}
	out.verdict = lineUnaffected
	for _, part := range c.In {
		if n := clean(part.Name); n != "" && !slices.Contains(out.elsewhere, n) {
			out.elsewhere = append(out.elsewhere, n)
		}
		out.beside = out.beside || part.Kind == PartBeside
	}
	return out
}

// partRow is what the source's row of one part on release line line says of version ver: affected, at or past the fix (fixed), only on
// systems the device's agent does not report (unaffected), or nothing. A part beside the product has its rows under "line/part"
// (feeds partLine). A row that names no release (the vendor names a library's version, or the SDK's own) takes the release its own
// one-way list names for the line (oneWayRow), named by listedBy: the part ships in that release.
func partRow(in swInfo, v Vuln, p productid.Product, ver, line string, c LineCover, part LinePart) (verdict lineVerdict, r LineRow, listedBy string) {
	if part.Kind == PartBeside {
		line += "/" + part.ID
	}
	i := slices.IndexFunc(v.Lines, func(r LineRow) bool {
		return r.Source == c.Source && r.Product == c.Product && r.Line == line && r.Status == "affected"
	})
	if i < 0 {
		return lineNone, LineRow{}, ""
	}
	r = v.Lines[i]
	if len(r.Platforms) > 0 && !slices.ContainsFunc(r.Platforms, func(w string) bool { return platformsMeet(in.install.platform, w) }) {
		if in.install.platform != "" && in.install.osReported {
			return lineUnaffected, r, ""
		}
		return lineNone, r, "" // the device's system is not known, or only guessed
	}
	if r.Fixed == "" && r.LastAffected == "" {
		listed, by, ok := oneWayRow(v, p, ver)
		if !ok {
			return lineNone, r, ""
		}
		r.Fixed, listedBy = listed.Fixed, lineWho(lineRead{cover: by})
	}
	if !plainNumeric(ver) {
		return lineNone, r, ""
	}
	switch lineContains(p, r, ver) {
	case Yes:
		return lineAffected, r, listedBy
	case No:
		return lineFixed, r, listedBy
	}
	return lineNone, r, ""
}

// oneWayRow is the row of a vendor's one-way list (ListedFixedRelease) on the release line of version ver of product p: the release of
// the line that fixes v, and the list's cover.
func oneWayRow(v Vuln, p productid.Product, ver string) (LineRow, LineCover, bool) {
	for _, c := range v.LineCovers {
		if c.Listed != ListedFixedRelease || c.Product != p.Key || c.RaiseOnly {
			continue
		}
		line := sourceLine(p, c, ver)
		for _, r := range v.Lines {
			if line != "" && r.Source == c.Source && r.Product == p.Key && r.Line == line && r.Status == "fixed" && r.Fixed != "" && len(r.Platforms) == 0 {
				return r, c, true
			}
		}
	}
	return LineRow{}, LineCover{}, false
}

// elsewhereSaid is what a "not affected" of a flaw in no part the device has rests on, in a sentence: where the vendor places the CVE
// (its page), and what the device's list shows.
func elsewhereSaid(r lineRead, cve string) string {
	product := cmp.Or(clean(r.product.Display), "the product")
	said := fmt.Sprintf("%s places %s in %s%s, not in %s itself", lineWho(r), cve, wordList(r.elsewhere), refClause(r), product)
	if r.beside {
		said += fmt.Sprintf(", and the software list of this device shows no such part beside version %s", clean(r.ver))
	}
	return said
}

// systemsSaid is what a "not affected" of a flaw on other systems rests on, in a sentence: the systems the vendor limits the CVE to (its
// page), and the one the device's agent reports.
func systemsSaid(in swInfo, r lineRead, cve string) string {
	var names []string
	for _, w := range r.systems {
		if n := osFamilyNames[w]; n != "" {
			names = append(names, n)
		}
	}
	return fmt.Sprintf("%s limits %s to %s%s, and this device's agent reports %s", lineWho(r), cve, wordList(names), refClause(r),
		cmp.Or(osFamilyNames[in.install.platform], "another system"))
}

// refClause is the page of r's statement in brackets, after a space; "" when it has none.
func refClause(r lineRead) string {
	if ref := clean(r.cover.Ref); ref != "" {
		return " (" + ref + ")"
	}
	return ""
}

// wordList joins words in a sentence: "Linux", "Linux and macOS", "a, b and c".
func wordList(words []string) string {
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}
