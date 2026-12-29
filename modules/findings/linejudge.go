package findings

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Release-line verdicts (M-13). A vendor that states per release line whether a CVE affects it (Node.js's security working group:
// "22.x" vulnerable, "^22.23.4" patched) is read here, in one place, before the vendor's scheme rows and NVD's ranges: the line of the
// device's version (the product's trains, after its version_map) is looked up in the vendor's rows. Only explicit vendor rows
// (affected, fixed, unaffected) and the vendor's documented convention for a line it does not list ("not listed means not affected" for
// a line it supported when the CVE was published, from a fresh source) change a decision. A line the vendor no longer assessed, or
// whose status is not public yet, decides nothing here: the CVE record's own statement (CNA, NVD) decides as before.

// LineRow is one release line a vendor line source states for the CVE (feeds_line_status).
type LineRow struct {
	Source, Product, Line, Status   string // Product: the catalogue key; Status: affected, fixed, unaffected, hidden
	Introduced, LastAffected, Fixed string
	Explicit                        bool
	Platforms                       []string // the platforms the row is limited to ("win32"); empty for every platform
}

// LineCover says a vendor line source speaks about the CVE for a product (feeds_line_cve): a line it does not list is read by its
// convention (Absent), only while the source is fresh and its statement is not older than the CVE.
type LineCover struct {
	Source, Product, Ref string
	Name                 string // how the texts name the source ("The Node.js security team": line-sources.json)
	// Rank is the source's place in the source precedence (precedence.go): LineRankVendor ("" too) or LineRankReviewedDatabase.
	Rank string
	// Listed is what a row of the source states (line-sources.json listed): ListedOSVRanges for the affected ranges of an OSV record,
	// read over the product's versions rather than per release line (rangeVerdict).
	Listed   string
	StatedAt time.Time
	Absent   string   // unaffected_if_supported, unaffected_if_assessed, unknown
	Builds   []string // the product's builds whose releases the source numbers ("Oracle"); empty: every build
	// OnlyBuilds are the builds the statement is limited to: the CVE is in a part of the product only they ship (Oracle's installer,
	// Java plugin, JavaFX in Java 8). For another build the source's rows say nothing about the CVE. Empty: every build.
	OnlyBuilds []string
	// Parts are how texts name the parts such a statement places the CVE in ("JavaFX", "Oracle's Java plugin"), and AbsentFrom the
	// builds known to ship none of them (feeds line-sources.json csaf parts): the CVE does not affect such a build (lineJudge). Empty for
	// a statement that names no parts or one in a part no build is known to lack: another build is told nothing.
	Parts      []string
	AbsentFrom []LineAbsence
	Stale      bool
	// NeedsRanges: the source's convention rows hold only where NVD's or the CVE record's rows name the product (none of them covering
	// the version): a CVE nobody else has assessed is not decided by the convention alone (line-sources.json convention_needs_ranges).
	NeedsRanges bool
	// RaiseOnly: the source's statements can open a finding, never close or downgrade one (line-sources.json raise_only): its affected
	// rows read as any affected row, with the fix release they name, and every fixed, not affected, outside-the-ranges or
	// unlisted-line verdict of it decides nothing (lineJudgeRank), so the CVE record's own rows decide as without the source.
	RaiseOnly bool
	// Line is the source's own rule for the release line of a version, for a product whose catalogue entry has none (no trains:
	// RouterOS): "major" or "major.minor" (line-sources.json line). A product with trains keeps its own rule; "" with no trains: the
	// source's rows are never read for the product (sourceLine).
	Line string
	// ByName: Product is "brand|product" as the maker names it, not a catalogue key (line-sources.json by_name: the makers'
	// advisories, raise-only ranges): the statement is read for every software line it names (namedBy).
	ByName bool
	// In are the parts of the product's family the statement places the CVE in (Listed ListedParts: Microsoft's .NET announcements), which
	// NVD and the CVE records file under the product's one name; empty for every other source (partsVerdict).
	In []LinePart
	// named are, for a by-name cover lineJudge reads, the products of every statement of the source that names the line: their rows
	// together are the source's ranges for it (rangeRows).
	named []string
}

// LinePart is one part a statement places its CVE in, as it stands to the statement's product (feeds LinePart).
type LinePart struct {
	ID   string // the part's id ("desktop"); "" for a name the source's data does not place: nothing is ruled out then
	Name string // how texts name it ("the Windows Desktop runtime")
	Kind string // PartOwn, PartBeside or PartApart
}

// Kinds of LinePart.
const (
	PartOwn    = "own"    // the part is the product
	PartBeside = "beside" // installed beside the product at the same version; the device's list says whether it is (Software.Meta.Parts)
	PartApart  = "apart"  // another product, or a package an app brings with it
)

// ranges says the source's rows are ranges of the product's versions (an OSV record's, a maker's advisory's), not release lines.
func (c LineCover) ranges() bool { return c.Listed == ListedOSVRanges || c.Listed == ListedRanges }

// namedBy says a by-name statement's product ("hp|integrated lights-out 4") names the software line of product p (row s): the line's
// maker is the statement's (productid.SameMaker, by the line's vendor, the catalogue's or its CPE's) and a name key of the statement's
// product is one of the line's (productid.NameKeys: normalised, a trailing firmware, hardware or software word dropped, the
// catalogue's names of it), the maker's part left aside. A loose match only ever opens a finding: such sources are raise-only.
func namedBy(product string, p productid.Product, s Software) bool {
	brand, name, ok := strings.Cut(product, "|")
	if !ok || brand == "" || name == "" {
		return false
	}
	makers := []string{p.Vendor, s.Vendor}
	for _, c := range p.CPEs {
		makers = append(makers, c.Vendor)
	}
	if !slices.ContainsFunc(makers, func(m string) bool { return m != "" && productid.SameMaker(m, brand) }) {
		return false
	}
	want := map[string]bool{}
	for _, k := range productid.NameKeys(brand, name) {
		_, pk, _ := strings.Cut(k, "|")
		want[pk] = true
	}
	names := [][2]string{{p.Vendor, p.Product}, {s.Vendor, s.Product}}
	for _, c := range p.CPEs {
		if !c.Prefix {
			names = append(names, [2]string{c.Vendor, strings.ReplaceAll(c.Product, "_", " ")})
		}
	}
	for _, a := range p.Also {
		v, pr, _ := strings.Cut(a, "|")
		names = append(names, [2]string{v, pr})
	}
	for _, n := range names {
		for _, k := range productid.NameKeys(n[0], n[1]) {
			if _, pk, _ := strings.Cut(k, "|"); want[pk] {
				return true
			}
		}
	}
	return false
}

// withNamedCandidates adds to out (nvdCandidates: per row, the entries it may be matched with) the entries with a by-name line
// statement whose maker is the row's: such a statement names the maker as its brand ("paloalto"), which the row's vendor need not
// spell ("paloaltonetworks"), so the vendor index alone would not reach it.
func withNamedCandidates(sws []Software, vulns []Vuln, out []map[int]bool) []map[int]bool {
	brands := map[int][]string{}
	for vi, v := range vulns {
		for _, c := range v.LineCovers {
			if b, _, ok := strings.Cut(c.Product, "|"); c.ByName && ok && !slices.Contains(brands[vi], b) {
				brands[vi] = append(brands[vi], b)
			}
		}
	}
	if len(brands) == 0 {
		return out
	}
	for i, s := range sws {
		makers := []string{s.Vendor}
		if c, err := ParseCPE(s.CPE); s.CPE != "" && err == nil {
			if vn, ok := c.Vendor.Literal(); ok {
				makers = append(makers, vn)
			}
		}
		for vi, bs := range brands {
			if out[i][vi] {
				continue
			}
			if slices.ContainsFunc(bs, func(b string) bool {
				return slices.ContainsFunc(makers, func(m string) bool { return m != "" && productid.SameMaker(m, b) })
			}) {
				if out[i] == nil {
					out[i] = map[int]bool{}
				}
				out[i][vi] = true
			}
		}
	}
	return out
}

// LineAbsence is a build known to ship none of the parts a statement places its CVE in: the catalogue's name of the build ("Temurin"),
// the first release line that holds for ("11": Corretto 8 shipped JavaFX; "" for every line), and the pages that state it.
type LineAbsence struct {
	Build, FromLine string
	Refs            []string
}

// LineSupport is one release line of a product: released, and assessed by its vendor until AssessedUntil (zero: still assessed).
// Ended says that day has passed when the match runs: the line is out of support now. Support data says which lines a vendor looks
// after, never what a CVE does to a line, so a line out of support is never closed by a source's convention for lines it does not list.
type LineSupport struct {
	Source, Product, Line   string
	Released, AssessedUntil time.Time
	Ended                   bool
}

// AbsentUnaffectedIfSupported is the convention "a supported line the vendor does not list is not affected" (feeds line-sources.json).
const AbsentUnaffectedIfSupported = "unaffected_if_supported"

// AbsentUnaffectedIfAssessed is the convention "a line the vendor's document assessed and does not list is not affected": the source
// states it as rows of its own (explicit false), one per line the document assessed (feeds line-sources.json).
const AbsentUnaffectedIfAssessed = "unaffected_if_assessed"

// ListedOSVRanges says a line source's rows are the affected ranges an OSV record states for the product's package (feeds
// line-sources.json): one row per range, its Line the range's first release, never a release line of the product.
const ListedOSVRanges = "osv_ranges"

// ListedRanges says a line source's rows are the affected ranges a maker's advisory states for a product (feeds line-sources.json
// listed ranges, the makers' advisories): read as ListedOSVRanges are, over the product's versions; such a source is raise-only.
const ListedRanges = "ranges"

// ListedFixedRelease says a line source's rows state one way that a release line is fixed from a release on (feeds line-sources.json):
// a version of the line at or past the row's Fixed is fixed, one below it is not stated affected (a vendor's list of a release's
// fixes also holds the CVEs of other components: Microsoft's .NET releases list the SDK's). Its convention comes as rows of its own.
const ListedFixedRelease = "fixed_release"

// ListedParts says a line source's statement places the CVE in parts of the product's family (LineCover.In), its rows the affected
// releases of one part on one release line, limited to the operating systems the vendor names (feeds line-sources.json).
const ListedParts = "parts"

// RangeVendorLine is the range origin of a finding a vendor's release-line statement decided (fnd_finding.range_origin).
const RangeVendorLine = "vendor_line"

// RangeReviewedDatabase is the range origin of a finding a reviewed ecosystem database's ranges decided (GitHub's reviewed advisories,
// the Go vulnerability database: rank 2 of the source precedence, below the vendor's own word).
const RangeReviewedDatabase = "reviewed_database"

type lineVerdict uint8

const (
	lineNone        lineVerdict = iota // no vendor line source speaks: today's path decides
	lineAffected                       // the vendor lists the line affected and the version inside its affected releases
	lineFixed                          // the vendor lists the line and the version at or past its fix (or before the flaw came in)
	lineUnaffected                     // the vendor states the line unaffected, or its convention does for a line it assessed
	lineNotAssessed                    // the line was not assessed when the CVE was published, or is out of support now: decides nothing
	lineHidden                         // the vendor's status of the line is not public yet: decides nothing
)

// lineRead is lineJudge's answer for one software line.
type lineRead struct {
	verdict    lineVerdict
	product    productid.Product
	line, ver  string
	row        LineRow   // the vendor's row that decided (affected, fixed, explicit unaffected)
	cover      LineCover // the cover of the deciding source
	convention bool      // unaffected by the source's convention, no row of its own
	support    LineSupport
	// until is, for a range source's "not affected" past a range, the first release of the next range above the version ("" for none):
	// the proof's span ends there.
	until string
	// clash is the sentence of a pair the source precedence holds (precedence.go): a higher source states the version not affected and
	// a lower authoritative one states it affected. Set on the lower source's affected read (it decides: a finding, never a close), or
	// on a read that decides nothing when the lower source is NVD's or the record's ranges (they decide the finding).
	clash string
	// parts, on a "not affected" (lineUnaffected) read from a statement limited to builds the line's is not one of, are how texts name
	// the parts the source places the CVE in, all of which the line's build is known not to ship (absence: that build fact, of
	// cover.AbsentFrom). No row of the source is read for it. Empty on every other read.
	parts   []string
	absence LineAbsence
	// The reads of a statement that places the CVE in parts of the product's family (partsVerdict). part, on an affected or fixed read,
	// is how texts name the part beside the product the row is about ("" for the product's own). On a "not affected", systems are the
	// systems the flaw is limited to, none of them the device's, or elsewhere how texts name the parts it is in, none of them on the
	// device (beside: one of them would be installed beside the product, so the device's list was read).
	part string
	// listedBy names the one-way list the row's release comes from (oneWayRow) when the vendor's statement names none of its own.
	listedBy  string
	systems   []string
	elsewhere []string
	beside    bool
}

// origin is the range origin of a decision r made: the vendor's line source, or a reviewed database.
func (r lineRead) origin() string {
	if r.cover.rank() == rankReviewedDatabase {
		return RangeReviewedDatabase
	}
	return RangeVendorLine
}

// decides says the verdict changes the decision: only the vendor's explicit rows and its fresh convention do.
func (r lineRead) decides() bool {
	return r.verdict == lineAffected || r.verdict == lineFixed || r.verdict == lineUnaffected
}

// within is the vendor's affected range of the line, as the matcher's evidence names it.
func (r lineRead) within() VersionRange {
	return VersionRange{StartIncl: r.row.Introduced, EndIncl: r.row.LastAffected, EndExcl: r.row.Fixed}
}

// lineJudge is the release-line verdict of entry v for software line s of device a. A distribution's package is never read here (the
// distribution's data decides it), nor a version that says nothing, nor one the product's version scheme does not read (after its
// version_map): such a version could compare past a vendor's release by its notation alone. The line sources are read by rank (the
// source precedence, precedence.go): the highest rank whose sources state something about the version decides, a silent rank leaves it
// to the next, and a higher "not affected" that a lower source's "affected" contradicts closes nothing (the lower source's affected
// read decides, with the clash named). Within a rank, lineJudgeRank.
func lineJudge(a Asset, s Software, in swInfo, v Vuln) lineRead {
	if len(v.LineCovers) == 0 || !in.given || !versionKnown(in.ver) || !judgedUpstream(in, v) || !in.packaged && distroBuilt(in) && linuxDistro(cmpOr(a.OS, in.osName)) != "" {
		return lineRead{}
	}
	p, ok := lineProduct(s)
	if !ok {
		return lineRead{}
	}
	covers := map[string]LineCover{}
	var ranks []sourceRank
	var others []LineCover // statements limited to builds the line's is not one of
	var parts []LineCover  // statements that place the CVE in parts of the product's family
	for _, c := range v.LineCovers {
		switch {
		case c.ByName && namedBy(c.Product, p, s): // a maker's own name of the line's product: every such statement of the source
			if have, ok := covers[c.Source]; ok {
				c.named = append(have.named, c.Product)
			} else {
				c.named = []string{c.Product}
				ranks = appendRank(ranks, c.rank())
			}
			covers[c.Source] = c
		case c.Product != p.Key:
		case c.Listed == ListedParts:
			parts = append(parts, c)
		case len(c.OnlyBuilds) == 0 || slices.Contains(c.OnlyBuilds, p.Distribution):
			covers[c.Source] = c
			if !slices.Contains(ranks, c.rank()) {
				ranks = append(ranks, c.rank())
			}
		default: // a statement on a part only some builds ship: its rows say nothing about another build
			others = append(others, c)
		}
	}
	if len(covers)+len(others)+len(parts) == 0 {
		return lineRead{}
	}
	ver := p.Canonical(in.ver)
	if sc, ok := versionscheme.Lookup(p.Scheme); ok && p.Scheme != "" {
		if _, ok := sc.Parse(ver); !ok {
			return lineRead{} // "1.8.491.10" is not a Java release: compared as written it would pass 1.8.0_491
		}
	}
	r := lineJudgeRanks(in, v, p, ver, covers, ranks)
	for _, c := range parts {
		pr := partsVerdict(s, in, v, p, ver, c)
		if !pr.decides() && pr.clash == "" {
			continue
		}
		if r.verdict == lineAffected && pr.verdict != lineAffected { // another line source states the version affected: affected wins
			if pr.decides() && r.clash == "" {
				r.clash = clashNote(lineWho(pr), lineWho(r), ver, v.CVE)
			}
			return r
		}
		return pr
	}
	ns, ok := notShipped(p, ver, others)
	switch {
	case !ok:
		return r
	case r.verdict == lineAffected: // another source states the version affected: affected wins, its evidence naming both
		if r.clash == "" {
			r.clash = notShippedClash(ns, lineWho(r), v.CVE)
		}
		return r
	case r.decides() || r.clash != "" || r.verdict == lineHidden: // another source decides, holds or has not made its status public
		return r
	}
	// NVD's or the record's rows state the version affected, as the matcher reads them anywhere: held (decides nothing, as a convention
	// is), with both named on the finding they make
	if who, ok := rowsAffected(a, s, in, v); ok {
		return lineRead{product: p, line: ns.line, ver: ver, clash: notShippedClash(ns, who, v.CVE)}
	}
	return ns
}

// rowsAffected says NVD's or the CVE record's rows state the line's version affected, by any reading the matcher gives them, and whose
// they are: their ranges cover it (nvdCovers), or they read so in the product's version scheme (schemeJudge: NVD's exact Java releases
// read as their train up to that release, oracleTrains, so Temurin's 8u482 under NVD's 8u491; the record's own rows in the scheme). A
// "not affected" of parts the build does not ship never closes what the rows would otherwise make a finding of.
func rowsAffected(a Asset, s Software, in swInfo, v Vuln) (string, bool) {
	if nvdCovers(in, v) {
		return v.rangesBy(false), true
	}
	r, ok := schemeJudge(a, s, in, v)
	if !ok || r.verdict.State != versionscheme.Affected {
		return "", false
	}
	switch r.origin {
	case RangeNVD:
		return "NVD", true
	case RangeCNA, RangeADP:
		return "the CVE.org record", true
	}
	return v.rangesBy(false), true
}

// lineJudgeRanks is the verdict of the line sources covers (by source, of ranks) for version ver of product p: the highest rank whose
// sources state something about the version decides, a silent rank leaves it to the next, and a higher "not affected" that a lower
// source's "affected" contradicts closes nothing (the lower source's affected read decides, with the clash named).
func lineJudgeRanks(in swInfo, v Vuln, p productid.Product, ver string, covers map[string]LineCover, ranks []sourceRank) lineRead {
	ranks = slices.Sorted(slices.Values(ranks))
	var silent lineRead // a line not assessed: decides nothing, said only when no rank decides
	for i, rk := range ranks {
		r := lineJudgeRank(in, v, p, ver, covers, rk)
		switch {
		case r.clash != "", r.verdict == lineHidden, r.verdict == lineAffected:
			return r // held by NVD's or the record's ranges, not public yet, or affected: no lower rank decides
		case r.verdict == lineFixed || r.verdict == lineUnaffected:
			for _, lower := range ranks[i+1:] {
				if l := lineJudgeRank(in, v, p, ver, covers, lower); l.verdict == lineAffected {
					l.clash = clashNote(lineWho(r), lineWho(l), ver, v.CVE)
					return l
				}
			}
			return r
		case r.verdict == lineNotAssessed && silent.verdict == lineNone:
			silent = r
		}
	}
	return silent
}

// notShipped is the "not affected" of a statement limited to builds the line's is not one of (others), when the line's build, named
// (lineProduct: an unknown build never), is known to ship none of the parts the statement places the CVE in (LineCover.AbsentFrom), from
// the release line that holds from on: the source places the CVE there, and a build fact with its own page says the build has no such
// part. It reads no row of the source (its releases are numbered for its own builds) and needs no fresh source (the parts are stated in
// the source's document, not left out of it). ok is false when no such statement holds for the line.
func notShipped(p productid.Product, ver string, others []LineCover) (lineRead, bool) {
	if p.Distribution == "" {
		return lineRead{}, false
	}
	line := p.Line(ver)
	slices.SortFunc(others, func(a, b LineCover) int { return strings.Compare(a.Source, b.Source) })
	for _, c := range others {
		i := slices.IndexFunc(c.AbsentFrom, func(a LineAbsence) bool { return a.Build == p.Distribution })
		if i < 0 || len(c.Parts) == 0 || c.RaiseOnly {
			continue
		}
		if a := c.AbsentFrom[i]; a.FromLine == "" || lineFrom(line, a.FromLine) {
			return lineRead{verdict: lineUnaffected, product: p, line: line, ver: ver, cover: c, parts: c.Parts, absence: a}, true
		}
	}
	return lineRead{}, false
}

// lineFrom says release line line is from (at or after) line from, both numbers joined by '.' ("21" from "11"); a line that does not
// read so, or none, is not.
func lineFrom(line, from string) bool {
	nums := func(s string) ([]int, bool) {
		var out []int
		for f := range strings.SplitSeq(s, ".") {
			n, err := strconv.Atoi(f)
			if err != nil || n < 0 {
				return nil, false
			}
			out = append(out, n)
		}
		return out, len(out) > 0
	}
	l, okL := nums(line)
	f, okF := nums(from)
	return okL && okF && slices.Compare(l, f) >= 0
}

// notShippedSaid is what a "not affected" of parts the line's build does not ship rests on, in a sentence: where the source places the
// CVE (its page), and that the build includes none of those parts (the build fact's pages). It says only what each states: never that
// the source states the build or the version not affected.
func notShippedSaid(r lineRead, cve string) string {
	product := cmp.Or(clean(r.product.Display), "the product")
	builds := fmt.Sprintf("%s builds of %s", clean(r.absence.Build), product)
	if from := clean(r.absence.FromLine); from != "" {
		builds = fmt.Sprintf("%s builds of %s release line %s and later", clean(r.absence.Build), product, from)
	}
	names := make([]string, 0, len(r.parts))
	for _, n := range r.parts {
		names = append(names, clean(n))
	}
	in := strings.Join(names, ", ")
	if len(names) > 1 {
		in = strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
	}
	said := ""
	if ref := clean(r.cover.Ref); ref != "" {
		said = " (" + ref + ")"
	}
	var refs []string
	for _, u := range r.absence.Refs {
		if u = clean(u); u != "" {
			refs = append(refs, u)
		}
	}
	facts := ""
	if len(refs) > 0 {
		facts = " (" + strings.Join(refs, ", ") + ")"
	}
	return fmt.Sprintf("%s places %s in %s%s, which %s do not include%s", lineWho(r), cve, in, said, builds, facts)
}

// notShippedClash is the sentence of a "not affected" of parts the line's build does not ship that another source contradicts (lower:
// a line source's name, or NVD's or the record's ranges, which state the version affected): nothing closes, a person decides. Unlike
// clashNote it does not say the source states the version not affected: the source only places the CVE in its parts.
func notShippedClash(r lineRead, lower, cve string) string {
	return fmt.Sprintf("%s; according to %s, version %s is affected. Vedette does not close a finding on its own data when another source "+
		"disagrees, so this stays open until someone checks it.", notShippedSaid(r, cve), lowerWho(lower), clean(r.ver))
}

// lineProduct is the catalogue product of software line s as the line verdicts read it, with its build: the one its display names, else
// the one its package's name names (a package row keeps the product's own name as its display: Temurin's temurin-17-jre reads "Java
// SE"). A build no name gives stays unknown: a source limited to some builds (LineCover.OnlyBuilds) says nothing about it, nor does a
// build known not to ship a part (LineCover.AbsentFrom).
func lineProduct(s Software) (productid.Product, bool) {
	p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE)
	if pkg := strings.TrimSpace(s.PkgSource); ok && p.Distribution == "" && pkg != "" {
		p.Distribution = productid.BuildOf(p.Key, pkg)
	}
	return p, ok
}

func appendRank(ranks []sourceRank, r sourceRank) []sourceRank {
	if slices.Contains(ranks, r) {
		return ranks
	}
	return append(ranks, r)
}

// lowerWho is a source's name inside a sentence: "The Node.js security team" -> "the Node.js security team".
func lowerWho(name string) string {
	if rest, ok := strings.CutPrefix(name, "The "); ok {
		return "the " + rest
	}
	return name
}

// lineJudgeRank is the verdict of the line sources of rank rk (covers by source) for version ver of product p. The NVD rule: an
// explicit "fixed" or "unaffected" of a vendor's line holds unless an NVD row that covers the version names the line itself (starts on
// it or lists one of its releases); a reviewed database's ranges hold only when no NVD row covers the version (the record's own ranges
// where NVD has none): either way a held one decides nothing and names the clash. A convention's "unaffected" (a convention row of the
// source, or a line it does not list) holds only from a fresh source whose statement is not older than the CVE, and only when no NVD
// row covers the version. A version past the vendor's affected releases of the line is fixed only for the builds the source numbers
// (LineCover.Builds), or for one it speaks for (OnlyBuilds) that writes its own build after the release, when the release alone is past them
// (Corretto 17.0.21.10 past 17.0.20.1, never 17.0.20.8): another build numbers its releases its own way. On a disagreement within the rank
// the affected side wins.
func lineJudgeRank(in swInfo, v Vuln, p productid.Product, ver string, covers map[string]LineCover, rk sourceRank) lineRead {
	line := p.Line(ver)
	out := lineRead{product: p, line: line, ver: ver}
	listed := false
	best := lineRead{}
	rank := map[lineVerdict]int{lineAffected: 4, lineFixed: 3, lineUnaffected: 2, lineHidden: 1}
	pick := func(got lineVerdict, r LineRow, c LineCover, conv bool, until string) {
		if c.RaiseOnly && got != lineAffected && got != lineHidden {
			return // a raise-only source never closes: a fixed, not affected or outside-the-ranges read of it decides nothing
		}
		if got != lineNone && (rank[got] > rank[best.verdict] || rank[got] == rank[best.verdict] && best.convention && !conv) {
			best = out
			best.verdict, best.row, best.cover, best.convention, best.until = got, r, c, conv, until
			best.line = sourceLine(p, c, ver)
		}
	}
	for _, r := range v.Lines {
		c, ok := covers[r.Source]
		if !ok || c.rank() != rk || c.ranges() || r.Product != p.Key {
			continue
		}
		if sl := sourceLine(p, c, ver); sl == "" || r.Line != sl {
			continue
		}
		listed = listed || !c.RaiseOnly // a raise-only source decides nothing but affected: another source's convention for the line still reads
		if len(r.Platforms) > 0 {       // listed for some platforms only: the device's platform is not read here, so it decides nothing
			continue
		}
		got, conv := lineNone, false
		switch {
		case r.Status == "hidden":
			got = lineHidden
		case r.Status == "unaffected" && !r.Explicit: // the source's convention as a row: only fresh, and not older than the CVE
			if !c.Stale && !v.Published.IsZero() && !c.StatedAt.Before(utcDay(v.Published)) {
				got, conv = lineUnaffected, true
			}
		case r.Status == "unaffected":
			got = lineUnaffected
		case c.Listed == ListedFixedRelease: // one way: at or past the release fixed, below it nothing stated (the line is listed)
			if r.Status == "fixed" && r.Fixed != "" && plainNumeric(ver) && lineContains(p, r, ver) == No &&
				(len(c.Builds) == 0 || slices.Contains(c.Builds, p.Distribution)) {
				got = lineFixed
			}
		default: // affected, fixed: the line's affected releases
			switch lineContains(p, r, ver) {
			case Yes:
				got = lineAffected
			case No:
				if len(c.Builds) == 0 || slices.Contains(c.Builds, p.Distribution) ||
					slices.Contains(c.OnlyBuilds, p.Distribution) && lineContains(p, r, withoutOwnBuild(ver)) == No {
					got = lineFixed
				}
			}
		}
		pick(got, r, c, conv, "")
	}
	for _, src := range slices.Sorted(maps.Keys(covers)) {
		if c := covers[src]; c.rank() == rk && c.ranges() {
			got, r, until := rangeVerdict(p, ver, c, v.Lines)
			if got == lineNone {
				got, r = statedHeld(p, ver, c, v.Lines)
			}
			pick(got, r, c, false, until)
		}
	}
	held := func() lineRead {
		h := lineRead{product: p, line: line, ver: ver}
		h.clash = clashNote(lineWho(best), v.rangesBy(false), ver, v.CVE)
		return h
	}
	switch {
	case best.convention:
		if nvdCovers(in, v) || best.cover.NeedsRanges && !productRows(in, v) {
			return lineRead{}
		}
		return best
	case (best.verdict == lineFixed || best.verdict == lineUnaffected) && (best.cover.ranges() || best.cover.Listed == ListedFixedRelease):
		if nvdCovers(in, v) {
			return held()
		}
		return best
	case best.verdict == lineFixed || best.verdict == lineUnaffected:
		if nvdNamesLine(in, v, p, line) {
			return held()
		}
		return best
	case best.verdict != lineNone:
		return best
	case listed || line == "":
		return lineRead{}
	}
	// the line is not listed: the source's convention, for a line its vendor assessed when the CVE was published
	if v.Published.IsZero() {
		return lineRead{}
	}
	var assessed, notAssessed lineRead
	for _, src := range slices.Sorted(maps.Keys(covers)) {
		c := covers[src]
		if c.rank() != rk || c.ranges() || c.RaiseOnly {
			continue
		}
		sup, ok := supportOf(v.LineSupport, p.Key, line)
		if !ok {
			continue
		}
		switch held, clears := conventionClears(c, sup, v.Published); {
		case clears:
			assessed = out
			assessed.verdict, assessed.cover, assessed.convention, assessed.support = lineUnaffected, c, true, sup
		case !held:
			notAssessed = out
			notAssessed.verdict, notAssessed.cover, notAssessed.support = lineNotAssessed, c, sup
		}
	}
	if assessed.verdict == lineUnaffected {
		if nvdCovers(in, v) {
			return lineRead{}
		}
		return assessed
	}
	return notAssessed
}

// productRows says NVD's rows, or the CVE record's where NVD has none, name the line's product for v: someone besides the line source
// assessed the CVE for it.
func productRows(in swInfo, v Vuln) bool {
	return slices.ContainsFunc(v.Affected, func(af Affected) bool {
		c, err := af.cpe()
		if err != nil {
			return false
		}
		own, _ := in.owns(c, af)
		return own
	})
}

// rangeVerdict reads a reviewed database's affected ranges of the product (a source listing osv_ranges) for version ver, a plain
// release: inside a range, affected (that row). Outside every range, OSV's own semantics make it not affected only where the source
// states so: at or past a range's fix (the highest such range below the version, until the next range's first release), or before
// the first range's start; past a range's last affected release nothing names a fix (GitHub writes "<= X" while no fix exists), so
// that is not stated. Only a fresh source (LineCover.Stale false) proves a version outside its ranges; affected-only rows (explicit
// false: the databases disagree) never do. The source speaks only for the major versions its ranges span (a Go module path names its
// major version: a /v2 module's ranges say nothing of 1.x; a range with no end says nothing past its own major), so a version of
// another major version, a pre-release or one the ranges cannot be compared with is not stated (lineNone).
func rangeVerdict(p productid.Product, ver string, c LineCover, lines []LineRow) (lineVerdict, LineRow, string) {
	if !plainNumeric(ver) {
		return lineNone, LineRow{}, ""
	}
	rows := rangeRows(c, lines)
	vm, ok := leadingRelease(ver)
	if len(rows) == 0 || !ok || !rangeSpans(rows, vm[0]) {
		return lineNone, LineRow{}, "" // another major version than the module's: the source does not speak of it
	}
	proves := !c.Stale && !slices.ContainsFunc(rows, func(r LineRow) bool { return !r.Explicit })
	var past, first *LineRow
	until := ""
	for i := range rows {
		r := &rows[i]
		switch lineContains(p, *r, ver) {
		case Yes:
			return lineAffected, *r, ""
		case Unknown:
			return lineNone, LineRow{}, ""
		}
		if r.Introduced != "" {
			if c, ok := compareBound(ver, r.Introduced); !ok {
				return lineNone, LineRow{}, ""
			} else if c < 0 { // a range above the version: the nearest one bounds the proof
				if u, ok := compareBound(r.Introduced, until); until == "" || ok && u < 0 {
					until, first = r.Introduced, r
				}
				continue
			}
		}
		if e := cmpOr(r.Fixed, r.LastAffected); e != "" {
			if past == nil {
				past = r
			} else if x, ok := compareBound(e, cmpOr(past.Fixed, past.LastAffected)); ok && x > 0 {
				past = r
			}
		}
	}
	switch {
	case !proves:
		return lineNone, LineRow{}, ""
	case past != nil && past.Fixed != "":
		return lineFixed, *past, until
	case past != nil: // past a last affected release: no fix stated
		return lineNone, LineRow{}, ""
	case first != nil:
		return lineFixed, *first, "" // before the first range: the flaw had not come in
	}
	return lineNone, LineRow{}, ""
}

// statedHeld reads what a range source states of a CVE it gives no affected range of: a row "unaffected" says its versions of the
// product are not affected, a row "fixed" that they hold the fix; either is about the versions from Introduced to before Fixed, and
// a version in none of them is not stated. Only a fresh source (LineCover.Stale false) and an explicit row prove it.
func statedHeld(p productid.Product, ver string, c LineCover, lines []LineRow) (lineVerdict, LineRow) {
	if c.Stale || !plainNumeric(ver) {
		return lineNone, LineRow{}
	}
	for _, r := range lines {
		if r.Source != c.Source || r.Product != c.Product || len(r.Platforms) > 0 || !r.Explicit {
			continue
		}
		if r.Status != "unaffected" && r.Status != "fixed" || lineContains(p, LineRow{Introduced: r.Introduced, Fixed: r.Fixed}, ver) != Yes {
			continue
		}
		if r.Status == "unaffected" {
			return lineUnaffected, r
		}
		return lineFixed, r
	}
	return lineNone, LineRow{}
}

// rangeRows is the affected ranges a range source states for its cover's product.
func rangeRows(c LineCover, lines []LineRow) []LineRow {
	var rows []LineRow
	for _, r := range lines {
		if r.Source == c.Source && (r.Product == c.Product || slices.Contains(c.named, r.Product)) && len(r.Platforms) == 0 && r.Status == "affected" {
			rows = append(rows, r)
		}
	}
	return rows
}

// rangeSpans says a range source's rows speak for major version major: from the lowest range's first release to the highest range's
// end (a range with no end, to its own first release's major).
func rangeSpans(rows []LineRow, major uint64) bool {
	lo, hi := ^uint64(0), uint64(0)
	for _, r := range rows {
		start, ok := leadingRelease(cmpOr(r.Introduced, "0"))
		if !ok {
			return false
		}
		end := start
		if e := cmpOr(r.Fixed, r.LastAffected); e != "" {
			if end, ok = leadingRelease(e); !ok {
				return false
			}
		}
		lo, hi = min(lo, start[0]), max(hi, end[0])
	}
	return major >= lo && major <= hi
}

// conventionClears reads a line source's convention for a release line it does not list for a CVE: held says the line counts as one the
// vendor assessed (released by the CVE's publication and assessed past it, and not out of support now), clears that the convention
// then states it unaffected (unaffected_if_supported, from a fresh source whose statement is not older than the CVE). A line out of
// support now (sup.Ended) is never held: which lines a vendor supports is no statement about a CVE, and closing such a line needs the
// vendor's row for it or the record's own ranges.
func conventionClears(c LineCover, sup LineSupport, published time.Time) (held, clears bool) {
	if sup.Ended || sup.Released.After(published) || !sup.AssessedUntil.IsZero() && !sup.AssessedUntil.After(published) {
		return false, false
	}
	return true, c.Absent == AbsentUnaffectedIfSupported && !c.Stale && !c.StatedAt.Before(utcDay(published))
}

// withoutOwnBuild is the release a version of plain numbers names, its first three: a build's own fourth number is left out.
func withoutOwnBuild(ver string) string {
	if n := strings.SplitN(ver, ".", 4); plainNumeric(ver) && len(n) == 4 {
		return strings.Join(n[:3], ".")
	}
	return ver
}

// lineContains says ver is inside a vendor row's affected releases of its line. In the product's version scheme where it reads the
// version and the bound, a patch build the bound states counts (versionscheme.ComparePatch: Oracle's 8u511b33 is after 8u511 and before
// 8u521); a bound the scheme does not read is compared as any version is. A version written with fewer numbers than a bound and equal
// to it on every number it has is not placed against that bound (shortOf: "17.0.20" against 17.0.20.1): outside the other bounds it is
// outside, otherwise unknown, never inside or past it.
func lineContains(p productid.Product, r LineRow, ver string) Tri {
	rng := VersionRange{StartIncl: r.Introduced, EndIncl: r.LastAffected, EndExcl: r.Fixed}
	short := false
	for _, b := range []*string{&rng.StartIncl, &rng.EndIncl, &rng.EndExcl} {
		if *b != "" && shortOf(ver, *b) {
			*b, short = "", true
		}
	}
	if !short {
		return rangeContains(p, rng, ver)
	}
	if rng.IsZero() || rangeContains(p, rng, ver) != No {
		return Unknown
	}
	return No
}

// shortOf says version ver is written with fewer numbers than bound and equal to it on every number it has ("17.0.20" of "17.0.20.1",
// "17.0.21" of "17.0.21.0.3"). A name that keeps only some numbers of a release reads the same for several releases (the display name
// of Temurin 17.0.20.1, "Eclipse Temurin JDK with Hotspot 17.0.20.1+1", gives 17.0.20 through the catalogue's pattern; so would
// 17.0.20.2), so such a version is neither before nor after the bound. Plain numbers only.
func shortOf(ver, bound string) bool {
	if !plainNumeric(ver) || !plainNumeric(bound) {
		return false
	}
	a, okA := leadingRelease(ver)
	b, okB := leadingRelease(bound)
	return okA && okB && len(a) < len(b) && slices.Equal(a, b[:len(a)])
}

// rangeContains is lineContains for a range none of whose bounds ver is short of.
func rangeContains(p productid.Product, rng VersionRange, ver string) Tri {
	sc, ok := versionscheme.Lookup(p.Scheme)
	if !ok || p.Scheme == "" {
		return rng.Contains(ver)
	}
	iv, ok := sc.Parse(ver)
	if !ok {
		return rng.Contains(ver)
	}
	unknown := false
	holds := func(bound string, want func(int) bool) bool {
		if bound == "" {
			return true
		}
		c, known := compareBound(ver, bound)
		if bv, ok := sc.Parse(bound); ok {
			c, known = versionscheme.ComparePatch(iv, bv)
		}
		if !known {
			unknown = true
			return true
		}
		return want(c)
	}
	if !holds(rng.StartIncl, func(c int) bool { return c >= 0 }) || !holds(rng.EndIncl, func(c int) bool { return c <= 0 }) ||
		!holds(rng.EndExcl, func(c int) bool { return c < 0 }) {
		return No
	}
	if unknown {
		return Unknown
	}
	return Yes
}

// supportOf is the support of a product's line, the earliest release and the latest end any support source gives.
func supportOf(sup []LineSupport, product, line string) (LineSupport, bool) {
	var out LineSupport
	found := false
	for _, s := range sup {
		if s.Product != product || s.Line != line || s.Released.IsZero() {
			continue
		}
		if !found {
			out, found = s, true
			continue
		}
		out.Ended = out.Ended && s.Ended // out of support only when every source says so
		if s.Released.Before(out.Released) {
			out.Released = s.Released
		}
		if s.AssessedUntil.IsZero() || !out.AssessedUntil.IsZero() && s.AssessedUntil.After(out.AssessedUntil) {
			out.AssessedUntil = s.AssessedUntil
		}
	}
	return out, found
}

// sourceLine is the release line of version ver of product p that the rows of line source c are keyed by: the product's own (its
// trains), else, for a product with none (RouterOS: one OS per device), the source's rule (LineCover.Line: "7.23" of 7.23.3 by
// major.minor). "" when neither gives one: the source's rows are not read for the version. The rule only names the line a row is
// about; the row still states which releases of it are affected.
func sourceLine(p productid.Product, c LineCover, ver string) string {
	if l := p.Line(ver); l != "" || c.Line == "" || p.Trains != productid.TrainsNone {
		return l
	}
	return productid.Product{Trains: productid.Trains(c.Line)}.Line(ver)
}

// utcDay is t's day (UTC midnight): a statement of the CVE's publication day covers it.
func utcDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// nvdNamesLine says an NVD row (or the CVE record's, where NVD has none) covers the version and names the device's release line
// itself: it starts or ends on the line ("before 22.23.4" names line 22) or lists one of its releases. A row from version 0, or from an
// older line, to a later line only passes through. Every
// covering row counts, not only the one that explains the finding best: a wider row that passes through the line does not hide a
// narrower one on the line.
func nvdNamesLine(in swInfo, v Vuln, p productid.Product, line string) bool {
	t, within, _, _ := decide(in, v, keyIDs(v))
	if t != Yes {
		return false
	}
	onLine := func(start string) bool { return start != "" && p.Line(p.Canonical(start)) == line }
	if onLine(cmp.Or(within.StartIncl, within.StartExcl)) || onLine(cmp.Or(within.EndExcl, within.EndIncl)) {
		return true
	}
	named := v
	named.Affected = nil
	for _, af := range v.Affected {
		start := cmp.Or(af.Range.StartIncl, af.Range.StartExcl)
		if af.Range.IsZero() {
			if c, err := af.cpe(); err == nil {
				start, _ = c.Version.Literal()
			}
		}
		if onLine(start) || onLine(cmp.Or(af.Range.EndExcl, af.Range.EndIncl)) {
			named.Affected = append(named.Affected, af)
		}
	}
	if len(named.Affected) == 0 {
		return false
	}
	t, _, _, _ = decide(in, named, keyIDs(named))
	return t == Yes
}

// lineDecision is judge's reading of a line verdict that decides: the tri-state, the vendor's affected range of the line, and the
// sentence of a "not affected" proof.
func lineDecision(s Software, in swInfo, v Vuln, r lineRead) (Tri, VersionRange, string) {
	if r.verdict == lineAffected {
		return Yes, r.within(), ""
	}
	who, product := lineWho(r), cmp.Or(clean(r.product.Display), clean(s.Display))
	const closed = ". Vedette closed this by itself and reopens it if a later match says the device is affected."
	var why string
	switch {
	case len(r.elsewhere) > 0: // in parts of the family this device does not have
		return No, VersionRange{}, "Not affected: " + elsewhereSaid(r, v.CVE) + closed
	case len(r.systems) > 0: // on other systems than the device's
		return No, VersionRange{}, "Not affected: " + systemsSaid(in, r, v.CVE) + closed
	case len(r.parts) > 0: // parts the line's build does not ship: the source's page and the build fact's are named in the sentence
		return No, VersionRange{}, "Not affected: " + notShippedSaid(r, v.CVE) + closed
	case r.cover.ranges(): // a reviewed database's ranges: no release line
		why = rangeWhy(who, product, v.CVE, r)
	case r.convention && r.cover.Absent == AbsentUnaffectedIfAssessed:
		why = fmt.Sprintf("%s's advisory assesses release line %s of %s and does not list it as affected by %s; %s lists the affected releases of every line its advisory assesses",
			who, clean(r.line), product, v.CVE, who)
	case r.convention:
		why = fmt.Sprintf("%s lists %s for other release lines of %s only, and states that a line it supported then and does not list is not affected (%s %s was supported when %s was published)",
			who, v.CVE, product, product, clean(r.line), v.CVE)
	case r.verdict == lineUnaffected:
		why = fmt.Sprintf("%s states that release line %s of %s is not affected by %s", who, clean(r.line), product, v.CVE)
	case r.row.Introduced != "" && (VersionRange{EndExcl: r.row.Introduced}).Contains(r.ver) == Yes:
		why = fmt.Sprintf("%s lists %s on release line %s of %s from version %s on; version %s is older", who, v.CVE, clean(r.line), product, clean(r.row.Introduced), clean(r.ver))
	case r.listedBy != "":
		why = fmt.Sprintf("%s lists the fix of %s on release line %s of %s in %s; version %s is at or past it", r.listedBy, v.CVE, clean(r.line), product, clean(r.row.Fixed), clean(r.ver))
	case r.row.Fixed != "":
		why = fmt.Sprintf("%s fixed %s on release line %s of %s in %s; version %s is at or past it", who, v.CVE, clean(r.line), product, clean(r.row.Fixed), clean(r.ver))
	default:
		why = fmt.Sprintf("%s lists %s on release line %s of %s up to %s; version %s is later", who, v.CVE, clean(r.line), product, clean(r.row.LastAffected), clean(r.ver))
	}
	if ref := clean(r.cover.Ref); ref != "" {
		why += " (" + ref + ")"
	}
	return No, VersionRange{}, "Not affected: " + why + closed
}

// rangeWhy is why a reviewed database's ranges place version r.ver outside every affected range: before the first range's start, past
// a range's last affected release, or at or past its fix.
func rangeWhy(who, product, cve string, r lineRead) string {
	switch {
	case r.row.Status == "unaffected":
		return fmt.Sprintf("according to %s and the maker's CVE record, %s is in no edition of %s of this kind", lowerWho(who), cve, product)
	case r.row.Status == "fixed":
		return fmt.Sprintf("%s was published before the first update %s lists; %s %s or later of this release holds the fixes published before it, and version %s is one", cve, lowerWho(who), product, clean(r.row.Introduced), clean(r.ver))
	case r.row.Introduced != "" && (VersionRange{EndExcl: r.row.Introduced}).Contains(r.ver) == Yes:
		return fmt.Sprintf("according to %s, %s affects %s from version %s on; version %s is older", lowerWho(who), cve, product, clean(r.row.Introduced), clean(r.ver))
	case r.row.Fixed != "":
		return fmt.Sprintf("according to %s, %s is fixed in %s %s; version %s is at or past it", lowerWho(who), cve, product, clean(r.row.Fixed), clean(r.ver))
	}
	return fmt.Sprintf("according to %s, %s affects %s up to %s; version %s is later", lowerWho(who), cve, product, clean(r.row.LastAffected), clean(r.ver))
}

// lineAffectedNote is the evidence of a finding a vendor's line statement decided; a pair the source precedence holds (r.clash) says why
// it stays open.
func lineAffectedNote(a Asset, s Software, v Vuln, r lineRead) string {
	if r.clash == "" {
		return lineAffectedSaid(a, s, v, r)
	}
	return lineAffectedSaid(a, s, v, r) + " " + r.clash
}

// lineAffectedSaid is what a line source's affected read states, for the evidence of its finding.
func lineAffectedSaid(a Asset, s Software, v Vuln, r lineRead) string {
	product := cmp.Or(clean(r.product.Display), clean(s.Display))
	runs := fmt.Sprintf("%s runs %s %s", clean(a.Name), product, clean(r.ver))
	if s.Source == "agent" {
		runs = fmt.Sprintf("The agent on %s reports %s %s installed", clean(a.Name), product, clean(r.ver))
	}
	who := lineWho(r)
	ref := ""
	if u := clean(r.cover.Ref); u != "" {
		ref = " (" + u + ")"
	}
	// what ends the flaw: the vendor's release, or for a distribution's package its own update (pkgBuilt: never the upstream release)
	installs := func(release string) string {
		return fmt.Sprintf(", so this device has the flaw until it installs %s or a later release.", release)
	}
	moves := ", so this device has the flaw until it moves to a later release."
	if in := swInfoOn(s, a); in.pkgBuilt() {
		pkg := cmp.Or(clean(in.pkgSrc), clean(s.Display))
		upd := fmt.Sprintf(", so this device has the flaw until %s's update of its %s package that carries the fix is installed.",
			cmp.Or(distroName(in), "the distribution"), pkg)
		installs, moves = func(string) string { return upd }, upd
	}
	if r.cover.ranges() { // a reviewed database's range of the product's versions
		from := ""
		if r.row.Introduced != "" {
			from = " from " + clean(r.row.Introduced)
		}
		switch {
		case r.row.Fixed != "":
			return fmt.Sprintf("%s. According to %s, %s versions%s before %s are affected by %s%s%s",
				runs, lowerWho(who), product, from, clean(r.row.Fixed), v.CVE, ref, installs(clean(r.row.Fixed)))
		case r.row.LastAffected != "":
			return fmt.Sprintf("%s. According to %s, %s versions%s up to %s are affected by %s%s%s",
				runs, lowerWho(who), product, from, clean(r.row.LastAffected), v.CVE, ref, moves)
		}
		return fmt.Sprintf("%s. According to %s, %s versions%s are affected by %s, with no fixed release yet%s"+suspectedClause, runs, lowerWho(who), product, from, v.CVE, ref)
	}
	if r.row.Fixed == "" && r.row.LastAffected == "" {
		return fmt.Sprintf("%s. %s lists release line %s as affected by %s and names no fixed release for it yet%s"+suspectedClause, runs, who, clean(r.line), v.CVE, ref)
	}
	if r.row.Fixed == "" {
		return fmt.Sprintf("%s. %s lists release line %s as affected by %s up to %s%s%s", runs, who, clean(r.line), v.CVE, clean(r.row.LastAffected), ref, moves)
	}
	that := ", so this device has the flaw until it installs that release or a later one."
	if in := swInfoOn(s, a); in.pkgBuilt() {
		that = installs("")
	}
	what := v.CVE
	if r.part != "" { // the flaw is in a part installed beside the product
		what = fmt.Sprintf("%s (a flaw of %s)", v.CVE, clean(r.part))
	}
	if r.listedBy != "" { // the vendor's statement names the line, its release data the release
		return fmt.Sprintf("%s. %s states that %s affects release line %s%s, and %s lists its fix in %s%s",
			runs, who, what, clean(r.line), ref, r.listedBy, clean(r.row.Fixed), that)
	}
	return fmt.Sprintf("%s. %s fixed %s in %s for release line %s%s%s", runs, who, what, clean(r.row.Fixed), clean(r.line), ref, that)
}

// lineWho names the vendor source in a sentence.
func lineWho(r lineRead) string {
	if n := clean(r.cover.Name); n != "" {
		return n
	}
	return "The vendor (" + strings.ReplaceAll(clean(r.cover.Source), "-", " ") + ")"
}

// lineFixStated says a line source states a release that fixes v in the line's product for the version's own part of it, none of its
// rows there containing the version, and how, for the sentence: one more source of fixKnown (a fix of the product exists, INV-14y).
// A vendor's line source counts by the row of the version's release line; a reviewed database by its ranges when they span the
// version's major version and the databases agree (explicit rows). Nothing counts when the line sources' own verdict is affected,
// not public yet, or held by a clash. Read only by pastAffected, which reads only an upstream release (judgedUpstream).
func lineFixStated(a Asset, s Software, in swInfo, v Vuln) (string, bool) {
	if len(v.LineCovers) == 0 || !in.given {
		return "", false
	}
	p, ok := lineProduct(s)
	if !ok {
		return "", false
	}
	if lr := lineJudge(a, s, in, v); lr.verdict == lineAffected || lr.verdict == lineHidden || lr.clash != "" {
		return "", false
	}
	ver := p.Canonical(in.ver)
	line := p.Line(ver)
	vm, okM := leadingRelease(ver)
	for _, c := range v.LineCovers {
		if c.Product != p.Key || len(c.OnlyBuilds) > 0 || c.RaiseOnly { // a raise-only source's fix closes nothing
			continue
		}
		var rows []LineRow
		if c.ranges() {
			rows = rangeRows(c, v.Lines)
			if !okM || !rangeSpans(rows, vm[0]) || slices.ContainsFunc(rows, func(r LineRow) bool { return !r.Explicit }) {
				continue
			}
		} else {
			for _, r := range v.Lines {
				if r.Source == c.Source && r.Product == p.Key && line != "" && r.Line == line && r.Status == "affected" && len(r.Platforms) == 0 {
					rows = append(rows, r)
				}
			}
		}
		fix, inside := false, false
		for _, r := range rows {
			fix = fix || r.Fixed != ""
			inside = inside || lineContains(p, r, ver) != No
		}
		if fix && !inside {
			return "a fixed release is stated by " + lowerWho(lineWho(lineRead{cover: c})), true
		}
	}
	return "", false
}

// lineFix is FixOf from a vendor's line statement: its fixed release of the device's line. ok is false when no line source decides the
// line affected with a fix.
func lineFix(a Asset, s Software, v Vuln) (Fix, bool) {
	in := swInfoOn(s, a)
	r := lineJudge(a, s, in, v)
	switch {
	case r.verdict != lineAffected:
		return Fix{}, false
	case r.row.Fixed != "" && in.pkgBuilt(): // a distribution's package: its own update fixes it, never the upstream release (pkgBuilt)
		return Fix{Kind: FixDistroUpdate}, true
	case r.row.Fixed != "":
		return Fix{Kind: FixUpdate, Version: r.row.Fixed}, true
	case r.row.LastAffected == "":
		return Fix{Kind: FixNoneYet}, true
	}
	return Fix{}, false
}

// listedFix is the release a vendor's one-way list (ListedFixedRelease) names as the one that fixes v on s's release line, when s is
// before it: the fix of a finding another source opened, never a reason to open one (the list also holds the CVEs of other parts of the
// release). ok is false for a distribution's package: its own update fixes it.
func listedFix(a Asset, s Software, v Vuln) (Fix, bool) {
	in := swInfoOn(s, a)
	p, ok := lineProduct(s)
	if !ok || !in.given || in.pkgBuilt() {
		return Fix{}, false
	}
	ver := p.Canonical(in.ver)
	if r, _, ok := oneWayRow(v, p, ver); ok && plainNumeric(ver) && lineContains(p, r, ver) == Yes {
		return Fix{Kind: FixUpdate, Version: r.Fixed}, true
	}
	return Fix{}, false
}
