package findings

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A CVE record read by an AI model (feeds' cve-readings): for a CVE whose affected versions stand only in words, the versions the
// record's text names as affected. feeds hands them over (Vuln.Read) only while NVD gives no row and the record's own fields give no
// version, apart from Vuln.Affected, and this file is the one place that reads them:
//   - they only open: a row another reading of the data gives no finding, and no proof or person's answer that it is not affected,
//     gets one when its version is inside a range the reading states. Nothing here says "not affected", closes anything or takes a
//     question of another line away, and the closing gate, the advisories' checks and every rule over Vuln.Affected never see them;
//   - a finding they open is range origin RangeReading, never verified, and its evidence says the versions were read by AI;
//   - it ends by the exit for withdrawn shared research when the reading no longer calls the matched version affected (withdrawn,
//     replaced, its source turned off) while NVD and the record still give no version, and as a version move when the device now runs a
//     release past the range's end; once they answer it is judged like any other finding.

// RangeReading is the range origin of a finding a model's reading of a CVE record's text opened (fnd_finding.range_origin).
const RangeReading = "reading"

// ReadByAI says the finding's versions were read by AI, by what opened it or by what the device was compared with today.
func (f Finding) ReadByAI() bool {
	return f.RangeOrigin == RangeReading || f.Evidence != nil && f.Evidence.ByReading
}

// How every text names the source of a reading's versions: the maker's page the record names in their place, or the record's own text.
const (
	ReadingLabel     = "Read by AI from the CVE's own text"
	ReadingPageLabel = "Read by AI from the maker's page"
)

// ReadingSource is the label of a reading made from page ("" for the record's own text), with the page's address.
func ReadingSource(page string) string {
	if page == "" {
		return ReadingLabel
	}
	return ReadingPageLabel + " " + page
}

// RecordReading is a CVE's record as a model read it: the model's family, the day, the maker's page read ("" for the record's own
// text), and the affected ranges as matcher entries.
type RecordReading struct {
	Model, Day, Page string
	Affected         []Affected
}

// readingLine says a reading may speak for row s: a reading is a statement about the product's own releases, so never for a package
// its distribution built (only the distribution's word decides that), never for a sensor's guess or a version read from the network
// of a CVE on no list, and never for a CVE whose affected platforms Vedette lists (the person is asked first).
func readingLine(s Software, in swInfo, v Vuln, keyed bool) bool {
	switch {
	case v.Read == nil || s.Guess || HasPlatformLimit(v.CVE) || edgeLegacyRow(s, in) || distroUnread(in) || distroDecides(in, v):
		return false
	case in.pkgBuilt() && !upstreamJudges(in, v):
		return false
	case !keyed && !v.listed() && !offListReading(s, in, v):
		return false
	}
	if _, ok := distroVerdict(in, v); ok {
		return false
	}
	_, wait := distroWaits(in, v)
	return !wait
}

// readingSystem is the operating system of the line as the box knows it: the one its own CPE states, else the one the matcher reads it on
// (the device's, or a person's answer about the line); "" when unknown.
func readingSystem(in swInfo) string {
	if in.hasCPE && in.cpe.TargetSW.Kind == Value {
		if lit, ok := in.cpe.TargetSW.Literal(); ok && osFamilies[strings.ToLower(lit)] != "" {
			return osFamilies[strings.ToLower(lit)]
		}
	}
	return in.install.platform
}

// systemHolds says a reading's row limited to systems speaks for the line: it names no system, or one the line's system may run the
// build of (platformsMeet). unknown is the answer for a line whose system is not known.
func systemHolds(in swInfo, systems []string, unknown bool) bool {
	have := readingSystem(in)
	switch {
	case len(systems) == 0:
		return true
	case have == "":
		return unknown
	}
	return slices.ContainsFunc(systems, func(s string) bool { return platformsMeet(have, s) })
}

// onSystems is " on macOS" for a row limited to systems, "" for every system.
func onSystems(systems []string) string {
	names := make([]string, len(systems))
	for i, s := range systems {
		names[i] = platformName(s)
		if s == "other" {
			names[i] = "another system"
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " on " + strings.Join(names, " or ")
}

var (
	digitRunRE = regexp.MustCompile(`[0-9]+`)
	yearRE     = regexp.MustCompile(`^(19|20)[0-9]{2}$`)
)

// writtenOrder orders two releases written the same way but for their numbers ("R13" and "R14", "app.00007.00004" and
// "app.00007.00005"): number by number. ok is false for releases written in different ways, without a number, or that differ in a
// year and in a number before it ("R1-2026" and "R2-2025": the year, not the first number, may lead). Nor for two plain numbers: those
// are the ordinary comparison's, and what it leaves apart is of two numberings (JetBrains' build "263.9005.87" of 2026.3 and "2026.2.3").
func writtenOrder(a, b string) (order int, ok bool) {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	if plainNumeric(a) && plainNumeric(b) {
		return 0, false
	}
	x, y := digitRunRE.FindAllString(a, -1), digitRunRE.FindAllString(b, -1)
	if len(x) == 0 || digitRunRE.ReplaceAllString(a, "#") != digitRunRE.ReplaceAllString(b, "#") {
		return 0, false
	}
	for i := 1; i < len(x); i++ {
		if x[i] != y[i] && (yearRE.MatchString(x[i]) || yearRE.MatchString(y[i])) && !slices.Equal(x[:i], y[:i]) {
			return 0, false
		}
	}
	for i := range x {
		m, n := strings.TrimLeft(x[i], "0"), strings.TrimLeft(y[i], "0")
		if c := cmp.Or(cmp.Compare(len(m), len(n)), cmp.Compare(m, n)); c != 0 {
			return c, true
		}
	}
	return 0, true
}

// writtenIncluded says ver is written as a release r names as affected itself: an included bound.
func writtenIncluded(r VersionRange, ver string) bool {
	ver = strings.TrimSpace(ver)
	return ver != "" && (r.EndIncl != "" && SameVersion(r.EndIncl, ver) || r.StartIncl != "" && r.StartIncl != "0" && SameVersion(r.StartIncl, ver))
}

// writtenInside says ver lies inside r by writtenOrder, for releases the ordinary comparison does not order: every bound r states is
// written as ver is.
func writtenInside(r VersionRange, ver string) bool {
	bounded := false
	for _, b := range []struct {
		bound string
		holds func(int) bool
	}{
		{r.StartIncl, func(c int) bool { return c >= 0 }},
		{r.StartExcl, func(c int) bool { return c > 0 }},
		{r.EndIncl, func(c int) bool { return c <= 0 }},
		{r.EndExcl, func(c int) bool { return c < 0 }},
	} {
		if b.bound == "" || b.bound == "0" {
			continue
		}
		c, ok := writtenOrder(ver, b.bound)
		if !ok || !b.holds(c) {
			return false
		}
		bounded = true
	}
	return bounded
}

// writtenPast says ver is past r's end by writtenOrder, the order that opens on such a release (writtenInside), where the ordinary
// comparison does not order the two.
func writtenPast(r VersionRange, ver string) bool {
	end, least := r.EndExcl, 0
	if end == "" {
		end, least = r.EndIncl, 1
	}
	if _, ok := compareInstalled(ver, end); ok {
		return false
	}
	c, ok := writtenOrder(ver, end)
	return ok && c >= least
}

// writtenMoved says the release read now, cur, is later than was by writtenOrder, where the ordinary comparison does not order them:
// the update of a device whose releases are written as build strings or revisions.
func writtenMoved(was, cur string) bool {
	if _, ok := compareInstalled(cur, was); ok {
		return false
	}
	c, ok := writtenOrder(cur, was)
	return ok && c > 0
}

// readingRange is the range of v's reading that names row in's product and holds version ver (the one that explains best,
// explainsBetter); ok is false when none does. A release the ordinary comparison does not order is held by a range that names it as an
// included bound, or whose bounds are written the same way but for their numbers (writtenOrder): ver, or written, the version as the
// device states it, which the match may compare without its build ("4.1.5cu.748_B20211015" as "4.1.5cu.748"). A row limited to
// operating systems holds only on a line of one of them; unknown says whether it holds on a line of no known system (never to open a
// finding). systems are those of the range returned.
func readingRange(in swInfo, v Vuln, ver, written string, unknown bool) (best VersionRange, systems []string, ok bool) {
	if v.Read == nil || strings.TrimSpace(ver) == "" || isPlaceholder(ver) { // "0.0.0" stands for no version: it opens nothing
		return VersionRange{}, nil, false
	}
	known := versionKnown(ver)
	w := v
	w.Affected = v.Read.Affected
	sib := siblingsOf(&w)
	for _, af := range w.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if own, _, _ := entryFor(c, af, in, nil); !own || naVersionApart(c, ver, w.Affected) || !versionEvidence(af) || !systemHolds(in, af.Systems, unknown) {
			continue
		}
		t, r := Unknown, VersionRange{}
		if known {
			t, r = in.eval(c, af, ver, sib)
		}
		if lit, exact := c.Version.Literal(); exact && af.Range.IsZero() && (SameVersion(lit, strings.TrimSpace(ver)) || SameVersion(lit, strings.TrimSpace(written))) {
			t, r = Yes, VersionRange{StartIncl: lit, EndIncl: lit}
		}
		if t != Yes && (writtenIncluded(af.Range, ver) || writtenIncluded(af.Range, written)) || t == Unknown && !schemeClash(af.Range, ver) && writtenInside(af.Range, ver) {
			t, r = Yes, af.Range
		}
		if t == Yes && (!ok || explainsBetter(r, best)) {
			best, systems, ok = r, af.Systems, true
		}
	}
	return best, systems, ok
}

// readingMatch is the finding v's reading opens on row s, for a row the rest of the data gave none (rowReader.row).
func readingMatch(a Asset, s Software, in swInfo, v Vuln, keyed bool, now time.Time) (Match, bool) {
	if !readingLine(s, in, v, keyed) {
		return Match{}, false
	}
	within, systems, ok := readingRange(in, v, in.ver, s.Version, false)
	if !ok {
		return Match{}, false
	}
	m := Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Basis: BasisVersion, Confidence: ConfVersion, Severity: SeverityHigh,
		bounded: endBound(within) || within.fromZero(), upstream: true, byReading: true, onSystem: len(systems) > 0}
	if !m.bounded {
		m.silent = SilentExactVersion
	}
	if v.Ransomware || v.EPSS >= 0.5 {
		m.Severity = SeverityCritical
	}
	m.Evidence = Evidence{CheckedAt: now, Read: readingOf(s, in), Summary: fmt.Sprintf("%s runs %s. %s (%s, %s): %s affects %s. NVD and the CVE record give no version to compare.",
		clean(a.Name), withVersion(s.Display, s.Version), ReadingSource(clean(v.Read.Page)), clean(v.Read.Model), clean(v.Read.Day), v.CVE, readingWords(within)+onSystems(systems))}
	return m, true
}

// readingWords is a reading's range in words ("versions from 2.0 before 2.4").
func readingWords(r VersionRange) string {
	if r.StartIncl != "" && r.StartIncl == r.EndIncl {
		return "version " + clean(r.StartIncl)
	}
	var parts []string
	if r.StartIncl != "" && r.StartIncl != "0" {
		parts = append(parts, "from "+clean(r.StartIncl))
	}
	switch {
	case r.EndExcl != "":
		parts = append(parts, "before "+clean(r.EndExcl))
	case r.EndIncl != "":
		parts = append(parts, "up to "+clean(r.EndIncl))
	}
	return "versions " + strings.Join(parts, " ")
}

// readingFix is the update a finding v's reading opened names: the excluded end of the range that holds the row's version, a release
// the record's text says the affected ones are before. An included end names no fixed release.
func readingFix(in swInfo, s Software, v Vuln) (Fix, bool) {
	if !readingLine(s, in, v, v.listed()) {
		return Fix{}, false
	}
	r, _, ok := readingRange(in, v, in.ver, s.Version, false)
	if !ok || r.EndExcl == "" {
		return Fix{}, false
	}
	return Fix{Kind: FixUpdate, Version: clean(r.EndExcl)}, true
}

// readingGone says finding f, which a reading opened, rests on nothing any more: the reading of its CVE no longer calls the version
// it was matched on affected (the file withdrew or replaced it, or its source was turned off) while nothing else answers for the CVE.
// NVD or the record starting to answer is not that (Vuln.ReadAnswered): their answer may say nothing of this version, so the finding
// goes the ordinary way, closed only on a proof and held otherwise.
func readingGone(a Asset, lines map[string]line, v Vuln, f Finding) bool {
	l, ok := lines[f.SoftwareID]
	if !ok || f.RangeOrigin != RangeReading || v.CVE == "" || v.ReadAnswered {
		return false
	}
	sw := readRow(a, l, f.MatchedVersion)
	in, written := swInfoOn(sw, a), ""
	if readingOf(sw, in).Version == f.MatchedVersion { // the line still reads what was matched: as the device writes it too
		written = sw.Version
	}
	// a system the box stopped knowing withdraws nothing: the finding is then held, as for any data that went quiet. One opened by a
	// reading of every system ends when the reading is limited, as it would never open on a line of no known system.
	_, _, held := readingRange(in, v, f.MatchedVersion, written, f.Evidence != nil && f.Evidence.OnSystem)
	return !held
}

// readingPast says the line of finding f, which a reading opened, now reads a release past the end of every range of the reading that
// names its product: the device was updated past the affected versions, and the finding ends as a version move does. A range of exact
// releases states no end.
func readingPast(a Asset, lines map[string]line, v Vuln, f Finding) bool {
	l, ok := lines[f.SoftwareID]
	if !ok || f.RangeOrigin != RangeReading || v.Read == nil {
		return false
	}
	in := swInfoOn(l.sw, a)
	named := slices.DeleteFunc(slices.Clone(v.Read.Affected), func(af Affected) bool {
		c, err := af.cpe()
		if err != nil {
			return true
		}
		own, _, _ := entryFor(c, af, in, nil)
		return !own || !systemHolds(in, af.Systems, false)
	})
	return len(named) > 0 && !slices.ContainsFunc(named, func(af Affected) bool {
		return (!endBound(af.Range) || !pastEnd(af.Range, in.ver)) && !writtenPast(af.Range, in.ver)
	})
}
