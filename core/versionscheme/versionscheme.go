// Package versionscheme reads the notations vendors write their releases in, and compares two versions only where the notation says
// they can be compared.
//
// A CVE id is shared, but each vendor states affected and fixed versions in its own notation. VMware states the fixed ESXi build of
// each release train ("8.0 lessThan ESXi80U3d-24585383", "8.0 lessThan ESXi80U2d-24585300"); NetScaler the fixed build of each
// release line ("14.1-73.37", "13.1-37.247 FIPS"); the Linux kernel the fixed release of each stable branch ("6.1.149", "6.6.30").
// Comparing build numbers alone is wrong: ESXi 8.0 has two trains, Update 3 and Update 2, so a patched 8.0 U2d host (build 24585300)
// is below the U3d build (24585383) and would look affected. A scheme turns a version into its release line, its train inside the
// line and its place inside the train, and Judge decides inside a train first, as the vendor's own advisories do.
//
// The scheme of a product is declared in the product catalogue (content/catalog/products, field "scheme"; core/productid). The
// registry is here so that every reader (the CVE brief, the matcher) uses the same rules. Nothing here guesses: a version the scheme
// cannot place (an unknown build, another notation) is not comparable.
//
// A maker's notation that is not one product's scheme (D-Link's build "1.14B06", Check Point's Take) is a row of
// content/catalog/notations.json (notations.go): it claims a pair of its maker's versions written in it (NotationFor).
package versionscheme

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Version is a version read in a vendor's notation.
type Version struct {
	// Line is the release line, the numbers every train of it shares: ESXi [8 0], NetScaler [14 1], Linux [6 1].
	Line []int
	// Variant is a line built apart from the plain one (NetScaler "FIPS", "NDcPP"); versions of two variants never compare.
	Variant string
	// LineStart marks the start of a line as a range's lower bound ("8.0", "9.0.x.x"): before every release of the line.
	LineStart bool
	// Rank is the train inside the line (ESXi's update: 0 for the first release and its patches, 3 for Update 3).
	Rank int
	// Build is the place inside the train: ESXi [24585383], NetScaler [73 37], Linux [149].
	Build []int
	// Partial: a version of a notation with builds (notations.go) written without its build ("1.14" beside D-Link's "1.14B06"): never
	// ordered against a build of the same release.
	Partial bool
	// Patch is a build of the release the vendor numbers apart from its place, 0 when the version states none: Java's b33 in Oracle's
	// bundled patch release 8u511b33 (1.8.0_511-b33). Compare never reads it; ComparePatch does, only where the bound states one.
	Patch int
	// Train names the release train ("8.0 U3", "14.1 FIPS", "6.1"); Label the release in the vendor's words ("8.0 U3d",
	// "14.1-73.37"); Display the release with its build when the label does not say it ("8.0 U3d (build 24585383)").
	Train, Label, Display string
}

// sameTrain says a and b are releases of one train.
func sameTrain(a, b Version) bool {
	return !a.LineStart && !b.LineStart && a.Variant == b.Variant && slices.Equal(a.Line, b.Line) && a.Rank == b.Rank
}

// order compares two versions in release order: line, then train, then the place inside the train. ok is false for two variants.
// A line's start is before every release of the line.
func order(a, b Version) (int, bool) {
	if a.Variant != b.Variant {
		return 0, false
	}
	if c := cmpNums(a.Line, b.Line); c != 0 {
		return c, true
	}
	switch {
	case a.LineStart && b.LineStart:
		return 0, true
	case a.LineStart:
		return -1, true
	case b.LineStart:
		return 1, true
	}
	if c := cmp.Compare(a.Rank, b.Rank); c != 0 {
		return c, true
	}
	return cmpNums(a.Build, b.Build), true
}

// Compare compares two versions of one scheme in release order (line, train, place inside the train): -1, 0 or 1. ok is false for
// two variants, which never compare.
func Compare(a, b Version) (int, bool) { return order(a, b) }

// ComparePatch compares an installed version with a bound as Compare does and, for one release, by the bound's patch build when the
// bound states one: a version of that release with an earlier build, or one that states no build, is before it ("1.8.0_511" and
// "1.8.0_511-b09" are before Oracle's 8u511b33, "1.8.0_511-b34" after it). A bound that states no build is the whole release: every
// build of it is equal to it.
func ComparePatch(v, bound Version) (int, bool) {
	c, ok := order(v, bound)
	if !ok || c != 0 || bound.Patch == 0 {
		return c, ok
	}
	return cmp.Compare(v.Patch, bound.Patch), true
}

// LineStart is the start of v's release line, before every release of it ("7.2.1" for DSM 7.2.1-69057-5).
func LineStart(v Version) Version {
	return Version{Line: slices.Clone(v.Line), Variant: v.Variant, LineStart: true, Train: lineTrain(v), Label: lineTrain(v), Display: lineTrain(v)}
}

// LineFloor is the place of v's line before its first release: a release of the line's first train, after the line's start and
// before every release ("7.2.1" lessThan "7.2.1" ends there). It is no release a vendor ships, and is never named as a fix.
func LineFloor(v Version) Version {
	return Version{Line: slices.Clone(v.Line), Variant: v.Variant, Train: lineTrain(v), Label: lineTrain(v), Display: lineTrain(v)}
}

// lineTrain names v's release line: the name a line's start has ("7.2.1", "14.1 FIPS").
func lineTrain(v Version) string {
	if v.LineStart {
		return v.Train
	}
	if v.Variant != "" {
		return lineName(v.Line) + " " + v.Variant
	}
	return lineName(v.Line)
}

// cmpNums compares two lists of numbers, a missing number being 0.
func cmpNums(a, b []int) int {
	for i := range max(len(a), len(b)) {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// Scheme is one vendor notation.
type Scheme struct {
	// Name is the scheme's name in the product catalogue ("vmware-esxi").
	Name string
	// About says what the scheme reads and where its rules come from.
	About string
	// parse reads a version a vendor states (a range bound, a fixed release).
	parse func(s string) (Version, bool)
	// bound reads a range bound written in a form no installed version is (the kernel's "7.4-rc2"); nil: Parse reads bounds too. It is
	// tried before parse, in Span only, so a device's own version is never read by it.
	bound func(s string) (Version, bool)
	// installed reads the version and build a device reports; nil: parse reads the version alone.
	installed func(version, build string) (Version, bool)
	// endInLine reads a range's end written inside the line its start names ("14.1" lessThan "72.61"); nil: no such form.
	endInLine func(start Version, s string) (Version, bool)
	// NVDNotation: NVD writes the product's range bounds in the vendor's notation too (DSM's "7.2.1-69057-6"), so NVD's rows are read
	// in the scheme as well as the CVE record's; false: NVD names releases its own way (ESXi's "8.0:update_3"), read only generically.
	NVDNotation bool
	// Described: the vendor's CVE records may give the product without a version and state its fixed releases in the description only
	// ("DiskStation Manager (DSM) before 7.2.1-69057-10, 7.2.2-72806-7 and 7.3.2-86009-2"); feeds reads that list in the scheme.
	Described bool
	// words reads a range written in words or a wildcard where the vendor states no release (Junos's "22.2*", "12.3 prior to 12.3R11"), as
	// a span only ever affected (Span.Words); tried by Span after the release notation did not read the range; nil: none.
	words func(start, endExcl, endIncl string) (Span, bool)
	// stated writes a version a device, a scan or a person states in the form every reader compares (Stated); nil: as given.
	stated func(version, display string) (string, string, bool)
	// cpe reads one release NVD names by a CPE's version and update fields (CPERelease); nil: the scheme reads no CPE release.
	cpe func(version, update string) (Version, bool)
	// compare orders two versions of the scheme (Order); nil: ComparePatch. A notation's own order (notations.go).
	compare func(a, b Version) (int, bool)
}

// CPERelease reads the one release an NVD CPE names by its version and update fields, in the scheme: Java's "1.8.0" with update
// "update45" or "update_45" is the release 8u45 (1.8.0_45), the same place "8u45", "1.8.0_45" and Windows' "8.0.450.14" (after the
// product's version_map) take. update is the CPE's update as written ("*" or "" for ANY, "-" for NA). ok is false when the fields name
// no single release (every update of a train, "1.8.0:*"), the scheme reads no CPE release, or a field does not read: such a row is
// never compared in the scheme.
func (s *Scheme) CPERelease(version, update string) (Version, bool) {
	version, update = strings.TrimSpace(version), strings.ToLower(strings.TrimSpace(update))
	if s.cpe == nil || version == "" || len(version) > 100 || len(update) > 100 {
		return Version{}, false
	}
	v, ok := s.cpe(version, update)
	if !ok || v.LineStart {
		return Version{}, false
	}
	return v, true
}

// Stated is the version and name of a release as a device, a scan or a person states it, written in the form the scheme and the generic
// comparison both read: ESXi "8.0 U3" or "8.0.3 build 24022510" is version "8.0.3" named "VMware ESXi 8.0 Update 3 (build 24022510)";
// DSM "7.2.1-69057 Update 5" is "7.2.1-69057-5". display is "" when the name stays as it was. ok is false when the scheme has no such
// form or the text does not say a release of it (it is then kept as given, never guessed).
func (s *Scheme) Stated(version, display string) (string, string, bool) {
	version, display = strings.TrimSpace(version), strings.TrimSpace(display)
	if s.stated == nil || version == "" || len(version) > 100 || len(display) > 200 {
		return "", "", false
	}
	return s.stated(version, display)
}

// Parse reads a version the vendor states, as a range bound or a fixed release ("ESXi80U3d-24585383", "8.0", "14.1-73.37 FIPS").
func (s *Scheme) Parse(text string) (Version, bool) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 100 {
		return Version{}, false
	}
	return s.parse(text)
}

// parseBound reads one bound of a range: the scheme's bound-only forms first, then what Parse reads.
func (s *Scheme) parseBound(text string) (Version, bool) {
	if s.bound != nil {
		if t := strings.TrimSpace(text); len(t) <= 100 {
			if v, ok := s.bound(t); ok {
				return v, true
			}
		}
	}
	return s.Parse(text)
}

// buildNamed is a release written with its build after it, as Version.Display writes it ("8.0 U3d (build 24585383)").
var buildNamed = regexp.MustCompile(`^(.*?)\s*\(build ([0-9]{5,9})\)$`)

// Release reads a release as this package writes it back (Version.Label or Version.Display: "8.0 U3d (build 24585383)",
// "7.2.1-69057 Update 6", "21.4R3-S5"), so a fixed release stored as its name can be ordered with another of the same scheme. A line's
// start is no release (ok false).
func (s *Scheme) Release(text string) (Version, bool) {
	if v, ok := s.Parse(text); ok {
		return v, !v.LineStart
	}
	m := buildNamed.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return Version{}, false
	}
	ver := m[1]
	if sv, _, ok := s.Stated(strings.TrimSpace(text), ""); ok {
		ver = sv
	}
	return s.Installed(ver, m[2])
}

// Installed reads what a device reports: its version and, for a scheme that needs it (ESXi), its build. A version that does not say
// its train is not read.
func (s *Scheme) Installed(version, build string) (Version, bool) {
	version, build = strings.TrimSpace(version), strings.TrimSpace(build)
	if len(version) > 100 || len(build) > 100 {
		return Version{}, false
	}
	var (
		v  Version
		ok bool
	)
	if s.installed != nil {
		v, ok = s.installed(version, build)
	} else {
		v, ok = s.Parse(version)
	}
	if !ok || v.LineStart {
		return Version{}, false
	}
	return v, true
}

// Span is one affected range in a scheme: from Start (nil: no lower bound) to End (nil: no upper bound), End excluded unless
// EndIncl. End is the fixed release when it is excluded.
type Span struct {
	Start, End *Version
	EndIncl    bool
	// Words: the span was read from words or a wildcard a CVE record uses where it has no release to state ("22.2*", "12.3 prior to
	// 12.3R11", a bare line), not from release notation. It only ever says a release inside it is affected: it names no fixed release
	// (the brief states none for it) and a release outside it is not thereby unaffected.
	Words bool
}

// Span reads a range's bounds as a CVE record or the catalogue writes them: start ("", "0", "*" and "n/a" are no start) and either
// an excluded end (lessThan) or an included one (lessThanOrEqual); "" or "*" is no end. ok is false when a bound does not read.
// A range from a line's start to that same start, excluded ("7.2.1" lessThan "7.2.1"), is empty: the vendor states that no release of
// the line is affected. It reads as a span ending in the line's own train before its first release (LineFloor), so every release of
// the line is outside it and judged by it.
func (s *Scheme) Span(start, endExcl, endIncl string) (Span, bool) {
	if sp, ok := s.releaseSpan(start, endExcl, endIncl); ok || s.words == nil {
		return sp, ok
	}
	return s.words(start, endExcl, endIncl)
}

// ReleaseSpan is Span for a range written in release notation only: never one read from words (Span.Words). For a reader that judges a
// range as the vendor's fix or proof (an advisory's list, a community claim), which words never are.
func (s *Scheme) ReleaseSpan(start, endExcl, endIncl string) (Span, bool) {
	return s.releaseSpan(start, endExcl, endIncl)
}

// releaseSpan is Span for a range written in release notation.
func (s *Scheme) releaseSpan(start, endExcl, endIncl string) (Span, bool) {
	var sp Span
	switch strings.ToLower(strings.TrimSpace(start)) {
	case "", "0", "*", "n/a":
	default:
		v, ok := s.parseBound(start)
		if !ok {
			return Span{}, false
		}
		sp.Start = &v
	}
	end := strings.TrimSpace(endExcl)
	if end == "" {
		end, sp.EndIncl = strings.TrimSpace(endIncl), true
	}
	if end != "" && end != "*" {
		var (
			v  Version
			ok bool
		)
		if sp.Start != nil && sp.Start.LineStart && s.endInLine != nil && len(end) <= 100 {
			v, ok = s.endInLine(*sp.Start, end) // a build inside the start's line, before any other reading ("72.61" is no line)
		}
		if !ok {
			v, ok = s.parseBound(end)
		}
		if ok && v.LineStart && !sp.EndIncl && sp.Start != nil && sp.Start.LineStart && sp.Start.Variant == v.Variant && slices.Equal(sp.Start.Line, v.Line) {
			v = LineFloor(v) // "7.2.1" lessThan "7.2.1": no release of the line
		}
		if !ok || v.LineStart {
			return Span{}, false
		}
		sp.End = &v
	} else {
		sp.EndIncl = false
	}
	return sp, true
}

// State is what Judge decided.
type State int

// The states of a verdict.
const (
	NotComparable State = iota // a version or a bound could not be placed: say nothing
	Affected
	NotAffected // outside every range the vendor states
)

// Verdict is Judge's answer: the state and, when affected, the release that fixes it (nil when the vendor states none).
type Verdict struct {
	State State
	Fix   *Version
}

// Judge decides whether an installed version is inside the ranges a vendor states for one product, the way the vendor's advisory
// reads (and Tenable's checks for ESXi do): a range whose end is a release of the installed version's train decides alone, by the
// place inside the train (8.0 U2e is past U2d, whatever the U3d build). A range that ends at the train's first release (trainFirst: the
// kernel's "7.1.5" lessThan "7.2", 7.2 being 7.2.0) ends before every release of the train and says nothing of it. When no range ends
// in that train, release order decides: a train older than a range's end and not before its start is affected (8.0 U1 under "8.0
// lessThan U2d": its fix is in a later train; the kernel's 7.2.1 under "7.2" lessThan "7.3.4"), a later one is not. The fix is the end of the deciding range, the nearest when several. A train two ranges end in at
// different releases (Conflicts) is not comparable, and never named as a fix.
func Judge(installed Version, spans []Span) Verdict {
	if installed.LineStart {
		return Verdict{}
	}
	conflicts := Conflicts(spans)
	in := func(sp Span) bool { // another variant's bound does not name the installed line: outside
		if sp.Start != nil {
			if c, ok := order(*sp.Start, installed); !ok || c > 0 {
				return false
			}
		}
		if sp.End == nil {
			return true
		}
		c, ok := order(installed, *sp.End)
		return ok && (c < 0 || c == 0 && sp.EndIncl)
	}
	decide := func(spans []Span) Verdict {
		var fix *Version
		hit := false
		for _, sp := range spans {
			if !in(sp) {
				continue
			}
			hit = true
			if sp.End != nil && !sp.EndIncl && !sp.Words && !conflicts[sp.End.Train] {
				end := FinalRelease(*sp.End)
				if c, _ := order(end, ptrOr(fix, end)); fix == nil || c < 0 {
					fix = &end
				}
			}
		}
		if !hit {
			return Verdict{State: NotAffected}
		}
		return Verdict{State: Affected, Fix: fix}
	}
	if conflicts[installed.Train] {
		return Verdict{}
	}
	var same []Span
	for _, sp := range spans {
		if sp.End != nil && sameTrain(*sp.End, installed) && !trainFirst(*sp.End) {
			same = append(same, sp)
		}
	}
	if len(same) > 0 {
		return decide(same)
	}
	return decide(spans)
}

// FinalRelease is the release a fix is named as: v itself, or for a pre-release end (Rank -1, the kernel's "7.4-rc2") the final release of
// its line ("7.4"), which holds everything the pre-release does. A pre-release is no release to move a device to.
func FinalRelease(v Version) Version {
	if v.Rank >= 0 {
		return v
	}
	name := lineName(v.Line)
	return Version{Line: slices.Clone(v.Line), Build: []int{0}, Train: name, Label: name, Display: name}
}

// trainFirst says v is its train's first release: a place inside the train that is its start (the kernel's "7.2" is 7.2.0, Java's
// "17" is 17.0.0). A version with no place (LineFloor: a line no release of which is affected, Synology's "7.2.1" lessThan "7.2.1") is
// none: such an end decides its line by itself.
func trainFirst(v Version) bool {
	return !v.LineStart && len(v.Build) > 0 && !slices.ContainsFunc(v.Build, func(n int) bool { return n != 0 })
}

// Conflicts is the trains (Version.Train) in which two ranges of one product end at two different releases while naming the same
// stretch of the train: the notation did not say which line each belongs to (NetScaler's FIPS build "13.1-37.282" written without the
// word, beside "13.1-64.28", both from the line's start), so nothing in that train is compared and no fixed release is named for it.
// Two ranges one of which starts at or after the other's end name two stretches, not two lines (Juniper's fix per maintenance branch,
// "22.3 lessThan 22.3R2-S2" and "22.3R3 lessThan 22.3R3-S1"; a hotfix hole split into stretches): no conflict.
func Conflicts(spans []Span) map[string]bool {
	out := map[string]bool{}
	byTrain := map[string][]Span{}
	for _, sp := range spans {
		if sp.End == nil || sp.Words { // a span read from words is no train's fixed release
			continue
		}
		e := *sp.End // a pre-release end (the kernel's "7.4-rc2") groups under its own train ("7.4-rc"), never the release line's
		for _, prev := range byTrain[e.Train] {
			if !sameTrain(*prev.End, e) {
				continue
			}
			if c, _ := order(*prev.End, e); c != 0 && !apart(prev, sp) {
				out[e.Train] = true
			}
		}
		byTrain[e.Train] = append(byTrain[e.Train], sp)
	}
	return out
}

// apart says one of two ranges with an end starts at or after the other's end (after it, for an included end): they name two
// stretches that do not overlap.
func apart(a, b Span) bool {
	after := func(x, y Span) bool {
		if x.Start == nil || x.Start.LineStart {
			return false
		}
		c, ok := order(*x.Start, *y.End)
		return ok && (c > 0 || c == 0 && !y.EndIncl)
	}
	return after(a, b) || after(b, a)
}

func ptrOr(p *Version, v Version) Version {
	if p == nil {
		return v
	}
	return *p
}

// registry is every scheme, by name.
var registry = map[string]*Scheme{}

func register(s *Scheme) *Scheme {
	if _, dup := registry[s.Name]; dup || s.Name == "" || s.parse == nil {
		panic("versionscheme: bad or duplicate scheme " + s.Name)
	}
	registry[s.Name] = s
	return s
}

// Lookup is the scheme of this name.
func Lookup(name string) (*Scheme, bool) {
	s, ok := registry[name]
	return s, ok
}

// Names is every scheme's name, sorted.
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// nums reads dotted numbers ("8.0.3" -> 8, 0, 3); ok is false for anything else, or a number of more than 9 digits.
func nums(s string) ([]int, bool) {
	if s == "" {
		return nil, false
	}
	var out []int
	for p := range strings.SplitSeq(s, ".") {
		if p == "" || len(p) > 9 || strings.TrimLeft(p, "0123456789") != "" {
			return nil, false
		}
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out, true
}

// lineName writes a line's numbers ("8.0").
func lineName(line []int) string {
	parts := make([]string, len(line))
	for i, n := range line {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ".")
}
