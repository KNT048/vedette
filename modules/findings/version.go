package findings

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

const (
	maxVersionLen  = 128
	maxVersionSegs = 16
	maxSegDigits   = 18
)

// Tri is a three-valued answer. The zero value is Unknown: when a version cannot
// be compared the library never guesses "affected" or "not affected".
type Tri uint8

// The three answers of a comparison that may be undecidable.
const (
	Unknown Tri = iota
	No
	Yes
)

func (t Tri) String() string {
	switch t {
	case No:
		return "no"
	case Yes:
		return "yes"
	}
	return "unknown"
}

// qual orders the part of a version after the numeric release: pre-releases
// (class -1) < plain release (0) < post-releases (1). build metadata and
// distribution revisions are ignored (they parse as a plain release). num2 is the
// second number of a release qualifier: Junos "R2-S1" (service release 1 of R2) and
// Ivanti "R2.4" order after "R2".
type qual struct {
	class int
	sub   int
	num   uint64
	num2  uint64
	// tilde: the word after Debian's "~" when it is no pre-release word Vedette knows ("us1" of "10.1.61~us1", "git" of "1.0~git"):
	// sorted before the release itself (class -1), but a repack of that release or a snapshot before it, so in no known order against
	// the release itself or another pre-release of it (orderKnown).
	tilde string
}

type version struct {
	rel  []uint64
	q    qual
	tail string // ignored for ordering, see compareTail
	mark string // which build of the release this is, and nothing of its place among the releases (buildMark)
	plus bool   // the tail stands after a "+": build metadata
	pkg  byte   // "-" or "_" when the tail is a small count after it: which package of the release this is ("16.16-4", "5.1.10_1")
}

var preRelease, postRelease = versionscheme.PreRelease, versionscheme.PostRelease

var releaseWord = map[string]bool{
	"ga": true, "final": true, "release": true, "stable": true, "lts": true, "esr": true, "rtm": true,
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isLower(b byte) bool { return b >= 'a' && b <= 'z' }

const sepChars = " -_+~."

// parseVersion understands real vendor strings: "7.2.4", "v2.4.57", "1.1.1w",
// "7.0.0 build 1234", "10.0.19045.3693", "DSM 7.1.1-42962", "8.9p1", "1.0-rc1",
// PAN-OS "10.2.9-h1", Junos "22.4R2-S1", Ivanti "22.7R2.4", Tomcat "11.0.0-M1".
// ok is false when the string has no usable numeric release or an unknown
// qualifier, so callers get "unknown" instead of a guess.
func parseVersion(s string) (version, bool) {
	if s == "" || len(s) > maxVersionLen {
		return version{}, false
	}
	s, mark := buildMark(withoutNote(strings.ToLower(strings.TrimSpace(s))))
	i := 0
	for i < len(s) && !isDigit(s[i]) {
		i++
	}
	if i == len(s) {
		return version{}, false
	}
	if pre := s[:i]; pre != "" && pre != "v" {
		last := pre[len(pre)-1]
		if last != ' ' && last != '-' {
			return version{}, false
		}
		for j := 0; j < len(pre); j++ {
			if !isLower(pre[j]) && pre[j] != ' ' && pre[j] != '_' && pre[j] != '-' {
				return version{}, false
			}
		}
		w := strings.TrimRight(pre, " _-")
		if w = w[strings.LastIndexAny(w, " _-")+1:]; w == "build" || preRelease[w] != 0 || postRelease[w] { // "build 268273": no release's number
			return version{}, false
		}
	}
	var rel []uint64
	for {
		j := i
		for j < len(s) && isDigit(s[j]) {
			j++
		}
		if j-i > maxSegDigits || len(rel) >= maxVersionSegs {
			return version{}, false
		}
		n, err := strconv.ParseUint(s[i:j], 10, 64)
		if err != nil {
			return version{}, false
		}
		rel = append(rel, n)
		i = j
		if i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
			i++
			continue
		}
		break
	}
	q, tail, ok := parseQual(s[i:])
	if !ok {
		return version{}, false
	}
	if s[i:] == versionscheme.FirstBuild && len(rel) > 1 {
		return version{rel: rel, q: qual{class: -1}, mark: mark}, true
	}
	v := version{rel: rel, q: q, tail: tail, mark: mark, plus: tail != "" && s[i] == '+'}
	if len(rel) > 1 && len(tail) <= 2 && allDigits(tail) && q == (qual{}) && (s[i] == '-' || s[i] == '_') {
		v.pkg = s[i]
	}
	return v, true
}

// withoutNote is version s (lower case) without the words in brackets after it ("7.1.1 (32-bit)"), but for the number of its build
// ("2021.2.1 (build 99602)").
func withoutNote(s string) string {
	i := strings.Index(s, " (")
	if i <= 0 || !strings.HasSuffix(s, ")") {
		return s
	}
	if note := s[i+2 : len(s)-1]; strings.HasPrefix(note, "build ") {
		return s[:i+1] + note
	}
	return s[:i]
}

// buildMark cuts from version s (lower case) the mark after its release that says which build of it this is: the commit it was built from
// ("1.17.12-d3ba1c85", "3.15.85.m0c2bba80", "2.3-388-g12f06af94") or its day ("9.4.57.v20241219", "9.0.2-20261031"). Lists of affected
// versions name the release alone. Another number, or a date with one letter ("20230605a"), is no commit.
func buildMark(s string) (release, mark string) {
	i := strings.LastIndexAny(s, "-.~_+")
	if i <= 0 || len(s)-i < 8 {
		return s, ""
	}
	m := s[i+1:]
	if d := strings.TrimPrefix(m, "v"); buildDay(d) && (s[i] != '.' || d != m) { // "6.6.8.20251023" counts on in its numbers
		return s[:i], d
	}
	id := strings.TrimLeft(m[:1], "gm") + m[1:]
	if len(id) < 7 || len(id) > 40 {
		return s, ""
	}
	digits, letters := 0, 0
	for j := range len(id) {
		switch c := id[j]; {
		case isDigit(c):
			digits++
		case c >= 'a' && c <= 'f':
			letters++
		default:
			return s, ""
		}
	}
	if digits == 0 || len(id) == len(m) && (letters == 0 || letters == 1 && !isDigit(id[len(id)-1])) {
		return s, ""
	}
	return s[:i], m
}

// buildDay says d is a day as a build writes it: "20261031".
func buildDay(d string) bool {
	return len(d) == 8 && allDigits(d) && (d[:2] == "19" || d[:2] == "20") && d[4:6] >= "01" && d[4:6] <= "12" && d[6:] >= "01" && d[6:] <= "31"
}

func allDigits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

// parseQual reads what follows the numeric release. It returns the ordering
// qualifier and the ignored tail (build number, distro revision, metadata), kept
// so that range decisions at a boundary can tell "7.0.0 build 1234" from "7.0.0".
func parseQual(tail string) (qual, string, bool) {
	rest := strings.TrimLeft(tail, sepChars)
	if rest == "" {
		return qual{}, "", true
	}
	var sep byte
	if rest != tail {
		sep = tail[0]
	}
	if sep == '+' && strings.HasPrefix(rest, "really") { // Debian's "2.5+really2.4": the release is 2.4, the version sorts as 2.5
		return qual{}, "", false
	}
	if sep == '+' || isDigit(rest[0]) { // build metadata, distro revision, build number
		return qual{}, rest, true
	}
	k := 0
	for k < len(rest) && isLower(rest[k]) {
		k++
	}
	if k == 0 {
		return qual{}, "", false
	}
	w, after := rest[:k], rest[k:]
	// num reads the number of a qualifier ("rc1", "beta.2", "sp 3"); no number is 0.
	num := func() (uint64, string, bool) {
		s := strings.TrimLeft(after, ".-_ ")
		j := 0
		for j < len(s) && isDigit(s[j]) {
			j++
		}
		if j == 0 {
			return 0, after, true
		}
		if j > maxSegDigits {
			return 0, "", false
		}
		n, err := strconv.ParseUint(s[:j], 10, 64)
		return n, s[j:], err == nil
	}
	withTail := func(q qual, left string, ok bool) (qual, string, bool) {
		t, tok := tailOK(left)
		return q, t, ok && tok
	}
	switch {
	case len(w) == 1 && (w == "a" || w == "b") && after != "" && (isDigit(after[0]) || sep == '-' && len(after) > 1 && after[0] == '.' && isDigit(after[1])):
		n, left, ok := num()
		rank := 2 // alpha
		if w == "b" {
			rank = 3
		}
		return withTail(qual{class: -1, sub: rank, num: n}, left, ok)
	case preRelease[w] != 0:
		n, left, ok := num()
		return withTail(qual{class: -1, sub: preRelease[w], num: n}, left, ok)
	case w == "m" && sep != 0 && after != "" && isDigit(after[0]): // a milestone before the release: "11.0.0-M1", "9.0.0.M27"
		n, left, ok := num()
		return withTail(qual{class: -1, sub: preRelease["milestone"], num: n}, left, ok)
	case len(w) == 1 && sep == 0 && after == "": // OpenSSL style 1.1.1w
		return qual{class: 1, sub: 1, num: uint64(w[0]-'a') + 1}, "", true
	case len(w) == 2 && w[0] == 'z' && sep == 0 && after == "": // OpenSSL after "z": 1.1.1za ... 1.1.1zz, 0.9.8za, 1.0.2zl
		return qual{class: 1, sub: 1, num: 26 + uint64(w[1]-'a') + 1}, "", true
	case postRelease[w]:
		n, left, ok := num()
		q := qual{class: 1, num: n}
		if w == "r" && ok && n > 0 { // Junos "R2-S1" (service release), Ivanti "R2.4": a second number
			q.num2, left, ok = releaseSub(left)
		}
		return withTail(q, left, ok)
	case w == "build" || releaseWord[w]:
		t, ok := tailOK(after)
		return qual{}, w + t, ok
	case sep == '~': // Debian's tilde sorts before the release itself, whatever follows it
		return qual{class: -1, tilde: rest}, "", true
	}
	return qual{}, "", false
}

// releaseSub reads the second number of an "R" release: "-S1" or "S1" (Junos service release) or ".4" (Ivanti).
// Anything else is left as it was, with 0.
func releaseSub(left string) (uint64, string, bool) {
	s := strings.TrimPrefix(left, "-")
	if strings.HasPrefix(s, "s") && len(s) > 1 && isDigit(s[1]) {
		s = s[1:]
	} else if strings.HasPrefix(left, ".") && len(left) > 1 && isDigit(left[1]) {
		s = left[1:]
	} else {
		return 0, left, true
	}
	j := 0
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	if j > maxSegDigits {
		return 0, "", false
	}
	n, err := strconv.ParseUint(s[:j], 10, 64)
	return n, s[j:], err == nil
}

// tailOK accepts what may follow a qualifier: nothing, build metadata, a number
// (build or revision) or the word "build". It returns the normalised tail.
func tailOK(t string) (string, bool) {
	plus := strings.HasPrefix(t, "+")
	t = strings.TrimLeft(t, sepChars)
	return t, plus || t == "" || isDigit(t[0]) || strings.HasPrefix(t, "build")
}

// buildOf splits an ignored tail into its leading word ("", "build") and its
// numbers: "48.47" gives (""; 48, 47), "build 1234" gives ("build"; 1234). ok is
// false for anything else (words, letters mixed with digits), which is opaque.
func buildOf(t string) (kind string, nums []uint64, ok bool) {
	i := 0
	for i < len(t) && isLower(t[i]) {
		i++
	}
	kind, rest := t[:i], t[i:]
	for {
		rest = strings.TrimLeft(rest, sepChars)
		if rest == "" {
			break
		}
		j := 0
		for j < len(rest) && isDigit(rest[j]) {
			j++
		}
		if j == 0 || j > maxSegDigits || len(nums) >= maxVersionSegs {
			return "", nil, false
		}
		n, err := strconv.ParseUint(rest[:j], 10, 64)
		if err != nil {
			return "", nil, false
		}
		nums = append(nums, n)
		rest = rest[j:]
	}
	return kind, nums, len(nums) > 0
}

// compareTail orders two ignored tails: identical tails are equal; two numeric
// tails of the same shape ("-48.47" and "-49.15", "build 1234" and "build 1300",
// "_351" and "_361", "-10-12" and "-10-13") are compared number by number. Any
// other pair (one side empty, different shapes, opaque text) is not decidable.
func compareTail(a, b string) (int, bool) {
	if a == b {
		return 0, true
	}
	ka, na, okA := buildOf(a)
	kb, nb, okB := buildOf(b)
	if !okA || !okB || ka != kb || len(na) != len(nb) {
		return 0, false
	}
	return slices.Compare(na, nb), true
}

func (v version) compare(o version) int {
	n := max(len(v.rel), len(o.rel))
	for i := 0; i < n; i++ {
		var a, b uint64
		if i < len(v.rel) {
			a = v.rel[i]
		}
		if i < len(o.rel) {
			b = o.rel[i]
		}
		if c := cmp.Compare(a, b); c != 0 {
			return c
		}
	}
	if c := cmp.Compare(v.q.class, o.q.class); c != 0 {
		return c
	}
	if c := cmp.Compare(v.q.sub, o.q.sub); c != 0 {
		return c
	}
	if c := cmp.Compare(v.q.num, o.q.num); c != 0 {
		return c
	}
	return cmp.Compare(v.q.num2, o.q.num2)
}

// Letter case never makes another release. A vendor writes "20.4R3-S10", CISA's container "20.4r3-s10", a maker's own records
// "V7.2.8.5" in one and "v7.2.8.5" in the next: one release, everywhere a version is ordered, compared or grouped. The comparator
// (parseVersion, under CompareVersions, compareBound and VersionRange.Contains) reads letters lower-cased, so the two spellings open,
// close and order alike; every equality or grouping of versions (FixKey and the fix groups, compareFix, SameVersion) folds case too, so
// two spellings never make two groups, a contradiction or a "raised" fix. The page shows the vendor's spelling (lineGroups: the CNA's
// rows first, then the most common, then the first seen). Grouping folds case for every kind of fix; only the package comparators
// themselves (core/debver, core/rpmver, core/apkver: dpkg orders "~RC1" and "~rc1" apart) stay exact when they order two releases of
// one distribution, and no stored pair of those differs only by case.

// foldCase is s with its ASCII letters lower-cased, as SQLite's lower() folds a stored key (FixKey).
func foldCase(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// SameVersion says a and b are one release as written, whatever the case of their letters ("20.4R3-S10", "20.4r3-s10").
func SameVersion(a, b string) bool { return foldCase(a) == foldCase(b) }

// CompareVersions orders two vendor version strings (-1, 0, 1). ok is false when either
// cannot be parsed; then order is meaningless. Build metadata and distro revisions
// are ignored for this order, so "7.0.0 build 1234" equals "7.0.0" and "7.2" equals
// "7.2.0"; letter case is never read ("1.1.1W" is "1.1.1w"). Range decisions use a stricter comparison (VersionRange.Contains).
func CompareVersions(a, b string) (order int, ok bool) {
	va, okA := parseVersion(a)
	vb, okB := parseVersion(b)
	if !okA || !okB || !orderKnown(va, vb) {
		return 0, false
	}
	return va.compare(vb), true
}

// orderKnown says compare orders v and o: not when one of them is a tilde version and the other is the same release, plain or a
// pre-release of it ("10.1.61~us1" against "10.1.61", "10.1.61-rc1" or "10.1.61~us2"), unless they are the same: the tilde word does
// not say whether it is that release repacked or a snapshot before it. A post-release of it ("10.1.61p1") is later either way.
func orderKnown(v, o version) bool {
	if v.q.tilde == "" && o.q.tilde == "" || v.q == o.q || v.q.class == 1 || o.q.class == 1 {
		return true
	}
	n := max(len(v.rel), len(o.rel))
	for i := 0; i < n; i++ {
		var a, b uint64
		if i < len(v.rel) {
			a = v.rel[i]
		}
		if i < len(o.rel) {
			b = o.rel[i]
		}
		if a != b {
			return true
		}
	}
	return false
}

// compareBound is CompareVersions for range decisions: when the releases and
// qualifiers are equal, the ignored tails decide, and tails that cannot be
// compared make the answer undecidable instead of "equal".
func compareBound(a, b string) (int, bool) {
	va, okA := parseVersion(a)
	vb, okB := parseVersion(b)
	if !okA || !okB || !orderKnown(va, vb) {
		return 0, false
	}
	if c := va.compare(vb); c != 0 {
		return c, true
	}
	switch {
	case va.mark != "" && vb.mark != "" && va.mark != vb.mark: // two builds of one release: which came first, only their days say
		return strings.Compare(va.mark, vb.mark), buildDay(va.mark) && buildDay(vb.mark)
	case va.mark == "" && vb.mark != "": // a release against one build of it
		return 0, false
	case va.pkg == '-' && vb.tail == "": // "16.16-4" is the release 16.16, packaged for the fourth time
		return 0, true
	}
	return compareTail(va.tail, vb.tail)
}

// compareInstalled is compareBound for an installed version and a release a list names: a version that is that release with the number of its build
// after it is that release, no later one, and "-0" after an installed release counts its packages (versionscheme.FirstBuild is a bound's word).
func compareInstalled(ver, release string) (int, bool) {
	ver = strings.TrimSuffix(strings.TrimSpace(ver), versionscheme.FirstBuild)
	c, ok := compareBound(ver, release)
	if ok && c > 0 && numberedBuildOf(ver, release) {
		c = 0
	}
	return c, ok
}

// numberedBuildOf says ver is a release with the number of its build after it ("2026.2.1.40000" of "2026.2.1", "14.0.0.33046" of "14.0"): a program
// reports the build its maker's list of versions leaves out, and a number that size counts builds, not fixes of the release.
func numberedBuildOf(ver, release string) bool {
	v, okV := parseVersion(ver)
	b, okB := parseVersion(release)
	n := len(v.rel) - 1
	if !okV || !okB || len(b.rel) < 2 || n < len(b.rel) || v.rel[n] < 1000 || b.q != (qual{}) || b.tail != "" || v.q != (qual{}) {
		return false
	}
	for i := range n {
		var want uint64
		if i < len(b.rel) {
			want = b.rel[i]
		}
		if v.rel[i] != want {
			return false
		}
	}
	return true
}

// buildOfRelease reports whether v is a build of exactly the release named by bound: the same release and
// qualifier, v with a build tail and bound with none ("13.1-49.13" and "13.1", "7.0.0 build 1234" and "7.0.0").
// Only a lower inclusive bound may use it: whether such a build is before an upper bound "13.1" is unclear.
func buildOfRelease(v, bound string) bool {
	vv, okV := parseVersion(v)
	vb, okB := parseVersion(bound)
	return okV && okB && vv.compare(vb) == 0 && vb.tail == "" && vv.tail != ""
}

// builtOnRelease says v is the release bound names with build metadata or the count of a package after it ("11.6.14+security-04" and
// "11.6.14", "16.16-4" and "16.16"): never before it.
func builtOnRelease(v, bound string) bool {
	vv, okV := parseVersion(v)
	vb, okB := parseVersion(bound)
	return okV && okB && (vv.plus || vv.pkg != 0) && vb.tail == "" && vv.compare(vb) == 0
}

// isPlaceholder reports whether s is an all-zero version ("0", "0.0.0"): agents
// and appliances use it for "unknown", so it is never evidence of a real version.
func isPlaceholder(s string) bool {
	v, ok := parseVersion(s)
	if !ok {
		return false
	}
	for _, n := range v.rel {
		if n != 0 {
			return false
		}
	}
	return true
}

// relString renders the numeric release of a parsed version ("8.9").
func relString(v version) string {
	parts := make([]string, len(v.rel))
	for i, n := range v.rel {
		parts[i] = strconv.FormatUint(n, 10)
	}
	return strings.Join(parts, ".")
}

// VersionRange is an NVD cpeMatch range. Empty bounds are absent; no bounds at
// all means every version.
type VersionRange struct {
	StartIncl, StartExcl, EndIncl, EndExcl string
	// VendorBranch: a range the vendor states for one release line in its own notation (feeds Range.OpensOnly). It holds only for a
	// version written as plain numbers: any other writing is Unknown, never No (Contains).
	VendorBranch bool
}

// IsZero reports whether the range has no bounds (all versions).
func (r VersionRange) IsZero() bool { return r == VersionRange{} }

// fromZero says the range is "from version 0, no end": every version (a CVE record's statement that all versions are affected).
func (r VersionRange) fromZero() bool { return r == VersionRange{StartIncl: "0"} }

// Contains says whether version v lies inside the range. A bound that is
// violated for sure gives No even if another bound cannot be compared; if no
// bound is violated but one cannot be compared, the answer is Unknown. Versions
// that differ only in an ignored build tail, and placeholder versions ("0"), are
// Unknown at a bound. With no bounds every version is inside, known or not.
func (r VersionRange) Contains(v string) Tri {
	if r.IsZero() {
		return Yes
	}
	if r.VendorBranch && !plainNumeric(v) {
		return Unknown
	}
	if isPlaceholder(v) {
		return Unknown
	}
	unknown := false
	check := func(bound string, ok func(c int) bool) bool {
		if bound == "" {
			return true
		}
		c, known := compareInstalled(v, bound)
		if !known {
			unknown = true
			return true
		}
		return ok(c)
	}
	before := func(bound string, ok func(c int) bool) bool { // a release comes before each later build of it ("11.6.14" before "11.6.14+security-04")
		return bound != "" && builtOnRelease(bound, v) || check(bound, ok)
	}
	if r.StartIncl != "" && buildOfRelease(v, r.StartIncl) {
		r.StartIncl = "" // "13.1-49.13" is a build of the 13.1 release, so it is "13.1 or later"
	}
	if !check(r.StartIncl, func(c int) bool { return c >= 0 }) ||
		!check(r.StartExcl, func(c int) bool { return c > 0 }) ||
		!before(r.EndIncl, func(c int) bool { return c <= 0 }) ||
		!before(r.EndExcl, func(c int) bool { return c < 0 }) {
		return No
	}
	if unknown {
		if r.EndExcl != "" && builtOnRelease(v, r.EndExcl) {
			return No
		}
		return Unknown
	}
	return Yes
}

// String describes the range in plain English for evidence text.
func (r VersionRange) String() string {
	if r.IsZero() {
		return "all versions"
	}
	var parts []string
	if r.StartIncl != "" {
		parts = append(parts, r.StartIncl+" or later")
	}
	if r.StartExcl != "" {
		parts = append(parts, "later than "+r.StartExcl)
	}
	if r.EndIncl != "" {
		parts = append(parts, "up to "+r.EndIncl)
	}
	if r.EndExcl != "" {
		parts = append(parts, "before "+r.EndExcl)
	}
	if r.StartIncl != "" && r.StartIncl == r.EndIncl && len(parts) == 2 {
		return "version " + r.StartIncl
	}
	return strings.Join(parts, ", ")
}
