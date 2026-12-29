package feeds

import (
	"regexp"
	"slices"
	"strings"
)

// Record notation: versions a CNA writes inside CVE JSON 5's version fields in a notation of its own. Read into the bounds the fields
// would give (entryRows reads them like any other), so a record in one of these notations is not a whole product lost:
//
//   - GitHub's advisory comparators in "version" ("= 8.9.6.1", "< 8.9.6.4", ">= 2.0, < 2.3.1"): the grammar of GitHub's
//     vulnerable_version_range, "=", "<", "<=", ">", ">=", two clauses joined by a comma (or a blank) are both required (AND); at most
//     one lower and one upper bound, or one "=" alone (comparatorBounds).
//   - The product's name in front of the version ("openssl-1.1.0", "iOS 12.3", "react-router >= 7.0.0, < 7.12.0", an npm package's
//     scoped name "@xmldom/xmldom < 0.8.12" of product "xmldom"): dropped when it is the entry's product, alone or after its vendor
//     (withoutProduct). Another name (another package of the same advisory, a marketing name) is not dropped, nor a name before a
//     range written with a hyphen in a bound ("lessThan": "Tika 1.0-1.23").
//   - A range written with a hyphen in "version" ("1.0-1.23", "14.1.0-14.1.0.5", after the product's name too): from the first
//     release through the second (hyphenRead), as CISA's ADP rewrites such entries in its enrichment ("4.0.0-4.2.7" -> version 4.0.0,
//     lessThanOrEqual 4.2.7) and NVD's configurations read them. A package revision or build after the hyphen stays one release.
//   - A list after lessThan or lessThanOrEqual with one fixed (or last affected) release per release line ("1.20.4,2.0.2,2.1.2"):
//     each closes its line (trainEnds), only when every item is a plain dotted number and the lines go strictly up as
//     written (or strictly down, in a list of three or more).
//     A list of one line ("10.0.111, 10.0.400": .NET's records write the SDK's numbers on the runtime) is left out: it cannot be
//     a fix per line, and reading it as one would call fixed runtimes affected.
//   - An operating system in brackets after a version ("13.2.0 (Windows)" lessThan "13.2.36232 (Windows)"): that version is about the
//     system's builds alone (ofSystem).
//
// What is in none of these notations is read as words (inWords, cverecord_words.go), or left out: the entry's other versions stand and only say
// "affected" (entryVersions). A product with a version scheme keeps its text instead (statedRows): the scheme reads the vendor's notation.

// notedVersion is one affected version of an entry as entryRows reads it, after recordNotation: start (exclusive when startExcl),
// end (lessThan, or lessThanOrEqual when incl; "*" is no end), bounded when it is a range.
type notedVersion struct {
	start     string
	startExcl bool
	end       string
	incl      bool
	bounded   bool
	partly    bool   // read from a text that says more than the bounds: they hold, and are not its whole word
	system    string // the operating system its text names after the release ("13.2.36232 (Windows)"), "" for the entry's
	line      bool   // end is where the line a wildcard names ends ("6.2.*"), no release that fixes it
}

// recordNotation reads one affected version of entry a (the notations above). ok is false when a notation is recognised but does not
// read (the entry is then unusable); a version in no notation is returned as written.
// reads is the product's version scheme (entryRows).
func recordNotation(a cnaAffected, v cnaVersion, reads func(start, end string, incl bool) bool) (out []notedVersion, ok bool) {
	system := ""
	if reads == nil {
		if v, system, ok = ofSystem(v, a); !ok {
			return nil, false
		}
	}
	out, ok = versionNotation(a, v, reads)
	for i := range out {
		out[i].system = system
	}
	return out, ok
}

// ofSystem is version v without the operating system its texts name in brackets after the release ("13.2.0 (Windows)" lessThan "13.2.36232
// (Windows)"), and that system as platforms name it: one of those the entry is for. ok is false when they name two.
func ofSystem(v cnaVersion, a cnaAffected) (_ cnaVersion, system string, ok bool) {
	all, _, known := recordSystems(a.Platforms, a.Vendor, a.Product)
	ok = true
	read := func(s string) string {
		i := strings.LastIndex(s, "(")
		if i <= 0 || !strings.HasSuffix(s, ")") || !known {
			return s
		}
		got, some, one := recordSystems([]string{s[i+1 : len(s)-1]}, a.Vendor, a.Product)
		if !one || some || len(got) != 1 || len(all) > 0 && !slices.Contains(all, got[0]) {
			return s
		}
		ok = ok && (system == "" || system == got[0])
		system = got[0]
		return strings.TrimSpace(s[:i])
	}
	v.Version = read(strings.TrimSpace(v.Version))
	for _, end := range []**string{&v.LessThan, &v.LessThanOrEqual} {
		if *end != nil {
			s := read(strings.TrimSpace(**end))
			*end = &s
		}
	}
	return v, system, ok
}

// lineX is a release line written with an x for its releases ("8.117.x.x").
var lineX = regexp.MustCompile(`\.[xX]+$`)

// versionNotation is recordNotation for a version that names no system.
func versionNotation(a cnaAffected, v cnaVersion, reads func(start, end string, incl bool) bool) (out []notedVersion, ok bool) {
	n := notedVersion{start: withoutProduct(strings.TrimSpace(v.Version), a)}
	switch {
	case v.LessThan != nil:
		n.end, n.bounded = withoutProduct(strings.TrimSpace(*v.LessThan), a), true
	case v.LessThanOrEqual != nil:
		n.end, n.incl, n.bounded = withoutProduct(strings.TrimSpace(*v.LessThanOrEqual), a), true, true
	default:
		s := strings.TrimSpace(v.Version)
		if rest := withoutName(s, a); !packageFile(s, rest) {
			switch kind, from, to := hyphenRead(rest, v.VersionType, reads); kind {
			case hyphenRange:
				return []notedVersion{{start: from, end: to, incl: true, bounded: true}}, true
			case hyphenOne:
				return []notedVersion{{start: from}}, true
			case hyphenUnsure:
				return nil, false
			}
		}
	}
	if strings.ContainsAny(n.start, "<>=") && !n.bounded {
		if c, ok := comparatorBounds(n.start); ok {
			return []notedVersion{c}, true
		}
	}
	if line, ok := wildcardLine(n.start); ok && n.bounded && strings.HasPrefix(n.end, line+".") {
		n.start = line // "8.2.*" before "8.2.31": the 8.2 line, up to its own end
	}
	if v.LessThan != nil && lineX.MatchString(n.end) { // "before 8.117.x.x" is before that line to one CNA, and up to its end to another
		return nil, false
	}
	if n.bounded && strings.Contains(n.end, ",") {
		if len(v.Changes) > 0 {
			return nil, false
		}
		return trainEnds(n)
	}
	return n.inWords(a, reads)
}

// inWords is n with what the entry's CNA wrote in words read into bounds (cverecord_words.go); a text without words as it is. A product with a
// version scheme keeps its text: the scheme reads the vendor's notation.
func (n notedVersion) inWords(a cnaAffected, reads func(start, end string, incl bool) bool) ([]notedVersion, bool) {
	if reads != nil {
		return []notedVersion{n}, !strings.ContainsAny(n.start, "<>=")
	}
	n.start, n.end = plainNumber(n.start), plainNumber(n.end)
	start := strings.ToLower(n.start)
	named := cnaVersionOK(n.start) && !strings.HasSuffix(start, "+") || saysNothing[start] || everyVersion[start] || start == ""
	if !n.bounded {
		if named {
			return []notedVersion{n}, true
		}
		return wordedVersions(withoutProductWords(n.start, a))
	}
	ok := true
	if n.end != "*" && !cnaVersionOK(n.end) {
		n.end = withoutProductWords(n.end, a)
		if n, ok = n.wordedEnd(); !ok {
			return nil, false
		}
	}
	if !named {
		n.start = withoutProductWords(n.start, a)
		n, ok = n.wordedStart()
	}
	return []notedVersion{n}, ok
}

// withoutProductWords is text s without the entry's product name, alone or after its vendor, as its first words ("OpenSSL versions before
// 1.1.1w"); as withoutProduct, not before a range written with a hyphen.
func withoutProductWords(s string, a cnaAffected) string {
	product := nameKey(a.Product)
	words := strings.Fields(s)
	for i := len(words) - 1; i > 0 && product != ""; i-- {
		if k := nameKey(strings.Join(words[:i], "")); k == product || k == nameKey(a.Vendor)+product {
			if rest := strings.Join(words[i:], " "); !hyphenated(rest) {
				return rest
			}
		}
	}
	return s
}

// hyphenated says s is, or may be, a range written with a hyphen (hyphenRead).
func hyphenated(s string) bool {
	kind, _, _ := hyphenRead(s, "", nil)
	return kind != hyphenNone
}

// comparatorRE is one or two clauses of GitHub's advisory grammar: an operator and a version, a comma or blanks between them.
var comparatorRE = regexp.MustCompile(`^(<=|>=|<|>|=)\s*([^\s,<>=|]+)\s*(?:,?\s*(<=|>=|<|>|=)\s*([^\s,<>=|]+)\s*)?$`)

// commitRE is a git commit written as a version (no device reports one).
var commitRE = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// comparatorBounds reads a version written in GitHub's advisory grammar.
func comparatorBounds(s string) (notedVersion, bool) {
	m := comparatorRE.FindStringSubmatch(s)
	if m == nil {
		return notedVersion{}, false
	}
	var n notedVersion
	lower, upper := false, false
	for i := 1; i+1 < len(m); i += 2 {
		op, ver := m[i], m[i+1]
		if op == "" {
			continue
		}
		if !comparedVersion(ver) {
			return notedVersion{}, false
		}
		switch op {
		case "=":
			if m[3] != "" {
				return notedVersion{}, false // "=" with another clause
			}
			return notedVersion{start: ver}, true
		case ">", ">=":
			if lower {
				return notedVersion{}, false
			}
			lower, n.start, n.startExcl = true, ver, op == ">"
		case "<", "<=":
			if upper {
				return notedVersion{}, false
			}
			upper, n.end, n.incl = true, ver, op == "<="
		}
	}
	if !upper {
		n.end = "*" // ">= 1.2.0": every later version
	}
	n.bounded = true
	return n, true
}

// comparedVersion is a version a comparator may bound: one entryRows compares (cnaVersionOK), starting with a number (a "v" before it
// is part of the version as written), not a git commit or a branch name.
func comparedVersion(s string) bool {
	d := strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	return cnaVersionOK(s) && d != "" && d[0] >= '0' && d[0] <= '9' && (!commitRE.MatchString(d) || !strings.ContainsAny(d, "abcdef"))
}

// withoutProduct is s without the entry's product name in front (withoutName), unless what follows the name is a range written with a
// hyphen ("Tika 1.0-1.23"): a bound or a fixed release cannot be a range, so it stays as written (unusable). recordNotation reads
// such a range in "version" itself. A package's file name is not one (packageFile).
func withoutProduct(s string, a cnaAffected) string {
	rest := withoutName(s, a)
	if rest != s && hyphenated(rest) && !packageFile(s, rest) {
		return s
	}
	return rest
}

// packageFile says the version rest of s (withoutName) follows the product's name joined to it by a hyphen: a package's file name,
// name-version-release ("dovecot22-2.2.13-3.7.1", "openstack-neutron-7.2.0-12.1"), so the hyphen after the version starts the
// package's release, never a range. A range after the product's name is written with a blank ("Apache Tika 1.0-1.23").
func packageFile(s, rest string) bool {
	return rest != s && len(rest) < len(s) && s[len(s)-len(rest)-1] == '-'
}

// withoutName is s without the entry's product name in front ("openssl-1.1.0" of product OpenSSL is "1.1.0"): the name ends where a
// comparator or a dotted version begins after a blank, hyphen or underscore, and it is the entry's product, its vendor and product,
// or an npm package whose name after its scope is the product. Anything else is returned as written.
func withoutName(s string, a cnaAffected) string {
	i := versionStart(s)
	if i <= 0 || !strings.ContainsAny(s[i:], ".<>=") {
		return s // "Office 2016", "Android-11": an edition's name, not a release of the product
	}
	name := strings.TrimRight(s[:i], " -_")
	if versionWord[strings.ToLower(name)] && trainEndRE.MatchString(s[i:]) {
		return s[i:] // "version 4.2", "ver.3.1.19"
	}
	product := nameKey(a.Product)
	if product == "" {
		return s
	}
	keys := []string{nameKey(name)}
	if scope, pkg, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
		keys = append(keys, nameKey(pkg))
	}
	for _, k := range keys {
		if k == product || k == nameKey(a.Vendor)+product {
			return s[i:]
		}
	}
	if trainEndRE.MatchString(s[i:]) && shortName(name, a.Product) {
		return s[i:]
	}
	return s
}

// versionWord are the words written before a release that say it is one.
var versionWord = map[string]bool{"version": true, "versions": true, "ver": true, "ver.": true, "v.": true}

// shortName says name is what product is called for short: the first letters of its words, three or more ("WMS" of "Wyse Management
// Suite"), or its last word ("Infinity" of "Pega Infinity").
func shortName(name, product string) bool {
	words := strings.Fields(product)
	if len(words) < 2 {
		return false
	}
	initials := ""
	for _, w := range words {
		initials += w[:1]
	}
	last := words[len(words)-1]
	return len(initials) >= 3 && strings.EqualFold(name, initials) || len(last) >= 4 && strings.EqualFold(name, last)
}

// hyphenRE is two releases joined by one hyphen: dotted numbers, each may have a "v" in front, the second may end in a letter release
// ("1.1.0-1.1.0g").
var hyphenRE = regexp.MustCompile(`^([vV]?)([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})-([vV]?)([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})([a-z]{0,2})$`)

// How hyphenRead reads a version written with a hyphen.
type hyphenKind int

const (
	hyphenNone   hyphenKind = iota // no range: another text, or one release with a package revision or build after the hyphen
	hyphenRange                    // the first release through the second
	hyphenOne                      // the same release written twice ("6.2.0-6.2.0"): that release
	hyphenUnsure                   // a range or a release with a revision; read either way it may be narrower than the record means
)

// revisionTypes are the versionType words of package schemes in which a hyphen starts the package's revision ("1.0-1.5": release 1.5
// of 1.0).
var revisionTypes = map[string]bool{"rpm": true, "deb": true, "dpkg": true, "debian": true}

// hyphenRead reads a version "A-B" of an entry's "version" field (no lessThan), A and B dotted numbers. CVE JSON 5 has no range
// notation inside "version" (a range is version + lessThan or lessThanOrEqual), yet CNAs write one there ("1.0-1.23",
// "14.1.0-14.1.0.5", "3.9.0-5.4.1"), and the same notation writes a release with its package revision or build ("0.6.9-5",
// "9.3.1-2.1", "3.1.1-190328", "4.15.0-38.41"). Read from the record's shape only:
//   - one release: a versionType whose scheme puts a revision after the hyphen (rpm, deb), a version the product's scheme reads as one
//     release (reads: NetScaler's "14.1-73.37"), a single number after the hyphen (a revision or build, "8.0.0-8" too), B below A
//     ("9.3.1-2.1": a revision is below its own release), or a package's file name (packageFile: the caller does not call it);
//   - the same release twice: that release;
//   - a range from A through B: B a letter release of A ("1.1.0-1.1.0g"), or A zero ("0-0.7.0", "0.0-2.2": the earliest version),
//     or B above A with the same first number ("12.0.0-12.1.1", "17.1-17.12"), or B of three numbers or more above A ("1.0.0-6.6.1";
//     a revision of three numbers after a release occurs in the CVE list only in a package's file name);
//   - unsure: B of two numbers with a higher first number ("5.1-19.2" a range, "0.154-3.1" a revision), or A a single number other
//     than 0 ("20-30.05.24"). The version is then left out, never read narrower than the record means.
func hyphenRead(s, versionType string, reads func(start, end string, incl bool) bool) (kind hyphenKind, from, to string) {
	m := hyphenRE.FindStringSubmatch(s)
	if m == nil || revisionTypes[strings.ToLower(strings.TrimSpace(versionType))] || reads != nil && reads(s, s, true) {
		return hyphenNone, "", ""
	}
	x, okX := leadNums(m[2])
	y, okY := leadNums(m[4])
	if !okX || !okY {
		return hyphenNone, "", ""
	}
	from, to = m[1]+m[2], m[3]+m[4]+m[5]
	c := slices.Compare(padded(x, len(y)), padded(y, len(x)))
	switch {
	case len(y) == 1:
		return hyphenNone, "", "" // a revision or build of release A ("0.6.9-5", "8.0.0-8": not the release 8.0.0 written twice)
	case c == 0 && m[5] != "":
		kind = hyphenRange // "1.1.0-1.1.0g": a letter-release branch (entryRows' letterBranch)
	case c == 0:
		kind = hyphenOne
	case c > 0:
		return hyphenNone, "", "" // a revision or build of release A
	case !slices.ContainsFunc(x, func(n int) bool { return n != 0 }):
		kind = hyphenRange // "0.0-2.2": from the first release (CVE JSON 5: "0 denotes the earliest possible version")
	case len(x) == 1:
		return hyphenUnsure, "", ""
	case x[0] == y[0] || len(y) >= 3:
		kind = hyphenRange
	default:
		return hyphenUnsure, "", ""
	}
	return kind, from, to
}

// padded is nums with zeros up to n parts ("1.0" is "1.0.0").
func padded(nums []int, n int) []int {
	for len(nums) < n {
		nums = append(nums, 0)
	}
	return nums
}

// versionStart is where a version or comparator begins after a name in s: an operator, or a digit ("v" and a digit) right after a
// blank, hyphen or underscore. -1 when there is none.
func versionStart(s string) int {
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '<' || c == '>' || c == '=' {
			return i
		}
		sep := s[i-1] == ' ' || s[i-1] == '-' || s[i-1] == '_'
		digit := c >= '0' && c <= '9' || (c == 'v' || c == 'V') && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'
		if sep && digit {
			return i
		}
	}
	return -1
}

// nameKey is a name compared case- and punctuation-blind ("Notepad-Plus-Plus" is "notepadplusplus").
func nameKey(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// trainEndRE is a plain dotted release, as a per-train list writes each item.
var trainEndRE = regexp.MustCompile(`^[0-9]{1,9}(?:\.[0-9]{1,9}){1,5}$`)

// trainEnds reads a list of releases after lessThan (lessThanOrEqual) as one release per release line ("1.20.4, 2.0.2, 2.1.2"): each closes its
// line (closeLines), and a line no item names between two listed ones stays affected (the affected side wins). An item that is its line's
// first release ("1.46.0" after "1.45.4") gives no row after lessThan (nothing of that line is affected) and that one release after
// lessThanOrEqual. Read only when every item is a plain dotted number ("8.7.0.0 or later" is one), above the entry's start, and the items go
// strictly up as written, or strictly down in a list of three or more, each on a line of its own. Two items newest first and a list in no order stay
// unusable: "3.11.4, 3.2.0" can be two products' releases (one product's 3.11.4 and another's 3.2.0), and read per line it would call the
// first product's 3.2.1 to 3.2.x unaffected. So does a list of which two items name one line.
func trainEnds(n notedVersion) ([]notedVersion, bool) {
	var ends []string
	var nums [][]int
	for _, it := range strings.Split(n.end, ",") {
		it = strings.TrimSpace(it)
		if p, ok := readPhrase(it); ok && p.marks == "xl" {
			it = p.versions[0]
		}
		list, ok := leadNums(it)
		if !ok || !trainEndRE.MatchString(it) {
			return nil, false
		}
		ends, nums = append(ends, it), append(nums, list)
	}
	if len(ends) < 2 {
		return nil, false
	}
	if len(ends) >= 3 && slices.Compare(nums[0], nums[1]) > 0 {
		slices.Reverse(ends) // newest first ("1.46.0, 1.45.4, 1.43.9")
		slices.Reverse(nums)
	}
	depth := lineDepth(nums)
	for i := 1; i < len(nums); i++ {
		if slices.Compare(lineNums(nums[i-1], depth), lineNums(nums[i], depth)) >= 0 || slices.Equal(train(nums[i-1]), train(nums[i])) {
			return nil, false // two items of one line, or a list not in order: not one product's fix per line
		}
	}
	r := Range{EndExcl: ends[len(ends)-1]}
	if !fromFirst(n.start) {
		r.StartIncl = n.start
	}
	stops := make([]lineStop, 0, len(ends))
	for _, e := range ends[:len(ends)-1] {
		stops = append(stops, lineStop{text: e, incl: n.incl, own: true})
	}
	if n.incl {
		r.EndIncl, r.EndExcl = r.EndExcl, ""
	}
	rows, ok := closeLines(r, goOn(stops, ends[len(ends)-1]))
	if !ok {
		return nil, false
	}
	out := make([]notedVersion, 0, len(rows))
	for _, g := range rows {
		sp := spanOf(g)
		if c, ok := cmpLead(sp.start, sp.end); ok && c == 0 { // its line's first release ("1.10" to "1.10.0")
			sp.start = sp.end
		}
		out = append(out, notedVersion{start: sp.start, end: sp.end, incl: sp.incl, bounded: true})
	}
	return out, true
}

// train is the release train of a release's numbers: all but the last.
func train(nums []int) []int { return nums[:len(nums)-1] }

// wildcardLine is the release line a start written as a wildcard names ("8.2.*", "8.18.x", "11.3.0.xxx" give "8.2", "8.18", "11.3.0"):
// dotted numbers before a last part that is "*" or only x's. ok is false for any other start.
func wildcardLine(s string) (string, bool) {
	i := strings.LastIndex(s, ".")
	if i <= 0 {
		return "", false
	}
	line, last := s[:i], s[i+1:]
	if last != "*" && (last == "" || strings.Trim(last, "xX") != "") {
		return "", false
	}
	if strings.HasPrefix(line, ".") || strings.Contains(line, "..") || strings.Trim(line, "0123456789.") != "" {
		return "", false
	}
	return line, true
}
