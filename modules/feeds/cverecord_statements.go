package feeds

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/pkgrel"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/winrel"
)

// What an affected entry states, read as CVE JSON 5 says (cve-schema docs/versions.md), before the rules of recordRanges turn it into
// rows: a version inside a range of status "unaffected" is not affected, whatever the entry's defaultStatus; a range whose end is its
// own start names no version; and an entry names its product by vendor and product or by a package of a collection. Each reading here
// writes the entry as the same statement in a form the rows already read, so every rule after it (trust, completeness, systems,
// models, the vendor's notation) holds as it holds for any entry.

// unaffectedSpan is one range an entry states unaffected, as complementEntry orders them: from start ("" for the first version) to
// end, excluded ("" for no end). line: end is the start of the line after a wildcard ("6.19.*" ends before "6.20").
type unaffectedSpan struct {
	start, end string
	line       bool
}

// complementEntry reads an entry whose unlisted versions are affected (defaultStatus "affected") and that states ranges unaffected
// ("0" lessThan "6.19", "6.19.4" lessThanOrEqual "6.19.*", "7.0" lessThanOrEqual "*", Jenkins's "2.568.3" lessThan "2.568.*"): every
// version inside such a range is not affected, every other one is. It returns the same statement written the other way: an entry
// whose unlisted versions are unaffected, listing as affected each stretch between the ranges (from the end of one range, or from the
// first version, to the start of the next, excluded: where the flaw stops on the way up, the vendor's fix), beside the unaffected ranges
// themselves. A version named affected alone ("2.6.12", "7.1": where the flaw came in or came back) is inside such a stretch, so the
// stretches say it too: "2.6.12" affected, "6.9" lessThan "7.1" unaffected, "7.1" affected is affected from 2.6.12 to 6.9 and again
// from 7.1, never from version 0 up to a later fix.
//
// An entry of the maker's own record (own) without a defaultStatus that lists nothing but such ranges, the last of them with no end ("115.47" to
// "115.*", "153.9" to "153.*", "162" to "*": Mozilla's records since 2025), says the same: it names the releases the product is fixed from, up to every
// later one, and what comes before them is what the record is about. With no such last range, or one that starts at the first version, it says nothing of
// a fix; and a third party's word that a version is not affected is none (trustRow).
//
// ok is false, and the entry stays as written, unless every version it states other than a git commit (which names no release) reads:
// an unaffected range ending with lessThan (a version, "*" for no end, or a wildcard of a line: the whole line) or lessThanOrEqual ("*"
// or a wildcard of a line), starting at a version, at "0" or at a wildcard of a line; an affected version or range, outside every
// unaffected range; bounds that order (cmpLead). An unaffected version alone, an included end that names one version, a status change,
// a version of another status, or two bounds that do not order leave it as written (exceptRows reads it as before).
func complementEntry(a cnaAffected, own bool) (cnaAffected, bool) {
	fixes := own && cnaDefault(a.DefaultStatus) == DefaultUnknown && onlyUnaffected(a)
	if cnaDefault(a.DefaultStatus) != DefaultAffected && !fixes || len(a.Versions) > recordMaxVersions {
		return a, false
	}
	var spans []unaffectedSpan
	var points []string   // the versions named affected alone
	var ranges []cnaSpan  // the ranges named affected
	var kept []cnaVersion // the unaffected ranges and git commits, kept beside the stretches
	vt := ""              // the entry's versionType, for the stretches
	for _, v := range a.Versions {
		typ := strings.ToLower(strings.TrimSpace(v.VersionType))
		if typ == "git" {
			kept = append(kept, v)
			continue
		}
		if vt == "" && typ != "" && typ != "original_commit_for_fix" {
			vt = strings.TrimSpace(v.VersionType)
		}
		if len(v.Changes) > 0 || v.LessThan != nil && v.LessThanOrEqual != nil {
			return a, false
		}
		start := strings.TrimSpace(v.Version)
		switch strings.ToLower(strings.TrimSpace(v.Status)) {
		case "unaffected":
			sp, ok := unaffectedRange(v)
			if !ok {
				return a, false
			}
			spans, kept = append(spans, sp), append(kept, v)
		case "affected":
			if v.LessThan == nil && v.LessThanOrEqual == nil {
				switch w := strings.ToLower(start); {
				case everyVersion[w]:
				case cnaVersionOK(start) && start != "0":
					points = append(points, start)
				default:
					return a, false
				}
				continue
			}
			sp, ok := affectedRange(v)
			if !ok {
				return a, false
			}
			ranges = append(ranges, sp)
		default:
			return a, false
		}
	}
	if len(spans) == 0 {
		return a, false
	}
	merged, ok := mergeUnaffected(spans)
	if !ok || fixes && (merged[0].start == "" || merged[len(merged)-1].end != "") {
		return a, false
	}
	for _, p := range points { // an affected version inside an unaffected range: the entry says both, which is not read
		for _, u := range merged {
			if in, ok := insideSpan(p, u); !ok || in {
				return a, false
			}
		}
	}
	for _, r := range ranges {
		for _, u := range merged {
			if over, ok := overlaps(r, u); !ok || over {
				return a, false
			}
		}
	}
	b := a
	b.DefaultStatus = DefaultUnaffected
	b.Versions = nil
	stretch := func(from, to string) {
		v := cnaVersion{Version: cmpOrString(from, "0"), Status: "affected", VersionType: vt}
		end := cmpOrString(to, "*")
		v.LessThan = &end
		b.Versions = append(b.Versions, v)
	}
	at := "" // where the next stretch starts: the first version, then the end of each unaffected range
	for i, u := range merged {
		if i > 0 || u.start != "" {
			stretch(at, u.start)
		}
		at = u.end
	}
	if at != "" { // the last range has an end: every later version is affected
		stretch(at, "")
	}
	b.Versions = append(b.Versions, kept...)
	return b, true
}

// unaffectedRange is the span an unaffected version of complementEntry states; ok is false for one it does not read.
func unaffectedRange(v cnaVersion) (unaffectedSpan, bool) {
	start, ok := rangeStart(v.Version)
	if !ok {
		return unaffectedSpan{}, false
	}
	var end string
	switch {
	case v.LessThan != nil:
		end = strings.TrimSpace(*v.LessThan)
	case v.LessThanOrEqual != nil:
		end = strings.TrimSpace(*v.LessThanOrEqual)
	default:
		return unaffectedSpan{}, false // an unaffected version alone: a fixed release by the vendor's habit, or only that version
	}
	sp := unaffectedSpan{start: start}
	switch line, wild := endLine(end); {
	case end == "*":
	case wild:
		sp.end, sp.line = line, true
	case v.LessThan != nil && cnaVersionOK(end):
		sp.end = end
	default: // an included end that names a version: the stretch after it starts after that version, which no lessThan can write
		return unaffectedSpan{}, false
	}
	if sp.start != "" && sp.end != "" {
		if c, ok := cmpLead(sp.start, sp.end); !ok || c >= 0 {
			return unaffectedSpan{}, false
		}
	}
	return sp, true
}

// affectedRange is the span an affected range of complementEntry states (its end included or not); ok is false for one it does not read.
func affectedRange(v cnaVersion) (cnaSpan, bool) {
	start, ok := rangeStart(v.Version)
	if !ok {
		return cnaSpan{}, false
	}
	end, incl := "", false
	switch {
	case v.LessThan != nil:
		end = strings.TrimSpace(*v.LessThan)
	default:
		end, incl = strings.TrimSpace(*v.LessThanOrEqual), true
	}
	if end == "*" {
		return cnaSpan{start: start}, true
	}
	if !cnaVersionOK(end) {
		return cnaSpan{}, false
	}
	return cnaSpan{start: start, end: end, incl: incl}, true
}

// rangeStart is the start of a range as complementEntry reads it: "" for the first version (fromFirst), the
// line of a wildcard ("8.2.*" is "8.2"), else the version; ok is false for one that does not compare.
func rangeStart(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if fromFirst(s) {
		return "", true
	}
	if line, ok := wildcardLine(s); ok {
		return line, true
	}
	return s, cnaVersionOK(s)
}

// endLine reads an end written as a wildcard of a line ("6.19.*", "2.568.*"; CVE JSON 5: an arbitrarily large number at the star,
// lessThan or lessThanOrEqual alike): the whole line is inside, so the range ends before the next line ("6.20", "2.569").
func endLine(end string) (string, bool) {
	line, ok := strings.CutSuffix(end, ".*")
	if !ok || line == "" || strings.Trim(line, "0123456789.") != "" || strings.HasPrefix(line, ".") || strings.HasSuffix(line, ".") ||
		strings.Contains(line, "..") {
		return "", false
	}
	nums, ok := leadNums(line)
	if !ok {
		return "", false
	}
	nums[len(nums)-1]++
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, "."), true
}

// mergeUnaffected orders the unaffected ranges of an entry by start and joins those that overlap or touch; ok is false when two bounds
// do not order. An end before the next line that meets the first pre-release of that line's first release ("7.3.*" then "7.4-rc1"
// lessThanOrEqual "*": the kernel's first release candidate) touches it: no release lies between them. Any other pre-release ("7.4-rc3",
// "7.4-beta1") may have earlier ones the entry does not state unaffected: the ranges do not order (firstPreRelease).
func mergeUnaffected(spans []unaffectedSpan) ([]unaffectedSpan, bool) {
	ordered := true
	slices.SortStableFunc(spans, func(x, y unaffectedSpan) int {
		switch {
		case x.start == y.start:
			return 0
		case x.start == "":
			return -1
		case y.start == "":
			return 1
		}
		c, ok := cmpLead(x.start, y.start)
		if !ok || c == 0 {
			ordered = false
		}
		return c
	})
	if !ordered {
		return nil, false
	}
	out := []unaffectedSpan{spans[0]}
	for _, s := range spans[1:] {
		cur := &out[len(out)-1]
		if cur.end == "" {
			continue // the range before reaches every later version
		}
		c, ok := cmpLead(s.start, cur.end)
		switch {
		case !ok:
			return nil, false
		case c == 0 && s.start != cur.end && (!cur.line || !firstPreRelease(s.start, cur.end)):
			return nil, false // equal numbers, other texts ("3.0.5" and "3.0.5-h1"): no order to trust
		case c > 0:
			out = append(out, s)
			continue
		}
		// s starts inside cur or where it ends: one range, to the later end
		if s.end == "" {
			cur.end, cur.line = "", false
			continue
		}
		e, ok := cmpLead(s.end, cur.end)
		switch {
		case !ok || e == 0 && s.end != cur.end:
			return nil, false
		case e > 0:
			cur.end, cur.line = s.end, s.line
		}
	}
	return out, true
}

// firstPreRelease says v is the first pre-release of release r: "7.4-rc1" of "7.4".
func firstPreRelease(v, r string) bool {
	return strings.EqualFold(v, r+"-rc1")
}

// insideSpan says version v is inside the unaffected range u; ok is false when it does not compare with a bound.
func insideSpan(v string, u unaffectedSpan) (inside, ok bool) {
	if u.start != "" {
		c, ok := cmpLead(v, u.start)
		if !ok || c == 0 && v != u.start {
			return false, false
		}
		if c < 0 {
			return false, true
		}
	}
	if u.end == "" {
		return true, true
	}
	c, ok := cmpLead(v, u.end)
	if !ok || c == 0 && v != u.end {
		return false, false
	}
	return c < 0, true
}

// overlaps says the affected range r and the unaffected range u share a version; ok is false when a bound does not compare.
func overlaps(r cnaSpan, u unaffectedSpan) (over, ok bool) {
	// r ends before u starts, or u ends before r starts
	if r.end != "" && u.start != "" {
		c, ok := cmpLead(r.end, u.start)
		if !ok || c == 0 && r.end != u.start {
			return false, false
		}
		if c < 0 || c == 0 && !r.incl {
			return false, true
		}
	}
	if u.end != "" && r.start != "" {
		c, ok := cmpLead(u.end, r.start)
		if !ok || c == 0 && u.end != r.start {
			return false, false
		}
		if c <= 0 {
			return false, true
		}
	}
	return true, true
}

func cmpOrString(s, or string) string {
	if s == "" {
		return or
	}
	return s
}

// degenerate says v is an affected range that ends where it starts ("148.0.7778.216" lessThan "148.0.7778.216").
func degenerate(v cnaVersion) bool {
	if !affectedVersion(v) || v.LessThan == nil || v.LessThanOrEqual != nil || len(v.Changes) > 0 {
		return false
	}
	s := strings.TrimSpace(v.Version)
	return s != "" && s == strings.TrimSpace(*v.LessThan) && cnaVersionOK(s)
}

// degenerateRead reads the affected versions an entry writes as a range that ends where it starts ("148.0.7778.216" lessThan
// "148.0.7778.216"). By the letter of CVE JSON 5 that is no version; CNAs mean two things by it: Chrome's "prior to 148.0.7778.216" (its
// description), Elastic's and Microsoft's that one release ("9.2.0" lessThan "9.2.0" beside Kibana's ranges, which NVD reads as exactly
// 9.2.0; "Azure CycleCloud 8.9.2" with "8.9.2" lessThan "8.9.2"). It is read as the versions before it only where nothing in the record
// says the other:
//   - Beside an affected version written otherwise in the entry, the items are passed over and the entry has left out an affected
//     statement (dropped: its product's rows only ever say "affected", as for any entry the reader cannot keep).
//   - One item is read as every version before it only when no other entry of the container states an affected version or range
//     written otherwise (where the CNA writes ranges, its single "X lessThan X" is that release) and the product's name names no
//     release (rangesBeside, namesRelease). Else the entry stays as written: no rows, as before.
//   - The entry states no defaultStatus (below).
//   - Several items are one fixed release per release train, each train before its own (trainEnds: Tanium's "5.29.251", "5.37.156",
//     "5.47.112", as NVD reads them), in the order written: trainEnds keeps a list in no order, or two items newest first, unread.
//   - The description's systems ("Google Chrome on Android prior to …": describedSystems) become the entry's platforms when it names
//     none, so its rows hold only there (recordSystems, the CPE's target_sw). A system outside the vocabulary ("on ChromeOS") leaves the
//     entry as written.
//
// An entry that states a defaultStatus is not read so: a CNA that says what its unlisted versions are writes "X lessThan X" for that
// release (Elastic's single "9.2.0" lessThan "9.2.0" with defaultStatus "unaffected"), and read as the versions before X it would
// prove X itself not affected (X past the row's end is the fix of a partial list: findings' pastRecordFix). Chrome's CNA writes none.
// So a described row's defaultStatus is always unknown: it never makes a complete list.
//
// read says the entry was read so: its rows are DescribedNotation, which matchRows passes over beside NVD's rows (the CNA's form is
// read only while NVD has not analysed the CVE). dropped says items were passed over.
func degenerateRead(a cnaAffected, description string, container []cnaAffected) (b cnaAffected, read, dropped bool) {
	var ends []string
	other := false // an affected version written otherwise
	for _, v := range a.Versions {
		switch {
		case strings.EqualFold(strings.TrimSpace(v.VersionType), "git"):
		case degenerate(v):
			if e := strings.TrimSpace(v.Version); len(ends) == 0 || ends[len(ends)-1] != e {
				ends = append(ends, e)
			}
		case affectedVersion(v):
			other = true
		}
	}
	if len(ends) == 0 {
		return a, false, false
	}
	b = a
	b.Versions = slices.DeleteFunc(slices.Clone(a.Versions), degenerate)
	if other {
		return b, false, true
	}
	if len(ends) == 1 && (namesRelease(a.Product) || slices.ContainsFunc(container, rangesBeside)) || cnaDefault(a.DefaultStatus) != DefaultUnknown {
		return a, false, false
	}
	systems, ok := describedSystems(description, a.Product)
	if !ok {
		return a, false, false
	}
	if len(systems) > 0 && anyPlatform(a.Platforms) {
		b.Platforms = systems
	}
	var typ string
	for _, v := range a.Versions {
		if degenerate(v) {
			typ = v.VersionType
			break
		}
	}
	end := strings.Join(ends, ", ") // one release per train after lessThan, as recordNotation reads such a list (trainEnds)
	b.Versions = append(b.Versions, cnaVersion{Version: "0", LessThan: &end, Status: "affected", VersionType: typ})
	return b, true, false
}

// rangesBeside says entry e states an affected version or range written as one (not "X lessThan X", not a git commit, not a word that
// names no version): the record's CNA writes ranges, so a single "X lessThan X" beside it names that release (degenerateRead).
func rangesBeside(e cnaAffected) bool {
	return slices.ContainsFunc(e.Versions, func(v cnaVersion) bool {
		if !affectedVersion(v) || degenerate(v) || strings.EqualFold(strings.TrimSpace(v.VersionType), "git") {
			return false
		}
		s := strings.TrimSpace(v.Version)
		return v.LessThan != nil || v.LessThanOrEqual != nil || cnaVersionOK(s) && s != "0"
	})
}

// releaseInName finds a number that starts a word of a product's name: a release or train the name carries ("Azure CycleCloud 8.9.2",
// "Microsoft SQL Server 2025 (CU 6)", "Visual Studio 2026 version 18.11"), not a digit inside a word ("log4j2").
var releaseInName = regexp.MustCompile(`(?i)(?:^|[\s(_-])v?[0-9]`)

// namesRelease says a product's name names a release of it (releaseInName).
func namesRelease(product string) bool { return releaseInName.MatchString(product) }

// describedProductOS reads, right after the product's name in a description, the systems it names before "prior to" or "before"
// ("Google Chrome on Android prior to", "on on Mac", "on Linux, Mac, ChromeOS"); describedProductAll reads the name followed by "prior
// to" or "before" with no system.
var (
	describedProductOS  = regexp.MustCompile(`^\s+(?:on\s+)+([A-Za-z][A-Za-z ,/&]{0,80}?)\s+(?:prior\s+to|before)\b`)
	describedProductAll = regexp.MustCompile(`^\s+(?:prior\s+to|before)\b`)
	describedOSSep      = regexp.MustCompile(`\s*(?:,|/|&|\band\b)\s*`)
)

// describedOS are the words a description names a system by, as an entry's platforms write it (systemWords reads them).
var describedOS = map[string]string{
	"android": "Android", "windows": "Windows", "linux": "Linux", "ios": "iOS", "ipados": "iOS",
	"mac": "macOS", "macos": "macOS", "mac os": "macOS", "mac os x": "macOS", "os x": "macOS",
}

// describedSystems are the systems a description limits the product to, as platforms an entry writes ("Android", "macOS"): the
// systems named after the product's name and before "prior to" or "before", every mention of the name together. Where the name is
// followed by "prior to" with no system, the component named right before it says which builds have it ("Use after free in WebView in
// Google Chrome prior to …": Android's; componentSystems). None (ok) when no mention says it in that form (unclear: no limit), or one
// names neither a system nor a component built for some (every system). ok is false when a mention names a word that is no system of
// the vocabulary ("ChromeOS", "Desktop"), or a component built for such a system: which devices it means is not known.
func describedSystems(description, product string) ([]string, bool) {
	name := strings.TrimSpace(product)
	if name == "" || description == "" || len(description) > recordMaxText {
		return nil, true
	}
	lower, low := strings.ToLower(description), strings.ToLower(name)
	var out []string
	for at := 0; at < len(lower); {
		i := strings.Index(lower[at:], low)
		if i < 0 {
			break
		}
		i += at
		at = i + len(low)
		if i > 0 && isWordByte(lower[i-1]) || at < len(lower) && isWordByte(lower[at]) {
			continue // inside a word
		}
		rest := description[at:]
		if describedProductAll.MatchString(rest) { // no system after the name: the component before it may name one
			sys, ok := componentSystems(description[max(0, i-80):i])
			if !ok {
				return nil, false
			}
			if len(sys) == 0 {
				return nil, true // every system
			}
			for _, x := range sys {
				if !slices.Contains(out, x) {
					out = append(out, x)
				}
			}
			continue
		}
		m := describedProductOS.FindStringSubmatch(rest)
		if m == nil {
			continue
		}
		for _, w := range describedOSSep.Split(strings.TrimSpace(m[1]), -1) {
			w = strings.ToLower(strings.Join(strings.Fields(w), " "))
			if w == "" {
				continue
			}
			sys, ok := describedOS[w]
			if !ok {
				return nil, false
			}
			if !slices.Contains(out, sys) {
				out = append(out, sys)
			}
		}
	}
	return out, true
}

// describedComponent reads the component a description names right before the product ("Use after free in WebView in Google ").
var describedComponent = regexp.MustCompile(`(?i)\bin ([A-Za-z0-9][A-Za-z0-9 -]{0,40}?) in (?:[A-Za-z]+ )?$`)

// componentOS are the words of a component's name that say which builds have it, as an entry's platforms write the systems: Chrome's
// "Linux Toolkit Theming", "Chrome for iOS", "Android Autofill", "Ozone" (the windowing layer of the Linux builds), "Mobile" (the
// Android and iOS builds). componentNoOS are the words of a system the vocabulary has no word for ("ChromeOS"): a component of it
// leaves the entry unread.
var (
	componentOS   = map[string][]string{"android": {"Android"}, "ios": {"iOS"}, "linux": {"Linux"}, "ozone": {"Linux"}, "windows": {"Windows"}, "mac": {"macOS"}, "macos": {"macOS"}, "mobile": {"Android", "iOS"}}
	componentNoOS = map[string]bool{"chromeos": true, "cros": true, "fuchsia": true, "lacros": true, "chromebook": true}
)

// componentSystems are the systems the component named at the end of text (the description before the product's name) is built for:
// none when it names no component, or one built for every system. "WebView" alone is Android's System WebView (the desktop's "WebView
// tag" is not). ok is false for a component of a system the vocabulary has no word for.
func componentSystems(text string) ([]string, bool) {
	m := describedComponent.FindStringSubmatch(text)
	if m == nil {
		return nil, true
	}
	words := strings.Fields(strings.ToLower(m[1]))
	if strings.Join(words, " ") == "webview" {
		return []string{"Android"}, true
	}
	var out []string
	for i, w := range words {
		if componentNoOS[w] || w == "chrome" && i+1 < len(words) && words[i+1] == "os" {
			return nil, false
		}
		for _, x := range componentOS[w] {
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	return out, true
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// onlyUnaffected says every version entry a states, other than a git commit, is a range of status unaffected, and its unlisted versions
// are not stated affected: it states no affected version, so dropping it drops no affected statement (it never makes its product
// lost). An unaffected version alone is the vendor's fixed release (the versions before it are affected, as exceptRows and the
// reading of a lone fix elsewhere take it): not only unaffected.
func onlyUnaffected(a cnaAffected) bool {
	if cnaDefault(a.DefaultStatus) == DefaultAffected {
		return false
	}
	n := 0
	for _, v := range a.Versions {
		if strings.EqualFold(strings.TrimSpace(v.VersionType), "git") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") || v.LessThan == nil && v.LessThanOrEqual == nil {
			return false
		}
		n++
	}
	return n > 0
}

// windowsRelease is the NVD name of the Windows release a Microsoft entry names in its own words ("Windows 11 Version 26H2", "Windows
// 10 Version 1607", "Windows Server 2025 (Server Core installation)"): the release core/winrel knows by that name (its table and the
// releases learned from Microsoft's release information), the word "version" and the Server Core note aside. ok is false for any other
// name and vendor.
func windowsRelease(vendor, product string) (string, bool) {
	if productid.NormVendor(vendor) != "microsoft" || len(product) > recordMaxName {
		return "", false
	}
	name := strings.ToLower(strings.Join(strings.Fields(product), " "))
	name = strings.TrimSuffix(name, " (server core installation)")
	words := slices.DeleteFunc(strings.Fields(name), func(w string) bool { return w == "version" })
	name = strings.Join(words, " ")
	if !strings.HasPrefix(name, "windows ") {
		return "", false
	}
	for _, r := range winrel.Releases() {
		if strings.ToLower(r.Display) == name {
			return r.Product, true
		}
	}
	if r, ok := winrel.LegacyByName(name); ok { // before 10: NVD's name of it, its builds in the revision's form
		return r.Product, true
	}
	return "", false
}

// packageIdentity is the product an entry names by a package of a collection instead of a vendor and product ("collectionURL":
// "https://github.com/util-linux/util-linux", "packageName": "util-linux"), when the collection is the package's own source repository
// (sourceRepository): the upstream project, the catalogue's product of that source package name (productid.ResolveSourceName), named
// by its NVD CPE. ok is false for a package of any other collection (a distribution's or a language ecosystem's:
// "https://access.redhat.com/downloads/content/package-browser/", "https://cpan.org/modules", "https://hackage.haskell.org/package/x"),
// whose names are the ecosystem's own and may name another project than the catalogue's product of that name, and for a product the
// catalogue names by no CPE.
func packageIdentity(a cnaAffected) (part, vendor, product, cpe string, ok bool) {
	name := strings.TrimSpace(a.PackageName)
	if name == "" || len(name) > recordMaxName || len(a.CollectionURL) > 2*recordMaxName || !sourceRepository(a.CollectionURL, name) {
		return "", "", "", "", false
	}
	p, found := productid.ResolveSourceName(name)
	if !found {
		// a project the catalogue does not name: its repository's owner and name, as its CNA would write vendor and product
		if u, err := url.Parse(strings.TrimSpace(a.CollectionURL)); err == nil {
			if segs := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' }); len(segs) == 2 && codeHosts[strings.ToLower(u.Hostname())] {
				if k := RecordProductKey(segs[0], name); !noVendor[k.Vendor] && !noVendor[k.Product] {
					return "", k.Vendor, k.Product, "", true
				}
			}
		}
		return "", "", "", "", false
	}
	for _, c := range p.CPEs {
		if !c.Prefix && (c.Part == "a" || c.Part == "o" || c.Part == "h") && cpeName(c.Vendor) && cpeName(c.Product) {
			return c.Part, c.Vendor, c.Product, "cpe:2.3:" + c.Part + ":" + c.Vendor + ":" + c.Product + ":*:*:*:*:*:*:*:*", true
		}
	}
	return "", "", "", "", false
}

// distributionPackage says entry a is about a package of a Linux distribution, which it names as the product ("SUSE Linux Enterprise Server 15
// SP7", package "glib2"): its versions are the package's, and none is a release of the distribution.
func distributionPackage(a cnaAffected) bool {
	pkg, name := productid.NormProduct(a.PackageName, ""), productid.NormProduct(a.Product, "")
	return pkg != "" && pkgrel.Distro(a.Product) != "" && !strings.Contains(name, pkg) && !strings.Contains(pkg, name)
}

// codeHosts are the sites that host source repositories as owner/repository ("https://github.com/util-linux/util-linux"); a host whose
// name starts with "gitlab." is a GitLab of its own ("gitlab.gnome.org/GNOME/epiphany").
var codeHosts = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.org": true, "codeberg.org": true}

// sourceRepository says address u is the source repository of package name: an https address with no query that is a code host's
// owner/repository whose repository is the name ("https://gitlab.com/gnuwget/wget2", ".git" aside), or a git repository's address
// ending in the name and ".git" ("https://sourceware.org/git/glibc.git"). An ecosystem's page of the package
// ("https://hackage.haskell.org/package/zlib", "https://pypi.org/project/pip") is no repository.
func sourceRepository(u, name string) bool {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Scheme != "https" || p.Host == "" || p.RawQuery != "" || p.User != nil || p.Port() != "" {
		return false
	}
	host := strings.ToLower(p.Hostname())
	segs := strings.FieldsFunc(p.Path, func(r rune) bool { return r == '/' })
	if len(segs) == 0 {
		return false
	}
	last := segs[len(segs)-1]
	if (codeHosts[host] || strings.HasPrefix(host, "gitlab.")) && len(segs) == 2 {
		return strings.EqualFold(strings.TrimSuffix(last, ".git"), name)
	}
	return len(segs) >= 2 && strings.EqualFold(last, name+".git")
}
