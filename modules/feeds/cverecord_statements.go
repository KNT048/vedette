package feeds

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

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
// ok is false, and the entry stays as written, unless every version it states other than a git commit (which names no release) reads:
// an unaffected range ending with lessThan (a version, "*" for no end, or a wildcard of a line: the whole line) or lessThanOrEqual ("*"
// or a wildcard of a line), starting at a version, at "0" or at a wildcard of a line; an affected version or range, outside every
// unaffected range; bounds that order (cmpLead). An unaffected version alone, an included end that names one version, a status change,
// a version of another status, or two bounds that do not order leave it as written (exceptRows reads it as before).
func complementEntry(a cnaAffected) (cnaAffected, bool) {
	if cnaDefault(a.DefaultStatus) != DefaultAffected || len(a.Versions) > recordMaxVersions {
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
	if !ok {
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

// rangeStart is the start of a range as complementEntry reads it: "" for the first version ("0", "*", "n/a", "unspecified", ""), the
// line of a wildcard ("8.2.*" is "8.2"), else the version; ok is false for one that does not compare.
func rangeStart(s string) (string, bool) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "0", "*", "n/a", "unspecified":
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
// do not order. An end before the next line that meets a pre-release of that line's first release ("7.3.*" then "7.4-rc1" lessThanOrEqual
// "*") touches it: no release lies between them.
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
		case c == 0 && s.start != cur.end && !(cur.line && strings.HasPrefix(s.start, cur.end+"-")):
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
// "148.0.7778.216"): by the letter of CVE JSON 5 no version, by the CNA's word ("prior to 148.0.7778.216" in Chrome's description) every
// version before it. When every affected version of the entry other than a git commit is written so, they are read as the CNA means
// them: one is every version before it ("0" lessThan it), several are one fixed release per release train, each train before its own
// (trainEnds: Tanium's "5.29.251", "5.37.156", "5.47.112", as NVD reads them). Beside an affected version written otherwise (Elastic's
// "9.2.0" lessThan "9.2.0" next to its ranges of 7.x, 8.x and 9.1) the letter holds: no version, and the item is passed over.
func degenerateRead(a cnaAffected) cnaAffected {
	var ends []string
	other := false // an affected version written otherwise
	for _, v := range a.Versions {
		switch {
		case strings.EqualFold(strings.TrimSpace(v.VersionType), "git"):
		case degenerate(v):
			ends = append(ends, strings.TrimSpace(v.Version))
		case affectedVersion(v):
			other = true
		}
	}
	if len(ends) == 0 {
		return a
	}
	b := a
	b.Versions = slices.DeleteFunc(slices.Clone(a.Versions), degenerate)
	if other {
		return b
	}
	slices.SortStableFunc(ends, func(x, y string) int { c, _ := cmpLead(x, y); return c })
	ends = slices.Compact(ends)
	var typ string
	for _, v := range a.Versions {
		if degenerate(v) {
			typ = v.VersionType
			break
		}
	}
	end := strings.Join(ends, ", ") // one release per train after lessThan, as recordNotation reads such a list (trainEnds)
	b.Versions = append(b.Versions, cnaVersion{Version: "0", LessThan: &end, Status: "affected", VersionType: typ})
	return b
}

// onlyUnaffected says every version entry a states, other than a git commit, is of status unaffected, and its unlisted versions are not
// stated affected: it states no affected version, so dropping it drops no affected statement (it never makes its product lost).
func onlyUnaffected(a cnaAffected) bool {
	if cnaDefault(a.DefaultStatus) == DefaultAffected {
		return false
	}
	n := 0
	for _, v := range a.Versions {
		if strings.EqualFold(strings.TrimSpace(v.VersionType), "git") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") {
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
	return "", false
}

// packageIdentity is the product an entry names by a package of a collection instead of a vendor and product ("collectionURL":
// "https://github.com/util-linux/util-linux", "packageName": "util-linux"), when the collection is the package's own project repository
// (an https address whose last part is the package's name, ".git" aside): the upstream project, the catalogue's product of that source
// package name (productid.ResolveSourceName), named by its NVD CPE. ok is false for a package of any other collection (a distribution's
// or a language ecosystem's: "https://access.redhat.com/downloads/content/package-browser/", "https://cpan.org/modules"), whose names
// the catalogue does not key, and for a product the catalogue names by no CPE.
func packageIdentity(a cnaAffected) (part, vendor, product, cpe string, ok bool) {
	name := strings.TrimSpace(a.PackageName)
	if name == "" || len(name) > recordMaxName || len(a.CollectionURL) > 2*recordMaxName {
		return "", "", "", "", false
	}
	u, err := url.Parse(strings.TrimSpace(a.CollectionURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" {
		return "", "", "", "", false
	}
	segs := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
	if len(segs) < 2 || !strings.EqualFold(strings.TrimSuffix(segs[len(segs)-1], ".git"), name) {
		return "", "", "", "", false
	}
	p, found := productid.ResolveSourceName(name)
	if !found {
		return "", "", "", "", false
	}
	for _, c := range p.CPEs {
		if !c.Prefix && (c.Part == "a" || c.Part == "o" || c.Part == "h") && cpeName(c.Vendor) && cpeName(c.Product) {
			return c.Part, c.Vendor, c.Product, "cpe:2.3:" + c.Part + ":" + c.Vendor + ":" + c.Product + ":*:*:*:*:*:*:*:*", true
		}
	}
	return "", "", "", "", false
}
