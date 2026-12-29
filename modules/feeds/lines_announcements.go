package feeds

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/productid"
)

// Microsoft's .NET security announcements (dotnet-announcements): the issues labelled Security of the repository
// github.com/dotnet/announcements. NVD and the CVE records file the runtime, ASP.NET Core, the Windows Desktop runtime, the SDK and the
// NuGet packages under one name, ".NET", with one version; an announcement names the packages it is in and, in whole sentences, the
// systems it is limited to. Read as a line source with listed parts: per CVE the parts (content/catalog/dotnet-parts.json), and per part
// and release line the affected releases. Only facts are taken: ids, parts, releases, systems, the day and the link. The text is
// untrusted: every count and length is bounded, and what does not read is left out or drops the CVE, never guessed.

const (
	announcementsFeedID = "dotnet-announcements"
	// DecoderAnnouncements is the decoder of the .NET security announcements (buildAnnouncementLines).
	DecoderAnnouncements Decoder = "dotnet-announcements"

	announcementsURL    = "https://api.github.com/repos/dotnet/announcements/issues"
	announcementsNotice = "CC BY 4.0, Microsoft's .NET security announcements (github.com/dotnet/announcements), © Microsoft and contributors. " +
		"Facts only: CVE ids, the parts of .NET and the operating systems an announcement names, its affected and fixed releases, its day and link."

	announcementIssuePrefix = "https://github.com/dotnet/announcements/issues/"

	announcementPageSize  = 100
	announcementMaxPages  = 20        // 334 announcements today
	announcementPageBytes = 8 << 20   // about 700 kB a page today
	announcementMaxBody   = 256 << 10 // GitHub bounds an issue's text at 65,536 characters
	announcementMaxCVEs   = 30        // CVE ids in one title
	announcementMaxName   = 200       // a package name; a longer cell is a name Vedette does not place
	announcementMaxRows   = 60        // part and release line pairs of one CVE

	// The parts of dotnet-parts.json the reading rules name: the runtime ("installed on" rows), the SDK (its own numbering) and the
	// packages an app brings (a library outside the release lines its part has it in).
	dotnetRuntimePart = "runtime"
	dotnetSDKPart     = "sdk"
	dotnetPackagePart = "package"

	unplacedPartName = "a component Vedette does not know"
)

// dotnetPartsFile is content/catalog/dotnet-parts.json.
type dotnetPartsFile struct {
	About  string `json:"_about"`
	Family string `json:"family"` // the catalogue product NVD files every part under
	Parts  map[string]struct {
		Name     string   `json:"name"`
		Product  string   `json:"product"` // the part is this catalogue product
		Beside   string   `json:"beside"`  // installed beside this catalogue product at the same version
		Packs    string   `json:"packs"`   // its runtime packs are "<packs>.<system>-<processor>"
		Packages []string `json:"packages"`
		Prefixes []string `json:"prefixes"`
	} `json:"parts"`
	Lines []struct {
		Package string `json:"package"`
		Part    string `json:"part"`
		From    string `json:"from"`
		To      string `json:"to"`
	} `json:"lines"`
	Systems map[string]string `json:"systems"` // a package that exists for one system only
}

// dotnetMember is one part a package is in, with the release lines it is there on ({} {} for every line).
type dotnetMember struct {
	part     string
	from, to dotnetLine
}

type dotnetPartDef struct{ name, productKey, besideKey string }

// dotnetPartsData is dotnet-parts.json read and checked, its names in lower case.
type dotnetPartsData struct {
	familyKey string
	parts     map[string]dotnetPartDef
	packs     map[string]string         // "microsoft.netcore.app.runtime." -> part
	names     map[string][]dotnetMember // package -> the parts it is in
	prefixes  map[string]string         // package prefix -> part
	systems   map[string]string         // package -> system
}

var dotnetParts = sync.OnceValues(func() (dotnetPartsData, error) { return parseDotnetParts(catalogdata.DotnetParts) })

var (
	partIDRE      = regexp.MustCompile(`^[a-z]{1,20}$`) // observe.PkgMeta's part word
	releaseLineRE = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})$`)
	dotnetSystems = []string{"linux", "macos", "windows"}
)

// parseDotnetParts reads dotnet-parts.json strictly. A package may be in several parts (two shared frameworks ship it); a lines entry
// bounds one of them to some release lines.
func parseDotnetParts(b []byte) (dotnetPartsData, error) {
	bad := func(format string, a ...any) (dotnetPartsData, error) {
		return dotnetPartsData{}, fmt.Errorf("feeds: dotnet-parts.json: "+format, a...)
	}
	var f dotnetPartsFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return bad("%w", err)
	}
	family, ok := productid.ByID(f.Family)
	if !ok {
		return bad("family %q is not a catalogue product", f.Family)
	}
	d := dotnetPartsData{familyKey: family.Key, parts: map[string]dotnetPartDef{}, packs: map[string]string{}, names: map[string][]dotnetMember{},
		prefixes: map[string]string{}, systems: map[string]string{}}
	for _, id := range slices.Sorted(maps.Keys(f.Parts)) {
		p := f.Parts[id]
		if !partIDRE.MatchString(id) || strings.TrimSpace(p.Name) == "" || p.Product != "" && p.Beside != "" {
			return bad("part %q: id, name, or both product and beside", id)
		}
		def := dotnetPartDef{name: p.Name}
		for ref, key := range map[string]*string{p.Product: &def.productKey, p.Beside: &def.besideKey} {
			if ref == "" {
				continue
			}
			c, ok := productid.ByID(ref)
			if !ok {
				return bad("part %q: %q is not a catalogue product", id, ref)
			}
			*key = c.Key
		}
		d.parts[id] = def
		if p.Packs != "" {
			k := strings.ToLower(p.Packs) + "."
			if d.packs[k] != "" {
				return bad("packs %q in two parts", p.Packs)
			}
			d.packs[k] = id
		}
		for _, n := range p.Packages {
			k := strings.ToLower(n)
			if k == "" || slices.ContainsFunc(d.names[k], func(m dotnetMember) bool { return m.part == id }) {
				return bad("part %q: package %q is empty or listed twice", id, n)
			}
			d.names[k] = append(d.names[k], dotnetMember{part: id})
		}
		for _, n := range p.Prefixes {
			k := strings.ToLower(n)
			if k == "" || d.prefixes[k] != "" {
				return bad("prefix %q is empty or listed twice", n)
			}
			d.prefixes[k] = id
		}
	}
	for _, id := range []string{dotnetRuntimePart, dotnetSDKPart, dotnetPackagePart} {
		if _, ok := d.parts[id]; !ok {
			return bad("no part %q", id)
		}
	}
	for _, l := range f.Lines {
		ms := d.names[strings.ToLower(l.Package)]
		i := slices.IndexFunc(ms, func(m dotnetMember) bool { return m.part == l.Part })
		from, okFrom := parsePartLine(l.From)
		to, okTo := parsePartLine(l.To)
		if i < 0 || l.From == "" && l.To == "" || l.From != "" && !okFrom || l.To != "" && !okTo {
			return bad("lines: package %q, part %q: not a package of the part, or no readable line", l.Package, l.Part)
		}
		ms[i].from, ms[i].to = from, to
	}
	for n, system := range f.Systems {
		k := strings.ToLower(n)
		if len(d.names[k]) == 0 || !slices.Contains(dotnetSystems, system) {
			return bad("systems: %q is not a listed package, or %q not a system", n, system)
		}
		d.systems[k] = system
	}
	return d, nil
}

func parsePartLine(s string) (dotnetLine, bool) {
	m := releaseLineRE.FindStringSubmatch(s)
	if m == nil {
		return dotnetLine{}, false
	}
	return dotnetLine{major: digits(m[1]), minor: digits(m[2])}, true
}

// digits is the number a pattern matched as one to five digits.
func digits(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// kind is how the part stands to the catalogue product key.
func (d dotnetPartsData) kind(part, key string) string {
	switch p := d.parts[part]; key {
	case p.productKey:
		return PartOwn
	case p.besideKey:
		return PartBeside
	}
	return PartApart
}

// linePartsOf is the parts a statement of product key places its CVE in, from its stored components (the JSON array applyLines wrote;
// "" for a name the parts data does not place). ok is false for a value that does not read or names a part the data does not have:
// the statement then says nothing.
func linePartsOf(stored, key string) (in []LinePart, ok bool) {
	d, err := dotnetParts()
	var comps []string
	if err != nil || len(stored) > lineComponentsMaxBytes || json.Unmarshal([]byte(stored), &comps) != nil || len(comps) == 0 {
		return nil, false
	}
	for _, id := range comps {
		if id == "" {
			in = append(in, LinePart{Name: unplacedPartName, Kind: PartApart})
			continue
		}
		p, known := d.parts[id]
		if !known {
			return nil, false
		}
		in = append(in, LinePart{ID: id, Name: p.name, Kind: d.kind(id, key)})
	}
	return in, true
}

// dotnetLine is a release line ("8.0"); the zero value is no line.
type dotnetLine struct{ major, minor int }

func (l dotnetLine) String() string { return strconv.Itoa(l.major) + "." + strconv.Itoa(l.minor) }

func (l dotnetLine) compare(o dotnetLine) int {
	return cmp.Or(cmp.Compare(l.major, o.major), cmp.Compare(l.minor, o.minor))
}

// dotnetVersion is a release an announcement writes; a preview's suffix is dropped.
type dotnetVersion struct {
	line  dotnetLine
	patch int
}

func (v *dotnetVersion) String() string {
	if v == nil {
		return ""
	}
	return v.line.String() + "." + strconv.Itoa(v.patch)
}

func (v *dotnetVersion) compare(o *dotnetVersion) int {
	return cmp.Or(v.line.compare(o.line), cmp.Compare(v.patch, o.patch))
}

const dotnetVerPattern = `v?([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,5})(?:-[0-9A-Za-z][0-9A-Za-z.\-]*)?`

var (
	dotnetVerRE = regexp.MustCompile(dotnetVerPattern)
	// the start and the end of an affected cell: ">= 8.0.0" or "= 8.0.0" (not the "=" of "<="), "<= 8.0.11"
	dotnetFromRE = regexp.MustCompile(`(?:^|[^<=>])(?:>=|=)\s*` + dotnetVerPattern)
	dotnetToRE   = regexp.MustCompile(`<=\s*` + dotnetVerPattern)
	spacedOpRE   = regexp.MustCompile(`([<>])\s+=`) // an operator written with a space: "< = 6.0.28"

	announcementEndRE = regexp.MustCompile(`(?im)^#{1,6}\s.*advisory faq.*$|^#{1,6}\s.*how do i know if i am affected.*$`)
	platformsRE       = regexp.MustCompile(`(?m)^\s*[-*]\s*\*\*Platforms:?\*\*:?\s*(.+?)\s*$`)
	// the whole sentences that limit a flaw to some systems; an empty systems means the sentence's own word
	systemSentences = []struct {
		re      *regexp.Regexp
		systems []string
	}{
		{regexp.MustCompile(`This issue only affects (Windows|Linux) systems\.`), nil},
		{regexp.MustCompile(`This is a [Ww]indows (?:OS )?only vulnerability\.`), []string{"windows"}},
		{regexp.MustCompile(`This only affects \.NET on (Linux|Windows) operating systems\.`), nil},
		{regexp.MustCompile(`Applications targeting Mac, Linux, Android, iOS, and other non-Windows platforms are not affected by this vulnerability\.`), []string{"windows"}},
		{regexp.MustCompile(`This vulnerability only exists on systems running on MacOS or Linux\.`), []string{"linux", "macos"}},
	}

	anchorRE     = regexp.MustCompile(`<a[^>]*></a>`)
	separatorRE  = regexp.MustCompile(`^:?-*:?$`)
	linkCellRE   = regexp.MustCompile(`^\[([^\]]+)\]\s*\(.*$`)
	threePartsRE = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)
	sdkWordRE    = regexp.MustCompile(`\bSDK\b`)
	sdkNameRE    = regexp.MustCompile(`^(?:\.net sdk\b|[0-9]+\.[0-9]+\.[0-9]xx\b)`)
	installedRE  = regexp.MustCompile(`^\.net [0-9]+\.[0-9]+ installed on (windows|linux|macos|mac os)$`)
	packRIDRE    = regexp.MustCompile(`^(?:runtime\.)?(win|linux-musl|linux|osx|rhel\.6)-(?:x64|x86|arm64|arm)$`)
	titleCVERE   = regexp.MustCompile(`CVE[- ]([0-9]{4}-[0-9]{4,19})`) // some titles write "CVE 2022-41089", or "AdvisoryCVE-2026-26131"
	ridSystems   = map[string]string{"win": "windows", "linux": "linux", "linux-musl": "linux", "osx": "macos", "rhel.6": "linux"}
)

// announcementScope is the part of an announcement the facts are read from: before its FAQ, which names packages and versions in prose.
func announcementScope(body string) string {
	t := strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u00a0", " ").Replace(body)
	if m := announcementEndRE.FindStringIndex(t); m != nil {
		return t[:m[0]]
	}
	return t
}

// announcementSystems is the systems the text limits the flaw to, sorted; nil when it says nothing, a list it does not read, or two
// statements that disagree.
func announcementSystems(t string) []string {
	var out []string
	said := func(w []string) bool {
		slices.Sort(w)
		w = slices.Compact(w)
		if out != nil && !slices.Equal(w, out) {
			return false
		}
		out = w
		return true
	}
	for _, m := range platformsRE.FindAllStringSubmatch(t, -1) {
		x := strings.TrimSuffix(strings.TrimSpace(strings.TrimRight(m[1], ".")), " with HTTP/3 support")
		var w []string
		if l := strings.ToLower(x); l == "all" || l == "any supported os" {
			w = slices.Clone(dotnetSystems)
		} else {
			for y := range strings.SplitSeq(x, ",") {
				y = strings.ToLower(strings.TrimSpace(y))
				if !slices.Contains(dotnetSystems, y) {
					return nil
				}
				w = append(w, y)
			}
		}
		if !said(w) {
			return nil
		}
	}
	for _, s := range systemSentences {
		m := s.re.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		w := slices.Clone(s.systems)
		if w == nil {
			w = []string{strings.ToLower(m[1])}
		}
		if !said(w) {
			return nil
		}
	}
	return out
}

// classified is one part a name of a table stands for.
type classified struct {
	part, system string
	from, to     dotnetLine
	pack         bool // the row's releases are the part's own (a runtime pack)
}

// classify is the parts the name of a table row stands for; none for a name the data does not place.
func (d dotnetPartsData) classify(name string) []classified {
	if len(name) > announcementMaxName {
		return nil
	}
	l := strings.ToLower(name)
	for prefix, part := range d.packs {
		if rest, ok := strings.CutPrefix(l, prefix); ok {
			if m := packRIDRE.FindStringSubmatch(rest); m != nil {
				return []classified{{part: part, system: ridSystems[m[1]], pack: true}}
			}
		}
	}
	if ms := d.names[l]; len(ms) > 0 {
		out := make([]classified, 0, len(ms))
		for _, m := range ms {
			out = append(out, classified{part: m.part, system: d.systems[l], from: m.from, to: m.to})
		}
		return out
	}
	best := ""
	for prefix := range d.prefixes {
		if len(prefix) > len(best) && strings.HasPrefix(l, prefix) {
			best = prefix
		}
	}
	if best != "" {
		return []classified{{part: d.prefixes[best]}}
	}
	if sdkNameRE.MatchString(l) {
		return []classified{{part: dotnetSDKPart}}
	}
	if m := installedRE.FindStringSubmatch(l); m != nil {
		system := m[1]
		if strings.HasPrefix(system, "mac") {
			system = "macos"
		}
		return []classified{{part: dotnetRuntimePart, system: system, pack: true}}
	}
	return nil
}

// announcementFound is one part a table row names, with the release line and releases the row states for it (line zero: none).
type announcementFound struct {
	part, system string
	line         dotnetLine
	from, to     *dotnetVersion
	fixed        *dotnetVersion
	pack         bool
}

type announcementReading struct {
	systems []string
	unknown bool // a row names something the parts data does not place
	found   []announcementFound
}

func matchedVersion(re *regexp.Regexp, s string) *dotnetVersion {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	return &dotnetVersion{line: dotnetLine{major: digits(m[1]), minor: digits(m[2])}, patch: digits(m[3])}
}

func tableCell(s string) string {
	s = linkCellRE.ReplaceAllString(strings.TrimSpace(s), "$1")
	return strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "`"))
}

// readAnnouncement reads one announcement's text: its tables of name, affected releases and fixed release (two columns: the name is the
// heading above), and the systems it limits the flaw to.
func (d dotnetPartsData) readAnnouncement(body string) announcementReading {
	t := announcementScope(body)
	r := announcementReading{systems: announcementSystems(t)}
	above := ""
	for line := range strings.SplitSeq(t, "\n") {
		s := strings.TrimSpace(line)
		if !strings.Contains(s, "|") {
			if s != "" && strings.ContainsRune("*-#", rune(s[0])) {
				above = strings.TrimSpace(strings.TrimLeft(anchorRE.ReplaceAllString(s, ""), "#*- "))
			}
			continue
		}
		c := strings.Split(strings.Trim(s, "|"), "|")
		for i := range c {
			c[i] = strings.TrimSpace(c[i])
		}
		if !slices.ContainsFunc(c, func(x string) bool { return !separatorRE.MatchString(x) }) {
			continue
		}
		var name, affected, fix string
		switch {
		case len(c) >= 3:
			name, affected, fix = tableCell(c[0]), c[len(c)-2], c[len(c)-1]
		case len(c) == 2 && threePartsRE.MatchString(c[0]):
			name, affected, fix = above, c[0], c[1]
		default:
			continue
		}
		if !strings.ContainsAny(affected+fix, "0123456789") {
			continue // a header
		}
		var cl []classified
		if len(c) == 2 && sdkWordRE.MatchString(name) {
			cl = []classified{{part: dotnetSDKPart}}
		} else {
			cl = d.classify(name)
		}
		if cl == nil {
			r.unknown = true
			continue
		}
		affected = spacedOpRE.ReplaceAllString(affected, "$1=")
		fixed := matchedVersion(dotnetVerRE, fix)
		from := matchedVersion(dotnetFromRE, affected)
		to := matchedVersion(dotnetToRE, affected)
		base := cmp.Or(fixed, to, from)
		if base == nil {
			for _, x := range cl {
				r.found = append(r.found, announcementFound{part: x.part, system: x.system, pack: x.pack})
			}
			continue
		}
		ln := base.line
		onLine := func(v *dotnetVersion) *dotnetVersion { // a release of another line says nothing of this one
			if v == nil || v.line != ln {
				return nil
			}
			return v
		}
		// the parts that have the name on this line; on none of them it is a library an app brings
		in := slices.DeleteFunc(slices.Clone(cl), func(x classified) bool {
			return x.from != (dotnetLine{}) && ln.compare(x.from) < 0 || x.to != (dotnetLine{}) && ln.compare(x.to) > 0
		})
		if len(in) == 0 {
			r.found = append(r.found, announcementFound{part: dotnetPackagePart, line: ln})
		}
		for _, x := range in {
			r.found = append(r.found, announcementFound{part: x.part, system: x.system, line: ln, from: onLine(from), to: onLine(to), fixed: onLine(fixed), pack: x.pack})
		}
	}
	return r
}

type partKey struct {
	part string
	line dotnetLine
}

// announcementRow is the affected releases of one part on one release line, joined over the rows and issues that name it. from is
// nil when one of them states no start; every says one of them limits it to no system.
type announcementRow struct {
	from, to, fixed *dotnetVersion
	systems         []string
	every, pack     bool
}

// announcementCVE is one CVE as its announcements state it.
type announcementCVE struct {
	parts     []string // part ids, sorted, "" first for a name not placed
	rows      map[partKey]*announcementRow
	ref, day  string
	newest    string // created_at of the newest issue
	unreadRef bool   // an issue of the CVE was not read: nothing is stated, a part could be missing
}

// add joins one announcement's reading into the CVE.
func (c *announcementCVE) add(r announcementReading) {
	named := map[string]bool{}
	for _, p := range c.parts {
		named[p] = true
	}
	if r.unknown || len(r.found) == 0 { // an announcement with no table read may name a part the CVE's others do not
		named[""] = true
	}
	var packSystems []string
	for _, f := range r.found {
		if f.pack && f.system != "" {
			packSystems = append(packSystems, f.system)
		}
	}
	// the sentence limits the flaw only when it rules some system out and no runtime pack it lists is of a system outside it
	limited := r.systems != nil && len(r.systems) < len(dotnetSystems) &&
		!slices.ContainsFunc(packSystems, func(s string) bool { return !slices.Contains(r.systems, s) })
	for _, f := range r.found {
		named[f.part] = true
		// the SDK's own numbers have a feature band (8.0.119); a lower number is another product's, so no row is read from it
		sdkOwn := f.from != nil || f.to != nil || f.fixed != nil
		for _, v := range []*dotnetVersion{f.from, f.to, f.fixed} {
			sdkOwn = sdkOwn && (v == nil || v.patch >= 100)
		}
		if f.line == (dotnetLine{}) || f.part == dotnetPackagePart || f.part == dotnetSDKPart && !sdkOwn {
			continue
		}
		var systems []string
		switch {
		case limited:
			systems = r.systems
		case f.system != "" && !f.pack:
			systems = []string{f.system}
		}
		n := announcementRow{every: systems == nil, pack: f.pack, systems: slices.Clone(systems)}
		if f.pack { // only a runtime pack's numbers are the part's releases: a library's and the SDK's are their own
			n.from, n.to, n.fixed = f.from, f.to, f.fixed
		}
		k := partKey{f.part, f.line}
		q := c.rows[k]
		switch {
		case q == nil || n.pack && !q.pack:
			c.rows[k] = &n
			continue
		case q.pack && !n.pack:
			continue
		}
		if q.from != nil && (n.from == nil || n.from.compare(q.from) < 0) {
			q.from = n.from
		}
		if n.fixed != nil && (q.fixed == nil || n.fixed.compare(q.fixed) > 0) {
			q.fixed = n.fixed
		}
		if n.to != nil && (q.to == nil || n.to.compare(q.to) > 0) {
			q.to = n.to
		}
		q.systems = append(q.systems, n.systems...)
		slices.Sort(q.systems)
		q.systems = slices.Compact(q.systems)
		q.every = q.every || n.every
	}
	c.parts = slices.Sorted(maps.Keys(named))
}

// statement is the CVE's statement for catalogue product key: the rows of its own part and of the parts installed beside it. ok is
// false when it states nothing of the product: no part is named, or, for a product other than the family's, not its own.
func (c *announcementCVE) statement(d dotnetPartsData, cve, key string) (lineStatement, bool) {
	named := slices.DeleteFunc(slices.Clone(c.parts), func(p string) bool { return p == "" })
	if len(named) == 0 || key != d.familyKey && !slices.ContainsFunc(named, func(p string) bool { return d.kind(p, key) == PartOwn }) {
		return lineStatement{}, false
	}
	st := lineStatement{CVE: cve, Product: key, Ref: c.ref, StatedAt: c.day, Components: slices.Clone(c.parts)}
	for k, q := range c.rows {
		kind := d.kind(k.part, key)
		if kind == PartApart {
			continue
		}
		row := lineRow{Line: partLine(k.line.String(), LinePart{ID: k.part, Kind: kind}), Status: "affected", Explicit: true,
			Introduced: q.from.String(), Fixed: q.fixed.String()}
		if q.fixed == nil {
			row.LastAffected = q.to.String()
		}
		if !q.every {
			row.Platforms = q.systems
		}
		st.Rows = append(st.Rows, row)
	}
	slices.SortFunc(st.Rows, func(a, b lineRow) int { return strings.Compare(a.Line, b.Line) })
	return st, true
}

// announcementIssue is one issue of GitHub's answer, the fields read.
type announcementIssue struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
	Created string `json:"created_at"`
	Labels  []struct {
		Name string `json:"name"`
	} `json:"labels"`
	PullRequest *json.RawMessage `json:"pull_request"`
}

// states says the issue is an announcement: labelled Security, not a pull request, at its own address in the repository.
func (i announcementIssue) states() bool {
	return i.PullRequest == nil && i.Number > 0 && i.HTMLURL == announcementIssuePrefix+strconv.Itoa(i.Number) &&
		len(i.Created) >= 10 && len(i.Created) <= 30 && isDay(i.Created[:10]) &&
		slices.ContainsFunc(i.Labels, func(l struct {
			Name string `json:"name"`
		}) bool {
			return l.Name == "Security"
		})
}

// announcementStatements states, per catalogue product key and CVE, what the announcements among issues say; several issues of one
// CVE are one statement, linking and dated by the newest. A CVE of an issue too large to read is dropped whole.
func announcementStatements(d dotnetPartsData, issues []announcementIssue, keys []string, t *tally) []lineStatement {
	byCVE := map[string]*announcementCVE{}
	seen := map[int]bool{}
	for n, i := range issues {
		if !i.states() || seen[i.Number] {
			continue
		}
		seen[i.Number] = true
		var ids []string
		for _, m := range titleCVERE.FindAllStringSubmatch(i.Title, announcementMaxCVEs+1) {
			ids = append(ids, "CVE-"+m[1])
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
		if len(ids) == 0 {
			continue
		}
		unread := len(i.Body) > announcementMaxBody || len(ids) > announcementMaxCVEs
		var r announcementReading
		if unread {
			t.reject(n+1, "announcement %s is larger than an announcement", strconv.Itoa(i.Number))
		} else {
			r = d.readAnnouncement(i.Body)
		}
		for _, cve := range ids {
			c := byCVE[cve]
			if c == nil {
				c = &announcementCVE{rows: map[partKey]*announcementRow{}}
				byCVE[cve] = c
			}
			c.unreadRef = c.unreadRef || unread
			if i.Created >= c.newest {
				c.newest, c.day, c.ref = i.Created, i.Created[:10], i.HTMLURL
			}
			c.add(r)
		}
	}
	var out []lineStatement
	for _, cve := range slices.Sorted(maps.Keys(byCVE)) {
		c := byCVE[cve]
		if c.unreadRef {
			continue
		}
		if len(c.rows) > announcementMaxRows {
			t.reject(0, "%s names more release lines than a CVE has", cve)
			continue
		}
		stated := false
		for _, key := range keys {
			if st, ok := c.statement(d, cve, key); ok {
				out, stated = append(out, st), true
			}
		}
		if stated {
			t.Accepted++
		}
	}
	return out
}

// buildAnnouncementLines pulls the announcements while a device runs a product the source speaks for: GitHub's list of the issues
// labelled Security, page by page until a page is not full. All pages or nothing: a page that fails or does not read, or more pages
// than announcementMaxPages, fails the pull and the stored statements stay.
func (s *Service) buildAnnouncementLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	d, err := dotnetParts()
	if err != nil {
		return p, err
	}
	need := s.osvNeeds(ctx, cat.keys[src.ID])
	s.setDistroIdle(src.ID, !need)
	if !need {
		return p, errDistroNoDevice
	}
	u, err := url.Parse(src.URL)
	if err != nil || u.Host == "" {
		return p, fail(ErrBadConfig, "The feed's address is not valid.")
	}
	ctx, cancel := context.WithTimeout(ctx, vendorTimeout)
	defer cancel()
	var issues []announcementIssue
	size := 0
	for page := 1; ; page++ {
		if page > announcementMaxPages {
			return p, fail(ErrBadSample, "The .NET announcements run to more than %s pages, so they were not read; the stored statements were kept.", grouped(announcementMaxPages))
		}
		if page > 1 {
			if err := s.sleep(ctx, vendorPause); err != nil {
				return p, err
			}
		}
		u.RawQuery = url.Values{"labels": {"Security"}, "state": {"all"}, "sort": {"created"}, "direction": {"asc"},
			"per_page": {strconv.Itoa(announcementPageSize)}, "page": {strconv.Itoa(page)}}.Encode()
		resp, err := s.get(ctx, Request{URL: u.String(), MaxBytes: announcementPageBytes})
		if err != nil {
			return p, err
		}
		var batch []announcementIssue
		if err := json.Unmarshal(resp.Body, &batch); err != nil || batch == nil || len(batch) > announcementPageSize {
			return p, fail(ErrBadSample, "Page %s of the .NET announcements is not the issue list Vedette reads; the stored statements were kept.", grouped(page))
		}
		size += len(resp.Body)
		issues = append(issues, batch...)
		if len(batch) < announcementPageSize {
			break
		}
	}
	t := newTally()
	p.lines = announcementStatements(d, issues, cat.keys[src.ID], t)
	st := t.stats()
	if err := accepted(st); err != nil {
		return p, err
	}
	p.hasLines = true
	p.out = outcome{OK: true, Bytes: size}
	p.out.fill(st, len(p.lines))
	return p, nil
}
