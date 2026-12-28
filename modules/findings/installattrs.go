package findings

import (
	"cmp"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// Install attributes. NVD's CPE names a build of a product with the attributes after the version: sw_edition ("esr", "lts", "-"),
// target_sw (the platform: "windows", "macos") and target_hw (the architecture: "x64", "x86"). A software line rarely states them,
// and an attribute the line does not state lowers a match to "cannot be compared" (pinnedAttrs, #906): Thunderbird 115.9.0 inside
// "esr before 140.13.0", SQL Server 2022 RTM inside a range pinned to x64. Most of the time the box already holds the evidence: the
// name the device reports ("Microsoft SQL Server 2022 (64-bit)"), the version's shape (Mozilla numbers ESR builds M.N.x), the
// platform the device's own agent reports. installOf derives the attributes from that evidence, in one place for every product, and
// judge applies them to an NVD row before the version is compared:
//   - a row whose attribute the derived one satisfies is read as if it did not pin it (the version decides);
//   - a row whose attribute names another build than the derived one does not apply to the line (it is about another build: No);
//   - anything not derivable stays pinned, so #906's protection holds where nothing is known.
//
// A derived attribute is evidence of the device, never a person's word. The table of product rules is installRules.

// installAttrs is what the box derived about how one software line was built. "" is not known.
type installAttrs struct {
	product  string // the product whose own rule reads its editions (split): "firefox" or "thunderbird"
	edition  string // mozillaESR or mozillaPlain (Mozilla Firefox and Thunderbird)
	esrLine  uint64 // edition mozillaESR: the ESR line (major) of the build, 0 when not read
	split    bool   // the product's own rule reads its editions (Mozilla): one it cannot tell stays open
	phases   bool   // the product's sw_edition values name release phases of one code line, not builds (Node.js "-" and "lts")
	named    string // the words of the line's name (editionText): the edition of its product they state (says)
	dated    bool   // its name states the year of its release (datedName)
	platform string // the device's OS family (osFamilies): "windows", "macos", "linux"
	arch     string // "x64", "x86", "arm64"
	// what says so, for the evidence: "Mozilla numbers ESR builds M.N.x", "its name says 64-bit"
	editionWhy, platformWhy, archWhy string
	// osReported, archReported: platform and arch are what the device's own agent reports (the system it runs, the name it lists the
	// line by, its 32-bit system), not a person's word or a product's release practice. Only such a platform proves a pair not affected
	// by NVD's rows for other platforms (platformApart).
	osReported, archReported bool
	// notOn are the systems a person said the line does not run on (Software.Platform.Not, joined by ",": installAttrs stays
	// comparable) while nothing else names its system: rows pinned to one of them do not apply to it.
	notOn string
	// ver is the line's version as the matcher reads it (swInfo.ver): the "every system" rule reads only the rows whose range holds it
	// (osScope).
	ver string
}

// The editions Mozilla builds Firefox and Thunderbird in, as NVD writes them in sw_edition.
const (
	mozillaESR   = "esr"
	mozillaPlain = "-"
)

// editionShort are the short forms makers put in a program's or a package's name for the edition it is ("gitlab-ee", "docker-ce").
var editionShort = map[string]string{"ee": "enterprise", "ce": "community"}

// editionText is the words of a name or of an sw_edition value (nameWords) with a space around each, the short forms written out.
func editionText(s string) string {
	words := nameWords(s)
	for i, w := range words {
		words[i] = cmp.Or(editionShort[w], w)
	}
	return " " + strings.Join(words, " ") + " "
}

// says reports whether the line's name states edition val, an sw_edition value: "SharePoint Server Subscription Edition" is
// "subscription", "Splunk Enterprise" is "enterprise".
func (at installAttrs) says(val string) bool {
	w := editionText(val)
	return len(w) > 2 && strings.Contains(at.named, w)
}

// ownEdition reads the sw_edition of row c by the edition the line's name states. ok is false when the row is about another build:
//   - rows of the CVE name the line's edition, and c pins another one, the plain product ("-"), or a release the product is named
//     by and the line's name does not give (SharePoint "2019" beside its Subscription Edition's own row);
//   - the line is the community build and c is the enterprise edition's: what only the paid edition carries.
//   - the line is named by the year of its release and c is the edition its maker renews or serves instead ("SharePoint Server 2019" beside
//     the Subscription Edition's range).
//
// stated is true when c names the line's own edition, which then decides nothing: the version does. The enterprise build is not ruled
// out by a community row alone: it carries the community code.
func (at installAttrs) ownEdition(c CPE, sib *siblings) (stated, ok bool) {
	if at.named == "" || at.edition != "" || at.phases {
		return false, true
	}
	a := c.fields()[attrSWEdition]
	lit, _ := a.Literal()
	if a.Kind == Value && at.says(lit) {
		return true, true
	}
	if a.Kind == Value && at.dated && renewed[strings.ToLower(lit)] {
		return false, false
	}
	release := ""
	if a.Kind == Any {
		if release, _ = c.Version.Literal(); c.Version.Kind != Value || !bareYear(release) || strings.Contains(at.named, " "+release+" ") {
			return false, true
		}
	}
	if sib.editions() {
		for val := range sib.of(c)[attrSWEdition] {
			if at.says(val) {
				return false, false
			}
		}
	}
	return false, a.Kind != Value || !strings.EqualFold(lit, "enterprise") || !at.says("community")
}

// renewed are the sw_edition values of a product without yearly releases, which makers offer beside the ones they name by the year.
var renewed = map[string]bool{"subscription": true, "saas": true, "cloud": true, "online": true}

// datedName says a program's name states the year of its release as a word of its own.
func datedName(name string) bool {
	return slices.ContainsFunc(strings.Fields(name), func(w string) bool { return bareYear(strings.Trim(w, "()[],")) })
}

// bareYear says a version is a release year alone ("2019").
func bareYear(v string) bool {
	n, err := strconv.Atoi(v)
	return err == nil && len(v) == 4 && n >= 1990 && n < 2100
}

// installRule is what one product's own release practice says about its builds.
type installRule struct {
	ids []identity // the inventory identities (productid.Norm) of the product
	// edition derives the sw_edition from the line's name and version ("" when the evidence does not say) and says why.
	edition func(display, ver string) (string, string)
	// phases: the product's sw_edition values name release phases, not builds.
	phases bool
	// arch is the only architecture the product ships in from release floor on (its first version number), or floorYear on for a
	// release year a person typed, "" for none.
	arch             string
	floor, floorYear uint64
	// source is where the rule comes from.
	source string
}

// installRules are the products whose release practice says which build a line is.
var installRules = []installRule{
	{
		ids: []identity{{vendor: "mozilla", product: "firefox"}, {vendor: "mozilla", product: "thunderbird"},
			{vendor: "mozilla", product: "firefoxesr"}, {vendor: "mozilla", product: "thunderbirdesr"}}, edition: mozillaEdition,
		source: "https://whattrainisitnow.com/calendar/ and https://wiki.mozilla.org/Release_Management/ESR_Landing_Process (ESR builds are M.N.x, N >= 1; releases M.0 and M.0.x)",
	},
	{
		ids: []identity{{vendor: "nodejs", product: "nodejs"}}, phases: true,
		source: "https://nodejs.org/en/about/previous-releases (an even major is Current, then LTS, under one version line)",
	},
	{
		ids: []identity{{vendor: "microsoft", product: "sqlserver"}}, arch: "x64", floor: 13, floorYear: 2016,
		source: "https://learn.microsoft.com/en-us/sql/sql-server/install/hardware-and-software-requirements-for-installing-sql-server-2022 (SQL Server 2016, version 13, and later run on x64 processors only)",
	},
}

// mozillaESRMajors are the majors Mozilla released as an Extended Support Release (Firefox and Thunderbird share them), from
// https://whattrainisitnow.com/release/?version=esr and the ESR ranges NVD writes ("esr 153.0 before 153.4.0").
var mozillaESRMajors = []uint64{10, 17, 24, 31, 38, 45, 52, 60, 68, 78, 91, 102, 115, 128, 140, 153}

// mozillaESRGap: Mozilla makes every 12th or 13th major an ESR. A major this far past the newest one mozillaESRMajors lists may be an
// ESR the table does not list yet, so its M.0 builds are not called plain.
const mozillaESRGap = 12

var (
	esrWord = regexp.MustCompile(`(?i)\besr\b|\d(esr)\b`)
	// earlyMozilla are the names of Mozilla's builds before a release.
	earlyMozilla = regexp.MustCompile(`(?i)\b(developer edition|beta|nightly|aurora)\b`)
)

// mozillaEdition is the edition of a Firefox or Thunderbird line: ESR when its name or version says so ("Mozilla Firefox ESR",
// "115.9.0esr") or its version is an ESR build's (M.N.x with N >= 1 on an ESR major from 24 on, when ESR numbering began: 115.9.0,
// 140.17.0; on a major later than every one the table lists it can be no other), plain for a build before a release (its name says so, or its version: "147.0b1", which an ESR has none of) and for M.0 or
// M.0.x on a major that is no ESR (160.0, 146.0.1), and "" for M.0.x on an ESR major (128.0 shipped as both) or anything else.
func mozillaEdition(display, ver string) (string, string) {
	if esrWord.MatchString(display) || esrWord.MatchString(ver) {
		return mozillaESR, "its name says ESR"
	}
	pv, ok := parseVersion(ver)
	if !ok || isPlaceholder(ver) || pv.q.class > 0 || len(pv.rel) < 2 || len(pv.rel) > 3 {
		return "", ""
	}
	if earlyMozilla.MatchString(display) || pv.q.class < 0 && pv.q.sub < preRelease["rc"] {
		return mozillaPlain, "Mozilla ships no early builds of an ESR, so it is one of the normal release"
	}
	if pv.q.class < 0 {
		return "", ""
	}
	major, minor := pv.rel[0], pv.rel[1]
	esrMajor := slices.Contains(mozillaESRMajors, major)
	switch {
	case minor >= 1 && major >= 24 && (esrMajor || major > mozillaESRMajors[len(mozillaESRMajors)-1]):
		return mozillaESR, fmt.Sprintf("Mozilla numbers only ESR builds %d.N.x with N of 1 or more", major)
	case minor == 0 && !esrMajor && major < mozillaESRMajors[len(mozillaESRMajors)-1]+mozillaESRGap && major >= 5:
		return mozillaPlain, fmt.Sprintf("Mozilla made no ESR of %d, so it is the normal release", major)
	}
	return "", ""
}

var (
	arch64Word = regexp.MustCompile(`(?i)\b(x64|x86[-_]64|amd64|win64|64-bit|64 bit)\b`)
	arch32Word = regexp.MustCompile(`(?i)\b(x86|i[3-6]86|win32|32-bit|32 bit)\b`)
	armWord    = regexp.MustCompile(`(?i)\b(arm64|aarch64)\b`)
)

// archOfName is the architecture a line's name states ("Microsoft SQL Server 2022 (64-bit)", "Notepad++ (32-bit x86)"), "" when it
// states none or more than one.
func archOfName(display string) string {
	var found []string
	if arch64Word.MatchString(display) {
		found = append(found, "x64")
	}
	if arch32Word.MatchString(arch64Word.ReplaceAllString(display, "")) { // "x86_64" is not x86
		found = append(found, "x86")
	}
	if armWord.MatchString(display) {
		found = append(found, "arm64")
	}
	if len(found) != 1 {
		return ""
	}
	return found[0]
}

// deviceArch is the architecture of the device's own operating system, as its agent reports it on the Windows release row
// ("cpe:2.3:o:microsoft:windows_11_26h2:…:x64:*", agent-intake), "" when no row says.
func deviceArch(a Asset) string {
	if m := a.memo; m != nil {
		m.derive(a)
		return m.arch
	}
	return rowsArch(a.Software)
}

// derive reads the device's architectures once (deviceArch, agentArch).
func (m *deviceMemo) derive(a Asset) {
	if m.archDone {
		return
	}
	var own []Software
	for _, s := range a.Software {
		if s.Source == "agent" {
			own = append(own, s)
		}
	}
	m.arch, m.agentArch, m.archDone = rowsArch(a.Software), rowsArch(own), true
}

// rowsArch is the architecture an operating system row of the list names (deviceArch).
func rowsArch(sws []Software) string {
	for _, s := range sws {
		c, err := ParseCPE(s.CPE)
		if err != nil || c.Part.Value != "o" {
			continue
		}
		if t, ok := c.TargetHW.Literal(); ok && c.TargetHW.Kind == Value {
			return normArch(t)
		}
	}
	return ""
}

// normArch is NVD's architecture word in one spelling ("aarch64" is arm64), "" for a word that names no architecture.
func normArch(t string) string {
	switch t = strings.ToLower(t); t {
	case "x64", "x86_64", "amd64":
		return "x64"
	case "x86", "i386", "i686":
		return "x86"
	case "arm64", "aarch64":
		return "arm64"
	case "itanium", "ia64":
		return "itanium"
	}
	return ""
}

// osFamilies maps NVD's target_sw words that name an operating system to its family (platformWords' nvd words); other words
// ("wordpress", "node.js") name a host application, not a platform, and are never judged here.
var osFamilies = nvdFamilies()

// osFamilyNames name the families of osFamilies in a sentence.
var osFamilyNames = func() map[string]string {
	out := map[string]string{}
	for _, f := range osFamilies {
		out[f] = platformName(f)
	}
	return out
}()

// everyOS are the systems whose rows together make a product's rows "every system" (M4 of the platform questions): a product NVD lists
// on Windows, macOS and Linux is affected wherever it runs, so the system of a line nothing names is never asked about.
var everyOS = []string{"windows", "macos", "linux"}

// platformsMeet says a build for the system family row may run on a device of family device: the same family, or an iPhone or iPad
// app on macOS (Macs with Apple silicon run them, and the device's software list shows them as its own applications). Families that
// do not meet are the only ones a row is ruled out by: anything else stays unknown.
func platformsMeet(device, row string) bool {
	return device == row || device == "macos" && row == "ios"
}

// familyOf is the OS family of the platform the device's own software inventory states for the line (platformOS), "" when unknown: the
// family NVD's target_sw names (osFamilies) that each system the text names is, or is a build of (Ubuntu is Linux).
func familyOf(osText string) string {
	fam := ""
	for _, id := range platformsIn(osText) {
		f := ""
		for p := id; p != "" && f == ""; p = platformParent(p) {
			if _, ok := osFamilyNames[p]; ok {
				f = p
			}
		}
		if f == "" {
			continue
		}
		if fam != "" && fam != f {
			return ""
		}
		fam = f
	}
	return fam
}

// installOf derives the install attributes of line s of device a from evidence the box holds; further are the line's further names, by which
// a product's rule finds it too ("Firefox Developer Edition" is a Firefox). The line's own CPE wins for an attribute it states (judge reads
// it first).
func installOf(s Software, a Asset, further *lineNames) installAttrs {
	at := installAttrs{named: editionText(s.Display), dated: datedName(s.Display)}
	own := identity{vendor: productid.Norm(s.Vendor), product: productid.Norm(s.Product)}
	ver := s.Version
	for _, r := range installRules {
		k := slices.IndexFunc(r.ids, func(i identity) bool {
			if i == own || further == nil {
				return i == own
			}
			l := productid.ListedNameOf(i.vendor, i.product)
			return further.Reaches(&l)
		})
		if k < 0 {
			continue
		}
		if r.edition != nil {
			at.split, at.product = true, editionProducts[r.ids[k]].product
			at.edition, at.editionWhy = r.edition(s.Display+" "+s.Product, ver)
			if pv, ok := parseVersion(ver); ok && at.edition == mozillaESR && len(pv.rel) > 0 {
				at.esrLine = pv.rel[0]
			}
		}
		at.phases = at.phases || r.phases
		if r.arch != "" && atLeastMajor(ver, r.floor, r.floorYear) {
			at.arch, at.archWhy = r.arch, "the product ships for "+r.arch+" only from that release on"
		}
	}
	if n := archOfName(s.Display); n != "" {
		at.arch, at.archWhy = n, "its name says "+n // the name the device reports wins over the product's rule
		at.archReported = s.Source == "agent"
	}
	if at.arch == "" && deviceArch(a) == "x86" {
		// a 32-bit system runs only 32-bit programs; a 64-bit one runs both, so it says nothing
		at.arch, at.archWhy = "x86", "the device runs a 32-bit system"
		at.archReported = s.Source == "agent" && agentArch(a) == "x86"
	}
	if os := platformOS(s, a); os != "" {
		if at.platform = familyOf(os); at.platform != "" {
			at.platformWhy = "the device runs " + clean(os)
			at.osReported = s.builtBy() == "agent" && familyOf(a.AgentOS) == at.platform
		}
	}
	// a person's answer about the line's system (inventory INV-60) is the line's word while it holds: it decides which rows apply, never
	// a proof the closing gate reads (osReported stays the agent's)
	if p := s.Platform; p.Is != "" {
		if f := familyOf(p.Is); f != "" {
			at.platform, at.platformWhy, at.osReported = f, "a person said it runs on "+clean(p.Is), false
		}
	} else if len(p.Not) > 0 && at.platform == "" && deviceStated(a, p.Not) == "" {
		// (a "not" the device's own OS contradicts is set aside: heldSaid says so in the pair's note and the question)
		at.notOn = strings.Join(p.Not, ",")
	}
	return at
}

// agentArch is deviceArch read from the rows the device's agent reported alone.
func agentArch(a Asset) string {
	if m := a.memo; m != nil {
		m.derive(a)
		return m.agentArch
	}
	var own []Software
	for _, s := range a.Software {
		if s.Source == "agent" {
			own = append(own, s)
		}
	}
	return rowsArch(own)
}

// atLeastMajor says whether the first number of ver is at least floor for a build (16.0.1000.6), or at least floorYear for a release
// year a person typed (2022; 2014 is not SQL Server 2016's version 13 or later).
func atLeastMajor(ver string, floor, floorYear uint64) bool {
	head, _, _ := strings.Cut(strings.TrimSpace(ver), ".")
	n, err := strconv.ParseUint(head, 10, 64)
	if err != nil {
		return false
	}
	if n >= 1990 { // a release year
		return floorYear != 0 && n >= floorYear
	}
	return n >= floor
}

// Indexes of the attributes after the version in CPE.fields.
const (
	attrEdition   = 5
	attrSWEdition = 7
	attrTargetSW  = 8
	attrTargetHW  = 9
)

// siblings are the values each attribute takes in the rows of one CVE, by product: what NVD's "-" stands beside. It is read from
// the CVE's rows once, on first use.
type siblings struct {
	v    *Vuln
	done bool
	by   map[string]*[11]map[string]bool
	// esrLines: by product, the ESR lines (start and end majors) each of its "esr" rows spans; a row with no start reaches every older
	// line, one with no end every newer one. A product with no "esr" row is absent.
	esrLines map[string][][2]uint64
	// plainRows: the products with a row that speaks for the normal release: "-" in sw_edition, or no edition pinned.
	plainRows map[string]bool
	// rows: by product, the sw_edition ("-" for NA, "*" for any) and the range of each of its rows.
	rows map[string][]editionRow
	// looked and named: whether a row of the CVE names an sw_edition at all (editions), the question most CVEs end at.
	looked, named bool
}

// editions says a row of the CVE names an sw_edition.
func (s *siblings) editions() bool {
	if s == nil || s.v == nil {
		return false
	}
	if !s.looked {
		s.looked = true
		s.named = slices.ContainsFunc(s.v.Affected, func(af Affected) bool {
			c, err := af.cpe()
			return err == nil && c.SWEdition.Kind == Value
		})
	}
	return s.named
}

type editionRow struct {
	edition string
	r       VersionRange
}

// channelWords are the sw_edition values that name a release channel of one product, not another build of the same release: each channel
// numbers its own releases (Jenkins 2.426.3 is LTS and 2.442 weekly, RouterOS 6.48.7 long-term and 6.49.7 stable), so the version says
// which one a build is.
var channelWords = map[string]bool{"lts": true, "ltr": true, "ltsr": true, "ltsf": true, "long term": true, "long term support": true, "stable": true,
	"extended stable": true, "latest": true, "testing": true, "ga": true, "cd": true, "sc2": true, "classic": true, "continuous": true,
	"continuous delivery": true, "continuous releases": true}

// runtimes are the target_sw values that name what a program is written for, not a system or a host application another build would name.
var runtimes = map[string]bool{"node.js": true, "python": true, "rust": true, "go": true, "ruby": true, "perl": true, "php": true, "java": true,
	".net": true, "asp.net": true, "c#": true, "c++": true, "swift": true}

// channels says the rows of c's product are split by release channel: every edition they name is a channel, and there is more than one kind
// of row ("-" or none is the main channel's).
func (s *siblings) channels(c CPE) bool {
	if !s.editions() {
		return false
	}
	named := s.of(c)[attrSWEdition]
	if len(named) == 0 {
		return false
	}
	for val := range named {
		if !channelWords[strings.TrimSpace(editionText(val))] {
			return false
		}
	}
	rows := s.rows[c.Vendor.Value+":"+c.Product.Value]
	return slices.ContainsFunc(rows, func(x editionRow) bool { return x.edition != rows[0].edition })
}

// otherChannel says row c with range r is another channel's than version ver's: a row of a channel c is not ends on ver's own line of
// releases at or below ver, which so carries that channel's fix, while r ends on another line (Jenkins LTS 2.426.3 is past "lts before
// 2.426.3", whatever the weekly row "before 2.442" says).
func (s *siblings) otherChannel(c CPE, r VersionRange, ver string) bool {
	end := cmp.Or(r.EndExcl, r.EndIncl)
	if end == "" || sameReleaseLine(end, ver) {
		return false
	}
	mine := editionOf(c)
	return slices.ContainsFunc(s.rows[c.Vendor.Value+":"+c.Product.Value], func(x editionRow) bool {
		last := cmp.Or(x.r.EndExcl, x.r.EndIncl)
		if x.edition == mine || last == "" || !sameReleaseLine(last, ver) {
			return false
		}
		o, ok := compareBound(ver, last)
		return ok && (o > 0 || o == 0 && x.r.EndExcl != "")
	})
}

// mayBeOther says version ver may be another channel's than row c's, whose range r ends on another line of releases: a row of a channel c is
// not ends below ver, in releases written like it and on the same first number. Adobe's Classic 2020 went from 20.001 to 20.005 and past the
// fix Classic lists at 20.001, while the Continuous track's range runs to 20.009. A row of a named channel counts whatever NVD calls the maker's
// product there (that release stands under "acrobat_reader", the ranges under "acrobat_reader_dc").
func (s *siblings) mayBeOther(c CPE, r VersionRange, ver string) bool {
	start, end := cmp.Or(r.StartIncl, r.StartExcl), cmp.Or(r.EndExcl, r.EndIncl)
	if end == "" || sameReleaseLine(end, ver) {
		return false
	}
	v, ok := parseVersion(ver)
	if !ok {
		return false
	}
	mine, own, maker := editionOf(c), c.Vendor.Value+":"+c.Product.Value, c.Vendor.Value+":"
	for of, rows := range s.rows {
		if !strings.HasPrefix(of, maker) {
			continue
		}
		for _, x := range rows {
			last := cmp.Or(x.r.EndExcl, x.r.EndIncl)
			l, ok := parseVersion(last)
			if x.edition == mine || of != own && !channelWords[strings.TrimSpace(editionText(x.edition))] || !ok || len(l.rel) != len(v.rel) || l.rel[0] != v.rel[0] {
				continue
			}
			if o, ok := compareBound(ver, last); !ok || o < 0 || o == 0 && x.r.EndExcl == "" {
				continue
			}
			if o, ok := compareBound(start, last); start == "" || !ok || o <= 0 { // else c's channel numbers what came after x's (Node.js 4.2 on)
				return true
			}
		}
	}
	return false
}

// editionOf is row c's sw_edition as editionRow keeps it.
func editionOf(c CPE) string {
	switch a := c.fields()[attrSWEdition]; a.Kind {
	case NA:
		return "-"
	case Value:
		lit, _ := a.Literal()
		return strings.ToLower(lit)
	}
	return "*"
}

// sameReleaseLine says two plain versions have the same numbers but for the last: 2.426.3 and 2.426.2, 9.4.0.30 and 9.4.0.20.
func sameReleaseLine(a, b string) bool {
	x, ok := parseVersion(a)
	y, ok2 := parseVersion(b)
	n := len(x.rel)
	return ok && ok2 && n > 1 && n == len(y.rel) && slices.Equal(x.rel[:n-1], y.rel[:n-1])
}

func siblingsOf(v *Vuln) *siblings { return &siblings{v: v} }

// of is the values each attribute takes in the rows that name the product of c.
func (s *siblings) of(c CPE) [11]map[string]bool {
	if s == nil || s.v == nil {
		return [11]map[string]bool{}
	}
	if !s.done {
		s.by, s.done = s.read(), true
	}
	if m := s.by[c.Vendor.Value+":"+c.Product.Value]; m != nil {
		return *m
	}
	return [11]map[string]bool{}
}

// esrLineUnlisted says the CVE has "esr" rows of c's product and none of them spans ESR line line: Mozilla lists supported ESR lines
// only, so an end-of-life one (older than every listed line, or between them) is absent whether or not its code has the flaw. False
// when the product has no "esr" row (esrUnlisted says that).
func (s *siblings) esrLineUnlisted(c CPE, line uint64) bool {
	if s == nil || s.v == nil || line == 0 {
		return false
	}
	s.of(c)
	spans, ok := s.esrLines[c.Vendor.Value+":"+c.Product.Value]
	return ok && !slices.ContainsFunc(spans, func(sp [2]uint64) bool { return sp[0] <= line && line <= sp[1] })
}

// esrUnlisted says c's product has no "esr" row at all: NVD's rows may name the normal release alone while the vendor's advisory
// states a fix on an ESR line too (CVE-2026-8388: "fixed in Firefox 150.0.3, Firefox ESR 115.36, Firefox ESR 140.11", with one row,
// "-" before 150.0.3), so they say nothing of any ESR build.
func (s *siblings) esrUnlisted(c CPE) bool {
	if s == nil || s.v == nil {
		return false
	}
	s.of(c)
	_, ok := s.esrLines[c.Vendor.Value+":"+c.Product.Value]
	return !ok
}

// plainUnlisted says c's product has no row that speaks for the normal release ("-" in sw_edition, or no edition pinned): its rows
// name the ESR alone, which says nothing of the normal release (its code may be newer, or its fix earlier).
func (s *siblings) plainUnlisted(c CPE) bool {
	if s == nil || s.v == nil {
		return false
	}
	s.of(c)
	return !s.plainRows[c.Vendor.Value+":"+c.Product.Value]
}

func (s *siblings) read() map[string]*[11]map[string]bool {
	out := map[string]*[11]map[string]bool{}
	s.esrLines = map[string][][2]uint64{}
	s.plainRows = map[string]bool{}
	s.rows = map[string][]editionRow{}
	major := func(v string, none uint64) uint64 {
		if pv, ok := parseVersion(v); ok && len(pv.rel) > 0 {
			return pv.rel[0]
		}
		return none
	}
	for _, af := range s.v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		k := c.Vendor.Value + ":" + c.Product.Value
		r := af.Range
		if lit, ok := c.Version.Literal(); ok && r.IsZero() && c.Version.Kind == Value {
			r = VersionRange{StartIncl: lit, EndIncl: lit} // the one release the row names
		}
		s.rows[k] = append(s.rows[k], editionRow{editionOf(c), r})
		if e := c.fields()[attrSWEdition].Kind; e == NA || e == Any {
			s.plainRows[k] = true
		}
		if lit, _ := c.fields()[attrSWEdition].Literal(); c.fields()[attrSWEdition].Kind == Value && strings.EqualFold(lit, mozillaESR) {
			from := major(cmp.Or(af.Range.StartIncl, af.Range.StartExcl), 0)
			to := major(cmp.Or(af.Range.EndExcl, af.Range.EndIncl), math.MaxUint64)
			if exact, ok := c.Version.Literal(); ok && c.Version.Kind == Value && af.Range.IsZero() {
				from, to = major(exact, 0), major(exact, math.MaxUint64) // one ESR build (140.9.0 esr): its line only
			}
			s.esrLines[k] = append(s.esrLines[k], [2]uint64{from, to})
		}
		if out[k] == nil {
			out[k] = &[11]map[string]bool{}
		}
		f := c.fields()
		for i := attrEdition; i < len(f); i++ {
			if f[i].Kind == Value {
				if out[k][i] == nil {
					out[k][i] = map[string]bool{}
				}
				lit, _ := f[i].Literal()
				out[k][i][strings.ToLower(lit)] = true
			}
		}
	}
	return out
}

// judge reads NVD row c with range r for a line with the derived attributes at: c with every attribute they satisfy set to ANY, and ok false when
// an attribute names another build than the line's (the row does not apply). An attribute the line's own CPE states is left to
// pinnedAttrs. sib gives the values the other rows of c's product take (siblingsOf), for NVD's "-" in a platform attribute.
func (at installAttrs) judge(c CPE, r VersionRange, sw CPE, hasSW bool, sib *siblings) (CPE, bool) {
	f := c.fields()
	var sf [11]*Attr
	if hasSW {
		sf = sw.fields()
	}
	stated := func(i int) bool { return hasSW && sf[i].Kind != Any }
	if !stated(attrSWEdition) { // the edition the line's name states
		own, ok := at.ownEdition(c, sib)
		if !ok {
			return c, false
		}
		if own {
			*f[attrSWEdition] = Attr{Kind: Any}
		}
	}
	channels := !at.split && !at.phases && !stated(attrSWEdition) && sib.channels(c)
	if channels && sib.otherChannel(c, r, at.ver) {
		return c, false
	}
	// sw_edition
	if a := f[attrSWEdition]; a.Kind != Any && !stated(attrSWEdition) {
		lit, _ := a.Literal()
		switch {
		case channels && sib.mayBeOther(c, r, at.ver): // the version does not say which channel it is: the row stays pinned
		case channels || a.Kind == NA && !at.split && len(sib.of(c)[attrSWEdition]) == 0:
			*a = Attr{Kind: Any} // the version says which channel it is; "-" where no row names an edition is every build
		case at.phases && (a.Kind == NA || strings.EqualFold(lit, "lts")):
			*a = Attr{Kind: Any}
		case at.edition != "":
			val := mozillaPlain
			if a.Kind == Value {
				val = strings.ToLower(lit)
			}
			switch {
			case val != mozillaESR && val != mozillaPlain:
			case val != at.edition && at.otherEditionOnly(val, c, sib):
				// rows of the other edition only: they say nothing of this build, so the row stays pinned (eval reads it as unknown)
			case val == mozillaPlain && at.edition == mozillaESR && sib.esrLineUnlisted(c, at.esrLine):
				// an ESR line no ESR row spans (end-of-life): their silence about it is no proof, so the plain row stays pinned
			case val != at.edition:
				return c, false
			default:
				*a = Attr{Kind: Any}
			}
		}
	}
	// target_sw and target_hw
	for _, p := range []struct {
		i    int
		have string
		word func(string) string
	}{
		{attrTargetSW, at.platform, func(s string) string { return osFamilies[strings.ToLower(s)] }},
		{attrTargetHW, at.arch, normArch},
	} {
		a := f[p.i]
		if a.Kind == Any || stated(p.i) {
			continue
		}
		if a.Kind == Value {
			lit, ok := a.Literal()
			w := ""
			if ok {
				w = p.word(lit)
			}
			switch {
			case p.i == attrTargetSW && runtimes[strings.ToLower(lit)] && len(sib.of(c)[attrTargetSW]) == 1: // what the product is written for, as every row says
				*a = Attr{Kind: Any}
			case p.i == attrTargetSW && w != "" && p.have == "" && at.saidNotOn(w): // a person said the line runs on none of these
				return c, false
			case p.i == attrTargetSW && w != "" && p.have == "" && sib.everyOS(c, at.ver, sw, hasSW): // every system holds the version: any is the line's
				*a = Attr{Kind: Any}
			case w == "" || p.have == "": // a host application, or nothing known: left pinned
			case w == p.have:
				*a = Attr{Kind: Any}
			case p.i == attrTargetSW && platformsMeet(p.have, w): // another system's build that may still run on this one: left pinned
			default:
				return c, false
			}
			continue
		}
		// NA: the build for no named platform. With no other row of the product naming one, it is every build ("-" alone, as Visual
		// Studio Code's rows write it); beside named ones (Office's "-" and "macos") it is the build for none of them.
		named := sib.of(c)[p.i]
		if len(named) == 0 {
			*a = Attr{Kind: Any}
			continue
		}
		words := map[string]bool{}
		known := true
		for n := range named {
			w := p.word(n)
			known = known && w != ""
			words[w] = true
		}
		switch {
		case !known || p.have == "": // beside a word that names no platform ("vmware"), or nothing known: left pinned
		case words[p.have]:
			return c, false
		default:
			*a = Attr{Kind: Any}
		}
	}
	return c, true
}

// saidNotOn says a person said the line runs on none of family w's builds (w, or a system w is a build of, is one they named).
func (at installAttrs) saidNotOn(w string) bool {
	return at.notOn != "" && slices.ContainsFunc(strings.Split(at.notOn, ","), func(n string) bool { return platformWithin(w, n) })
}

// everyOS says the rows of c's product whose range holds ver pin target_sw to every system of everyOS between them (osScope, the same
// reading as the question's scope): together they name the product wherever it runs at that version.
func (s *siblings) everyOS(c CPE, ver string, sw CPE, hasSW bool) bool {
	if s == nil || s.v == nil {
		return false
	}
	ids, every := osScope(s.v.Affected, func(r CPE, _ Affected) bool {
		return r.Vendor.Value == c.Vendor.Value && r.Product.Value == c.Product.Value
	}, ver, sw, hasSW)
	return every && len(ids) > 0
}

// gateFamilies are the operating system families of osFamilies, in a fixed order.
var gateFamilies = []string{"windows", "macos", "linux", "ios", "android"}

// platformApart is how NVD row c is about builds for another platform than the line's, as the device's own agent reports it
// (osReported, archReported): the operating system families (target_sw, with every family its builds also run on: an iOS build runs on
// a Mac) and the architectures (target_hw) the row pins that the line's are not. ok is false when the row pins no platform ("*", "-"
// or a host application's word), when every platform it pins may be the line's, when the device's agent does not report the one it
// pins, and for an attribute the line's own CPE states (pinnedAttrs reads that).
func (at installAttrs) platformApart(c CPE, sw CPE, hasSW bool) (os, arch []string, ok bool) {
	f := c.fields()
	stated := func(i int) bool { return hasSW && sw.fields()[i].Kind != Any }
	if a := f[attrTargetSW]; a.Kind == Value && at.osReported && at.platform != "" && !stated(attrTargetSW) {
		lit, _ := a.Literal()
		if w := osFamilies[strings.ToLower(lit)]; w != "" && !platformsMeet(at.platform, w) {
			for _, fam := range gateFamilies {
				if platformsMeet(fam, w) {
					os = append(os, fam)
				}
			}
		}
	}
	if a := f[attrTargetHW]; a.Kind == Value && at.archReported && at.arch != "" && !stated(attrTargetHW) {
		lit, _ := a.Literal()
		if w := normArch(lit); w != "" && w != at.arch {
			arch = append(arch, w)
		}
	}
	return os, arch, len(os)+len(arch) > 0
}

// eval is evalAffected of row af (parsed c) for the line, after its install attributes judged the row (judge): a row about another
// build is No, unless the CVE's rows say nothing of the line's own edition (unspoken): then it is unknown, whatever the version. So is
// an NVD row whose "running on" condition names other systems only (runsElsewhere).
func (in swInfo) eval(c CPE, af Affected, ver string, sib *siblings) (Tri, VersionRange) {
	r := af.Range
	if t, ok := in.firmwareRow(c, af, ver, sib); ok { // a derived firmware line's row that cannot be read as the device's
		return t, r
	}
	if sib != nil { // a row of other systems does not apply to the build whatever its edition (unspoken)
		if _, apart := in.runsElsewhere(af, c, sib.v); apart {
			return No, r
		}
	}
	if in.install.unspoken(c, r, in.cpe, in.hasCPE, sib) {
		return Unknown, r
	}
	c, ok := in.install.judge(c, r, in.cpe, in.hasCPE, sib)
	if !ok {
		return No, r
	}
	return evalAffected(c, r, in.readAt(c, r, ver), in.cpe, in.hasCPE)
}

// readAt is the version the line has to a row (CPE c, range r): ver, or, where the row names early builds of that release (an update "preview7",
// a bound "11.0.0-rc.2"), the early build the line's name says it is (early). Any other row speaks of the release's numbers, which an early
// build of it reports too: "from 7.0.0, before 7.0.5" holds the 7.0.0 Preview 6 that reports 7.0.0.31424.
func (in swInfo) readAt(c CPE, r VersionRange, ver string) string {
	if in.early == "" || ver != in.ver {
		return ver
	}
	own, ok := parseVersion(in.early)
	if !ok {
		return ver
	}
	bounds := []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl}
	if v, ok := c.Version.Literal(); ok && r.IsZero() {
		upd, _ := c.Update.Literal()
		bounds = append(bounds, v, v+"-"+upd)
	}
	for _, b := range bounds {
		if w, ok := parseVersion(b); ok && w.q.class < 0 && (version{rel: w.rel}).compare(version{rel: own.rel}) == 0 {
			return in.early
		}
	}
	return ver
}

// unspoken says NVD row c pins the other Mozilla edition than the line's (sw_edition "-" for an ESR build, "esr" for a normal
// release) and the CVE's rows of its product say nothing of the line's own edition at all: for an ESR build no "esr" row
// (esrUnlisted), for a normal release no row that speaks for it (plainUnlisted). Such a row is about another build, yet
// it rules this one out no more than in: whatever the version, it states nothing about it (eval reads it as unknown), and the pair
// stays undecided until a source states the line's own edition. An attribute the line's own CPE states is left to pinnedAttrs.
//
// Two kinds of such row still decide as before. A row about another system or architecture (a "-" row for Android only, on a desktop) does not
// apply to the build whatever its edition. And an ESR line branches from the normal release of its major (ESR M from M.0): a normal
// release's fix the row states (its excluded end) on an earlier major than the ESR line's is in M.0, so the ESR line carries it and
// the row reads as it does for the normal release (153.7.0 past "-" before 150.0.3). A fix on the ESR line's own major or a later one
// (the ESR may have shipped before it: 128.11.0 below 150.0.3; 153.7.0 below 153.0.2), an included end (the last affected release, no
// fix) or a row with no end keeps it unknown.
func (at installAttrs) unspoken(c CPE, r VersionRange, sw CPE, hasSW bool, sib *siblings) bool {
	a := c.fields()[attrSWEdition]
	if at.edition == "" || at.phases || a.Kind == Any || hasSW && sw.fields()[attrSWEdition].Kind != Any {
		return false
	}
	val := mozillaPlain
	if a.Kind == Value {
		lit, _ := a.Literal()
		val = strings.ToLower(lit)
	}
	if val == at.edition || !at.otherEditionOnly(val, c, sib) {
		return false
	}
	bare := c
	*bare.fields()[attrSWEdition] = Attr{Kind: Any}
	if _, ok := at.judge(bare, r, sw, hasSW, sib); !ok {
		return false // a row of another system or architecture
	}
	if at.edition == mozillaESR && at.esrLine != 0 && r.EndExcl != "" {
		if fix := leadingNumbers(r.EndExcl, 1); len(fix) == 1 && at.esrLine > fix[0] {
			return false // a normal-release fix on an earlier major than the ESR line's: in the release the line branched from
		}
	}
	return true
}

// otherEditionOnly says the CVE's rows of c's product name edition val (the other one than the line's) and not the line's own.
func (at installAttrs) otherEditionOnly(val string, c CPE, sib *siblings) bool {
	switch {
	case val == mozillaPlain && at.edition == mozillaESR:
		return sib.esrUnlisted(c)
	case val == mozillaESR && at.edition == mozillaPlain:
		return sib.plainUnlisted(c)
	}
	return false
}

// swInfoOn is newSWInfo for line s of device a, with the install attributes the box derives for it (installOf).
func swInfoOn(s Software, a Asset) swInfo {
	in := newSWInfo(s, a.OS)
	in.ids = append(in.ids, firmwareIDs(a, s)...)
	in.install = installFor(s, a, in)
	if in.packaged && in.pkgDistro == rhelData && s.Meta.SourcePackage != "" { // the binaries of its source rpm it stands for
		for _, n := range sourceNames(a, s) {
			if n != strings.TrimSpace(in.pkgSrc) {
				in.pkgAlso = append(in.pkgAlso, n)
			}
		}
	}
	return in
}

// installFor is installOf for the line as the matcher reads it: its further names, and its version (installAttrs.ver).
func installFor(s Software, a Asset, in swInfo) installAttrs {
	at := installOf(s, a, in.further)
	at.ver = in.ver
	return at
}

// installClause says, for the evidence of a decision, which build NVD's rows were read for when the line's derived attributes decided
// which rows apply: the rows that name the range a finding rests on (within), or, for "not affected" (within nil), the rows about
// another build that were set aside. "" when no derived attribute took part.
func (in swInfo) installClause(v Vuln, key []identity, within *VersionRange) string {
	at := in.install
	if at == (installAttrs{}) {
		return ""
	}
	sib := siblingsOf(&v)
	used := map[int]bool{}
	byName := false     // the edition the line's name states took part (ownEdition)
	var runsOn []string // the systems of the rows set aside by their running-on condition (runsElsewhere), named
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if own, _, _ := entryFor(c, af, in, key); !own {
			continue
		}
		if _, elsewhere := in.runsElsewhere(af, c, &v); elsewhere {
			if n := runningOnNames(af); within == nil && !slices.Contains(runsOn, n) {
				runsOn = append(runsOn, n)
			}
			continue
		}
		j, ok := at.judge(c, af.Range, in.cpe, in.hasCPE, sib)
		if within != nil && (!ok || af.Range != *within) || within == nil && ok {
			continue
		}
		own, keeps := at.ownEdition(c, sib)
		byName = byName || own && within != nil || !keeps
		f, g := c.fields(), j.fields()
		for _, i := range []int{attrSWEdition, attrTargetSW, attrTargetHW} {
			if within == nil && f[i].Kind != Any || within != nil && f[i].Kind != Any && g[i].Kind == Any {
				used[i] = true
			}
		}
	}
	var says []string
	if used[attrSWEdition] {
		switch {
		case at.phases:
			says = append(says, "LTS and Current are phases of one release line, so the version decides")
		case at.edition == mozillaESR:
			says = append(says, "this is the ESR edition ("+at.editionWhy+")")
		case at.edition == mozillaPlain:
			says = append(says, "this is the normal release, not ESR ("+at.editionWhy+")")
		}
	}
	if byName {
		says = append(says, "its name states the edition")
	}
	if len(runsOn) > 0 {
		says = append(says, "NVD lists the product only running on "+strings.Join(runsOn, "; "))
	}
	if (used[attrTargetSW] || len(runsOn) > 0) && at.platformWhy != "" {
		says = append(says, at.platformWhy)
	}
	if used[attrTargetHW] && at.archWhy != "" {
		says = append(says, "this is the "+at.arch+" build ("+at.archWhy+")")
	}
	return strings.Join(says, "; ")
}

// withInstall is a finding's evidence sentence with the build it was read for (installClause), before the "only suspected" clause
// that evidenceForStatus drops once the finding is confirmed.
func withInstall(summary, build string) string {
	if build == "" {
		return summary
	}
	if head, ok := strings.CutSuffix(summary, suspectedClause); ok {
		return head + "; read for this build: " + build + suspectedClause
	}
	return strings.TrimSuffix(summary, ".") + ". Read for this build: " + build + "."
}

// The build attributes a not_comparable question can ask for (Unchecked.Attribute).
const (
	AttrEdition      = "edition"      // sw_edition or edition: "ESR or the normal release?"
	AttrArchitecture = "architecture" // target_hw: "the 64-bit build?"
	AttrPlatform     = "platform"     // target_sw: "which system?"
	// AttrUnlistedLine: the build is a Mozilla build of a known edition whose line the CVE's rows do not name (unspoken): an ESR of a
	// line no ESR row spans (end of life, or no ESR row at all), or a normal release when the rows name the ESR alone. Whether that
	// line is affected is what is unknown.
	AttrUnlistedLine = "unlisted_line"
)

// blockingAttribute is the build attribute that keeps v undecided on the line: a row of the line's own product, judged with what the
// box derived (judge), still pins an attribute the line does not state, and the version is inside that row's range once the pin is set
// aside, so the attribute, not the version, decides. The edition comes first, then the architecture, then the platform. "" when no
// such row exists: typing the version as the vendor writes it is then the question.
func blockingAttribute(in swInfo, v Vuln, key []identity) string {
	if !versionKnown(in.ver) {
		return ""
	}
	sib := siblingsOf(&v)
	found := map[string]bool{}
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if own, _, _ := entryFor(c, af, in, key); !own {
			continue
		}
		if in.install.unspoken(c, af.Range, in.cpe, in.hasCPE, sib) { // the edition is known, the rows do not name its line: whatever the version
			found[AttrUnlistedLine] = true
			continue
		}
		j, ok := in.install.judge(c, af.Range, in.cpe, in.hasCPE, sib)
		if !ok {
			continue
		}
		if t, _ := evalAffected(stripPins(j), af.Range, in.ver, in.cpe, in.hasCPE); t != Yes {
			continue
		}
		f := j.fields()
		var sf [11]*Attr
		if in.hasCPE {
			sf = in.cpe.fields()
		}
		for i, name := range map[int]string{attrEdition: AttrEdition, attrSWEdition: AttrEdition, attrTargetHW: AttrArchitecture, attrTargetSW: AttrPlatform} {
			if f[i].Kind != Any && (!in.hasCPE || !attrMatch(*f[i], *sf[i])) {
				if i == attrSWEdition && in.install.edition == mozillaESR && sib.esrLineUnlisted(c, in.install.esrLine) {
					name = AttrUnlistedLine // the plain row judge kept pinned: the edition is known, the line is not listed
				}
				found[name] = true
			}
		}
	}
	for _, a := range []string{AttrUnlistedLine, AttrEdition, AttrArchitecture, AttrPlatform} {
		if found[a] {
			return a
		}
	}
	return ""
}
