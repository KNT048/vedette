package productid

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/knt048/vedette/content/programs"
)

// Names are what the lists may call one program. A program often calls itself by more words than the lists do: its version in the middle,
// a release channel, an edition, an installer's word ("Acme Server 7.0.4 2008R2Plus SSL (64 bit)", "Acme Reader Beta", "Acme Studio
// Community 2022"). A list often files a program under another vendor than the company that signs its installer: the maker's longer or
// shorter name (amazon for "Amazon Web Services"), or the project's own name (vim of vim). And some names no rule joins: a former owner,
// a renamed product. Names hold all of these for one program: general rules for any maker, and the reviewed table content/programs for
// what the rules cannot see. A list's name, ProductStem, LooseKey and the stored keys stay as they are: the matcher reads Names only
// where a line's own names say nothing.
type Names struct {
	by     []makerNames // its names per maker it is said to be of: one for a program, several for a package (packageMakers)
	wholes []string     // the same forms with the maker's name kept, only those too distinctive to be two products by chance (distinctive)
	listed []listKey    // the list names the table gives it
	other  []listKey    // the list names the table says are another product
	entry  []listKey    // the list names it goes by only in an entry about it (InOwnEntry, SharedName)
	keys   []string     // what every list name that reaches it is indexed under (Keys)
	name   string       // its name in lower case words, without a version, a bitness or a note in parentheses (PartOf)
	pkg    bool         // a Linux package's (PackageNames)
	system bool         // what a device itself runs (SystemNames)
}

// makerNames are a program's names as one maker's.
type makerNames struct {
	maker string   // its MakerKey
	exact bool     // a list's maker must be this one, not a longer or shorter name of it (kin)
	short []string // the shorter names of it: its first words ("acme" of "Acme Web Services"), and what its program's name begins with ("AcmeSoft" "Acme Viewer")
	stems []string // ProductStem of the program's name and of each shorter form of it
	bare  []string // those of stems that are everyday words alone (bareName)
	tiers []string // the stems of its name without a word for an edition or a part of the product (LineForms)
	brand []string // its forms that are the maker's name alone: a list's maker of that name calls it the desktop app (desktopNames)
}

// listKey is a list name's MakerKey and ProductStem.
type listKey struct{ maker, stem string }

// ListedName is a list's vendor and product with their comparison forms, read once for the many lines they are compared with.
type ListedName struct {
	Vendor, Product string // Norm
	Maker, Stem     string // MakerKey and ProductStem
	// Addon says the list names an extension of another program, or a package of a language's collection that no company makes (NVD's
	// "http_server_project" for a Node.js package): only a name the line has itself, or one the table gives it, is that.
	Addon bool
	short string // Stem without a list's word for the desktop or Windows build (withoutPlatform)
	other string // Stem as a list writes it that puts "and" for "&", or leaves the word out (otherAnd); "" for a name without one
}

// ListedNameOf reads a list's vendor and product, as the list writes them or normalised.
func ListedNameOf(vendor, product string) ListedName {
	l := ListedName{Vendor: Norm(vendor), Product: Norm(product), Maker: MakerKey(vendor), Stem: ProductStem(product, vendor)}
	l.short = withoutPlatform(l.Stem)
	if o := otherAnd(product); o != "" {
		l.other = ProductStem(o, vendor)
	}
	return l
}

// SameProduct says two lists' names of what one CVE is about are one product: one maker and stem, or one product name whoever each says
// makes it.
func (l ListedName) SameProduct(m *ListedName) bool {
	if l.Maker != "" && l.Maker == m.Maker && l.Stem != "" && (l.Stem == m.Stem || l.other != "" && l.other == m.Stem || m.other != "" && m.other == l.Stem) {
		return true
	}
	p := WithoutKind(l.Product)
	return len(p) >= 3 && p == WithoutKind(m.Product)
}

// MakersOwn says one of two lists' names of what one CVE is about gives the product by its maker's name alone ("Acme" "Acme" beside "acme"
// "server"), so it is the product the other one names: a maker known by its one product.
func (l ListedName) MakersOwn(m *ListedName) bool {
	if l.Maker == "" || l.Maker != m.Maker && !kin(l.Maker, m.Maker) {
		return false
	}
	a, b := WithoutKind(l.Product), WithoutKind(m.Product)
	return len(a) >= 3 && (a == m.Vendor || a == l.Vendor) || len(b) >= 3 && (b == m.Vendor || b == l.Vendor)
}

// EditionOf says l names an edition of the product m names, of one maker: m's name and an edition's word ("Acme Vault Enterprise" of
// "Acme Vault").
func (l ListedName) EditionOf(m *ListedName) bool {
	rest, ok := strings.CutPrefix(l.Stem, m.Stem)
	return ok && m.Stem != "" && editionWords[rest] && (l.Maker == m.Maker || kin(l.Maker, m.Maker))
}

// otherAnd is a name's other spelling where it joins two words: "Backup and Sync" for "Backup & Sync" (a CPE's "backup_\&_sync"), "Backup Sync",
// which is what a list's key keeps of an "&", for "Backup and Sync". "" for a name without either.
func otherAnd(name string) string {
	if strings.Contains(name, "&") {
		return strings.ReplaceAll(name, "&", " and ")
	}
	if o := andWord.ReplaceAllString(name, "$1$2"); o != name {
		return o
	}
	return ""
}

var andWord = regexp.MustCompile(`(?i)([^a-z0-9])and([^a-z0-9])`)

// Keys are the keys a list name is found by among those of Names.Keys; one may repeat.
func (l ListedName) Keys() [3]string { return [3]string{l.Stem, WithoutKind(l.Product), l.short} }

// LineNames are the names of a program or picked product of vendor, shown as display, at version (which only cuts the program's own
// release number off its name). known are the vendor and product pairs the caller already knows it by, a catalogue's or a CPE's: the
// table is asked for them too. nil when nothing names it.
func LineNames(vendor, product, display, version string, known ...[2]string) *Names {
	key := vendor + "\x00" + product + "\x00" + display + "\x00" + firstNumber.FindString(version)
	return keptNames(key, known, func() *Names { return newNames(vendor, product, display, version, known, false) })
}

// InstalledNames are the LineNames of a program an agent found on a computer. One that goes by its maker's name alone ("Signal" of "Signal
// Messenger, LLC") is also what a list calls the maker's desktop app ("signal" "signal-desktop"). A person who picks a product of that name may
// mean the maker's server.
func InstalledNames(vendor, product, display, version string, known ...[2]string) *Names {
	key := "installed\x00" + vendor + "\x00" + product + "\x00" + display + "\x00" + firstNumber.FindString(version)
	return keptNames(key, known, func() *Names { return newNames(vendor, product, display, version, known, true) })
}

// SystemNames are the names of what a device itself runs (DeviceSystem), as a person picked it: its product's name, of its maker under a longer or a
// shorter name or filed under its own, and what the reviewed table gives that very name ("Linux" "Kernel"). Nothing that speaks of programs: not
// the words the catalogue shows it by, which may be the name of the program that manages the device ("Acme AirLink" beside the program "AirLink
// Controller"), no shorter form of the name, and no list's word for a desktop or a phone build ("Acme Omni App" is no access point's "Omni").
func SystemNames(vendor, product string) *Names {
	return keptNames("system\x00"+vendor+"\x00"+product, nil, func() *Names {
		full := strings.Join(strings.Fields(parenNote.ReplaceAllString(marks.Replace(product), " ")), " ")
		n := &Names{name: plainName(product), system: true}
		n.addMaker(vendor, false, []string{full})
		n.addWholes([]string{full})
		n.read([]string{full}, []string{vendor}, nil, nil)
		return n.indexed()
	})
}

// keptNames is read(), kept under key and known (lineNames).
func keptNames(key string, known [][2]string, read func() *Names) *Names {
	for _, k := range known {
		key += "\x00" + k[0] + "|" + k[1]
	}
	if n, ok := lineNames.Load(key); ok {
		return n.(*Names)
	}
	n := read()
	if lineNamesKept.Add(1) <= maxCachedKeys { // past it a line's names are read and not kept, as keyCache does
		if kept, dup := lineNames.LoadOrStore(key, n); dup {
			return kept.(*Names)
		}
	}
	return n
}

// lineNames keeps the Names of the programs read, by the names they were made of: a fleet's computers repeat them, and a match asks for a
// line's several times.
var (
	lineNames     sync.Map
	lineNamesKept atomic.Int64
)

func newNames(vendor, product, display, version string, known [][2]string, installed bool) *Names {
	n := &Names{name: plainName(cmp.Or(display, product))}
	forms := nameForms(product, version)
	if display != "" && display != product { // the installer's own name of a program the catalogue calls otherwise
		forms = append(nameForms(display, version), forms...)
	}
	n.addMaker(vendor, false, forms, LineForms(vendor, product)...)
	if installed {
		n.addDesktop(vendor, forms)
	}
	n.addWholes(forms)
	n.read(forms, []string{vendor}, known, forms[:1]) // a shorter form of it may be another publisher's program
	return n.indexed()
}

// addMaker adds the names forms give the program as one of maker, and more (LineForms).
func (n *Names) addMaker(maker string, exact bool, forms []string, more ...string) {
	b := makerNames{maker: MakerKey(maker), exact: exact, short: firstWords(maker), tiers: more}
	add := func(name, stem string) {
		b.stems = addName(b.stems, stem)
		if bareName(name, stem) {
			b.bare = addName(b.bare, stem)
		}
	}
	for _, f := range forms {
		add(f, ProductStem(f, maker))
		if lead, stem := withoutShortMaker(f, b.maker); stem != "" {
			add(f, stem)
			if !everydayWords[lead] {
				b.short = addName(b.short, lead)
			}
		}
		if o := otherAnd(f); o != "" {
			add(o, ProductStem(o, maker))
		}
		for _, s := range more {
			if bareName(f, s) {
				b.bare = addName(b.bare, s)
			}
		}
	}
	if b.maker != "" && len(b.stems) > 0 && !slices.ContainsFunc(n.by, func(x makerNames) bool { return x.maker == b.maker && x.exact == b.exact }) {
		n.by = append(n.by, b)
	}
}

// desktopNames are what a list calls a maker's desktop app beside the maker's name, as stems.
var desktopNames = []string{"desktop", "desktopapp", "desktopapplication", "desktopclient", "fordesktop", "forwindows", "windowsapp", "windowsclient", "windowsdesktop"}

// addDesktop finds the forms of a program's name that are its maker's name alone, in full or by its first words (makerNames.brand).
func (n *Names) addDesktop(maker string, forms []string) {
	makers := append(firstWords(maker), MakerKey(maker))
	for i := range n.by { // the one maker of a program
		for _, f := range forms {
			if w := wholeName(f); len(w) >= 3 && slices.Contains(makers, w) && normalised(letters(f)) { // no word in another script beside it
				n.by[i].brand = addName(n.by[i].brand, w)
			}
		}
	}
}

// addWholes adds the names forms give the program with the maker's own kept. Everyday words alone name no one project: two are called
// "Download Manager".
func (n *Names) addWholes(forms []string) {
	for _, f := range forms {
		if w := wholeName(f); distinctive(f, w) && !everydayName(f) {
			n.wholes = addName(n.wholes, w)
		}
	}
}

// indexed is n with its Keys; nil when nothing names the program.
func (n *Names) indexed() *Names {
	if len(n.by)+len(n.wholes)+len(n.listed)+len(n.entry) == 0 {
		return nil
	}
	for _, b := range n.by {
		for _, s := range slices.Concat(b.stems, b.tiers) {
			n.keys = addName(n.keys, s)
		}
		if len(b.brand) > 0 {
			n.keys = append(n.keys, desktopNames...)
		}
	}
	for _, w := range n.wholes {
		n.keys = addName(n.keys, w)
	}
	for _, k := range slices.Concat(n.listed, n.entry) {
		n.keys = addName(n.keys, k.stem)
	}
	n.keys = slices.Clip(n.keys)
	return n
}

func addName(l []string, s string) []string {
	if s == "" || slices.Contains(l, s) {
		return l
	}
	return append(l, s)
}

// Reaches says whether list name l names the program: a name the table gives it; else a name of the same maker, written in full or
// shorter, with one of the program's stems (a list's word for the desktop or Windows build aside); else a product filed under its own name
// instead of a company's. Never a name the table says is another product, or one it shares (Shares). A stem of everyday words alone ("Acme Client") needs the maker
// itself, in full or by its first words: a maker whose name only begins alike has a client too. So does a row about an extension or a package
// of a language (Addon). And the list's word stays beside a name that lost its own word for a part ("Server", "Suite"): "Acme SSH Server" and
// "acme" "ssh_client" are both "ssh" without theirs. An installed program that goes by its maker's name alone is that maker's desktop app
// (InstalledNames).
func (n *Names) Reaches(l *ListedName) bool {
	if l.Maker != "" && l.Stem != "" {
		k := listKey{l.Maker, l.Stem}
		if slices.Contains(n.listed, k) {
			return true
		}
		if slices.Contains(n.other, k) || slices.Contains(n.entry, k) {
			return false
		}
		for _, b := range n.by {
			if l.Maker != b.maker && (b.exact || l.Addon || !kin(l.Maker, b.maker)) {
				continue
			}
			if slices.Contains(b.brand, l.Maker) && slices.Contains(desktopNames, l.Stem) {
				return true
			}
			ofMaker := func(stem string) bool {
				return l.Maker == b.maker || !slices.Contains(b.bare, stem) || slices.Contains(b.short, l.Maker)
			}
			if (slices.Contains(b.stems, l.Stem) || slices.Contains(b.tiers, l.Stem)) && ofMaker(l.Stem) ||
				!n.pkg && !n.system && slices.Contains(b.stems, l.short) && ofMaker(l.short) {
				return true
			}
		}
	}
	if len(n.wholes) == 0 || l.Addon {
		return false
	}
	w := WithoutKind(l.Product)
	return ownProject(l.Vendor, w) && slices.Contains(n.wholes, w)
}

// InOwnEntry is n for an entry an exploited list files under the program itself: the names the table gives the program only there count too. A
// list may write one flaw of a maker's side product under the main product's name.
func (n *Names) InOwnEntry() *Names {
	if n == nil || len(n.entry) == 0 {
		return n
	}
	own := *n
	own.listed = slices.Concat(n.listed, n.entry)
	return &own
}

// Another says the reviewed table names l as another product than the program; a name it gives the program only in an entry about it
// (Shares) is another product's everywhere else.
func (n *Names) Another(l *ListedName) bool {
	return n != nil && (slices.Contains(n.other, listKey{l.Maker, l.Stem}) || n.Shares(l))
}

// Shares says l is a list name the program has together with other products of its maker: its own only in an entry about it (InOwnEntry; a
// record's row is filed under the program's own name before the matcher sees it, SharedName).
func (n *Names) Shares(l *ListedName) bool { return slices.Contains(n.entry, listKey{l.Maker, l.Stem}) }

// Shared says a list's vendor and product (letters and digits, as the catalogue keeps a CVE record's) are a name several products of one maker
// share, by the reviewed table (content/programs "~").
func Shared(vendor, product string) bool { return len(sharedBy(vendor, product)) > 0 }

func sharedBy(vendor, product string) []programs.Listed {
	table.once.Do(loadTable)
	if !table.sharedNames[product] { // almost every name of the lists
		return nil
	}
	return table.shared[listKey{MakerKey(vendor), ProductStem(product, vendor)}]
}

// SharedName is the list name of the product an entry under vendor and product is about, a name several products share (Shared): the one its
// own words, text, name where they first name any of them ("Acme Desktop App versions before 2.1 ..." under "acme" "acme"). ok is false when
// they name none so, and the entry is what its name says.
func SharedName(vendor, product, text string) (v, p string, ok bool) {
	t, best := spokenText(text), ""
	first := strings.Index(t, spokenName(vendor, product))
	for _, l := range sharedBy(vendor, product) {
		s := spokenName(l.Vendor, l.Product)
		if i := strings.Index(t, s); i >= 0 && (first < 0 || i <= first) && len(s) > len(best) {
			best, v, p = s, l.Vendor, l.Product
		}
	}
	return v, p, best != ""
}

// spokenName is what a text calls a list's product, letters and digits only: the maker's name and the product's ("dockerdesktop").
func spokenName(vendor, product string) string {
	if strings.HasPrefix(product, vendor) {
		return product
	}
	return vendor + product
}

// spokenText is a text's letters and digits with its words joined, a mark kept where a sentence or a part of it ends.
func spokenText(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			return unicode.ToLower(r)
		case unicode.IsSpace(r) || strings.ContainsRune("-_®™©'’", r):
			return -1
		}
		return '|'
	}, text)
}

// HasOthers says the reviewed table names other products for the program (Another).
func (n *Names) HasOthers() bool { return n != nil && len(n.other)+len(n.entry) > 0 }

// OtherKeys are what the list names of those other products are indexed under (ListedName.Keys); Another decides.
func (n *Names) OtherKeys() (out []string) {
	for _, k := range slices.Concat(n.other, n.entry) {
		out = addName(out, k.stem)
	}
	return out
}

// PartOf says the program's name is m's with more words after it: "Acme Studio 5.1 Help Pack" beside "Acme Studio 5.1". Of two packages that
// both hold a product ("acme-db-server", "acme-db-common-static") the longer name is the part, then the later one.
func (n *Names) PartOf(m *Names) bool {
	if n.pkg && m.pkg {
		return cmp.Or(cmp.Compare(len(n.name), len(m.name)), strings.Compare(n.name, m.name)) > 0
	}
	rest, ok := strings.CutPrefix(n.name, m.name)
	return ok && m.name != "" && strings.HasPrefix(rest, " ")
}

func plainName(name string) string {
	var out []string
	for i, w := range strings.Fields(parenNote.ReplaceAllString(marks.Replace(name), " ")) {
		if w = nameWord(w); w != "" && (i == 0 || !versionWord.MatchString(w) && !noteWords[Norm(w)]) {
			out = append(out, w)
		}
	}
	return strings.Join(out, " ")
}

// Keys are what every list name that reaches the program is indexed under (ListedName.Keys); Reaches decides. Read only.
func (n *Names) Keys() []string { return n.keys }

// kin says two makers' keys are one company under a longer and a shorter name: one starts with the other, and is no everyday word.
func kin(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	return len(a) >= 3 && strings.HasPrefix(b, a) && !everydayMakers[a]
}

// everydayMakers are maker keys that are everyday words many companies' names begin with ("openproject" is "open" as a key: another maker
// than "openises").
var everydayMakers = map[string]bool{"open": true, "free": true, "easy": true, "smart": true, "cloud": true, "data": true, "micro": true, "digital": true,
	"simple": true, "super": true, "secure": true, "net": true, "web": true, "app": true, "the": true, "all": true, "one": true, "pro": true, "code": true,
	"home": true, "auto": true, "first": true, "real": true, "true": true, "fast": true, "quick": true, "soft": true, "tech": true}

// withoutShortMaker is the maker's shorter name that name f starts with, and the stem of f without it ("Acme Vault" of "Acme Web Services" is
// "acme" and "vault", as the lists that file it under acme write it); "" when it starts with none.
func withoutShortMaker(f, maker string) (lead, stem string) {
	ws := strings.Fields(f)
	for i := 0; i < len(ws)-1; i++ {
		if lead += Norm(ws[i]); !strings.HasPrefix(maker, lead) {
			break
		}
		if stem = ProductStem(strings.Join(ws[i+1:], " "), ""); len(lead) >= 4 && len(lead) < len(maker) && len(stem) >= 3 && !allDigits(stem) {
			return lead, stem
		}
	}
	return "", ""
}

// ownProject says a list's vendor (normalised) is no company but the product's own name, as the lists file open projects.
func ownProject(vendor, whole string) bool {
	return strings.Contains(vendor, whole) || len(vendor) >= 4 && strings.Contains(whole, vendor)
}

// distinctive says name f (whole: its letters and digits) hardly names two products: two words or more, or eight letters.
func distinctive(f, whole string) bool {
	return len(whole) >= 8 || len(whole) >= 4 && len(makerWords(parenNote.ReplaceAllString(f, " "))) > 1
}

// bareName says stem, words of name f without its maker, is everyday words alone ("Acme Client", "Acme Remote Desktop"). A word a maker coined
// of them is a name ("Acme WebDrive").
func bareName(f, stem string) bool {
	if everydayWords[stem] || slices.Contains(kindWords, stem) {
		return true
	}
	ws := makerWords(parenNote.ReplaceAllString(f, " "))
	for i := range ws {
		for j := i + 1; j <= len(ws); j++ {
			if WithoutKind(strings.Join(ws[i:j], "")) == stem {
				return everydayName(strings.Join(ws[i:j], " "))
			}
		}
	}
	return false
}

// firstWords are the shorter names of maker made of its first words, legal forms and places aside: "acme" and "acmeweb" of "Acme Web Services".
// Everyday words alone are none ("desktop" of "Desktop Acme").
func firstWords(maker string) []string {
	var out []string
	name, coined := "", false
	for _, w := range makerWords(statedMaker(maker)) {
		if !notBrand[w] {
			name += w
			if coined = coined || !everydayWords[w]; coined {
				out = append(out, name)
			}
		}
	}
	return out
}

// everydayName says name f is made of everyday words alone ("Remote Desktop", "Cloud Backup"), written apart or joined by capitals
// ("VideoDownloader"): any maker may call a program so.
func everydayName(f string) bool {
	for _, x := range [2]string{f, joinedWords.ReplaceAllString(f, "$1 $2")} {
		ws := makerWords(parenNote.ReplaceAllString(x, " "))
		if len(ws) > 0 && !slices.ContainsFunc(ws, func(w string) bool { return !everydayWords[w] }) {
			return true
		}
	}
	return false
}

// joinedWords is a capital right after a small letter.
var joinedWords = regexp.MustCompile(`([a-z])([A-Z])`)

var everydayWords = map[string]bool{"remote": true, "desktop": true, "help": true, "windows": true, "app": true, "apps": true, "web": true, "client": true,
	"server": true, "manager": true, "management": true, "editor": true, "editors": true, "viewer": true, "reader": true, "player": true, "browser": true,
	"studio": true, "office": true, "backup": true, "recovery": true, "restore": true, "cloud": true, "drive": true, "sync": true, "file": true, "files": true,
	"mail": true, "email": true, "photo": true, "photos": true, "video": true, "music": true, "audio": true, "media": true, "center": true, "control": true,
	"panel": true, "support": true, "assistant": true, "connect": true, "connection": true, "connector": true, "tool": true, "tools": true, "toolkit": true,
	"utility": true, "utilities": true, "driver": true, "drivers": true, "update": true, "updater": true, "print": true, "printer": true, "scan": true,
	"scanner": true, "pdf": true, "document": true, "documents": true, "terminal": true, "shell": true, "code": true, "screen": true, "recorder": true,
	"capture": true, "download": true, "downloader": true, "meeting": true, "meetings": true, "chat": true, "messenger": true, "calendar": true, "notes": true,
	"password": true, "vpn": true, "network": true, "monitor": true, "monitoring": true, "agent": true, "gateway": true, "access": true, "security": true,
	"antivirus": true, "firewall": true, "database": true, "data": true, "system": true, "service": true, "services": true, "workspace": true,
	"workstation": true, "for": true, "and": true, "the": true, "free": true, "pro": true, "plus": true, "home": true, "business": true, "enterprise": true,
	"online": true, "mobile": true, "launcher": true, "installer": true, "converter": true, "zip": true, "archiver": true, "explorer": true, "commander": true,
	"console": true, "dashboard": true, "portal": true, "hub": true, "engine": true, "core": true, "host": true, "platform": true, "framework": true, "runtime": true,
	"library": true, "plugin": true, "extension": true, "wizard": true, "helper": true, "suite": true, "setup": true, "package": true, "component": true,
	"components": true, "software": true, "firmware": true, "application": true, "applications": true, "program": true, "programs": true,
	"task": true, "tasks": true, "activity": true, "http": true, "https": true, "ftp": true, "sftp": true, "tftp": true, "ssh": true, "qr": true,
	"generator": true, "builder": true, "tracker": true, "time": true, "share": true, "random": true, "resume": true, "simple": true}

// platformTails are the words a list writes after a product's name for its desktop or Windows build, the longest first: on a Windows
// computer that build is the product. A list may also write a release after the name ("Acme Studio 2022 version 17.14 (includes 17.0)").
var platformTails = []string{"desktopapplication", "desktopclient", "windowsclient", "fordesktop", "forwindows", "windowsapp", "desktopapp",
	"onwindows", "desktop", "windows", "clients", "client", "app"}

func withoutPlatform(stem string) string {
	if i := strings.LastIndex(stem, "version"); i >= 3 && listedRelease.MatchString(stem[i:]) {
		return stem[:i]
	}
	for _, t := range platformTails {
		if len(stem) >= len(t)+3 && strings.HasSuffix(stem, t) {
			return stem[:len(stem)-len(t)]
		}
	}
	return stem
}

// tailNotes are the words after a product's name that say which build, channel or packaging of it is installed.
var tailNotes = map[string]bool{
	"beta": true, "alpha": true, "nightly": true, "canary": true, "dev": true, "preview": true, "insider": true, "insiders": true, "eap": true,
	"stable": true, "current": true, "rc": true, "prerelease": true, "snapshot": true, "release": true, "lts": true, "ltsr": true,
	"version": true, "ver": true, "build": true, "edition": true, "installer": true, "portable": true, "msi": true,
	"windows": true, "win": true, "for": true, "x": true, "standalone": true,
}

// editionWords name an edition of one product, after its name.
var editionWords = map[string]bool{
	"enterprise": true, "professional": true, "community": true, "subscription": true, "datacenter": true, "ultimate": true, "premium": true,
	"home": true, "pro": true, "standard": true, "free": true, "lite": true, "personal": true, "business": true, "plus": true, "basic": true,
	"developer": true, "team": true, "educational": true, "academic": true, "ce": true, "ee": true, "esr": true,
}

// partWords, in what follows a program's version or a dash in its name, say the entry is a part of the program, not the program: "Acme
// Script 3.13.7 Documentation", "Acme Sync 2.1 Provider Services".
var partWords = map[string]bool{
	"documentation": true, "docs": true, "doc": true, "manual": true, "help": true, "library": true, "libraries": true, "headers": true,
	"suite": true, "support": true, "bootstrap": true, "interpreter": true, "executables": true, "path": true, "component": true,
	"components": true, "provider": true, "providers": true, "service": true, "services": true, "options": true, "pack": true, "sdk": true,
	"tool": true, "tools": true, "sample": true, "samples": true, "examples": true, "test": true, "tests": true, "hosting": true,
	"client": true, "agent": true, "plugin": true, "plugins": true, "extension": true, "extensions": true, "addin": true, "addon": true,
	"module": true, "modules": true, "driver": true, "drivers": true, "launcher": true, "updater": true, "parser": true,
}

func ofPart(tail []string) bool {
	return slices.ContainsFunc(tail, func(w string) bool { return partWords[Norm(w)] })
}

var (
	firstNumber   = regexp.MustCompile(`\d+`)
	listedRelease = regexp.MustCompile(`^version\d+(?:includes\d+)?$`)
	marks         = strings.NewReplacer("®", " ", "™", " ", "©", " ", "\u00a0", " ", "\u202f", " ")
	// joinedVersion is a word that ends in a dotted version: "Acme-1.13", "libacme_2.0.1", "Acme2022.2".
	joinedVersion = regexp.MustCompile(`(?i)^(.*[a-z)])[-_]?v?\d+(?:\.\d+)+[a-z0-9.+_-]*$`)
)

func nameWord(w string) string { return strings.ToLower(strings.Trim(w, "-–,;:")) }

// withoutVersionTail is a name's words without a version, a bitness or an architecture at its end.
func withoutVersionTail(ws []string) []string {
	for len(ws) > 1 {
		if w := nameWord(ws[len(ws)-1]); w != "" && !versionWord.MatchString(w) && !noteWords[Norm(w)] {
			break
		}
		ws = ws[:len(ws)-1]
	}
	return ws
}

func wholeName(f string) string {
	return WithoutKind(Norm(strings.Join(withoutVersionTail(strings.Fields(parenNote.ReplaceAllString(marks.Replace(f), " "))), " ")))
}

// nameForms are product as an installer writes it, without the version at its end, then every shorter form of it: without a version inside
// it, cut at that version, without a description after a dash or a colon, and without the words of tailNotes and editionWords, a year or the program's own
// major version at its end, one step at a time (a list may keep such a word).
func nameForms(product, version string) []string {
	p := languageTail.ReplaceAllString(strings.TrimSpace(parenNote.ReplaceAllString(marks.Replace(product), " ")), "")
	ws := buildWords(strings.Fields(p))
	if len(ws) == 0 {
		return []string{product}
	}
	forms := [][]string{withoutVersionTail(ws)}
	for i, w := range ws {
		head := slices.Clone(ws[:i])
		if m := joinedVersion.FindStringSubmatch(w); m != nil {
			head = append(head, m[1])
		} else if i == 0 || !versionWord.MatchString(nameWord(w)) {
			continue
		}
		if i+1 < len(ws) { // what follows may tell a product apart: "Acme Browser 115.10.0 ESR" is "Acme Browser ESR", then "Acme Browser"
			forms = append(forms, withoutVersionTail(slices.Concat(head, ws[i+1:])))
		}
		if !ofPart(ws[i+1:]) {
			forms = append(forms, withoutVersionTail(head))
		}
		break
	}
	for i, w := range ws {
		if head, ok := strings.CutSuffix(w, ":"); ok && i+1 < len(ws) && head != "" {
			forms = append(forms, withoutVersionTail(append(slices.Clone(ws[:i]), head)))
			break
		}
		if i > 0 && (w == "-" || w == "–") {
			if !ofPart(ws[i+1:]) {
				forms = append(forms, withoutVersionTail(ws[:i]))
			}
			break
		}
	}
	major := firstNumber.FindString(version)
	var out []string
	for _, f := range forms {
		out = addName(out, strings.Join(f, " "))
		for len(f) > 1 {
			w := nameWord(f[len(f)-1])
			n := Norm(w)
			if w != "" && !tailNotes[n] && !editionWords[n] && !yearWord.MatchString(n) && (n == "" || n != major) && !versionWord.MatchString(w) && !noteWords[n] {
				break
			}
			f = f[:len(f)-1]
			out = addName(out, strings.Join(f, " "))
			if yearWord.MatchString(n) && len(f) > 1 && editionWords[Norm(nameWord(f[len(f)-1]))] { // "Acme Studio Community 2022" is also "Acme Studio 2022"
				out = addName(out, strings.Join(f[:len(f)-1], " ")+" "+w)
			}
		}
	}
	return out
}

// buildWords is a name's words with one that joins a release, a channel and a bitness by hyphens taken apart ("Acme Shell 7-x64",
// "7-preview-arm64").
func buildWords(ws []string) []string {
	for i, w := range ws {
		parts := strings.Split(w, "-")
		if i > 0 && len(parts) > 1 && !slices.ContainsFunc(parts, func(p string) bool {
			n := Norm(p)
			return n == "" || !versionWord.MatchString(strings.ToLower(p)) && !allDigits(p) && !noteWords[n] && !tailNotes[n]
		}) {
			return buildWords(slices.Concat(ws[:i], parts, ws[i+1:]))
		}
	}
	return ws
}

// table is content/programs indexed on first use: the programs by an installed name (installedKey), by a distinctive installed name whoever
// publishes it (-1: two programs have it), by a package's name, and by a list name (LooseKey); and by each name several products share, the
// names of those products (sharedBy; sharedNames: the products of such names).
var table struct {
	once                                 sync.Once
	all                                  []programs.Program
	installed, whole, packages, listName map[string]int
	shared                               map[listKey][]programs.Listed
	sharedNames                          map[string]bool
}

func loadTable() {
	table.installed, table.whole, table.packages, table.listName = map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	table.shared, table.sharedNames = map[listKey][]programs.Listed{}, map[string]bool{}
	programs.Each(func(p programs.Program) {
		i := len(table.all)
		table.all = append(table.all, p)
		for _, x := range p.Installed {
			f := nameForms(x.Name, "")[0]
			table.installed[installedKey(x.Publisher, f)] = i
			if w := letters(f); !everydayName(f) && (distinctive(f, w) || !normalised(w) && len(w) >= 6) {
				if j, ok := table.whole[w]; ok && j != i {
					table.whole[w] = -1
				} else {
					table.whole[w] = i
				}
			}
		}
		for _, x := range p.Packages {
			table.packages[strings.Join(packageWords(x), " ")] = i
		}
		for _, k := range p.Listed {
			key := LooseKey(k.Vendor, k.Product)
			if _, ok := table.listName[key]; !ok {
				table.listName[key] = i
			}
		}
		for _, s := range p.InEntry {
			k := listKey{MakerKey(s.Vendor), ProductStem(s.Product, s.Vendor)}
			table.shared[k], table.sharedNames[s.Product] = append(table.shared[k], p.Listed...), true
		}
	})
}

// letters is a name's letters and digits of any script, lower case: Norm for a name in Latin letters.
func letters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

// installedKey is a program's publisher and name as the table is indexed by: MakerKey and ProductStem, or all their letters where the name
// is not written in Latin ones. A "+" after a word stays: "Acme Options+" is another program than "Acme Options".
func installedKey(publisher, name string) string {
	mk, l := MakerKey(publisher), letters(name)
	if mk == "" || !normalised(letters(publisher)) {
		mk = letters(publisher)
	}
	if !normalised(l) {
		return mk + "|" + l
	}
	if plusWord.MatchString(name) {
		return mk + "|" + ProductStem(name, publisher) + "+"
	}
	return mk + "|" + ProductStem(name, publisher)
}

var plusWord = regexp.MustCompile(`(?i)[a-z]{2}\+(?:\s|$)`)

// read adds the table's list names of the program: found by one of its makers and the longest form of its name the table has, by a list name
// it is already known by, or by a distinctive name whoever publishes it (full: the names that say the whole program).
func (n *Names) read(forms, makers []string, known [][2]string, full []string) {
	table.once.Do(loadTable)
	for _, f := range forms {
		for _, mk := range makers {
			if i, ok := table.installed[installedKey(mk, f)]; ok {
				n.take(i)
				return
			}
		}
	}
	for _, k := range known {
		if i, ok := table.listName[LooseKey(k[0], k[1])]; ok {
			n.take(i)
			return
		}
	}
	for _, f := range full {
		if i, ok := table.whole[letters(f)]; ok && i >= 0 {
			n.take(i)
			return
		}
	}
}

// readPackage is read for a package: found by the longest form of its own name the table has first.
func (n *Names) readPackage(forms, makers []string, known [][2]string) {
	table.once.Do(loadTable)
	for _, f := range forms {
		for _, k := range [2]string{f, withoutNumbers(f)} {
			if i, ok := table.packages[k]; ok {
				n.take(i)
				return
			}
		}
	}
	n.read(forms, makers, known, forms)
}

// take adds the list names of the table's program i.
func (n *Names) take(i int) {
	for _, k := range table.all[i].Listed {
		n.listed = append(n.listed, listKey{MakerKey(k.Vendor), ProductStem(k.Product, k.Vendor)})
	}
	for _, k := range table.all[i].Other {
		n.other = append(n.other, listKey{MakerKey(k.Vendor), ProductStem(k.Product, k.Vendor)})
	}
	for _, k := range table.all[i].InEntry {
		n.entry = append(n.entry, listKey{MakerKey(k.Vendor), ProductStem(k.Product, k.Vendor)})
	}
}
