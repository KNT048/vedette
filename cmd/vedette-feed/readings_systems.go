package main

// The operating systems a reading's entry is limited to (cvereadings.Affected.Systems): a flaw of one system's build ("the client
// on Android and ChromeOS") must not be said of the same release number on another. Read by code from the record, never from the
// model: the platforms its own entry for the product names, else a phrase of its title or text that ties the product to a system.
// A box opens a limited entry only on a device it knows to run one of them, so a limit too many only leaves it silent.

import (
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/cvereadings"
)

// otherSystems are the systems a box tells no device apart by. Cygwin and MSYS2 are here, not under Windows: their build of a program
// is not the one a Windows computer lists under that name (OpenSSH's).
const otherSystems = `chrome\s?os|freebsd|netbsd|openbsd|dragonfly(?:\s?bsd)?|aix|solaris|sunos|illumos|hp-ux|irix|openvms|z/?os|ibm i|` +
	`cygwin|msys2?|mingw(?:-w64)?|harmonyos|openharmony|tvos|watchos|visionos|wear\s?os|tizen|webos|haiku|qnx|vxworks`

var (
	// systemWords are the words that name an operating system, in a platform list or a phrase.
	systemWords = []struct {
		re      *regexp.Regexp
		systems []string
	}{
		{regexp.MustCompile(`(?i)\bwindows\b`), []string{cvereadings.SystemWindows}},
		{regexp.MustCompile(`(?i)linux|\b(ubuntu|debian|red ?hat|rhel|fedora|suse|centos|openeuler)\b`), []string{cvereadings.SystemLinux}},
		{regexp.MustCompile(`(?i)\bmac ?os(x)?\b|\b(os ?x|mac)\b`), []string{cvereadings.SystemMacOS}},
		{regexp.MustCompile(`(?i)\bandroid\b`), []string{cvereadings.SystemAndroid}},
		{regexp.MustCompile(`\b(iOS|iPadOS)\b`), []string{cvereadings.SystemIOS}}, // "IOS" is a router's system
		{regexp.MustCompile(`(?i)\b(` + otherSystems + `)\b`), []string{cvereadings.SystemOther}},
		{regexp.MustCompile(`(?i)\b(unix|posix)\b`), []string{cvereadings.SystemLinux, cvereadings.SystemMacOS, cvereadings.SystemOther}},
	}
	// hypervisorRE is a list of the hosts a guest runs on: they name no system the product is limited to.
	hypervisorRE = regexp.MustCompile(`(?i)\b(xenserver|vsphere|kvm|hyper-v|esxi|azure local|ahv)\b`)
	// operatingSystemRE is a product that is a system itself.
	operatingSystemRE = regexp.MustCompile(`(?i)^(apple |google |microsoft )?(ios|ipados|macos|mac os( x)?|os x|android|windows( server)?|linux|` + otherSystems + `)( [0-9.]+)?$`)

	oneSystem = `(?:(?:microsoft|apple|google)\s+)?(?:windows|linux|mac\s?os(?:\s?x)?|os\s?x|macos|mac|android|ios|ipados|unix|posix|` + otherSystems + `)\b(?:\s+(?:[0-9]+(?:\.[0-9x]+)*|server|systems?|platforms?|devices?))?`
	// systemPhraseRE ties something to one or more systems.
	systemPhraseRE = regexp.MustCompile(`(?i)\b(?:for|on|under|running on)\s+(?:the\s+)?` + oneSystem + `(?:\s*(?:,|/|&|\band\b|\bor\b|, and)\s*` + oneSystem + `)*|\bin\s+android\s+[0-9]+`)
	// systemList is one or more systems, the way a record lists them.
	systemList = `(?:the\s+)?` + oneSystem + `(?:\s*(?:,\s*(?:and\b|or\b)?|/|&|\band\b|\bor\b)\s*(?:the\s+)?` + oneSystem + `)*`
	// endAfterRE follows an end of a range, endBeforeRE precedes it
	endAfterRE  = regexp.MustCompile(`(?i)^(?:\s*\([^)]*\))?\s+(?:on|for|under)\s+(` + systemList + `)`)
	endBeforeRE = regexp.MustCompile(`(?i)\b(?:on|for|under)\s+(` + systemList + `)\s*:?\s*(?:versions?\s+)?(?:before|prior to|through|up to)\s+v?$`)
	// moreSystemsRE: the list goes on with a name that is none of the systems known here ("on Windows, Chromebooks, and macOS");
	// a name with a number after it starts the next product instead
	moreSystemsRE = regexp.MustCompile(`^\s*(?:,\s*(?:and\s+|or\s+)?|/|&\s*|and\s+|or\s+)(?:the\s+)?\p{Lu}[^,.;0-9]*(?:[,.;]|$)`)
	moreVersionRE = regexp.MustCompile(`^\.?[0-9]`)
	// notALimitRE stands before a phrase that names a system as something else: an example, a base, the attacker's side.
	notALimitRE = regexp.MustCompile(`(?i)(\bsuch as|\be\.g\.?|\bfor example|\bbased|\blike|\bmalicious|\bcrafted|\battacker('s)?|\bfile|\bcompiled)\W+([a-z]+\s+)?$`)
	// namedSystemRE is a system a product's own name or the words right after it give ("SAP GUI for Windows", "Windows Agent").
	namedSystemRE = regexp.MustCompile(`(?i)\bfor\s+` + oneSystem + `|` + oneSystem + `\s+(?:driver|agent|app|application|client|installer)\b`)
)

func systemsIn(s string) []string {
	var out []string
	for _, w := range systemWords {
		if w.re.MatchString(s) {
			out = append(out, w.systems...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// entriesOf are the record's entries of a product: those whose product names it, or all when the record names one product.
func entriesOf(rec cvereadings.Record, a cvereadings.Affected) []cvereadings.Stated {
	var out []cvereadings.Stated
	named := map[string]bool{}
	for _, s := range rec.Affected {
		if p := strings.TrimSpace(s.Product); p != "" && !strings.EqualFold(p, "n/a") {
			named[squashName(p)] = true
		}
	}
	for _, s := range rec.Affected {
		if len(named) == 1 || fitName(s.Vendor, s.Product, a) >= 1 {
			out = append(out, s)
		}
	}
	return out
}

func platformSystems(s cvereadings.Stated) []string {
	var out []string
	for _, p := range s.Platforms {
		if !hypervisorRE.MatchString(p) {
			out = append(out, systemsIn(p)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// statesVersion says the entry writes the bound.
func statesVersion(s cvereadings.Stated, bound string) bool {
	e := recText{}
	for _, v := range s.Versions {
		e.text = strings.ToLower(v.Version + "\n" + v.LessThan + "\n" + v.LessThanOrEqual)
		if e.writes(bound) {
			return true
		}
	}
	return false
}

// besideName are the systems a text writes right beside the product's name: "GG (macOS)", "iTerm2 macOS before 3.6.12", "Windows
// Anti Rootkit driver", "the Windows distribution of Apache HTTP Server".
func besideName(text, product string) []string {
	name := strings.ReplaceAll(regexp.QuoteMeta(strings.ToLower(product)), " ", `\s+`)
	lower := strings.ToLower(text)
	var out []string
	for _, re := range []string{
		`(?:^|\W)` + name + `\s*(?:\(\s*` + oneSystem + `\s*\)|\s` + oneSystem + `\s+(?:before|prior to|through|version\b|v?[0-9]|driver|agent|app\b|client|application|installer|distribution|build))`,
		`\b` + oneSystem + `\s+` + name + `\s+(?:driver|agent|client|installer)\b`,
		`\b` + oneSystem + `\s+(?:distribution|build|port|installer|version)\s+of\s+(?:[a-z0-9]+\s+){0,2}` + name + `(?:$|\W)`,
	} {
		for _, m := range regexp.MustCompile(re).FindAllString(lower, -1) {
			// the name's own words name no system ("Android Studio")
			out = append(out, systemsIn(cased(strings.Replace(m, strings.ToLower(product), " ", 1)))...)
		}
	}
	return out
}

// cased writes a lower-case text's "ios" as the system is written, so it is told from a router's "IOS".
func cased(s string) string { return iosRE.ReplaceAllString(s, "iOS") }

var iosRE = regexp.MustCompile(`\bios\b`)

// platformLimit is the systems the record's platforms limit one release or range of an entry to: of the entries that write its
// end (else its start), else of all the product's. named is false when none of them lists a system.
func platformLimit(entries []cvereadings.Stated, v cvereadings.Version) (systems []string, named bool) {
	of := entries
	bound := v.LessThan + v.LessThanOrEqual
	if bound == "" {
		bound = v.Version
	}
	var writing []cvereadings.Stated
	for _, s := range entries {
		if statesVersion(s, bound) {
			writing = append(writing, s)
		}
	}
	if len(writing) > 0 {
		of = writing
	}
	listed, silent := false, false
	for _, s := range of {
		own := platformSystems(s)
		listed = listed || len(s.Platforms) > 0
		silent = silent || len(own) == 0
		systems = append(systems, own...)
	}
	switch {
	case !listed:
		return nil, false // no platforms at all: the text is asked
	case len(systems) == 0, silent && len(writing) > 0:
		return nil, true // platforms that name no system, or an entry that states this very release without one: not limited
	}
	named = true
	slices.Sort(systems)
	return slices.Compact(systems), named
}

// textLimit is the systems the record's title and text tie the product to: by the product's own name, by a phrase that follows
// the name, else by the only such phrase there is.
func textLimit(rec cvereadings.Record, a cvereadings.Affected) []string {
	if m := namedSystemRE.FindString(a.Product); m != "" {
		return systemsIn(m)
	}
	var tied, all []string
	tied = append(tied, besideName(rec.Title+"\n"+rec.Text, a.Product)...)
	phrases := map[string]bool{}
	words := nameWords(a.Product)
	last := ""
	for _, w := range words {
		if len(w) >= 3 && !genericProducts[w] {
			last = w
		}
	}
	for _, text := range []string{rec.Title, rec.Text} {
		lower := strings.ToLower(text)
		// "<product> Android Application", "<product> Windows agent"
		for _, at := range namedSystemRE.FindAllStringIndex(text, -1) {
			if last != "" && strings.Contains(lower[max(0, at[0]-40):at[0]], last) && !notALimitRE.MatchString(text[max(0, at[0]-30):at[0]]) {
				tied = append(tied, systemsIn(text[at[0]:at[1]])...)
			}
		}
		for _, at := range systemPhraseRE.FindAllStringIndex(text, -1) {
			if notALimitRE.MatchString(text[max(0, at[0]-30):at[0]]) {
				continue
			}
			found := systemsIn(text[at[0]:at[1]])
			// "in android 14" and the like are written in any case; a router's "IOS" is no phone's system
			if len(found) == 0 {
				continue
			}
			phrases[strings.Join(found, ",")] = true
			all = append(all, found...)
			// the name stands right before the phrase, with at most a version or a word or two between
			before := lower[max(0, at[0]-60):at[0]]
			if last != "" && strings.Contains(before, last) && !strings.ContainsAny(before[strings.LastIndex(before, last):], ".;") ||
				last != "" && strings.Contains(before, last) && versionWordRE.MatchString(before[strings.LastIndex(before, last):]) {
				tied = append(tied, found...)
			}
		}
	}
	out := tied
	// "for Linux, ... for Android, and ... for Windows and Mac": where Windows is named beside the others, all of them
	if len(out) > 0 && slices.Contains(all, cvereadings.SystemWindows) {
		out = append(out, all...)
	}
	if len(out) == 0 && len(phrases) == 1 {
		out = all
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// onAnotherPlatform says the record's own words tie the flaw of a device's system to one kind of the maker's devices: "PAN-OS software
// on Panorama", "on SonicOS virtual appliances". The same release number runs on the others, and a box cannot tell them apart. A
// platform the words do not name (a list of model series) limits nothing.
func onAnotherPlatform(rec cvereadings.Record, product string, entries []cvereadings.Stated) bool {
	words := nameWords(product)
	if len(words) == 0 {
		return false
	}
	text := strings.ToLower(rec.Title + "\n" + rec.Text)
	name := `\b` + regexp.QuoteMeta(words[len(words)-1]) + `[®™]*`
	if regexp.MustCompile(name + `\s+virtual\s+appliances?\b`).MatchString(text) {
		return true
	}
	for _, s := range entries {
		for _, p := range s.Platforms {
			if p = strings.ToLower(strings.TrimSpace(p)); len(p) < 4 || len(systemsIn(p)) > 0 {
				continue // a phone's own system
			}
			if regexp.MustCompile(name + `(?:\s+(?:software|firmware))?\s+on\s+(?:the\s+)?` + regexp.QuoteMeta(p) + `(?:$|\W)`).MatchString(text) {
				return true
			}
		}
	}
	return false
}

// limitSystems gives each entry the systems it is limited to, and keeps releases of different systems apart.
func (c *rdChecker) limitSystems(rec cvereadings.Record, entry cvereadings.Affected, device bool, own map[string][]string) []cvereadings.Affected {
	// a system itself has none; nor has a device or its firmware, whose platform is what it is built on, not where it is found, unless
	// the record's words say on which of the maker's devices
	if device || operatingSystemRE.MatchString(entry.Product) {
		if device && onAnotherPlatform(rec, entry.Product, entriesOf(rec, entry)) {
			entry.Systems = []string{cvereadings.SystemOther}
			c.count["limited to "+cvereadings.SystemOther]++
		}
		return []cvereadings.Affected{entry}
	}
	entries := entriesOf(rec, entry)
	fromText, textRead := []string(nil), false
	var out []cvereadings.Affected
	at := map[string]int{}
	for _, v := range entry.Versions {
		systems, named := platformLimit(entries, v)
		if s := own[v.LessThan+v.LessThanOrEqual]; !named && len(s) > 0 {
			systems, named = s, true
		}
		if !named {
			if !textRead {
				fromText, textRead = textLimit(rec, entry), true
			}
			systems = fromText
		}
		key := strings.Join(systems, ",")
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			e := entry
			e.Systems, e.Versions = systems, nil
			out = append(out, e)
			if len(systems) > 0 {
				c.count["limited to "+key]++
			}
		}
		out[i].Versions = append(out[i].Versions, v)
	}
	return out
}

// sharesSystem says two ranges may be of one system: they are unless the text gives each its own and none is common.
func sharesSystem(a, b rdRange) bool {
	return len(a.systems) == 0 || len(b.systems) == 0 || slices.ContainsFunc(a.systems, func(s string) bool { return slices.Contains(b.systems, s) })
}

// endSystems are the systems the text gives an end of a range: the union of every place it writes that end ("before 9.3 on
// Windows and before 9.3 on macOS", "on Windows before 9.3", "9.3 for Windows, macOS, and Linux"). Nil when any of those places
// cannot be read: a limit read from some of them only would leave out a system the record names, so the text-wide limit holds.
func endSystems(rec cvereadings.Record, end string) []string {
	if end == "" {
		return nil
	}
	text := rec.Title + "\n" + rec.Text
	var out []string
	for _, at := range regexp.MustCompile(`(?i)`+regexp.QuoteMeta(end)).FindAllStringIndex(text, -1) {
		head, tail := text[:at[0]], text[at[1]:]
		// "9.3" inside "19.3" or "9.3.1" is another release
		if head != "" && strings.ContainsRune("0123456789.", rune(head[len(head)-1])) || moreVersionRE.MatchString(tail) {
			continue
		}
		var found []string
		if m := endAfterRE.FindStringSubmatchIndex(tail); m != nil && !moreSystemsRE.MatchString(tail[m[1]:]) {
			found = systemsIn(tail[m[2]:m[3]])
		}
		if m := endBeforeRE.FindStringSubmatch(head[max(0, len(head)-200):]); m != nil {
			found = append(found, systemsIn(m[1])...)
		}
		if len(found) == 0 {
			return nil
		}
		out = append(out, found...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
