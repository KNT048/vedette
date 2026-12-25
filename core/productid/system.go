package productid

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The system of a device, read from a statement "<name> <version>" no row of network-os.json reads ("PAN-OS 10.1.6"), for every maker by
// one rule: the name is a system of the maker when the product catalogue knows it (content/catalog/products: its NVD names, its
// exploited-list keys, its version scheme), else when a list holds it for the maker (NVD's dictionary, the exploited list), as a product
// of its own. A general-purpose system (Linux, Windows, a BSD) is never a device maker's system. The statement counts like every other
// derived one: the device's own answer to the SNMP read, or an announcement on the maker's card.

// systemVersion is the version a statement gives after the system's name: a release of dotted numbers ("7.2.4", "3.0(3a)") with at
// most a letter or a two-letter platform code in front ("v7.2", "GL.10.04.2000"), or an "R" release ("R81", "R81.20"), then the words
// some makers write for a hotfix or a build. A number alone is a model's ("WorkCentre 6605").
var systemVersion = regexp.MustCompile(`(?i)^(?:r[0-9]{2}(?:\.[0-9]+)?|(?:[a-z]{1,2}\.?)?[0-9]+[.(][0-9][a-z0-9().\-_]*)(?: (?:mr-?[0-9]+(?:-build[0-9]+)?|update [0-9]+|build [0-9]+))*$`)

// generalSystems are the words of the systems that run on any maker's machines: what a device says it runs on one of them is not its
// maker's product, and its kernel or release says nothing about the maker's software.
var generalSystems = map[string]bool{
	"linux": true, "windows": true, "freebsd": true, "openbsd": true, "netbsd": true, "bsd": true, "unix": true, "kernel": true,
	"ubuntu": true, "debian": true, "centos": true, "fedora": true, "alpine": true, "suse": true, "enterprise linux": true,
}

const maxSystemWords = 10

// systemNames are the catalogue's products by maker key and normalised name, under every name they have.
var systemNames = sync.OnceValue(func() map[string]*entry {
	m := map[string]*entry{}
	add := func(vendor, product string, e *entry) {
		if k := MakerKey(vendor) + "|" + Norm(product); MakerKey(vendor) != "" && Norm(product) != "" {
			if _, taken := m[k]; !taken {
				m[k] = e
			}
		}
	}
	for _, e := range cat.entries { // a product's own names first: another product's NVD name never takes them
		add(e.p.Vendor, e.p.Product, e)
		for _, a := range e.p.Also {
			v, p, _ := strings.Cut(a, "|")
			add(v, p, e)
		}
	}
	for _, e := range cat.entries {
		for _, n := range e.p.CPEs {
			if !n.Prefix {
				add(n.Vendor, n.Product, e)
			}
		}
	}
	for _, r := range netOSRows { // the systems only network-os.json names (Cisco's, written "IOS-XE" or "IOS XR")
		add(r.Vendor, r.Product, cat.byKey[r.key])
	}
	return m
})

// ReadSystem reads text ("PAN-OS 10.1.6", "Palo Alto Networks PAN-OS 10.1.6") as the system of a device of maker. The maker is the
// record's; a text that names the maker of a catalogue product in front of it ("VMware ESXi 7.0.0") is read as that maker's, whoever
// built the machine. ok is false when the text is no "<name> <version>", the name is no system of the maker, or a general-purpose one.
func ReadSystem(maker, text string) (Statement, bool) {
	if len(text) > maxName {
		return Statement{}, false
	}
	ws := strings.Fields(text)
	if len(ws) < 2 || len(ws) > maxSystemWords {
		return Statement{}, false
	}
	for n := len(ws) - 1; n >= 1; n-- { // the longest name first: "Integrated Lights-Out 4" before "Integrated Lights-Out"
		ver := strings.Join(ws[n:], " ")
		if !systemVersion.MatchString(ver) || slices.ContainsFunc(ws[:n], generalWord) {
			continue
		}
		if s, ok := systemOf(maker, ws[:n], ver); ok {
			return s, true
		}
	}
	return Statement{}, false
}

func generalWord(w string) bool { return generalSystems[strings.ToLower(w)] }

// systemOf is the statement of the system named by the words name, at ver: the catalogue's product first, whichever maker's name is
// written in front of it; else a name a list holds for the maker.
func systemOf(maker string, name []string, ver string) (Statement, bool) {
	for i := range len(name) {
		who, rest := strings.Join(name[:i], " "), strings.Join(name[i:], " ")
		if i > 0 && (maker == "" || !SameMaker(maker, who)) {
			// the maker the text names (catalogue products only), whoever built the machine
			if e, ok := systemNames()[MakerKey(who)+"|"+Norm(rest)]; ok {
				return systemStatement(e, e.p.Vendor, rest, ver)
			}
			continue
		}
		if e, ok := systemNames()[MakerKey(maker)+"|"+Norm(rest)]; ok {
			return systemStatement(e, maker, rest, ver)
		}
	}
	return listedSystem(maker, name, ver)
}

// listedSystem is the system of a name the catalogue does not know and a list holds for maker, as a product of its own.
func listedSystem(maker string, name []string, ver string) (Statement, bool) {
	brand := MakerBrand(maker)
	for len(name) > 1 && SameMaker(maker, name[0]) { // the maker's own name written in front
		name = name[1:]
	}
	rest := strings.Join(name, " ")
	stem := ProductStem(rest, maker)
	// a name with a number in it is a model's (the catalogue names the systems that carry one), and "<maker> <model> firmware
	// <version>" is ReadOwnFirmware's
	if brand == "" || len(stem) < 2 || strings.ContainsAny(rest, "0123456789") || strings.HasSuffix(strings.ToLower(rest), "firmware") ||
		!listed(MakerKey(maker), stem) {
		return Statement{}, false
	}
	p := Product{Display: makerDisplay(maker) + " " + rest, Vendor: brand, Product: rest}
	p.Key = Key(p.Vendor, p.Product)
	p.KEV = []string{p.Key}
	return Statement{Product: p, Version: ver, derived: true, maker: maker}, true
}

// systemStatement is the statement of catalogue product e, written as name. Of a product network-os.json has a row for, it is that
// row's when the row reads the name and version ("Juniper Junos OS 23.4R2"), so it orders and vouches as the row's statements do, and
// nothing when the row does not (a release of another system under the same name, Junos OS Evolved's).
func systemStatement(e *entry, maker, name, ver string) (Statement, bool) {
	for i, r := range netOSRows {
		if r.key != e.p.Key {
			continue
		}
		for _, text := range []string{name + " " + ver, r.Vendor + " " + r.Product + " " + ver} {
			if v, ok := r.version(text); ok {
				p := e.p
				p.Display = r.Display
				return Statement{Product: p, Version: v, CardOUIs: r.CardOUIs, row: i, scheme: r.Scheme}, true
			}
		}
		return Statement{}, false
	}
	return Statement{Product: e.p, Version: ver, derived: true, maker: maker}, true
}
