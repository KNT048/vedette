// Package platformid is Vedette's one vocabulary of systems a build runs on: what findings reads for a CVE limited to some systems
// (its hand list of platform limits, NVD's target_sw and a CVE record's platforms) and what inventory reads of a device's OS for the
// evidence a person's answer about a line's system was given against. A child is one build of its parent (Alpine is Linux): what names
// the child names the parent too, and what names only the parent says nothing about which child. Junos OS is built on FreeBSD but is
// its own system: no statement about a BSD speaks for it. Apple's iOS has no words: "Cisco IOS" names no Apple system.
package platformid

import (
	"regexp"
	"slices"
	"strings"
)

// System is one system of the vocabulary.
type System struct {
	ID     string   // "alpine"
	Name   string   // in a sentence: "Alpine Linux"
	Parent string   // the system it is a build of ("linux"), "" for none
	NVD    []string // the target_sw words NVD writes for it
	re     *regexp.Regexp
}

// Systems are the systems, parents first.
var Systems = []System{
	{"linux", "Linux", "", []string{"linux"}, regexp.MustCompile(`(?i)\blinux\b`)},
	{"alpine", "Alpine Linux", "linux", nil, regexp.MustCompile(`(?i)\balpine\b`)},
	{"ubuntu", "Ubuntu", "linux", nil, regexp.MustCompile(`(?i)\bubuntu\b`)},
	{"debian", "Debian", "linux", nil, regexp.MustCompile(`(?i)\b(debian|raspbian)\b`)},
	{"rhel", "Red Hat Enterprise Linux or a rebuild of it", "linux", nil, regexp.MustCompile(`(?i)\b(red ?hat|rhel|centos|rocky|almalinux|oracle linux|fedora|amazon linux)\b`)},
	{"suse", "SUSE", "linux", nil, regexp.MustCompile(`(?i)\b(open)?suse\b|\bsles\b`)},
	{"windows", "Windows", "", []string{"windows"}, regexp.MustCompile(`(?i)\bwindows\b`)},
	{"macos", "macOS", "", []string{"macos", "mac_os_x", "mac_os"}, regexp.MustCompile(`(?i)\b(mac ?os|os x)\b`)},
	{"ios", "iOS or iPadOS", "", []string{"iphone_os", "ipados", "ios"}, nil},
	{"android", "Android", "", []string{"android"}, regexp.MustCompile(`(?i)\bandroid\b`)},
	{"bsd", "a BSD", "", nil, regexp.MustCompile(`(?i)\b(freebsd|openbsd|netbsd)\b`)},
	{"junos", "Juniper Junos OS", "", nil, regexp.MustCompile(`(?i)\bjunos\b`)},
}

// find is system id, the zero System for an unknown id.
func find(id string) System {
	for _, s := range Systems {
		if s.ID == id {
			return s
		}
	}
	return System{}
}

// Name names system id in a sentence, "" for an unknown id.
func Name(id string) string {
	return find(id).Name
}

// Parent is the system id is a build of, "" for none or an unknown id.
func Parent(id string) string {
	return find(id).Parent
}

// Within says system id is scope or a build of it (alpine within alpine and within linux; linux not within alpine).
func Within(id, scope string) bool {
	for p := id; p != ""; p = Parent(p) {
		if p == scope {
			return true
		}
	}
	return false
}

// In are the systems a text names (an OS name "Ubuntu 26.04.1 LTS", a banner "Ubuntu Linux; protocol 2.0"): whole words, any case,
// in the vocabulary's order.
func In(text string) []string {
	var ids []string
	for _, s := range Systems {
		if s.re != nil && s.re.MatchString(text) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// Specific is ids less every id another of them is a build of: ["linux", "ubuntu"] → ["ubuntu"] ("Ubuntu Linux" says Ubuntu). within
// says whether one id is a build of another (Within, or a caller's extension of it).
func Specific(ids []string, within func(id, scope string) bool) []string {
	var out []string
	for _, id := range ids {
		if !slices.ContainsFunc(ids, func(o string) bool { return o != id && within(o, id) }) {
			out = append(out, id)
		}
	}
	return out
}

// Key is what an OS name says of the system, without its release or edition: the most specific systems it names, joined by ","
// ("Ubuntu 24.04.3 LTS" → "ubuntu", "Microsoft Windows 11 Pro" → "windows"); for a text that names none, its words without numbers
// ("FortiOS 7.2.13" → "fortios"). "" for an empty text.
func Key(os string) string {
	if ids := Specific(In(os), Within); len(ids) > 0 {
		return strings.Join(ids, ",")
	}
	var words []string
	for _, f := range strings.FieldsFunc(strings.ToLower(os), func(r rune) bool { return (r < 'a' || r > 'z') && r < 0x80 }) {
		if len(f) > 1 && !slices.Contains(words, f) {
			words = append(words, f)
		}
	}
	return strings.Join(words, " ")
}
