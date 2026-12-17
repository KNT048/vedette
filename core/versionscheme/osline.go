package versionscheme

import (
	"regexp"
	"strconv"
	"strings"
)

// The operating-system lines a device states about itself in its maker's own scheme and that no network-os row reads yet (PAN-OS with
// its hotfix, Synology DSM with its update, NetScaler with its build, TP-Link's switch firmware): an OS text "<name> <version>" is
// read into its line and a version of that line, so a later reading of the same line orders against an older one by the maker's scheme
// and not by the first run of digits in the text. A line is one product name, whichever way a source writes it (a maker's name before
// the product is one of the line's names): OSLineNames lists them.

type osLine struct {
	key   string
	names []string // lower case; the longest first
	parse func(version string) (Version, bool)
}

var osLines = []osLine{
	{"pan-os", []string{"palo alto networks pan-os", "pan-os"}, panosParse},
	{"dsm", []string{"synology dsm", "dsm"}, dsmOS},
	{"netscaler", []string{"citrix netscaler", "netscaler"}, netscalerOS},
	{"tp-link firmware", []string{"tp-link firmware"}, tplinkParse},
}

// OSLineNames are the names, lower case, under which the line key is read (key "pan-os": "pan-os" and "palo alto networks pan-os").
func OSLineNames() map[string][]string {
	out := map[string][]string{}
	for _, l := range osLines {
		out[l.key] = append([]string(nil), l.names...)
	}
	return out
}

// OSLine reads an OS text of one of the lines: the line's key and the version, as the line's scheme reads it. ok is false for a text of
// no such line, a version the scheme does not read, or the start of a line ("DSM 7.2" names no release).
func OSLine(text string) (line string, v Version, ok bool) {
	t := strings.TrimSpace(text)
	if len(t) > 100 {
		return "", Version{}, false
	}
	for _, l := range osLines {
		for _, n := range l.names {
			if len(t) <= len(n) || t[len(n)] != ' ' || !strings.EqualFold(t[:len(n)], n) {
				continue
			}
			v, ok := l.parse(strings.TrimSpace(t[len(n)+1:]))
			if !ok || v.LineStart {
				return "", Version{}, false
			}
			return l.key, v, true
		}
	}
	return "", Version{}, false
}

// CompareOSLine orders two OS texts of one line (-1, 0, 1); ok is false when either is of no line, they are of two lines, or the
// scheme does not compare them (two NetScaler variants).
func CompareOSLine(a, b string) (c int, ok bool) {
	la, va, ok1 := OSLine(a)
	lb, vb, ok2 := OSLine(b)
	if !ok1 || !ok2 || la != lb {
		return 0, false
	}
	return Compare(va, vb)
}

func dsmOS(s string) (Version, bool)       { return SynologyDSM.Parse(s) }
func netscalerOS(s string) (Version, bool) { return NetScaler.Parse(s) }

// PAN-OS writes release x.y.z and, after a hotfix, -hN: NVD's CPE version is x.y.z and its update field hN ("10.2.3:h11"). The
// release is the line (x.y) and the place inside it (z, then the hotfix; no hotfix is before hotfix 1: 10.1.14 < 10.1.14-h1 < 10.1.15).
var panosRelease = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,2})(?:-h([0-9]{1,3}))?$`)

func panosParse(s string) (Version, bool) {
	m := panosRelease.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	line, patch, hotfix := []int{atoi(m[1]), atoi(m[2])}, atoi(m[3]), 0
	label := s
	if m[4] != "" {
		hotfix = atoi(m[4])
	}
	return Version{Line: line, Build: []int{patch, hotfix}, Train: lineName(line), Label: label, Display: label}, true
}

// TP-Link's switch firmware is "3.0.6 Build 20200805 Rel.55968": the release x.y.z, the build date and the release number of that
// build. Within a line (x.y) the place is z, then the date, then the number.
var tplinkRelease = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,2}) build ([0-9]{8}) rel\.([0-9]{4,6})$`)

func tplinkParse(s string) (Version, bool) {
	m := tplinkRelease.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return Version{}, false
	}
	line := []int{atoi(m[1]), atoi(m[2])}
	label := m[1] + "." + m[2] + "." + m[3] + " Build " + m[4] + " Rel." + strconv.Itoa(atoi(m[5]))
	return Version{Line: line, Build: []int{atoi(m[3]), atoi(m[4]), atoi(m[5])}, Train: lineName(line), Label: label, Display: label}, true
}
