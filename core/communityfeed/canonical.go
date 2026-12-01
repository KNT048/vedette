package communityfeed

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/versionscheme"
)

// schemeRule is the rule of the canonical form this package writes for every scheme: raise it (and the receivers with it) when a
// canonical form changes.
const schemeRule = "/1"

// Schemes is every scheme an item may name, sorted: the generic dotted scheme and each version scheme of the product catalogue
// (core/versionscheme), "<name>/1".
func Schemes() []string {
	out := []string{SchemeDotted}
	for _, n := range versionscheme.Names() {
		out = append(out, n+schemeRule)
	}
	slices.Sort(out)
	return out
}

// KnownScheme says whether an item may name scheme.
func KnownScheme(scheme string) bool {
	if scheme == SchemeDotted {
		return true
	}
	name, ok := strings.CutSuffix(scheme, schemeRule)
	if !ok {
		return false
	}
	_, ok = versionscheme.Lookup(name)
	return ok
}

// CanonicalVersion is the canonical form of a version bound v in scheme: the one spelling of a release that every box writes, so two
// boxes that read the same page write and group the same fact. ok is false when v is not a release the scheme reads (or the scheme is
// not one of Schemes): such a bound is never sent, never guessed. "0" (every release before the range's end) is canonical in every
// scheme.
//
// "dotted/1" is the generic notation, ordered as the box compares versions of a product with no version scheme: numbers and dots, in
// lower case, with leading zeros and a "v" or "version" before them dropped, then at most one of:
//   - an OpenSSL letter release right after the numbers: "1.1.1n", "1.1.1za";
//   - a pre-release: "-alpha", "-beta", "-rc", "-pre", "-preview", "-dev", "-snapshot", "-nightly", "-cr" with an optional number
//     ("2.4.0-RC.1", "2.4.0rc1" and "2.4.0~rc1" are "2.4.0-rc1"; "1.0a1" is "1.0-alpha1", "1.0b2" "1.0-beta2");
//   - a patch: "p", "pl" or "patch" and its number ("4.3p30", "4.3-p30", "4.3 patch 30" and "4.3pl30" are "4.3p30"; never "4.3.30":
//     the box orders a patch after its release, before the next number, so "9.8p2" is before "9.8.1");
//   - a hotfix ("10.2.9-h1": "h", "hf", "hotfix") or a service pack ("-sp2") and its number;
//   - a build or revision of numbers ("2.4.0-1", "1.8.0_351", "13.1-49.13", "7.0.0+5": "-" and the numbers with dots).
//
// Anything else (an epoch, a milestone such as "9.0.0.M1", a word the box does not order, text around the version) is not
// canonical in dotted/1. A named scheme writes the vendor's notation as core/versionscheme reads it: "vmware-esxi/1"
// "ESXi80U3d-24585383", "ESXi-9.0.2.100-25595025" (VMware's "9.0.2.0100" without its leading zero) or a line "8.0";
// "synology-dsm/1" "7.2.1-69057-5", "7.2.1" or "7.2-64570" (Synology's "7.2.0" is the line "7.2"); "citrix-netscaler/1"
// "14.1-73.37" or "14.1" (the FIPS and NDcPP line has no spelling without a space: not canonical); "juniper-junos/1" "21.4R3-S5.4",
// "15.1X49-D200", "22.4R3-S2-EVO" or a line "21.4"; "java/1" "1.8.0_491" (with "-b33"), "17.0.10" or a line "8"; "linux-kernel/1"
// "6.1.149", "6.17".
func CanonicalVersion(scheme, v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 100 {
		return "", false
	}
	if v == "0" {
		if !KnownScheme(scheme) {
			return "", false
		}
		return "0", true
	}
	v = dropVersionWord(v)
	var out string
	var ok bool
	if scheme == SchemeDotted {
		out, ok = canonicalDotted(v)
	} else if name, cut := strings.CutSuffix(scheme, schemeRule); cut {
		if s, found := versionscheme.Lookup(name); found {
			out, ok = canonicalNamed(s, v)
		}
	}
	if !ok || !versionRE.MatchString(out) {
		return "", false
	}
	return out, true
}

// versionWord is a "v" or "version" before the numbers ("v2.3.1", "Version 4.3.30").
var versionWord = regexp.MustCompile(`^(?i:version\s*|v)([0-9].*)$`)

func dropVersionWord(v string) string {
	if m := versionWord.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return v
}

var (
	// dottedRE: the numbers, then one qualifier: letters right after them (an OpenSSL letter release, "a1"/"b2" pre-releases), or a
	// word after a separator, with its number.
	dottedRE = regexp.MustCompile(`^([0-9]{1,18}(?:\.[0-9]{1,18}){0,15})(?:([a-z]{1,2})|([a-z]{1,2})([0-9]{1,18})|[-_. ~]?([a-z]{1,9})[-_. ]?([0-9]{0,18})|[-_+]([0-9]{1,18}(?:[._-][0-9]{1,18}){0,7}))?$`)
	preWords = map[string]string{"alpha": "alpha", "beta": "beta", "rc": "rc", "pre": "pre", "preview": "preview", "dev": "dev",
		"snapshot": "snapshot", "nightly": "nightly", "cr": "cr"}
	postWords = map[string]string{"p": "p", "pl": "p", "patch": "p", "h": "-h", "hf": "-h", "hotfix": "-h", "sp": "-sp"}
)

// canonicalDotted writes v as dotted/1 (CanonicalVersion).
func canonicalDotted(v string) (string, bool) {
	m := dottedRE.FindStringSubmatch(strings.ToLower(strings.Join(strings.Fields(v), " ")))
	if m == nil {
		return "", false
	}
	out := numbers(m[1], ".")
	switch {
	case m[2] != "": // a letter release: one letter, or "z" and one (OpenSSL after "z")
		if len(m[2]) == 2 && m[2][0] != 'z' {
			return "", false
		}
		return out + m[2], true
	case m[3] != "": // letters then a number right after the numbers: "1.0a1", "4.3p30", "1.0rc1"
		return qualified(out, m[3], m[4], true)
	case m[5] != "":
		return qualified(out, m[5], m[6], false)
	case m[7] != "": // a build or revision
		return out + "-" + numbers(m[7], "._-"), true
	}
	return out, true
}

// qualified writes the release out with the qualifier word w and its number n. attached: the word followed the numbers directly.
func qualified(out, w, n string, attached bool) (string, bool) {
	if attached && (w == "a" || w == "b") && n != "" {
		w = map[string]string{"a": "alpha", "b": "beta"}[w]
	}
	num := ""
	if n != "" {
		num = strconv.FormatUint(mustUint(n), 10)
	}
	if pre, ok := preWords[w]; ok {
		return out + "-" + pre + num, true
	}
	if post, ok := postWords[w]; ok && num != "" {
		return out + post + num, true
	}
	return "", false
}

// numbers writes the numbers of s (split at any of seps) without leading zeros, joined by dots.
func numbers(s, seps string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(seps, r) })
	for i, p := range parts {
		parts[i] = strconv.FormatUint(mustUint(p), 10)
	}
	return strings.Join(parts, ".")
}

func mustUint(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

// canonicalNamed writes v in a version scheme's own notation, by what the scheme reads of it: the written form must read back as the
// same release (or line start) in the scheme.
func canonicalNamed(s *versionscheme.Scheme, v string) (string, bool) {
	ver, ok := s.Parse(v)
	if !ok {
		if ver, ok = s.Release(v); !ok {
			return "", false
		}
	}
	ver = oneSpelling(s.Name, ver)
	out, ok := writeNamed(s.Name, ver)
	if !ok {
		return "", false
	}
	back, ok := s.Parse(out)
	back = oneSpelling(s.Name, back)
	if !ok || !sameRelease(back, ver) {
		return "", false
	}
	return out, true
}

// oneSpelling is a release of a scheme the vendor writes two ways reduced to one: DSM's line "7.2.0" is the line "7.2" (Synology's own
// name; "7.2.0-64570" is "7.2-64570").
func oneSpelling(name string, v versionscheme.Version) versionscheme.Version {
	if name == "synology-dsm" && len(v.Line) == 3 && v.Line[2] == 0 {
		v.Line = slices.Clone(v.Line[:2])
	}
	return v
}

func sameRelease(a, b versionscheme.Version) bool {
	c, ok := versionscheme.Compare(a, b)
	return ok && c == 0 && a.LineStart == b.LineStart && a.Variant == b.Variant && a.Patch == b.Patch && a.Rank == b.Rank
}

// writeNamed writes a release of the named scheme in its canonical form.
func writeNamed(name string, v versionscheme.Version) (string, bool) {
	line := joinInts(v.Line, ".")
	build := func(i int) int {
		if i < len(v.Build) {
			return v.Build[i]
		}
		return 0
	}
	switch name {
	case "vmware-esxi":
		switch {
		case v.LineStart:
			return line, true
		case len(v.Line) == 2 && v.Line[0] >= 9: // 9.0 on: the release's version, its numbers without leading zeros ("9.0.2.0100" and
			// "9.0.2.100" are one release), then the build
			return "ESXi-" + numbers(v.Label, ".") + "-" + strconv.Itoa(build(0)), true
		case len(v.Line) == 2:
			out := "ESXi" + joinInts(v.Line, "")
			if v.Rank > 0 {
				out += "U" + strconv.Itoa(v.Rank)
			}
			letter := strings.TrimPrefix(v.Label, v.Train) // esxiVersion's label: the train, then the patch letters
			return out + letter + "-" + strconv.Itoa(build(0)), true
		}
	case "synology-dsm":
		if v.LineStart {
			return line, true
		}
		out := line + "-" + strconv.Itoa(build(0))
		if build(1) > 0 {
			out += "-" + strconv.Itoa(build(1))
		}
		return out, true
	case "citrix-netscaler":
		if v.Variant != "" {
			return "", false
		}
		if v.LineStart {
			return line, true
		}
		return line + "-" + strconv.Itoa(build(0)) + "." + strconv.Itoa(build(1)), true
	case "juniper-junos":
		x, evo := junosVariant(v.Variant)
		if v.LineStart {
			return line + x + evo, true
		}
		var out string
		switch {
		case x != "" && x != "F": // X<n>-D<m>[.<k>]
			out = line + x + "-D" + strconv.Itoa(build(0))
			if build(1) > 0 {
				out += "." + strconv.Itoa(build(1))
			}
		default: // R<n>[-S<m>][.<k>]; F for the 15.1 F releases
			kind := "R"
			if x == "F" {
				kind = "F"
			}
			out = line + kind + strconv.Itoa(build(0))
			if build(1) > 0 {
				out += "-S" + strconv.Itoa(build(1))
			}
			if build(2) > 0 {
				out += "." + strconv.Itoa(build(2))
			}
		}
		return out + evo, true
	case "java":
		f := v.Line[0]
		if v.LineStart {
			return strconv.Itoa(f), true
		}
		if f <= 8 {
			out := "1." + strconv.Itoa(f) + ".0_" + strconv.Itoa(build(1))
			if v.Patch > 0 {
				out += "-b" + strconv.Itoa(v.Patch)
			}
			return out, true
		}
		place := slices.Clone(v.Build)
		for len(place) > 2 && place[len(place)-1] == 0 {
			place = place[:len(place)-1]
		}
		return strconv.Itoa(f) + "." + joinInts(place, "."), true
	case "linux-kernel":
		if len(v.Build) == 1 && v.Build[0] == 0 {
			return line, true // "6.17", the mainline release (its place is 0)
		}
		return line + "." + joinInts(v.Build, "."), true
	}
	return "", false
}

// junosVariant splits a Junos line's variant ("X49", "EVO", "X49 EVO", "F") into the part written after the line and "-EVO".
func junosVariant(variant string) (x, evo string) {
	x, rest, _ := strings.Cut(variant, " ")
	if x == "EVO" {
		return "", "-EVO"
	}
	if rest == "EVO" {
		evo = "-EVO"
	}
	return x, evo
}

func joinInts(n []int, sep string) string {
	parts := make([]string, len(n))
	for i, x := range n {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, sep)
}
