package versionscheme

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// A program's list entry often states its release twice: in its name, as its maker publishes it ("Acme Studio 2024.3.1"), and as the
// version Windows shows, which a maker may write in another way: a build number of the release (243.21565.193), the installer's short
// form of a longer release (1.15.29830 of 1.15.0.29830), a patch level packed with other digits (2.6.1401 of 2.6.14-I001), or a placeholder (1.0.0.0). Vulnerability
// data names the published release, so that is the version to compare.

// namedRelease is a dotted release in a name: a word of its own, a "v" before it allowed, a tag after it left out ("2.6.14-I001").
var namedRelease = regexp.MustCompile(`(?i)(?:^|[\s(_-])v?(\d{1,4}(?:\.\d{1,9}){1,3})(?:[-+][0-9a-z.+_-]*)?(?:$|[\s),])`)

// nameNote is a note in parentheses: a release inside one is another program's ("CUDA 11.8"), unless it is all the note says.
var nameNote = regexp.MustCompile(`\([^()]*\)`)

// Named is the release program name states when version, the one reported with it, is empty, a placeholder or that release in another
// writing; else version as it is. A name's release that is merely another one than the reported (a name an update left behind) changes
// nothing.
func Named(name, version string) string {
	name = nameNote.ReplaceAllStringFunc(name, func(n string) string {
		if m := namedRelease.FindStringSubmatch(n); m != nil && m[1] == strings.Trim(n, "()vV ") {
			return " " + m[1] + " "
		}
		return " "
	})
	at := namedRelease.FindAllStringSubmatch(name, -1)
	if len(at) != 1 { // none, or two: which of them is the program's is not said
		return version
	}
	rel := at[0][1]
	n, r := numbers(rel), numbers(strings.TrimSpace(version))
	if len(r) == 0 {
		if strings.TrimSpace(version) == "" {
			return rel
		}
		return version
	}
	if placeholder(r) && !placeholder(n) {
		return rel
	}
	if n[0] >= 1990 && n[0] < 2100 && r[0] < 1000 { // the release is numbered by its year, the reported version is not
		if r[0] == n[0]-2000 && len(r) > len(n) && samePrefix(r[1:], n[1:]) {
			return "20" + strings.TrimSpace(version) // the same numbers without the century, and more of them
		}
		return rel
	}
	if len(n) < 3 || len(r) < 2 {
		return version
	}
	for i := range min(len(n), len(r)) {
		if n[i] == r[i] {
			continue
		}
		if i > 0 && r[i] >= 100 && r[i] >= 10*max(n[i], 1) { // the parts from here on are packed into one number
			return rel
		}
		return version
	}
	return version
}

// namedStage is a release in a program's name with the word that makes it an early build of that release ("11.0.0 Preview 7", "5.2 Beta 3").
var namedStage = regexp.MustCompile(`(?i)(?:^|[\s(_-])v?(\d{1,4}(?:\.\d{1,9}){1,3})[\s._-]*(alpha|beta|preview|rc|release candidate)[\s._-]*(\d{0,3})(?:$|[\s),.])`)

// NamedStage is the early build program name says it is, when version, the one reported with it, is that release and leaves the stage out
// ("Microsoft .NET Runtime - 11.0.0 Preview 7 (arm64)" at 11.0.0.36331 is "11.0.0-preview.7"); else "".
func NamedStage(name, version string) string {
	m := namedStage.FindStringSubmatch(name)
	if m == nil || strings.ContainsFunc(version, unicode.IsLetter) {
		return ""
	}
	rel, got := numbers(m[1]), numbers(strings.TrimSpace(version))
	if len(got) < len(rel) || !slices.Equal(got[:len(rel)], rel) {
		return ""
	}
	stage := strings.ToLower(m[2])
	if stage == "release candidate" {
		stage = "rc"
	}
	if m[3] != "" {
		stage += "." + m[3]
	}
	return m[1] + "-" + stage
}

// numbers are the dotted numbers a version starts with; none when it does not start with one.
func numbers(v string) (out []int) {
	for p := range strings.SplitSeq(v, ".") {
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		x, err := strconv.Atoi(p[:end])
		if err != nil {
			break
		}
		out = append(out, x)
		if end < len(p) {
			break
		}
	}
	return out
}

func samePrefix(long, short []int) bool {
	for i, x := range short {
		if long[i] != x {
			return false
		}
	}
	return true
}

// placeholder is a version an installer writes when nobody set one: 0, 0.0.0, 1.0.0.0.
func placeholder(v []int) bool {
	if len(v) == 0 || v[0] > 1 || v[0] == 1 && len(v) < 4 {
		return false
	}
	for _, x := range v[1:] {
		if x != 0 {
			return false
		}
	}
	return true
}
