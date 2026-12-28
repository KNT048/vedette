package versionscheme

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// PreRelease are the words of a build before its release, the earliest stage lowest; PostRelease those of one after it.
var (
	PreRelease = map[string]int{
		"dev": 1, "snapshot": 1, "nightly": 1, "canary": 1, "unstable": 1, "alpha": 2, "beta": 3, "milestone": 3, "eap": 3, "pre": 4, "preview": 4,
		"insider": 4, "rc": 5, "cr": 5,
	}
	PostRelease = map[string]bool{
		"p": true, "pl": true, "patch": true, "sp": true, "update": true, "u": true, "hotfix": true, "hf": true, "h": true, "rev": true, "r": true, "post": true,
	}
)

// FirstBuild after a release's numbers is the first build of it, before every alpha and beta: the lowest pre-release of semantic versions ("1.27.0-0"
// before "1.27.0-rc.1"), as a range starts at a release with all its builds.
const FirstBuild = "-0"

// stagedRelease is a release's numbers and one word of a stage after them, with its count ("3.13.0a1", "5.0.0-rc.16", "2.5.0p21", "2026.4.1 HF3"),
// or a word of build metadata ("11.6.14+security-04").
var stagedRelease = regexp.MustCompile(`^[vV]?([0-9]+(?:\.[0-9]+)*)(?:([-._~+ ]?)([A-Za-z]+)[-._ ]?([0-9]{0,9}))?$`)

// numberedBuild is a release's numbers and those of a build of it after a hyphen or an underscore ("12.4.3-03434", "26.04.28-02", "14.1-73.37",
// "7.6-20260930064910").
var numberedBuild = regexp.MustCompile(`^[vV]?([0-9]+(?:\.[0-9]+)*)([-_])([0-9]{1,18}(?:\.[0-9]{1,18})*)$`)

// CompareStage orders two builds of one release by their stage ("3.13.0a1" before "3.13.0a3" before "3.13.0" before "3.13.0p1") or their
// number ("12.4.3-03245" before "12.4.3-03434"), as the comparison of an installed version orders them. ok is false when their numbers
// differ or either is written in another way.
func CompareStage(a, b string) (order int, ok bool) {
	if p, q := numberedBuild.FindStringSubmatch(a), numberedBuild.FindStringSubmatch(b); p != nil && q != nil && p[2] == q[2] && numbersOf(p[1]) == numbersOf(q[1]) {
		m, n := strings.Split(p[3], "."), strings.Split(q[3], ".")
		return slices.CompareFunc(m, n, func(s, t string) int {
			i, _ := strconv.Atoi(s)
			j, _ := strconv.Atoi(t)
			return cmp.Compare(i, j)
		}), len(m) == len(n)
	}
	restA, firstA := firstBuildOf(a)
	restB, firstB := firstBuildOf(b)
	x, y := stagedRelease.FindStringSubmatch(restA), stagedRelease.FindStringSubmatch(restB)
	if x == nil || y == nil || numbersOf(x[1]) != numbersOf(y[1]) {
		return 0, false
	}
	class, sub, num, okA := stageOf(x)
	classB, subB, numB, okB := stageOf(y)
	if firstA {
		class = -1
	}
	if firstB {
		classB = -1
	}
	if !okA || !okB {
		return 0, false
	}
	return cmp.Or(cmp.Compare(class, classB), cmp.Compare(sub, subB), cmp.Compare(num, numB)), true
}

// firstBuildOf is the release text s names the first build of (FirstBuild), s itself when it names another.
func firstBuildOf(s string) (release string, ok bool) {
	rest, ok := strings.CutSuffix(s, FirstBuild)
	if !ok || strings.Trim(strings.TrimLeft(rest, "vV"), "0123456789.") != "" {
		return s, false
	}
	return rest, true
}

// numbersOf is a release's numbers without the zeros at its end ("3.13.0" is 3.13).
func numbersOf(s string) string {
	parts := strings.Split(s, ".")
	for i, p := range parts {
		if parts[i] = strings.TrimLeft(p, "0"); parts[i] == "" {
			parts[i] = "0"
		}
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, ".")
}

// stageOf is the place of a match of stagedRelease around its release: before it (-1, by stage), the release (0), after it (1).
func stageOf(m []string) (class, sub, num int, ok bool) {
	word := strings.ToLower(m[3])
	num, _ = strconv.Atoi(m[4])
	switch letter := m[2] == "" && m[4] == ""; {
	case word == "":
		return 0, 0, 0, true
	case m[2] == "+": // a build of the release, after it
		return 1, 0, num, true
	case letter && len(word) == 1: // a letter release: "1.1.1w", and after "z" "1.1.1za"
		return 1, 1, int(word[0]-'a') + 1, true
	case letter && len(word) == 2 && word[0] == 'z':
		return 1, 1, 26 + int(word[1]-'a') + 1, true
	case word == "a" && m[4] != "":
		return -1, PreRelease["alpha"], num, true
	case word == "b" && m[4] != "":
		return -1, PreRelease["beta"], num, true
	case word == "m" && m[4] != "" && m[2] != "":
		return -1, PreRelease["milestone"], num, true
	case PreRelease[word] > 0:
		return -1, PreRelease[word], num, true
	case PostRelease[word]:
		return 1, 0, num, true
	}
	return 0, 0, 0, false
}
