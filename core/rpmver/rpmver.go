// Package rpmver orders RPM package versions: "epoch:version-release" ("1:1.20.1-14.el9_2.1"), compared as rpm itself compares them
// (rpmvercmp: the epoch as a number first, then the version, then the release, each cut into runs of digits and runs of letters, a
// run of digits newer than a run of letters, "~" older than anything and "^" newer than the end of the other version but older than any
// other run). A pure function on text a device or a feed sent: a version of another shape is refused, never guessed.
package rpmver

import (
	"strings"
)

// EVR is a parsed RPM version.
type EVR struct {
	Epoch   string // digits, "0" when the version names none
	Version string
	Release string // "" when the version names none
}

// maxLen bounds a version read from a device or a feed.
const maxLen = 200

// Parse reads "epoch:version-release", "version-release" or "version" (epoch 0); ok is false for an empty version, a non-numeric
// epoch, a character rpm never writes in a version (space, control, ':' or '-' where they cannot stand) or a text longer than 200 bytes.
func Parse(s string) (EVR, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxLen {
		return EVR{}, false
	}
	var e EVR
	e.Epoch = "0"
	if i := strings.IndexByte(s, ':'); i >= 0 {
		ep := s[:i]
		if ep == "" || strings.Trim(ep, "0123456789") != "" {
			return EVR{}, false
		}
		e.Epoch = strings.TrimLeft(ep, "0")
		if e.Epoch == "" {
			e.Epoch = "0"
		}
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		e.Version, e.Release = s[:i], s[i+1:]
		if e.Release == "" {
			return EVR{}, false
		}
	} else {
		e.Version = s
	}
	if e.Version == "" || !valid(e.Version) || !valid(e.Release) {
		return EVR{}, false
	}
	return e, true
}

// valid says a version or release holds only what rpm writes there: printable ASCII, no space, ':' or '-'.
func valid(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c > '~' || c == ':' || c == '-' {
			return false
		}
	}
	return true
}

// String is the version as "epoch:version-release" ("epoch:version" without a release).
func (e EVR) String() string {
	out := e.Epoch + ":" + e.Version
	if e.Release != "" {
		out += "-" + e.Release
	}
	return out
}

// Compare orders a and b: -1, 0 or 1. The epoch decides first (as numbers), then the version, then the release; a release only one
// side names does not decide (rpm reads a version without a release as any release of it).
func Compare(a, b EVR) int {
	if c := compareNum(a.Epoch, b.Epoch); c != 0 {
		return c
	}
	if c := Vercmp(a.Version, b.Version); c != 0 {
		return c
	}
	if a.Release == "" || b.Release == "" {
		return 0
	}
	return Vercmp(a.Release, b.Release)
}

// CompareStrings parses and compares two versions; ok is false when either does not parse.
func CompareStrings(a, b string) (int, bool) {
	x, ok1 := Parse(a)
	y, ok2 := Parse(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return Compare(x, y), true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// compareNum orders two runs of digits as numbers, whatever their length.
func compareNum(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	switch {
	case len(a) != len(b):
		if len(a) < len(b) {
			return -1
		}
		return 1
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Vercmp orders two version (or release) strings as rpm's rpmvercmp does: -1, 0 or 1.
func Vercmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isDigit(a[i]) && !isAlpha(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isDigit(b[j]) && !isAlpha(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		// "~" sorts before everything, the end of the version included
		if i < len(a) && a[i] == '~' || j < len(b) && b[j] == '~' {
			if i >= len(a) || a[i] != '~' {
				return 1
			}
			if j >= len(b) || b[j] != '~' {
				return -1
			}
			i, j = i+1, j+1
			continue
		}
		// "^" sorts after the end of the other version, before any other run
		if i < len(a) && a[i] == '^' || j < len(b) && b[j] == '^' {
			if i >= len(a) {
				return -1
			}
			if j >= len(b) {
				return 1
			}
			if a[i] != '^' {
				return 1
			}
			if b[j] != '^' {
				return -1
			}
			i, j = i+1, j+1
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		si, sj := i, j
		num := isDigit(a[i])
		if num {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		if sj == j { // runs of different kinds: a run of digits is newer than a run of letters
			if num {
				return 1
			}
			return -1
		}
		var c int
		if num {
			c = compareNum(a[si:i], b[sj:j])
		} else {
			c = strings.Compare(a[si:i], b[sj:j])
		}
		if c != 0 {
			return c
		}
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i >= len(a):
		return -1
	}
	return 1
}
