package versionscheme

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// A generic reader of firmware versions, for the makers that have no scheme of their own here ("1.0.4.152", "V5.5.83 build 190221",
// "1.14b06", "5.21(AAZF.7)C0"). It reads nothing it does not understand and orders only two versions written in the same shape: a
// version of one notation against a bound of another ("1.0.7.81" against "5.21(AAZF.7)C0") is not ordered at all, so the question
// "does it fall in the affected range" is never answered from a guess. No maker has a row of its own.

type tok struct {
	num    uint64
	digits int    // how many digits the number is written with
	word   string // "" for a number
}

const (
	maxToks   = 16
	maxDigits = 12
)

// joinerWords are words a maker writes between the release and its build ("V5.5.83 build 190221", "3.0.6 Build 20200805 Rel.55968"): they
// join groups and are no group themselves.
var joinerWords = map[string]bool{"build": true, "rel": true, "release": true}

func tokens(v string) ([]tok, bool) {
	v = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(v, `\`, "")))
	if len(v) == 0 || len(v) > 64 {
		return nil, false
	}
	if len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	var out []tok
	for i := 0; i < len(v); {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			if j-i > maxDigits {
				return nil, false
			}
			n, err := strconv.ParseUint(v[i:j], 10, 64)
			if err != nil {
				return nil, false
			}
			out = append(out, tok{num: n, digits: j - i})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			if w := v[i:j]; !joinerWords[w] {
				out = append(out, tok{word: w})
			}
			i = j
		case c == '.' || c == '-' || c == '_' || c == ' ' || c == ',' || c == '(' || c == ')' || c == '+':
			i++
		default:
			return nil, false
		}
		if len(out) > maxToks {
			return nil, false
		}
	}
	if !slices.ContainsFunc(out, func(t tok) bool { return t.word == "" }) {
		return nil, false
	}
	return out, true
}

// runs groups consecutive numbers: "1.0.4.152" is one run of four; "1.14b06" is a run, a word, a run.
type run struct {
	nums []uint64
	long bool // its first number is written with codeDigits digits or more: a date or build code ("20170728", "2308214_000565"), no release
	word string
}

// codeDigits is the length from which a run's first number is a date or build code ("20170728", "2308214_000565"), not a release number.
const codeDigits = 6

func runsOf(ts []tok) []run {
	var out []run
	for _, t := range ts {
		switch {
		case t.word != "":
			out = append(out, run{word: t.word})
		case len(out) > 0 && out[len(out)-1].word == "":
			out[len(out)-1].nums = append(out[len(out)-1].nums, t.num)
		default:
			out = append(out, run{nums: []uint64{t.num}, long: t.digits >= codeDigits})
		}
	}
	return out
}

// oneNotation says two versions' runs are written in one notation: the same groups of numbers and letters in the same order, and every run
// of numbers of one kind in both: one number alone in both or several in both, and a date or build code first in both or in neither.
// A single number is never a dotted release ("20170728" against "4.11.2.1": an HP date code is no FutureSmart release), a code with a tail
// is none either ("2308214_000565" against "4.11.2.1"), and dotted runs of different lengths are one notation (the shorter has trailing
// groups left off: "1.0.4" against "1.0.4.152").
func oneNotation(ra, rb []run) bool {
	if len(ra) != len(rb) {
		return false
	}
	for i := range ra {
		if (ra[i].word == "") != (rb[i].word == "") {
			return false
		}
		if ra[i].word != "" {
			continue
		}
		if (len(ra[i].nums) == 1) != (len(rb[i].nums) == 1) || ra[i].long != rb[i].long {
			return false
		}
	}
	return true
}

// Shape is the notation a version is written in: its groups of numbers (N) and of letters (L) in order, build joiners and separators left
// out ("1.0.4.152" and "V5.5.83 build 190221" are "N", "1.14b06" is "NLN", "5.21(AAZF.7)C0" is "NLNLN"). ok is false for a text the
// reader does not understand (no number, a character other than letters, digits and the usual separators, more than sixteen groups).
func Shape(v string) (shape string, ok bool) {
	ts, ok := tokens(v)
	if !ok {
		return "", false
	}
	var sb strings.Builder
	for _, r := range runsOf(ts) {
		if r.word != "" {
			sb.WriteByte('L')
		} else {
			sb.WriteByte('N')
		}
	}
	return sb.String(), true
}

// maxQualifier is the longest group of letters read as a qualifier after a release ("1.20(L)", "2.1a"): a region, branch or build
// letter a maker writes after the release and the device leaves off.
const maxQualifier = 3

// aligned is the two versions' runs, one notation when they are: as written, or with a trailing qualifier one of them writes and the
// other leaves off ("1.20(L)" against "1.23" is read as "1.20" against "1.23"); dropped says one was. The qualifier is never ordered:
// releases that differ are, an equal release with and without it is not (a fix in "9.9.9a" leaves "9.9.9" affected).
func aligned(ra, rb []run) (xa, xb []run, dropped, ok bool) {
	if oneNotation(ra, rb) {
		return ra, rb, false, true
	}
	qual := func(x, y []run) bool {
		if len(x) != len(y)+1 || len(y) == 0 || y[len(y)-1].word != "" {
			return false
		}
		w := x[len(x)-1].word
		return w != "" && len(w) <= maxQualifier && oneNotation(x[:len(x)-1], y)
	}
	switch {
	case qual(ra, rb):
		return ra[:len(ra)-1], rb, true, true
	case qual(rb, ra):
		return ra, rb[:len(rb)-1], true, true
	}
	return nil, nil, false, false
}

// SameShape says whether both versions are understood and written in one notation (oneNotation: their shapes agree, and so do their runs
// of numbers: "20170728" and "4.11.2.1" are both "N" but not one notation), a trailing qualifier one of them leaves off aside (aligned).
func SameShape(a, b string) bool {
	ta, okA := tokens(a)
	tb, okB := tokens(b)
	if !okA || !okB {
		return false
	}
	_, _, _, ok := aligned(runsOf(ta), runsOf(tb))
	return ok
}

// CompareShaped orders two versions of one shape (-1, 0, 1): numbers by value ("1.0.4" is "1.0.4.0"), group by group, with every group of
// letters equal ("5.21(AAZF.7)C0" and "5.21(AAZF.10)C0" are of one train; "AAZF" and "ABCD" are two trains, which no order compares). ok is false
// when either is not understood, they are not one notation (oneNotation), or a group of letters differs.
func CompareShaped(a, b string) (int, bool) {
	ta, okA := tokens(a)
	tb, okB := tokens(b)
	if !okA || !okB {
		return 0, false
	}
	ra, rb, dropped, one := aligned(runsOf(ta), runsOf(tb))
	if !one {
		return 0, false
	}
	for i := range ra {
		if ra[i].word != "" {
			if ra[i].word != rb[i].word {
				return 0, false // another train, region or branch code: codes are names, not numbers, and no order is read from them
			}
			continue
		}
		for j := range max(len(ra[i].nums), len(rb[i].nums)) {
			var x, y uint64
			if j < len(ra[i].nums) {
				x = ra[i].nums[j]
			}
			if j < len(rb[i].nums) {
				y = rb[i].nums[j]
			}
			if c := cmp.Compare(x, y); c != 0 {
				return c, true
			}
		}
	}
	return 0, !dropped // an equal release with a qualifier on one side only: not ordered
}
