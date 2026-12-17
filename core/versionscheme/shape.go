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
	num  uint64
	word string // "" for a number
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
			out = append(out, tok{num: n})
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
	word string
}

func runsOf(ts []tok) []run {
	var out []run
	for _, t := range ts {
		switch {
		case t.word != "":
			out = append(out, run{word: t.word})
		case len(out) > 0 && out[len(out)-1].word == "":
			out[len(out)-1].nums = append(out[len(out)-1].nums, t.num)
		default:
			out = append(out, run{nums: []uint64{t.num}})
		}
	}
	return out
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

// SameShape says whether both versions are understood and written in one notation.
func SameShape(a, b string) bool {
	sa, okA := Shape(a)
	sb, okB := Shape(b)
	return okA && okB && sa == sb
}

// CompareShaped orders two versions of one shape (-1, 0, 1): numbers by value ("1.0.4" is "1.0.4.0"), group by group, with every group of
// letters equal ("5.21(AAZF.7)C0" and "5.21(AAZF.10)C0" are of one train; "AAZF" and "ABCD" are two trains, which no order compares). ok is false
// when either is not understood, they differ in shape, or a group of letters differs.
func CompareShaped(a, b string) (int, bool) {
	ta, okA := tokens(a)
	tb, okB := tokens(b)
	if !okA || !okB {
		return 0, false
	}
	ra, rb := runsOf(ta), runsOf(tb)
	if len(ra) != len(rb) {
		return 0, false
	}
	for i := range ra {
		if (ra[i].word == "") != (rb[i].word == "") {
			return 0, false
		}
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
	return 0, true
}
