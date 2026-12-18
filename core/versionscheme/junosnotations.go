package versionscheme

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Junos notations a CVE record uses beyond a plain range of releases. Each is a closed, fully anchored shape; a string that is not exactly
// one of them stays unread (the row then decides nothing), whatever else it resembles:
//
//   - A list of fixed releases after lessThan ("18.4R1-S7, 18.4R3-S2", Branches): Juniper fixes a flaw per maintenance branch, so the list
//     is one stretch per branch, never one bound ("lowest" calls 18.4R3-S1 fixed, "highest" calls 18.4R1-S9 affected). A list of X-D
//     releases has no branch definition and stays unread, and X, F and R releases are never ordered against each other.
//   - A wildcard that is the whole end ("22.2" lessThan "22.2*"), a line named alone ("23.4" with no release) and the prose
//     "12.3 prior to 12.3R11" are words, not releases: they read as Span.Words (affected only).

// Branch is one stretch of a Junos fix list: the first affected release (a line's start or an R release) and the fixed release that ends it.
type Branch struct{ Start, End string }

// junosFixItem is one fixed release of a branch list: release, an optional respin, an optional service release with its own respin.
var junosFixItem = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2})R([0-9]{1,3})(?:\.[0-9]{1,3})?(?:-S([0-9]{1,3})(?:\.[0-9]{1,3})?)?$`)

// Branches reads a Junos fix list per branch: the stretches of the line the list says are affected. The first runs from start (the line's
// start or one of its R releases) to the first fix; each next one from the R release after the branch the fix before it closes to its own
// fix, so a branch between two fixes stays affected ("18.4" with "18.4R1-S7, 18.4R3-S2" is [18.4, 18.4R1-S7) and [18.4R2, 18.4R3-S2)). A
// plain R fix ends its branch before its first release: no stretch of its own when it is the next branch. ok is false unless the list is
// two or more such fixes of one line, start's line, in strictly rising branch order, with a start that is the plain line or a release
// of it before the first fix; any other list (an X-D list, another line, a trailing comma, words) stays as written.
func (s *Scheme) Branches(start, list string) ([]Branch, bool) {
	if s != Junos || !strings.Contains(list, ",") {
		return nil, false
	}
	first, ok := junosParse(start)
	if !ok || first.Variant != "" {
		return nil, false
	}
	var out []Branch
	var line string
	prev := -1
	for i, it := range strings.Split(list, ",") {
		it = strings.TrimSpace(it)
		m := junosFixItem.FindStringSubmatch(it)
		if m == nil {
			return nil, false
		}
		fix, ok := junosParse(it)
		if !ok || fix.Variant != "" || fix.LineStart {
			return nil, false
		}
		r, _ := strconv.Atoi(m[2])
		if i == 0 {
			line = m[1]
			if !slices.Equal(first.Line, fix.Line) {
				return nil, false
			}
			if c, ok := order(first, fix); !ok || c >= 0 {
				return nil, false
			}
			out = append(out, Branch{strings.TrimSpace(start), it})
		} else {
			if m[1] != line || r <= prev {
				return nil, false
			}
			from := line + "R" + strconv.Itoa(prev+1)
			if m[3] != "" || prev+1 != r { // a plain release next to the branch before it fixes that branch from its first release
				out = append(out, Branch{from, it})
			}
		}
		prev = r
	}
	return out, true // two items at least (a comma), the first one always a stretch
}

// lineEndRank places the end of a line after every release of it (Rank is the train inside the line: 0 for Junos's releases).
const lineEndRank = 1 << 30

// lineEnd is the end of a release line: after every release of it, before the next line, no release a vendor ships ("22.2*").
func lineEnd(line []int, variant string) Version {
	name := lineName(line) + "*"
	return Version{Line: slices.Clone(line), Variant: variant, Rank: lineEndRank, Train: name, Label: name, Display: name}
}

var (
	junosWildEnd   = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})\*$`)
	junosPriorTo   = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}) (?:versions )?prior to ([0-9]{1,2}\.[0-9]{1,2}R[0-9]{1,3}(?:\.[0-9]{1,3})?(?:-S[0-9]{1,3}(?:\.[0-9]{1,3})?)?)$`)
	junosPlainLine = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}$`)
)

// junosWords reads the words Juniper's records use where they state no release, in the three closed shapes (see the notes above):
// "22.2" lessThan "22.2*" (from a line's start or one of its R releases, through the whole line), a line named alone (start and
// lessThanOrEqual the same plain line: "23.4"), and the prose "N.N prior to N.NRx" as the version of a row with no range (start and
// lessThanOrEqual the same text). The span is the line's affected stretch: the wildcard and the bare line reach the line's end (an
// included end that is no release, so it names no fix), the prose ends before the release. Words only: Span.Words.
func junosWords(start, endExcl, endIncl string) (Span, bool) {
	start, endExcl, endIncl = strings.TrimSpace(start), strings.TrimSpace(endExcl), strings.TrimSpace(endIncl)
	switch {
	case endIncl == "" && endExcl != "":
		m := junosWildEnd.FindStringSubmatch(endExcl)
		if m == nil || start == "" {
			return Span{}, false
		}
		from, ok := junosParse(start)
		if !ok || from.Variant != "" || !slices.Equal(from.Line, []int{atoi(m[1]), atoi(m[2])}) {
			return Span{}, false
		}
		end := lineEnd(from.Line, "")
		return Span{Start: &from, End: &end, EndIncl: true, Words: true}, true
	case endExcl == "" && endIncl != "" && start == endIncl:
		if junosPlainLine.MatchString(start) {
			from, ok := junosParse(start)
			if !ok || !from.LineStart || from.Variant != "" {
				return Span{}, false
			}
			end := lineEnd(from.Line, "")
			return Span{Start: &from, End: &end, EndIncl: true, Words: true}, true
		}
		m := junosPriorTo.FindStringSubmatch(start)
		if m == nil {
			return Span{}, false
		}
		from, ok1 := junosParse(m[1])
		end, ok2 := junosParse(m[2])
		if !ok1 || !ok2 || !from.LineStart || end.LineStart || end.Variant != "" || !slices.Equal(from.Line, end.Line) {
			return Span{}, false
		}
		return Span{Start: &from, End: &end, Words: true}, true
	}
	return Span{}, false
}
