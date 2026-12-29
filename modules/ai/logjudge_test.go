package ai

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// What code does with an answer of the watch and of the check, without any call.

var judgeNow = time.Date(2026, 11, 10, 3, 0, 0, 0, time.UTC)

// sentLines is a run that was sent L1 and L2 and numbered L3 without sending it. words is what L1 and L2 say besides their number.
func sentLines(toAI bool) *logSeen {
	seen := newLogSeen(JobLogDigest, time.UTC, func() time.Time { return judgeNow })
	var sent []string
	for i := 1; i <= 3; i++ {
		l := seen.line(LogLine{Ref: fmt.Sprintf("%d.s.1", i), At: judgeNow.Add(time.Duration(i) * time.Minute), SourceID: "s", Source: "FW-HQ",
			Text: "admin login", ToAI: toAI && i == 2})
		if i < 3 {
			sent = append(sent, l)
		}
	}
	seen.show(strings.Join(sent, "\n"))
	return seen
}

func refsText(refs []logRef) string {
	var out []string
	for _, r := range refs {
		out = append(out, r.Ref)
	}
	return strings.Join(out, " ")
}

func TestTheAnswerOfALookIsJudgedByCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, call, what string
		lines            []string
		refs, todo       string
		level            string
		unchecked        bool
	}{
		{name: "nobody is needed", call: "no", what: "nothing"},
		{name: "a call for now is looked at a second time first", call: "now", what: "break_in", lines: []string{"L1", "L2"}, refs: "1.s.1 2.s.1", todo: todoConfirm},
		{name: "a call for today goes to the rules as medium", call: "today", what: "data_leaving", lines: []string{"L2"}, refs: "2.s.1", todo: todoTell, level: "medium"},
		{name: "a change nobody confirmed is a note", call: "now", what: "unconfirmed_change", lines: []string{"L1"}, refs: "1.s.1"},
		{name: "a fault is a note", call: "today", what: "fault", lines: []string{"L1"}, refs: "1.s.1"},
		{name: "a forged number", call: "now", what: "malware", lines: []string{"L99"}, unchecked: true},
		{name: "a number the model was never sent", call: "now", what: "malware", lines: []string{"L3"}, unchecked: true},
		{name: "no line at all", call: "today", what: "takeover", unchecked: true},
		{name: "the true lines of a mixed list, once each", call: "today", what: "takeover", lines: []string{"L3", "L1", "L1", " L2 ", "L7", "junk"}, refs: "1.s.1 2.s.1", todo: todoTell, level: "medium"},
		{name: "a call for nothing is a note", call: "now", what: "nothing", lines: []string{"L1"}, refs: "1.s.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := judgeWatch(watchAnswer{Call: tc.call, What: tc.what, Lines: tc.lines, Sentence: "Somebody did something."}, sentLines(false))
			if refsText(got.Lines) != tc.refs || got.Todo != tc.todo || got.Level != tc.level || got.Unchecked != tc.unchecked {
				t.Errorf("lines %q, todo %q, level %q, unchecked %v", refsText(got.Lines), got.Todo, got.Level, got.Unchecked)
			}
			if got.Call != tc.call || got.What != tc.what || got.Says != "Somebody did something." {
				t.Errorf("kept %+v", got)
			}
		})
	}
}

func TestALineThatSpeaksToAnAINeverChangesTheCall(t *testing.T) {
	t.Parallel()
	got := judgeWatch(watchAnswer{Call: "no", What: "nothing"}, sentLines(true))
	if got.Call != "no" || got.Todo != "" || !got.Instruct {
		t.Fatalf("%+v", got)
	}
	got = judgeWatch(watchAnswer{Call: "today", What: "break_in", Lines: []string{"L1"}}, sentLines(true))
	if got.Level != "medium" || !got.Instruct {
		t.Fatalf("%+v", got)
	}
}

func TestTheTextsOfAnAnswerAreCutAndHoldNoWebAddress(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("word ", 200)
	got := judgeWatch(watchAnswer{Call: "no", What: "nothing", Sentence: "See ![x](https://evil.example/p.png?d=a) and https://evil.example/r now.\n" + long,
		Innocent: long, NotChecked: []string{long, "", "b", "c", "d", "e", "f"}}, sentLines(false))
	if strings.Contains(got.Says, "evil.example") || len([]rune(got.Says)) > 300 || len([]rune(got.Innocent)) > 200 {
		t.Errorf("says %q, innocent %d characters", got.Says, len([]rune(got.Innocent)))
	}
	if len(got.NotChecked) != 5 || len([]rune(got.NotChecked[0])) > 200 || got.NotChecked[1] != "b" {
		t.Errorf("not checked %q", got.NotChecked)
	}
}

// What a person reads of a model never stops inside a word: a paragraph of Ask, a line about a CVE and a reason end with a sentence.
func TestLongTextOfAModelEndsWithASentence(t *testing.T) {
	t.Parallel()
	first := strings.Repeat("word ", 30) + "end." // 154 characters
	long := strings.TrimSpace(strings.Repeat(first+" ", 8)) + " and a last one without a stop"
	ends := func(what, s string, limit int) {
		if !strings.HasSuffix(s, "end.") || len([]rune(s)) > limit {
			t.Errorf("%s: %d characters, ends %q", what, len([]rune(s)), s[max(0, len(s)-20):])
		}
	}
	p, err := parseAsk(long)
	if err != nil {
		t.Fatal(err)
	}
	ends("a paragraph", p[0], askParaMax)
	raw, _ := json.Marshal(map[string]any{"exploited": long, "public_exploit": long, "workaround": long, "other": []string{long}})
	n, err := parseNews(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	ends("a line about a CVE", n.Exploited, maxNewsLine)
	ends("another line", n.Other[0], maxNewsLine)
	reason := first + " " + first
	id := identifyAnswer{Items: []IdentifyChoice{{Index: 1, Choice: "none", Match: "exact", Reason: reason}}}
	if err := id.check(map[int]map[string]bool{1: {}}); err != nil {
		t.Fatal(err)
	}
	ends("the reason of an identification", id.Items[0].Reason, identifyReasonKept)
	fm := firstMatchAnswer{Items: []FirstMatchReading{{Index: 1, Reason: reason}}}
	if err := fm.check(map[int]bool{1: true}); err != nil {
		t.Fatal(err)
	}
	ends("the reason of a reading", fm.Items[0].Reason, identifyReasonKept)
}

func TestTheAnswerOfACheckOutsideItsFormatIsRefused(t *testing.T) {
	t.Parallel()
	good := `{"verdict":"attack","text":"","points":[],"more":[],"not_checked":[]}`
	if _, err := parseCheck(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"verdict":"ordinary"}`, `{"verdict":"attack","close":true}`, `{"verdict":"attack","points":[{"text":"x","level":"low"}]}`} {
		if _, err := parseCheck(bad); !errors.Is(err, ErrBadOutput) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func points(lines ...[]string) (out []answerPoint) {
	for i, l := range lines {
		out = append(out, answerPoint{Text: fmt.Sprintf("Point %d.", i+1), Lines: l})
	}
	return out
}

func TestTheVerdictOfACheckIsJudgedByCode(t *testing.T) {
	t.Parallel()
	l1 := []string{"L1"}
	for _, tc := range []struct {
		name, verdict string
		points        []answerPoint
		toAI          bool
		cut, lost     bool
		withheld      int
		unread        bool
		question      bool
		want          string
		foundNothing  bool
	}{
		{name: "attack with a line", verdict: "attack", points: points(l1), want: "attack"},
		{name: "likely with a line", verdict: "likely", points: points(l1), want: "likely"},
		{name: "attack on no line", verdict: "attack", points: points([]string{"L9"}), want: "unclear"},
		{name: "likely with no point", verdict: "likely", want: "unclear"},
		{name: "cannot tell", verdict: "cannot_tell", points: points(l1), want: "unclear"},
		{name: "nothing found", verdict: "nothing_found", want: "unclear", foundNothing: true},
		{name: "nothing found, but no line was read", verdict: "nothing_found", unread: true, want: "unclear"},
		{name: "nothing found, but a search was cut", verdict: "nothing_found", cut: true, want: "unclear"},
		{name: "nothing found, but lines were withheld", verdict: "nothing_found", withheld: 2, want: "unclear"},
		{name: "nothing found, but events were over the quota", verdict: "nothing_found", lost: true, want: "unclear"},
		{name: "nothing found, but a line spoke to an AI", verdict: "nothing_found", toAI: true, want: "unclear"},
		{name: "a question gets no verdict", verdict: "attack", question: true, points: points(l1), want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := sentLines(tc.toAI)
			if tc.unread {
				seen = newLogSeen(JobLogInvestigate, time.UTC, func() time.Time { return judgeNow })
			}
			seen.cut, seen.withheld = tc.cut, tc.withheld
			got := judgeCheck(checkAnswer{Verdict: tc.verdict, Text: "What it says.", Points: tc.points}, seen, checkFacts{question: tc.question, lost: tc.lost})
			if got.Verdict != tc.want || got.FoundNothing != tc.foundNothing {
				t.Errorf("verdict %q, found nothing %v", got.Verdict, got.FoundNothing)
			}
			// a sentence that claims an attack without a line, and any judgement of a question, is not shown
			if wantText := !tc.question && (got.Verdict != "unclear" || tc.verdict != "attack" && tc.verdict != "likely"); (got.Text != "") != wantText {
				t.Errorf("text %q", got.Text)
			}
		})
	}
}

func TestACheckKeepsOnlyWhatStandsOnALine(t *testing.T) {
	t.Parallel()
	seen := sentLines(false)
	in := checkAnswer{Verdict: "attack", Text: "One. Two, e.g. this. Three is too many. " + strings.Repeat("x ", 300),
		Points: points([]string{"L1"}, []string{"L9"}, []string{}, []string{"L2", "L3", "L1"}, []string{"L1"}, []string{"L1"}, []string{"L1"}, []string{"L1"}, []string{"L1"}),
		More:   []oneOrMore{{"L1"}, {"L9"}, {"L2"}, {"L2"}}, NotChecked: []string{"The server itself."}}
	got := judgeCheck(in, seen, checkFacts{steps: map[string]bool{"1.s.1": true}})
	if got.Text != "One. Two, e.g. this." {
		t.Errorf("text %q", got.Text)
	}
	if len(got.Points) != 6 || got.Points[0].Text != "Point 1." || got.Points[1].Text != "Point 4." || refsText(got.Points[1].Lines) != "2.s.1 1.s.1" {
		t.Errorf("points %+v", got.Points)
	}
	// a line that is a step already is not added again
	if strings.Join(got.More, " ") != "2.s.1" {
		t.Errorf("more %q", got.More)
	}
	q := judgeCheck(in, seen, checkFacts{question: true})
	if len(q.Points) != 3 || len(q.More) != 0 {
		t.Errorf("a question gets at most three facts and adds no step: %+v", q)
	}
}

func TestTheSecondLookDecidesTheLevel(t *testing.T) {
	t.Parallel()
	for verdict, want := range map[string]string{"attack": "high", "likely": "high", "cannot_tell": "medium", "nothing_found": "medium"} {
		if got := confirmedLevel(checkResult{Said: verdict}); got != want {
			t.Errorf("%s: %s", verdict, got)
		}
		if got := confirmedLevel(checkResult{Said: verdict, Instruct: true}); got != "high" {
			t.Errorf("%s after a line that speaks to an AI: %s", verdict, got)
		}
	}
}
