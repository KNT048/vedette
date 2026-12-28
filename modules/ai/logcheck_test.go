package ai

// The AI check: when a story is checked, what the check is given, and what it keeps.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

// changed is the data of logs.story.changed, as far as the check reads it: the field names are the logs module's.
type changed struct {
	rev         int64
	level, rose string
	last        time.Time
	steps       []changedStep
	asks        bool
}

type changedStep struct {
	at    time.Time
	level string
	tell  bool
}

func (b *watchBox) changed(story string, c changed) {
	b.t.Helper()
	ev := map[string]any{"story": story, "rev": c.rev, "kind": "actor", "level": c.level, "rose": c.rose, "title": "x", "last": FormatTS(c.last)}
	var steps []map[string]any
	for i, x := range c.steps {
		steps = append(steps, map[string]any{"key": fmt.Sprint("k", i), "at": FormatTS(x.at), "level": x.level, "tell": x.tell})
	}
	ev["steps"] = steps
	if c.asks {
		ev["question"] = map[string]any{"kind": "signin"}
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := b.StoryChanged(context.Background(), json.RawMessage(raw)); err != nil {
		b.t.Fatal(err)
	}
}

// rose is a story that has just risen to level, its last step a minute ago.
func (b *watchBox) rose(rev int64, level string) changed {
	at := b.clock().Add(-time.Minute)
	return changed{rev: rev, level: level, rose: level, last: at, steps: []changedStep{{at: at, level: level, tell: true}}}
}

// story puts a story of the logs with one step and its line.
func (b *watchBox) story(id, level string) LogStory {
	at := b.clock().Add(-time.Minute)
	l := b.line("3.src-fw.1", "Admin login successful user=anna srcip=203.0.113.7")
	v := LogStory{ID: id, Level: level, Title: "Somebody signed in from outside", First: at, Last: at, Rev: 5,
		Steps: []LogStep{{Key: "k0", At: at, Level: level, Text: "anna signed in from 203.0.113.7", Source: "FW-HQ", Ref: l.Ref}}}
	b.logs.StoryList = append(b.logs.StoryList, v)
	b.logs.Page = LogLines{Lines: []LogLine{l}}
	return v
}

func (b *watchBox) checkRow(story string) (logRun, checkResult) {
	b.t.Helper()
	r, ok, err := b.lastRun(context.Background(), runCheck, story)
	if err != nil || !ok {
		b.t.Fatal("no check", err)
	}
	return r, kept[checkResult](r)
}

func TestAStoryThatRisesToHighIsCheckedFiveMinutesAfterItsLastStep(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.changed("st-1", b.rose(5, "high"))
	r, res := b.checkRow("st-1")
	if r.State != runWaiting || r.Urgent || res.Ask || !r.DueAt.Equal(b.clock().Add(4*time.Minute)) || r.StoryRev != 5 || r.Steps != 1 {
		t.Fatalf("%+v %+v", r, res)
	}
	b.changed("st-1", b.rose(5, "high")) // handed again
	if len(b.runs(runCheck)) != 1 {
		t.Fatal("queued twice")
	}
	// steps that keep coming move it, at most to ten minutes after it rose
	rose := b.clock()
	for i := range 4 {
		b.advance(3 * time.Minute)
		b.changed("st-1", b.rose(int64(6+i), "critical"))
	}
	r, _ = b.checkRow("st-1")
	if len(b.runs(runCheck)) != 1 || !r.Urgent || !r.DueAt.Equal(rose.Add(10*time.Minute)) || r.StoryRev != 9 {
		t.Fatalf("%+v, rose %v", r, rose)
	}
	b.changed("st-1", b.rose(7, "high")) // an older state, out of order
	if r, _ = b.checkRow("st-1"); r.StoryRev != 9 {
		t.Fatalf("%+v", r)
	}
}

func TestOnlySeriousStoriesAndQuestionsAreChecked(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.changed("st-low", b.rose(1, "medium"))
	old := b.rose(2, "high")
	old.last = b.clock().Add(-25 * time.Hour)
	b.changed("st-old", old)
	if n := len(b.runs(runCheck)); n != 0 {
		t.Fatalf("%d checks", n)
	}
	for i := range 7 {
		c := b.rose(int64(10+i), "medium")
		c.asks = true
		b.changed(fmt.Sprint("st-q", i), c)
	}
	runs := b.runs(runCheck)
	if len(runs) != 5 || !kept[checkResult](runs[0]).Ask {
		t.Fatalf("%d checks of questions in a day", len(runs))
	}
}

func TestALaterStepThatIsToldIsCheckedAgainOnceAnHourAndThreeTimesADay(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.story("st-1", "high")
	b.changed("st-1", b.rose(5, "high"))
	b.play(checkSays("attack", "L1"))
	b.advance(5 * time.Minute)
	b.work()
	first, res := b.checkRow("st-1")
	if first.State != runDone || res.Verdict != "attack" || first.StoryRev != 5 || first.Steps != 1 || res.Last == "" {
		t.Fatalf("%+v %+v", first, res)
	}
	// a step that is not told and not serious changes nothing
	b.advance(time.Minute)
	quiet := b.rose(6, "high")
	quiet.rose, quiet.steps = "", []changedStep{{at: b.clock(), level: "low"}}
	quiet.last = b.clock()
	b.changed("st-1", quiet)
	if len(b.runs(runCheck)) != 1 {
		t.Fatal("checked again for nothing")
	}
	later := func(rev int64) {
		c := b.rose(rev, "high")
		c.rose = ""
		b.changed("st-1", c)
	}
	b.advance(2 * time.Minute)
	later(7)
	r, _ := b.checkRow("st-1")
	if len(b.runs(runCheck)) != 2 || !r.DueAt.Equal(first.Started.Add(time.Hour)) {
		t.Fatalf("%d checks, due %v, the first started %v", len(b.runs(runCheck)), r.DueAt, first.Started)
	}
	for i := range 4 {
		b.advance(time.Hour)
		b.logs.StoryList[0].Rev = int64(7 + 2*i)
		b.work()
		later(int64(8 + 2*i))
	}
	if n := len(b.runs(runCheck)); n != 3 {
		t.Fatalf("%d checks of one story in a day", n)
	}
}

func TestACheckTheBoxCannotMakeIsNotQueuedButOneThatWaitsForATestIs(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.modules.off["logs"] = true
	b.changed("st-1", b.rose(1, "high"))
	if len(b.runs(runCheck)) != 0 {
		t.Fatal("queued with the logs off")
	}
}

func TestACheckReadsTheStepsTheLinesAndTheDevicesAndKeepsReferencesOnly(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	v := b.story("st-1", "high")
	b.logs.StoryList[0].Known = []string{"KNOWN anna signs in from 198.51.100.1"}
	b.logs.StoryList[0].Lost = true
	other := b.line("9.src-fw.1", "OTHER-LINE user=anna export config")
	b.logs.Page.Lines = append(b.logs.Page.Lines, other)
	b.changed("st-1", b.rose(5, "high"))
	b.advance(5 * time.Minute)
	b.play(reply{calls: []provider.ToolCall{toolCall("log_story", `{"id":"st-1"}`)}}, func() reply {
		a := checkAnswer{Verdict: "nothing_found", Text: "Anna signed in and exported the settings.", NotChecked: []string{"Her computer."},
			Points: []answerPoint{{Text: "She exported.", Lines: []string{"L2"}}, {Text: "Forged.", Lines: []string{"L40"}}}, More: []oneOrMore{{"L1", "L2"}}}
		raw, _ := json.Marshal(a)
		return reply{calls: []provider.ToolCall{toolCall("answer_check", string(raw))}}
	}())
	b.work()
	first := sent(b.requests()[0])
	for _, want := range []string{"Somebody signed in from outside", v.Steps[0].Text, "OTHER-LINE", "KNOWN anna", "only counted", "answer_check"} {
		if !strings.Contains(first, want) {
			t.Errorf("the check lacks %q", want)
		}
	}
	r, res := b.checkRow("st-1")
	// events were over the quota: it cannot say that it found nothing
	if r.State != runDone || res.Verdict != "unclear" || res.FoundNothing || len(res.Points) != 1 || res.Points[0].Lines[0].Ref != "9.src-fw.1" {
		t.Fatalf("%+v", res)
	}
	if strings.Contains(string(r.Result), "OTHER-LINE") {
		t.Errorf("a line is stored: %s", r.Result)
	}
	// the lines that belong to it and are no step yet go to the story without a level
	want := fmt.Sprint(LogFinding{Run: r.ID, Story: "st-1", Refs: []string{"9.src-fw.1"}})
	if len(b.logs.Notices) != 1 || fmt.Sprint(b.logs.Notices[0]) != want {
		t.Fatalf("%+v", b.logs.Notices)
	}
}

func TestAStoryThatOnlyAsksGetsFactsAndNoVerdict(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.story("st-1", "medium")
	b.logs.StoryList[0].Question = "Was this you, or your IT provider?"
	c := b.rose(5, "medium")
	c.asks = true
	b.changed("st-1", c)
	b.advance(5 * time.Minute)
	b.play(checkSays("attack", "L1"))
	b.work()
	_, res := b.checkRow("st-1")
	if res.Verdict != "" || res.Text != "" || len(res.Points) != 1 || !res.Ask {
		t.Fatalf("%+v", res)
	}
	if got := sent(b.requests()[0]); !strings.Contains(got, "do not judge") || !strings.Contains(got, "Was this you") {
		t.Errorf("%s", got)
	}
}

func TestACheckOfAStoryTheLogsNoLongerHoldIsDropped(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.changed("st-gone", b.rose(5, "high"))
	b.advance(5 * time.Minute)
	b.work()
	if s := b.states(runCheck); s != "dropped:gone" || len(b.requests()) != 0 {
		t.Fatalf("%q", s)
	}
}

func TestAConfirmationAfterARestartOrAClockSetBackStillSettles(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.play(watchSays("now", "break_in", "x", "L1"), reply{err: &provider.Error{Kind: provider.ErrNetwork}})
	b.work()
	b.advance(-3 * time.Hour)
	b.pass()
	if len(b.logs.Notices) != 1 || b.logs.Notices[0].Level != "high" {
		t.Fatalf("%+v", b.logs.Notices)
	}
}

func TestNothingFoundSaysSoOnlyWhenEverythingWasRead(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cut  func(*LogLines)
		want bool
	}{
		"everything read":         {func(*LogLines) {}, true},
		"the search was cut":      {func(p *LogLines) { p.Cut = true }, false},
		"a source keeps no lines": {func(p *LogLines) { p.NotSaved = []string{"FW-HQ"} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWatchBox(t)
			b.story("st-1", "high")
			tc.cut(&b.logs.Page)
			b.changed("st-1", b.rose(5, "high"))
			b.advance(5 * time.Minute)
			b.play(checkSays("nothing_found"))
			b.work()
			if _, res := b.checkRow("st-1"); res.Verdict != "unclear" || res.FoundNothing != tc.want {
				t.Fatalf("%+v", res)
			}
		})
	}
}
