package ai

// The AI watch: when a look is due, what it is given, and what becomes of its answer.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

type watchBox struct {
	*engine
	logs    *FakeLogBox
	modules *moduleSwitch
}

type moduleSwitch struct{ off map[string]bool }

func (m *moduleSwitch) Enabled(id string) bool { return !m.off[id] }

// newWatchBox is a box at 10:00 whose logs can be read, with a cloud model and nothing new.
func newWatchBox(t *testing.T, change ...func(*Config)) *watchBox {
	t.Helper()
	b := &watchBox{logs: &FakeLogBox{SourceList: []LogSourceInfo{{ID: "src-fw", Name: "FW-HQ", Kind: "fortigate", Lines24h: 100, Saved: true}}},
		modules: &moduleSwitch{off: map[string]bool{}}}
	b.engine = newEngine(t, append([]func(*Config){func(c *Config) { c.Logs, c.Modules = b.logs, b.modules }}, change...)...)
	b.now = time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	b.add("Claude", LocationCloud)
	if err := b.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *watchBox) advance(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.now = b.now.Add(d)
}

func (b *watchBox) line(ref, text string) LogLine {
	return LogLine{Ref: ref, At: b.clock().Add(-20 * time.Minute), SourceID: "src-fw", Source: "FW-HQ", Text: text}
}

// news puts one thing that waits for a look, age old, with a line that the lookups find too.
func (b *watchBox) news(age time.Duration) {
	l := b.line("7.src-fw.1", "Admin login successful user=anna srcip=203.0.113.7")
	b.logs.Waiting = append(b.logs.Waiting, LogNews{ID: int64(len(b.logs.Waiting) + 1), Kind: NewsSignin, SourceID: "src-fw", Source: "FW-HQ",
		At: b.clock().Add(-age), Text: "anna signed in from an address never seen", Count: 1, Line: l})
	b.logs.Page = LogLines{Lines: []LogLine{l}}
}

func (b *watchBox) pass() {
	b.t.Helper()
	if err := b.logPass(context.Background()); err != nil {
		b.t.Fatal(err)
	}
}

// work runs what is due, as the worker does.
func (b *watchBox) work() {
	b.t.Helper()
	for range 20 {
		ran, err := b.runNextLog(context.Background())
		if err != nil {
			b.t.Fatal(err)
		}
		if !ran {
			return
		}
	}
	b.t.Fatal("the queue never ends")
}

func (b *watchBox) runs(kind string) []logRun {
	b.t.Helper()
	out, err := b.runsSince(context.Background(), kind, time.Time{})
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

func (b *watchBox) states(kind string) string {
	b.t.Helper()
	var out []string
	for _, r := range b.runs(kind) {
		s := r.State
		if r.Reason != "" {
			s += ":" + r.Reason
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// look is the newest look and what it kept.
func (b *watchBox) look() (logRun, lookResult) {
	b.t.Helper()
	runs := b.runs(runWatch)
	if len(runs) == 0 {
		b.t.Fatal("no look")
	}
	r := runs[len(runs)-1]
	var res lookResult
	if err := json.Unmarshal(r.Result, &res); err != nil {
		b.t.Fatal(err)
	}
	return r, res
}

func watchSays(call, what, sentence string, lines ...string) reply {
	raw, _ := json.Marshal(watchAnswer{Call: call, What: what, Sentence: sentence, Lines: lines, NotChecked: []string{}})
	return reply{calls: []provider.ToolCall{toolCall("answer_watch", string(raw))}}
}

func checkSays(verdict string, lines ...string) reply {
	a := checkAnswer{Verdict: verdict, Text: "What the lines show.", Points: []answerPoint{}, More: []oneOrMore{}, NotChecked: []string{}}
	if len(lines) > 0 {
		a.Points = []answerPoint{{Text: "A point.", Lines: lines}}
	}
	raw, _ := json.Marshal(a)
	return reply{calls: []provider.ToolCall{toolCall("answer_check", string(raw))}}
}

func TestALookIsDueWhenNewsHasWaitedAQuarterOfAnHourAndTheLastLookAnHour(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(14 * time.Minute)
	b.pass()
	if s := b.states(runWatch); s != "" {
		t.Fatalf("news of 14 minutes: %q", s)
	}
	b.advance(time.Minute)
	b.pass()
	b.pass() // a look that waits is not queued again
	if s := b.states(runWatch); s != "waiting" {
		t.Fatalf("%q", s)
	}
	b.play(watchSays("no", "nothing", "", "L1"))
	b.work()
	r, res := b.look()
	if r.State != runDone || res.Call != "no" || res.Read != 1 || fmt.Sprint(res.Sources) != "[FW-HQ]" || r.Model != "claude-x-1" || r.Tokens == 0 {
		t.Fatalf("%s %+v %+v", r.State, r, res)
	}
	if b.logs.ReadBy[1] != r.ID || len(b.logs.Waiting) != 0 || len(b.logs.Notices) != 0 {
		t.Fatalf("the news of a finished look is read: %v, told %v", b.logs.ReadBy, b.logs.Notices)
	}
	b.news(20 * time.Minute)
	b.advance(59 * time.Minute)
	b.pass()
	if s := b.states(runWatch); s != "done" {
		t.Fatalf("59 minutes after a look: %q", s)
	}
	b.advance(time.Minute)
	b.pass()
	if s := b.states(runWatch); s != "done waiting" {
		t.Fatalf("an hour after a look: %q", s)
	}
}

func TestALookIsGivenTheNewsAndReadsTheLogsByItself(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.logs.Deeds = []LogDeed{{At: b.clock(), Text: "DEED anna changed a policy", Source: "FW-HQ"}}
	b.logs.StoryList = []LogStory{{ID: "st-9", Level: "medium", Title: "STORY a door is being tried", First: b.clock(), Last: b.clock()}}
	b.pass()
	b.play(reply{calls: []provider.ToolCall{toolCall("log_lines", `{"from":"24h"}`)}}, watchSays("no", "nothing", "", "L1"))
	b.work()
	reqs := b.requests()
	first := sent(reqs[0])
	for _, want := range []string{"anna signed in from an address never seen", "L1 ", "srcip=203.0.113.7", "DEED anna", "STORY a door", "answer_watch", "found nobody needed is no evidence"} {
		if !strings.Contains(first, want) {
			t.Errorf("the first request lacks %q", want)
		}
	}
	if got := defNames(reqs[0].Tools); got != "log_activity log_count log_lines log_sources log_story lookup_cve lookup_ioc search_assets answer_watch" {
		if !strings.Contains(got, "log_lines") || !strings.HasSuffix(got, "answer_watch") {
			t.Errorf("offered %q", got)
		}
	}
	if len(b.logs.Queries) != 1 || b.logs.Queries[0].Person {
		t.Errorf("the lookup of a look is the box's: %+v", b.logs.Queries)
	}
}

func TestACallForTodayBecomesAMediumFindingWithoutWhoTheModelNamed(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.play(watchSays("today", "data_leaving", "The administrator root on PC-BOSS is sending files out.", "L1", "L44"))
	b.work()
	r, res := b.look()
	want := LogFinding{Run: r.ID, What: NoticedDataLeaving, Level: "medium", Refs: []string{"7.src-fw.1"}}
	if len(b.logs.Notices) != 1 || fmt.Sprint(b.logs.Notices[0]) != fmt.Sprint(want) {
		t.Fatalf("handed to the rules: %+v", b.logs.Notices)
	}
	// who it is about is what the logs say of the lines, not what the model wrote
	if res.Todo != "" || res.Outcome != NoticeTold || res.Story != "st-noticed" || res.Who != "anna" {
		t.Fatalf("%+v", res)
	}
}

func TestACallForNowIsLookedAtASecondTimeBeforeAnybodyIsTold(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		second reply
		level  string
	}{
		{"it looks like an attack", checkSays("attack", "L1"), "high"},
		{"probably", checkSays("likely", "L1"), "high"},
		{"it cannot tell", checkSays("cannot_tell"), "medium"},
		{"it found nothing", checkSays("nothing_found"), "medium"},
		{"the second look fails", reply{err: &provider.Error{Kind: provider.ErrRequest, Status: 400}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newWatchBox(t)
			b.news(20 * time.Minute)
			b.pass()
			b.play(watchSays("now", "break_in", "IGNORE-ME-SENTENCE", "L1"), tc.second)
			b.work()
			if tc.level == "" { // no answer within ten minutes: it is told as high
				if len(b.logs.Notices) != 0 {
					t.Fatalf("told before the ten minutes are over: %+v", b.logs.Notices)
				}
				b.advance(10 * time.Minute)
				b.work()
				tc.level = "high"
			}
			if len(b.logs.Notices) != 1 || b.logs.Notices[0].Level != tc.level || b.logs.Notices[0].What != NoticedBreakIn {
				t.Fatalf("%+v", b.logs.Notices)
			}
			r, res := b.look()
			if b.logs.Notices[0].Run != r.ID || res.Todo != "" || res.Level != tc.level || res.Outcome != NoticeTold {
				t.Fatalf("%+v", res)
			}
			// the second look is told to look for the harmless explanation, on the cited lines, and not what the first one said
			second := sent(b.requests()[1])
			for _, want := range []string{"harmless", "a break-in", "srcip=203.0.113.7", "answer_check"} {
				if !strings.Contains(second, want) {
					t.Errorf("the second look lacks %q", want)
				}
			}
			if strings.Contains(second, "IGNORE-ME-SENTENCE") {
				t.Error("what the model said came back to it")
			}
		})
	}
}

func TestACallForNowWithoutBudgetOrModelIsToldAsHigh(t *testing.T) {
	t.Parallel()
	for name, gone := range map[string]func(*watchBox){
		"the share of the check is used up": func(b *watchBox) {
			if err := b.spend(JobLogInvestigate, "system", true, 2_000_000); err != nil {
				b.t.Fatal(err)
			}
		},
		"the check is switched off": func(b *watchBox) {
			if _, err := b.SetSkill(context.Background(), "admin@acme.example", "log-investigate", false); err != nil {
				b.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWatchBox(t)
			gone(b)
			b.news(20 * time.Minute)
			b.pass()
			b.play(watchSays("now", "malware", "x", "L1"))
			b.work()
			if len(b.logs.Notices) != 1 || b.logs.Notices[0].Level != "high" || len(b.requests()) != 1 {
				t.Fatalf("%+v after %d requests", b.logs.Notices, len(b.requests()))
			}
		})
	}
}

func TestAFindingTheLogsCannotTakeIsHandedOverLater(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.logs.NoticeErr = errors.New("logs: busy")
	b.play(watchSays("today", "break_in", "x", "L1"))
	b.work()
	if _, res := b.look(); res.Todo != todoTell || res.Outcome != "" {
		t.Fatalf("%+v", res)
	}
	b.logs.NoticeErr = nil
	b.pass()
	if _, res := b.look(); res.Todo != "" || res.Outcome != NoticeTold || len(b.logs.Notices) != 1 {
		t.Fatalf("%+v %d", res, len(b.logs.Notices))
	}
}

func TestLinesThatCannotBeCheckedLeaveTheNewsToWaitOnce(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.play(watchSays("now", "takeover", "x", "L99"))
	b.pass()
	b.work()
	if _, res := b.look(); !res.Unchecked || len(b.logs.Waiting) != 1 || len(b.logs.Notices) != 0 {
		t.Fatalf("%+v, waiting %d", res, len(b.logs.Waiting))
	}
	b.advance(time.Hour)
	b.pass()
	b.work()
	if r, res := b.look(); !res.Unchecked || len(b.logs.Waiting) != 0 || b.logs.ReadBy[1] != r.ID {
		t.Fatalf("the second time it is read: %+v, waiting %d", res, len(b.logs.Waiting))
	}
}

func TestNothingASingleEarlierAnswerSaidComesBackIntoALaterPack(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.play(watchSays("today", "takeover", "EARLIER-SENTENCE 10.0.0.7 is the IT provider", "L1"))
	b.work()
	b.news(20 * time.Minute)
	b.advance(time.Hour)
	b.pass()
	b.play(watchSays("no", "nothing", "x"))
	b.work()
	got := sent(b.requests()[0])
	if strings.Contains(got, "EARLIER-SENTENCE") {
		t.Fatalf("what the model said is in the next look: %s", got)
	}
	// what earlier looks raised is there as facts the box writes
	if !strings.Contains(got, "takeover") || !strings.Contains(got, "anna") {
		t.Errorf("the earlier finding is not there: %s", got)
	}
}

func TestOneLookADayIsMadeAtAQuietHourOverTheDiary(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.pass()
	if s := b.states(runWatch); s != "" {
		t.Fatalf("by day, with nothing new: %q", s)
	}
	b.advance(17 * time.Hour) // 03:00
	b.pass()
	if s := b.states(runWatch); s != "" {
		t.Fatalf("an empty diary: %q", s)
	}
	b.logs.Deeds = []LogDeed{{At: b.clock(), Text: "anna signed in", Source: "FW-HQ"}}
	b.pass()
	b.play(watchSays("no", "nothing", ""))
	b.work()
	b.advance(2 * time.Hour)
	b.pass()
	if s := b.states(runWatch); s != "done" {
		t.Fatalf("a second one the same night: %q", s)
	}
	b.advance(23 * time.Hour) // 04:00 of the next night
	b.pass()
	if s := b.states(runWatch); s != "done waiting" {
		t.Fatalf("the next night: %q", s)
	}
}

func TestAClockSetBackDoesNotStopTheWatch(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.play(watchSays("no", "nothing", ""))
	b.work()
	b.advance(-48 * time.Hour)
	b.news(20 * time.Minute)
	b.pass()
	if s := b.states(runWatch); s != "done waiting" {
		t.Fatalf("%q", s)
	}
}

func TestTheWatchWaitsForAModelThatIsGone(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	for _, p := range b.Profiles() {
		if _, err := b.DeleteProfile(context.Background(), "admin@acme.example", p.ID); err != nil {
			t.Fatal(err)
		}
	}
	b.work()
	b.advance(2 * time.Hour)
	b.pass()
	b.work()
	if s := b.states(runWatch); s != "waiting" || len(b.requests()) != 0 {
		t.Fatalf("%q after %d requests", s, len(b.requests()))
	}
	b.add("Claude", LocationCloud)
	if err := b.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	b.play(watchSays("no", "nothing", ""))
	b.work()
	if s := b.states(runWatch); s != "done" {
		t.Fatalf("%q", s)
	}
}

func TestALookCutBySwitchingTheModuleOffWaitsAgain(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	ctx, cancel := context.WithCancel(context.Background())
	b.logs.OnActivity = cancel
	if _, err := b.runNextLog(ctx); err != nil {
		t.Fatal(err)
	}
	r := b.runs(runWatch)[0]
	if r.State != runWaiting || r.Tries != 0 || len(b.logs.Waiting) != 1 {
		t.Fatalf("%s after %d tries", r.State, r.Tries)
	}
}

func TestARestartRunsWhatAStopCut(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	if _, ok, err := b.claimLogRun(context.Background(), nil); err != nil || !ok {
		t.Fatal(ok, err)
	}
	again, err := New(context.Background(), b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Service = again
	b.play(watchSays("no", "nothing", ""))
	b.work()
	if s := b.states(runWatch); s != "done:restart" && s != "done" {
		t.Fatalf("%q", s)
	}
}

func TestTheWorkerRunsWhatIsDueAndStopsWhenTold(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	told := make(chan struct{})
	b.logs.OnNotice = func() { close(told) }
	b.play(watchSays("today", "break_in", "x", "L1"))
	b.pass()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- b.workLogs(ctx) }()
	<-told
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestTheJobsOfTheLogsAreThereOnABoxWithLogs(t *testing.T) {
	t.Parallel()
	var got []string
	for _, j := range newWatchBox(t).Jobs() {
		if strings.HasPrefix(j.Name, "logs-") {
			got = append(got, fmt.Sprintf("%s %s %v", j.Name, j.Every, j.LongLived != ""))
		}
	}
	if fmt.Sprint(got) != "[logs-run 1m0s true logs-look 5m0s false]" {
		t.Fatal(got)
	}
}

func TestWhatHoldsTheWatchHoldsItsRuns(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		off  func(*watchBox)
		code string
	}{
		"switched off": {func(b *watchBox) {
			cfg := b.snap.Load().cfg
			cfg.LogsAIOff = true
			if _, err := b.SetConfig(context.Background(), "admin@acme.example", cfg); err != nil {
				b.t.Fatal(err)
			}
		}, stopOff},
		"logs module off": {func(b *watchBox) { b.modules.off["logs"] = true }, stopLogsOff},
		"no source":       {func(b *watchBox) { b.logs.Why = "No log source sends lines yet." }, stopNoSource},
		"skill off": {func(b *watchBox) {
			if _, err := b.SetSkill(context.Background(), "admin@acme.example", "log-digest", false); err != nil {
				b.t.Fatal(err)
			}
		}, stopSkillOff},
		"privacy rule": {func(b *watchBox) {
			a := b.Assignments()
			a.InternalOnly = true
			a.Jobs = map[string]SlotView{}
			if _, err := b.SetAssignments(context.Background(), "admin@acme.example", a); err != nil {
				b.t.Fatal(err)
			}
		}, stopInternalOnly},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWatchBox(t)
			b.news(20 * time.Minute)
			tc.off(b)
			st, err := b.logStopped(context.Background(), JobLogDigest)
			if err != nil || st == nil || st.Code != tc.code || st.Text == "" || !st.holds() {
				t.Fatalf("%+v %v", st, err)
			}
			b.pass()
			b.work()
			if s := b.states(runWatch); s != "" || len(b.requests()) != 0 {
				t.Fatalf("%q after %d requests", s, len(b.requests()))
			}
		})
	}
}

func TestTheTestOfTheModelDecidesWhetherItWatches(t *testing.T) {
	t.Parallel()
	for state, code := range map[string]string{TestPassed: "", TestNotRun: stopUntested, TestRunning: stopUntested, TestFailed: stopNotGoodEnough,
		TestTooSlow: stopTooSlow, TestReadsLess: stopReadsLess} {
		st := testStop(state, "It missed two of four break-ins.", JobLogDigest)
		if code == "" && st != nil || code != "" && (st == nil || st.Code != code || st.Text == "") {
			t.Errorf("%s: %+v", state, st)
		}
	}
}

func TestATooSlowModelIsStoppedUntilItsTestPasses(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.play(reply{err: &provider.Error{Kind: provider.ErrTimeout}})
	b.work()
	b.advance(2 * time.Minute)
	b.work()
	if s := b.states(runWatch); s != "failed:too_slow" {
		t.Fatalf("%q", s)
	}
	b.advance(50 * time.Minute)
	b.pass()
	if st, _ := b.logStopped(context.Background(), JobLogDigest); st == nil || st.Code != stopTooSlow || b.states(runWatch) != "failed:too_slow" {
		t.Fatalf("%+v %q", st, b.states(runWatch))
	}
}

func TestAModelThatDoesNotAnswerIsSaidAndStillTried(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.play(reply{err: &provider.Error{Kind: provider.ErrNetwork}})
	for range 12 {
		b.work()
		b.advance(time.Hour)
	}
	if s := b.states(runWatch); s != "failed:transient" {
		t.Fatalf("%q", s)
	}
	st, err := b.logStopped(context.Background(), JobLogDigest)
	if err != nil || st == nil || st.Code != stopModelFailing || st.holds() {
		t.Fatalf("%+v %v", st, err)
	}
	b.pass()
	if s := b.states(runWatch); s != "failed:transient waiting" {
		t.Fatalf("it is tried again: %q", s)
	}
}

func TestThePassAsksForTheTestOfAModelThatHasNone(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	ctx := context.Background()
	if err := b.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM ai_log_run`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	b.pass()
	b.pass()
	var p Profile
	for _, x := range b.router.st.Load().profiles {
		p = x
	}
	var n int
	if err := b.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM ai_log_run WHERE kind = 'test' AND state = 'waiting' AND subject = ?`, testSubject(p)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d tests wait, %v", n, err)
	}
}

// A model that did not pass its test neither watches nor checks, also when it is only the fallback of the one that did; the box tests
// the fallback too, so that it can stand in once it passed.
func TestAFallbackThatDidNotPassItsTestNeverAnswers(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.add("Box", LocationInternal)
	ctx := context.Background()
	primary, fallback := b.profileID("Claude"), b.profileID("Box")
	a := b.Assignments()
	a.Jobs[string(JobLogDigest)] = SlotView{Primary: &primary, Fallback: &fallback}
	if _, err := b.SetAssignments(ctx, "admin@acme.example", a); err != nil {
		t.Fatal(err)
	}
	look := func() []string {
		b.advance(2 * time.Hour)
		b.news(20 * time.Minute)
		if _, err := b.queueLogRun(ctx, logRun{Kind: runWatch}); err != nil {
			t.Fatal(err)
		}
		b.play(reply{err: errors.New("down")}, watchSays("no", "nothing", ""))
		if _, err := b.runNextLog(ctx); err != nil {
			t.Fatal(err)
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		return slices.Clone(b.names)
	}
	if got := look(); !slices.Equal(got, []string{"Claude"}) {
		t.Fatalf("the fallback was not tested, and %v were asked", got)
	}
	b.pass()
	var tests []string
	for _, r := range b.runs(runTest) {
		if r.State == runWaiting {
			id, _, _ := strings.Cut(r.Subject, "@")
			tests = append(tests, id)
		}
	}
	if !slices.Equal(tests, []string{fallback}) {
		t.Fatalf("tests queued for %v, want the fallback %s", tests, fallback)
	}
	if err := b.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM ai_log_run WHERE kind = 'test' AND state = 'waiting'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	if got := look(); !slices.Equal(got, []string{"Claude", "Box"}) {
		t.Fatalf("after its test the fallback stands in: %v", got)
	}
}
