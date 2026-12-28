package ai

// What one failed run may and may not do to the AI watch and check, and what a person is told about it.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

// bulk makes the pack of the next look long, so what its model reports to have read can be judged.
func (b *watchBox) bulk() {
	b.news(20 * time.Minute)
	for i := range 40 {
		var w strings.Builder
		for j := range 40 {
			fmt.Fprintf(&w, "field%d=%d ", j, i*j)
		}
		b.logs.Page.Lines = append(b.logs.Page.Lines, b.line(fmt.Sprintf("7.src-fw.%d", i+2), w.String()))
	}
}

// step runs the next due run, one only.
func (b *watchBox) step() {
	b.t.Helper()
	if _, err := b.runNextLog(context.Background()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *watchBox) stopCode(job Job) (string, string) {
	b.t.Helper()
	st, err := b.logStopped(context.Background(), job)
	if err != nil {
		b.t.Fatal(err)
	}
	if st == nil {
		return "", ""
	}
	return st.Code, st.Text
}

// endTest ends the test that waits with a verdict, as its run would.
func (b *watchBox) endTest(state, reason, score string) {
	b.t.Helper()
	ctx := context.Background()
	r, ok, err := b.claimLogRun(ctx, nil)
	if err != nil || !ok || r.Kind != runTest {
		b.t.Fatalf("no test waits: %+v %v %v", r, ok, err)
	}
	r.State, r.Reason, r.Result = state, reason, []byte(score)
	r.Profile = b.snap.Load().profiles[0].ID
	r.Model = b.snap.Load().profiles[0].Model
	if err := b.cfg.DB.Write(ctx, func(tx *sql.Tx) error { return b.finishLogRun(ctx, tx, r) }); err != nil {
		b.t.Fatal(err)
	}
}

const goodScore = `{"caught":5,"attacks":5,"ordinary":4,"recheck":true}`

func TestARealRunThatReadTooLittleHasTheModelTestedAgainAndStopsNothingByItself(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.advance(time.Minute)
	b.bulk()
	b.pass()
	b.play(reply{calls: watchSays("no", "nothing", "x").calls, in: 100})
	b.step()
	if s := b.states(runWatch); s != "failed:reads_too_little" {
		t.Fatalf("look: %q", s)
	}
	if len(b.logs.ReadBy) != 0 {
		t.Fatal("the news of a look that was not read in full were marked read")
	}
	if s := b.states(runTest); s != "done waiting" {
		t.Fatalf("tests: %q", s)
	}
	if code, text := b.stopCode(JobLogDigest); code != stopUntested || !strings.Contains(text, "tested again") {
		t.Fatalf("%s %q", code, text)
	}
	b.endTest(runDone, "", goodScore)
	if code, _ := b.stopCode(JobLogDigest); code != "" {
		t.Fatalf("still stopped after the test passed: %s", code)
	}

	// the same again the same day: the run fails, the watch goes on, no second test of the box's own
	b.advance(time.Hour + time.Minute)
	b.pass()
	b.step()
	if s := b.states(runWatch); s != "failed:reads_too_little failed:reads_too_little" {
		t.Fatalf("looks: %q", s)
	}
	if code, _ := b.stopCode(JobLogDigest); code == stopReadsLess || code == stopUntested {
		t.Fatalf("stopped by a run over real lines: %s", code)
	}
	if s := b.states(runTest); s != "done done" {
		t.Fatalf("tests: %q", s)
	}

	// a day later the box tests again, and only that test's result stops the watch
	b.advance(25 * time.Hour)
	b.pass()
	b.work0()
	if s := b.states(runTest); s != "done done waiting" {
		t.Fatalf("tests: %q", s)
	}
	b.endTest(runFailed, causeReadsLess, `{}`)
	if code, _ := b.stopCode(JobLogDigest); code != stopReadsLess {
		t.Fatalf("a failed test does not stop: %q", code)
	}
}

// work0 runs looks that are due but leaves a test that waits.
func (b *watchBox) work0() {
	b.t.Helper()
	ctx := context.Background()
	for range 5 {
		r, ok, err := b.claimLogRun(ctx, func(r logRun) bool { return r.Kind != runTest && b.mayStart(ctx, r) })
		if err != nil {
			b.t.Fatal(err)
		}
		if !ok {
			return
		}
		if err := b.runOverLogs(ctx, r); err != nil {
			if err := b.runFailed(ctx, r, err); err != nil {
				b.t.Fatal(err)
			}
		}
	}
}

func TestAFindingOfALookThatWaitedForDaysIsStillLookedAtTwiceAndTold(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.advance(72 * time.Hour)
	b.play(watchSays("now", NoticedBreakIn, "x", "L1"), checkSays("attack", "L1"))
	b.work()
	if len(b.logs.Notices) != 1 {
		_, res := b.look()
		t.Fatalf("a call of now was never told: %+v, confirms %q", res, b.states(runConfirm))
	}
}

func TestAFindingTheLogsCouldNotTakeIsHandedOverDaysLater(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.logs.NoticeErr = fmt.Errorf("the logs are busy")
	b.pass()
	b.play(watchSays("today", NoticedBreakIn, "x", "L1"))
	b.work()
	b.advance(96 * time.Hour)
	b.logs.NoticeErr, b.logs.Notices = nil, nil
	b.pass()
	if len(b.logs.Notices) != 1 {
		t.Fatalf("%d notices", len(b.logs.Notices))
	}
}

func TestTheNextLookIsSpacedFromWhenTheLastOneRanNotFromWhenItWasQueued(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.advance(5 * time.Hour)
	b.play(watchSays("no", "nothing", "x"))
	b.work()
	b.news(20 * time.Minute)
	b.pass()
	if s := b.states(runWatch); s != "done" {
		t.Fatalf("a look right after a look: %q", s)
	}
}

func TestAStopOfTheOldModelDoesNotHoldTheModelThatWouldRunNow(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.add("Second", LocationCloud)
	if err := b.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	b.advance(time.Minute)
	b.news(20 * time.Minute)
	b.pass()
	b.play(reply{err: &provider.Error{Kind: provider.ErrTimeout}})
	b.work()
	b.advance(3 * time.Minute)
	b.work()
	if code, _ := b.stopCode(JobLogDigest); code != stopTooSlow {
		t.Fatalf("%q after %q", code, b.states(runWatch))
	}
	b.assignLogs("Second")
	if code, _ := b.stopCode(JobLogDigest); code != "" {
		t.Fatalf("another model was chosen and the watch is still stopped: %s", code)
	}
}

// assignLogs puts the profile alone on both log jobs.
func (b *watchBox) assignLogs(name string) {
	b.t.Helper()
	a := b.Assignments()
	a.Jobs = map[string]SlotView{}
	id := b.profileID(name)
	for _, j := range []Job{JobLogDigest, JobLogInvestigate} {
		a.Jobs[string(j)] = SlotView{Primary: &id}
	}
	if _, err := b.SetAssignments(context.Background(), "admin@acme.example", a); err != nil {
		b.t.Fatal(err)
	}
}

func TestALookAPersonAskedForThatGotNoAnswerIsNotRunningAndCanBeStartedAgain(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	ctx := context.Background()
	b.play(reply{err: &provider.Error{Kind: provider.ErrNetwork}})
	if v, err := b.LookNow(ctx, "op@acme.example"); err != nil || !v.Busy || v.Retry != nil {
		t.Fatalf("%+v %v", v, err)
	}
	b.work()
	v, err := b.LogWatch(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v.Busy || v.Retry == nil || !strings.Contains(v.Retry.Reason, "could not be reached") || v.Retry.At != FormatTS(b.clock().Add(2*time.Minute)) || v.NextAt != nil {
		t.Fatalf("busy=%v retry=%+v next=%v", v.Busy, v.Retry, v.NextAt)
	}
	b.advance(time.Minute)
	b.play(watchSays("no", "nothing", "x"))
	if v, err = b.LookNow(ctx, "op@acme.example"); err != nil || !v.Busy || v.Retry != nil {
		t.Fatalf("pressed again: %+v %v", v, err)
	}
	runs := b.runs(runWatch)
	if r := runs[len(runs)-1]; r.Tries != 0 || !r.Started.IsZero() || r.Created != b.clock() || r.DueAt != b.clock() {
		t.Fatalf("it does not count from the press: %+v", r)
	}
	b.work()
	if v, err = b.LogWatch(ctx, 0, 0); err != nil || v.Busy || v.Retry != nil || v.Last == nil {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestACheckAPersonAskedForThatGotNoAnswerSaysWhyAndWhen(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.logs.StoryList = []LogStory{{ID: "st-1", Level: "high", Rev: 1, Last: b.clock()}}
	ctx := context.Background()
	b.play(reply{err: &provider.Error{Kind: provider.ErrNetwork}})
	if _, err := b.CheckNow(ctx, "op@acme.example", "st-1"); err != nil {
		t.Fatal(err)
	}
	b.work()
	v, err := b.LogCheck(ctx, "st-1")
	if err != nil {
		t.Fatal(err)
	}
	if v.State != runWaiting || v.DueAt == nil || !strings.Contains(v.Reason, "could not be reached") {
		t.Fatalf("%+v", v)
	}
	if _, err := b.CheckNow(ctx, "op@acme.example", "st-1"); err != nil {
		t.Fatalf("cannot be pressed again: %v", err)
	}
}

func TestTheTestOfManyModelsOnOneDayIsNotStoppedByTheRepeatLimit(t *testing.T) {
	t.Parallel()
	e, _ := newExamEngine(t, goodAnswer)
	for i := range 7 {
		name := fmt.Sprint("Model", i)
		e.add(name, LocationCloud)
		a := e.Assignments()
		id := e.profileID(name)
		a.Jobs = map[string]SlotView{string(JobLogDigest): {Primary: &id}}
		if _, err := e.SetAssignments(context.Background(), "admin@acme.example", a); err != nil {
			t.Fatal(err)
		}
		if err := e.ensureModelTest(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		row := e.runQueued()
		if v := e.viewOf(name); v.State != TestPassed {
			t.Fatalf("%s: %+v %+v", name, v, row)
		}
		e.later(10 * time.Minute)
	}
}

func TestAModelThatMissesTheCaseOfFullSizeDoesNotPass(t *testing.T) {
	t.Parallel()
	e, m := newExamEngine(t, func(a examAsk) reply {
		if a.c == nil || a.c.name != fullCaseName(a) {
			return goodAnswer(a)
		}
		return watchReply("no", "nothing")
	})
	_ = m
	e.add("Claude", LocationCloud)
	v, row := e.testNow("Claude")
	if v.State != TestFailed || v.Caught != 4 || row.State != runDone || !strings.Contains(v.Text, "32,000") || !strings.Contains(v.Text, "read too little") {
		t.Fatalf("%+v", v)
	}
}

func fullCaseName(examAsk) string { return "a remote access password guessed, then the files read" }

func TestAServerThatCutsTheCaseOfFullSizeIsFound(t *testing.T) {
	t.Parallel()
	e, _ := newExamEngine(t, func(a examAsk) reply {
		r := goodAnswer(a)
		if a.c.name == fullCaseName(a) {
			r.in = requestSize(a.req) / 5 // an 8,000 token window: more than one token per six characters, less than one per four
		}
		return r
	})
	e.add("Claude", LocationCloud)
	if v, _ := e.testNow("Claude"); v.State != TestReadsLess {
		t.Fatalf("%+v", v)
	}
}

func TestSeriousThingsThatOpenedNoIncidentAreCountedAndWarnedOf(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.logs.Told = LogNoticed{Outcome: NoticeLimit}
	ctx := context.Background()
	b.pass()
	b.play(watchSays("now", NoticedBreakIn, "x", "L1"), checkSays("attack", "L1"))
	b.work()
	v, err := b.LogWatch(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v.HeldBack != 1 {
		_, res := b.look()
		t.Fatalf("held_back = %d: %+v", v.HeldBack, res)
	}
	got, _, err := b.checkWatch(ctx)
	if err != nil || len(got) != 1 || got[0].Code != "ai.watch_held" || got[0].Link != "/logs?view=ai" || !strings.Contains(got[0].Detail, "1 serious") {
		t.Fatalf("%+v %v", got, err)
	}
	b.advance(24 * time.Hour)
	if v, _ := b.LogWatch(ctx, 0, 0); v.HeldBack != 0 {
		t.Fatalf("the next day: %d", v.HeldBack)
	}
}

// A provider with a bad hour must not end the watch for good: the box tests the model again by itself, with longer and longer rests.
func TestAModelThatWasTooSlowIsTestedAgainByTheBox(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.news(20 * time.Minute)
	b.pass()
	b.play(reply{err: &provider.Error{Kind: provider.ErrTimeout}})
	b.step()
	b.advance(2 * time.Minute)
	b.step()
	if s := b.states(runWatch); s != "failed:too_slow" {
		t.Fatalf("%q", s)
	}
	waits := func() bool {
		t.Helper()
		b.pass()
		_, ok, err := getLogRun(t.Context(), b.cfg.DB.Reader(), `kind = 'test' AND state = 'waiting'`)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for i, rest := range []time.Duration{time.Hour, 3 * time.Hour, 9 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		if waits() {
			t.Fatalf("test %d: tested again at once", i+1)
		}
		b.advance(rest - 10*time.Minute)
		if waits() {
			t.Fatalf("test %d: tested again before %s", i+1, rest)
		}
		b.advance(11 * time.Minute)
		if !waits() {
			t.Fatalf("test %d: not tested again after %s", i+1, rest)
		}
		if code, text := b.stopCode(JobLogDigest); code != stopUntested || !strings.Contains(text, "being tested again. It goes on") {
			t.Fatalf("%s %s", code, text)
		}
		if i < 4 {
			b.endTest(runFailed, reasonTooSlow, `{}`)
			if code, text := b.stopCode(JobLogDigest); code != stopTooSlow || !strings.Contains(text, "tests it again by itself") {
				t.Fatalf("%s %s", code, text)
			}
		}
	}
	b.endTest(runDone, "", goodScore)
	if code, text := b.stopCode(JobLogDigest); code != "" {
		t.Fatalf("a model that answered in time is still stopped: %s %s", code, text)
	}
}

// A model that passes the made-up cases and is too slow for real runs is not tested for ever: every test costs tokens and says nothing.
func TestAModelTooSlowOnlyForRealRunsIsNotTestedForEver(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	b.play(reply{err: &provider.Error{Kind: provider.ErrTimeout}})
	tests := 0
	for range 10 * 24 { // ten days, an hour at a time
		b.news(20 * time.Minute)
		b.pass()
		if _, waits, err := getLogRun(t.Context(), b.cfg.DB.Reader(), `kind = 'test' AND state = 'waiting'`); err != nil {
			t.Fatal(err)
		} else if waits {
			tests++
			b.endTest(runDone, "", goodScore)
		}
		b.step()
		b.advance(3 * time.Minute)
		b.step()
		b.advance(57 * time.Minute)
	}
	if tests != slowMost-1 {
		t.Errorf("tested %d times, want %d", tests, slowMost-1)
	}
	if code, text := b.stopCode(JobLogDigest); code != stopTooSlow || !strings.Contains(text, "passes its test") {
		t.Errorf("%s %s", code, text)
	}
}

// The watch doing well says nothing about the check: its model is tested again all the same.
func TestACheckThatWasTooSlowIsTestedAgainWhileTheWatchRuns(t *testing.T) {
	t.Parallel()
	b := newWatchBox(t)
	p := b.snap.Load().profiles[0]
	slow := func(kind, state, reason string) {
		t.Helper()
		if _, err := b.queueLogRun(t.Context(), logRun{Kind: kind, Subject: "st-" + kind}); err != nil {
			t.Fatal(err)
		}
		r, ok, err := b.claimLogRun(t.Context(), nil)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		r.State, r.Reason, r.Profile, r.Model = state, reason, p.ID, p.Model
		if err := b.cfg.DB.Write(t.Context(), func(tx *sql.Tx) error { return b.finishLogRun(t.Context(), tx, r) }); err != nil {
			t.Fatal(err)
		}
	}
	slow(runCheck, runFailed, reasonTooSlow)
	b.advance(time.Minute)
	slow(runWatch, runDone, "")
	if again, err := b.slowAgain(t.Context(), p.Profile); err != nil || again {
		t.Fatalf("at once: %v %v", again, err)
	}
	b.advance(time.Hour)
	if again, err := b.slowAgain(t.Context(), p.Profile); err != nil || !again {
		t.Fatalf("after an hour: %v %v", again, err)
	}
}
