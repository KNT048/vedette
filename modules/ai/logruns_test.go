package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// The queue and results of the AI watch and the AI check: one table, one run at a time, in a fixed order.

type runBox struct {
	*Service
	t   *testing.T
	now time.Time
}

func newRunBox(t *testing.T) *runBox {
	t.Helper()
	b := &runBox{t: t, now: time.Date(2026, 11, 10, 3, 0, 0, 0, time.UTC)}
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "ai", FS: Migrations})
	b.Service = &Service{cfg: Config{DB: db, Clock: func() time.Time { return b.now }}, loc: time.UTC}
	return b
}

func (b *runBox) queue(r logRun) logRun {
	b.t.Helper()
	got, err := b.queueLogRun(context.Background(), r)
	if err != nil {
		b.t.Fatal(err)
	}
	return got
}

func (b *runBox) claim() (logRun, bool) {
	b.t.Helper()
	r, ok, err := b.claimLogRun(context.Background(), nil)
	if err != nil {
		b.t.Fatal(err)
	}
	return r, ok
}

func (b *runBox) finish(r logRun, state, reason string) {
	b.t.Helper()
	r.State, r.Reason = state, reason
	if err := b.cfg.DB.Write(context.Background(), func(tx *sql.Tx) error { return b.finishLogRun(context.Background(), tx, r) }); err != nil {
		b.t.Fatal(err)
	}
}

func (b *runBox) retry(r logRun, cause string) logRun {
	b.t.Helper()
	got, err := b.retryLogRun(context.Background(), r.ID, cause)
	if err != nil {
		b.t.Fatal(err)
	}
	return got
}

func (b *runBox) latest(kind, subject string) logRun {
	b.t.Helper()
	r, ok, err := b.latestLogRun(context.Background(), kind, subject)
	if err != nil || !ok {
		b.t.Fatalf("latest %s %q: %v %v", kind, subject, ok, err)
	}
	return r
}

func TestLogRunsAreClaimedInTheirOrderOneAtATime(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	b.queue(logRun{Kind: runCheck, Subject: "story-low"})
	b.now = b.now.Add(time.Second)
	b.queue(logRun{Kind: runCheck, Subject: "story-critical", Urgent: true})
	b.queue(logRun{Kind: runConfirm, Subject: "run-1"})
	b.queue(logRun{Kind: runTest, Subject: "prof-1"})
	var got []string
	for {
		r, ok := b.claim()
		if !ok {
			break
		}
		if _, second := b.claim(); second {
			t.Fatal("a second run was claimed while one runs")
		}
		got = append(got, r.Kind+" "+r.Subject)
		b.finish(r, runDone, "")
	}
	want := []string{"test prof-1", "confirm run-1", "check story-critical", "check story-low", "watch "}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("claimed %q, want %q", got, want)
	}
}

func TestLogRunWaitsUntilItIsDue(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "s", DueAt: b.now.Add(5 * time.Minute)})
	if _, ok := b.claim(); ok {
		t.Fatal("claimed before it was due")
	}
	b.now = b.now.Add(5 * time.Minute)
	if _, ok := b.claim(); !ok {
		t.Fatal("not claimed when due")
	}
}

func TestLogRunThatMayNotRunIsPassedOver(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "s"})
	b.queue(logRun{Kind: runWatch})
	r, ok, err := b.claimLogRun(context.Background(), func(r logRun) bool { return r.Kind == runWatch })
	if err != nil || !ok || r.Kind != runWatch {
		t.Fatalf("claimed %+v %v %v, want the watch", r, ok, err)
	}
	if got := b.latest(runCheck, "s"); got.State != runWaiting {
		t.Fatalf("the check is %s, want it left waiting", got.State)
	}
}

// A due time far ahead is one from before the clock was set back.
func TestLogRunDueAfterAClockSetBackCountsAsNow(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "s", DueAt: b.now.Add(10 * time.Minute)})
	b.now = b.now.Add(-48 * time.Hour)
	if _, ok := b.claim(); !ok {
		t.Fatal("the run waits for a time that the clock will not reach for two days")
	}
}

func TestLogRunAskedForAgainMovesTheWaitingRow(t *testing.T) {
	b := newRunBox(t)
	first := b.queue(logRun{Kind: runCheck, Subject: "s", StoryRev: 3, Steps: 2, DueAt: b.now.Add(5 * time.Minute)})
	b.now = b.now.Add(time.Minute)
	moved := b.queue(logRun{Kind: runCheck, Subject: "s", StoryRev: 4, Steps: 3, Urgent: true, DueAt: b.now.Add(5 * time.Minute)})
	if moved.ID != first.ID || moved.StoryRev != 4 || moved.Steps != 3 || !moved.Urgent || !moved.DueAt.Equal(b.now.Add(5*time.Minute)) || !moved.Created.Equal(first.Created) {
		t.Fatalf("moved = %+v, first %+v", moved, first)
	}
	// a later box event that is less serious keeps it urgent
	if again := b.queue(logRun{Kind: runCheck, Subject: "s", StoryRev: 5, Steps: 4, DueAt: moved.DueAt}); !again.Urgent {
		t.Fatalf("no longer urgent: %+v", again)
	}
}

func TestLogRunAPersonAsksForIsQueuedNowAndIsNotPushedBack(t *testing.T) {
	b := newRunBox(t)
	box := b.queue(logRun{Kind: runCheck, Subject: "s", DueAt: b.now.Add(5 * time.Minute)})
	person := b.queue(logRun{Kind: runCheck, Subject: "s", AskedBy: "op@acme.example"})
	if person.ID == box.ID || person.AskedBy != "op@acme.example" || !person.DueAt.Equal(b.now) {
		t.Fatalf("the person's run = %+v", person)
	}
	// the box's waiting row is gone: one waiting run per kind and subject
	var waiting, dropped int
	if err := b.cfg.DB.Reader().QueryRowContext(context.Background(), `SELECT sum(state = 'waiting'), sum(state = 'dropped') FROM ai_log_run`).Scan(&waiting, &dropped); err != nil || waiting != 1 || dropped != 1 {
		t.Fatalf("waiting %d dropped %d %v", waiting, dropped, err)
	}
	// a step that arrives now does not move the person's run later
	if moved := b.queue(logRun{Kind: runCheck, Subject: "s", DueAt: b.now.Add(5 * time.Minute)}); moved.ID != person.ID || !moved.DueAt.Equal(b.now) || moved.AskedBy == "" {
		t.Fatalf("pushed back: %+v", moved)
	}
}

func TestLogRunIsNeverQueuedFurtherAheadThanTheStoreAllows(t *testing.T) {
	b := newRunBox(t)
	if r := b.queue(logRun{Kind: runWatch, DueAt: b.now.Add(72 * time.Hour)}); !r.DueAt.Equal(b.now.Add(maxDueAhead)) {
		t.Fatalf("due %v", r.DueAt)
	}
}

func TestLogRunFinishedKeepsWhatItSaw(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "s", StoryRev: 1, Steps: 1})
	r, _ := b.claim()
	r.Result, r.StoryRev, r.Steps, r.Profile, r.Model, r.Tokens = json.RawMessage(`{"verdict":"likely"}`), 2, 3, "Claude", "claude-x", 1234
	b.now = b.now.Add(time.Minute)
	b.finish(r, runDone, "")
	got := b.latest(runCheck, "s")
	if got.State != runDone || string(got.Result) != `{"verdict":"likely"}` || got.StoryRev != 2 || got.Steps != 3 || got.Profile != "Claude" || got.Model != "claude-x" || got.Tokens != 1234 || !got.Finished.Equal(b.now) || got.Started.IsZero() {
		t.Fatalf("%+v", got)
	}
}

func TestLogRunFailureThatMayPassIsTriedLaterForSixHours(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	start := b.now
	var waits []time.Duration
	for range 20 {
		r, ok := b.claim()
		if !ok {
			t.Fatalf("nothing to claim after %v", waits)
		}
		got := b.retry(r, causeTransient)
		if got.State == runFailed {
			break
		}
		if got.State != runWaiting || got.Reason != causeTransient {
			t.Fatalf("%+v", got)
		}
		waits = append(waits, got.DueAt.Sub(b.now))
		b.now = got.DueAt
	}
	want := []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour, time.Hour, time.Hour, time.Hour, time.Hour}
	if fmt.Sprint(waits) != fmt.Sprint(want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	if got := b.latest(runWatch, ""); got.State != runFailed || got.Tries != len(want)+1 || b.now.Sub(start) > 6*time.Hour {
		t.Fatalf("%+v after %v", got, b.now.Sub(start))
	}
}

func TestLogRunBadAnswerIsTriedOnceMore(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	r, _ := b.claim()
	if got := b.retry(r, causeBadAnswer); got.State != runWaiting || got.DueAt.Sub(b.now) != 2*time.Minute {
		t.Fatalf("%+v", got)
	}
	b.now = b.now.Add(2 * time.Minute)
	r, _ = b.claim()
	if got := b.retry(r, causeBadAnswer); got.State != runFailed || got.Reason != causeBadAnswer {
		t.Fatalf("%+v", got)
	}
}

func TestLogRunsStopAsTooSlowAfterTwoTimeoutsInARow(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "a"})
	a, _ := b.claim()
	if got := b.retry(a, causeTimeout); got.State != runWaiting {
		t.Fatalf("after one timeout: %+v", got)
	}
	if b.logJobTooSlow(context.Background(), JobLogInvestigate) {
		t.Fatal("too slow after one timeout")
	}
	// the watch of the other job does not count
	b.queue(logRun{Kind: runWatch})
	w, _ := b.claim()
	if got := b.retry(w, causeTimeout); got.State != runWaiting {
		t.Fatalf("one timeout of each job: %+v", got)
	}
	b.queue(logRun{Kind: runCheck, Subject: "b"})
	c, _ := b.claim()
	if got := b.retry(c, causeTimeout); got.State != runFailed || got.Reason != reasonTooSlow {
		t.Fatalf("two in a row: %+v", got)
	}
	if !b.logJobTooSlow(context.Background(), JobLogInvestigate) || b.logJobTooSlow(context.Background(), JobLogDigest) {
		t.Fatal("the check is stopped, the watch is not")
	}
}

func TestLogRunThatEndsWellBetweenTwoTimeoutsResetsThem(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	w, _ := b.claim()
	b.retry(w, causeTimeout)
	b.now = b.now.Add(2 * time.Minute)
	w, _ = b.claim()
	b.finish(w, runDone, "")
	b.now = b.now.Add(time.Hour)
	b.queue(logRun{Kind: runWatch})
	w, _ = b.claim()
	if got := b.retry(w, causeTimeout); got.State != runWaiting {
		t.Fatalf("%+v", got)
	}
}

func TestLogRunOfAModelThatReadsTooLittleIsNotTriedAgain(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	r, _ := b.claim()
	if got := b.retry(r, causeReadsLess); got.State != runFailed || got.Reason != causeReadsLess {
		t.Fatalf("%+v", got)
	}
}

// A call that was never sent (budget, pause) costs the run nothing.
func TestLogRunThatSentNothingIsNotATry(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	for range 30 {
		r, ok := b.claim()
		if !ok {
			t.Fatal("not claimed again")
		}
		got := b.retry(r, causeNotSent)
		if got.State != runWaiting || got.Tries != 0 {
			t.Fatalf("%+v", got)
		}
		b.now = got.DueAt
	}
}

func TestLogRunThatFailsWhileANewerOneWaitsIsDropped(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "s"})
	old, _ := b.claim()
	newer := b.queue(logRun{Kind: runCheck, Subject: "s"})
	if newer.ID == old.ID {
		t.Fatal("a running row was moved")
	}
	if got := b.retry(old, causeTransient); got.State != runDropped || got.Reason != reasonReplaced {
		t.Fatalf("%+v", got)
	}
}

func TestLogRunningRowAfterARestartWaitsAgainOnceThenFails(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "s"})
	b.claim()
	if err := b.recoverLogRuns(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := b.latest(runCheck, "s"); got.State != runWaiting || got.Reason != reasonRestart || got.DueAt.After(b.now) {
		t.Fatalf("after the first restart: %+v", got)
	}
	b.claim()
	if err := b.recoverLogRuns(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := b.latest(runCheck, "s"); got.State != runFailed || got.Reason != reasonRestart {
		t.Fatalf("after the second restart: %+v", got)
	}
}

func TestLogRunningRowAfterARestartGivesWayToTheOneThatWaits(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	old, _ := b.claim()
	b.queue(logRun{Kind: runWatch})
	if err := b.recoverLogRuns(context.Background()); err != nil {
		t.Fatal(err)
	}
	var state, reason string
	if err := b.cfg.DB.Reader().QueryRowContext(context.Background(), `SELECT state, reason FROM ai_log_run WHERE id = ?`, old.ID).Scan(&state, &reason); err != nil || state != runDropped || reason != reasonReplaced {
		t.Fatalf("%s %s %v", state, reason, err)
	}
}

func TestLogRunPageGivesFinishedRunsNewestFirst(t *testing.T) {
	b := newRunBox(t)
	for range 3 {
		b.queue(logRun{Kind: runWatch})
		r, _ := b.claim()
		b.now = b.now.Add(time.Hour)
		b.finish(r, runDone, "")
	}
	b.queue(logRun{Kind: runWatch}) // waiting: not a note
	b.queue(logRun{Kind: runCheck, Subject: "s"})
	items, total, err := b.logRunPage(context.Background(), runWatch, 1, 5)
	if err != nil || total != 3 || len(items) != 2 || !items[0].Finished.After(items[1].Finished) {
		t.Fatalf("%d of %d: %+v %v", len(items), total, items, err)
	}
}

func TestLogRunsAreKeptNinetyDaysAndTwoThousandRows(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runCheck, Subject: "waits"})
	ctx := context.Background()
	insert := func(n int, created time.Time, prefix string) {
		if err := b.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			for i := range n {
				if _, err := tx.ExecContext(ctx, `INSERT INTO ai_log_run (id, kind, state, due_at, created_at) VALUES (?, 'watch', 'done', ?, ?)`,
					fmt.Sprintf("%s-%d", prefix, i), FormatTS(created), FormatTS(created.Add(time.Duration(i)*time.Millisecond))); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert(3, b.now.Add(-91*24*time.Hour), "old")
	insert(maxLogRuns+5, b.now.Add(-time.Hour), "new")
	if err := b.cfg.DB.Write(ctx, func(tx *sql.Tx) error { return b.purgeLogRuns(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	var n, old, first, waiting int
	if err := b.cfg.DB.Reader().QueryRowContext(context.Background(), `SELECT count(*), sum(id LIKE 'old-%'), sum(id = 'new-0'), sum(state = 'waiting') FROM ai_log_run`).Scan(&n, &old, &first, &waiting); err != nil {
		t.Fatal(err)
	}
	if n != maxLogRuns || old != 0 || first != 0 || waiting != 1 {
		t.Fatalf("rows %d, old %d, oldest new %d, waiting %d", n, old, first, waiting)
	}
}

// What a call's error says about trying the run again.
func TestLogRunCauseOfAnError(t *testing.T) {
	for want, err := range map[string]error{
		causeReadsLess: errPromptCut(),
		causeTimeout:   apiTimeout("x"),
		causeBadAnswer: apiBadFormat("x"),
		causeTransient: apierr.New(502, "provider_error", "x"),
		causeNotSent:   apierr.New(429, "budget_reached", "x"),
	} {
		if got := logRunCause(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
	for _, err := range []error{apiCutOff("x"), apiBlocked("x")} {
		if got := logRunCause(err); got != causeBadAnswer {
			t.Errorf("%v: %q", err, got)
		}
	}
	if got := logRunCause(errors.New("disk")); got != causeTransient {
		t.Errorf("another error: %q", got)
	}
}

// A check has no test of its own: a test of a model that ends is what ends the stop of either job.
func TestATestThatEndsLetsAJobStoppedAsTooSlowRunAgain(t *testing.T) {
	b := newRunBox(t)
	for _, subject := range []string{"a", "b"} {
		b.queue(logRun{Kind: runCheck, Subject: subject})
		r, _ := b.claim()
		b.retry(r, causeTimeout)
	}
	if !b.logJobTooSlow(context.Background(), JobLogInvestigate) {
		t.Fatal("not stopped")
	}
	b.now = b.now.Add(time.Minute)
	b.queue(logRun{Kind: runTest, Subject: "prof-1"})
	r, _ := b.claim()
	b.finish(r, runDone, "")
	if b.logJobTooSlow(context.Background(), JobLogInvestigate) {
		t.Fatal("still stopped")
	}
}

// A box that runs nothing more keeps no old row either.
func TestAStartPurgesTheOldRuns(t *testing.T) {
	b := newRunBox(t)
	b.queue(logRun{Kind: runWatch})
	r, _ := b.claim()
	b.finish(r, runDone, "")
	b.now = b.now.Add(logRunsKept + time.Hour)
	if err := b.recoverLogRuns(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.latestLogRun(context.Background(), runWatch, ""); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
}

// What a model's test said holds as long as the model is as it was: the purge keeps the newest result of each, so that a quarter
// later the box does not pay for the test again and the watch does not stop for it.
func TestThePurgeKeepsTheNewestResultOfEachTest(t *testing.T) {
	b := newRunBox(t)
	ctx := context.Background()
	for _, x := range []struct{ subject, state, reason string }{
		{"c1@a", runDone, ""}, {"c1@a", runDone, ""}, {"c2@b", runFailed, "too_slow"}, {"c3@c", runFailed, "transient"},
	} {
		b.queue(logRun{Kind: runTest, Subject: x.subject})
		r, _ := b.claim()
		b.finish(r, x.state, x.reason)
		b.now = b.now.Add(time.Minute)
	}
	b.now = b.now.Add(logRunsKept + time.Hour)
	if err := b.recoverLogRuns(ctx); err != nil {
		t.Fatal(err)
	}
	var left []string
	rows, err := b.cfg.DB.Reader().QueryContext(ctx, `SELECT subject || ' ' || state FROM ai_log_run ORDER BY subject`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		left = append(left, s)
	}
	if got := strings.Join(left, ", "); got != "c1@a done, c2@b failed" {
		t.Fatalf("left: %q", got)
	}
}
