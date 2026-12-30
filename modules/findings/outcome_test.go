package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	oc "github.com/knt048/vedette/core/outcome"
)

const outcomeUser = "it@acme.example"

// outcomeWorld is the NAS on an agent's reading of Photo Station 6.1.1 with an open finding of the ranged CVE (affected before 6.1.2).
func outcomeWorld(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{qnapRanged}
	e.scanDevice("6.1.1", "agent")
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`); n != 1 {
		t.Fatalf("%d open findings, want 1", n)
	}
	e.advance(time.Minute)
	return e
}

// setVersion is a person's write that sets the NAS's Photo Station version: it asks findings to match the device again.
func (e *env) setVersion(v string) func(context.Context) ([]string, error) {
	return func(context.Context) ([]string, error) {
		e.scanDevice(v, "agent")
		return []string{"a-1"}, nil
	}
}

// A write that moves the version past the range is matched in the request: the outcome is settled and names the finding it closed;
// moved back, the finding opens again and the outcome says so.
func TestSettle_AWriteThatClosesAFindingSaysSo(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Settled || o.Closed.Count != 1 || len(o.Closed.CVEs) != 1 || o.Closed.CVEs[0] != qnapRanged.CVE || o.Opened.Count+o.Reopened.Count != 0 {
		t.Fatalf("outcome %+v, want settled with %s closed", o, qnapRanged.CVE)
	}
	if o.UnchangedWhy != "" || o.Follow != nil || !o.Since.Equal(t0.Add(time.Minute)) || len(o.Devices) != 1 || o.Devices[0] != "a-1" {
		t.Fatalf("outcome %+v", o)
	}
	e.advance(time.Minute)
	o, err = e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Settled || o.Reopened.Count != 1 || o.Closed.Count+o.Opened.Count != 0 {
		t.Fatalf("outcome %+v, want the finding opened again", o)
	}
	// read later, from the history: the same answer
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 0, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if later.State != oc.Settled || later.Reopened.Count != 1 || later.Questions.Removed != nil {
		t.Fatalf("read later %+v", later)
	}
}

// A write the match reads and that changes nothing says so in words; a write that asks no match says that nothing findings reads
// changed.
func TestSettle_NothingChangedSaysWhy(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Settled || o.Changed() || !strings.Contains(o.UnchangedWhy, "matched the device again") {
		t.Fatalf("outcome %+v, want settled, unchanged, with why", o)
	}
	o, err = e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(context.Context) ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Settled || o.Changed() || !strings.Contains(o.UnchangedWhy, "Nothing Vedette matches on changed") {
		t.Fatalf("outcome %+v", o)
	}
	// a failed write answers its error and no outcome
	bad := errors.New("refused")
	if _, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(context.Context) ([]string, error) { return nil, bad }); !errors.Is(err, bad) {
		t.Fatalf("err %v, want the write's", err)
	}
}

// A match that runs past the wait answers pending with how to follow; it goes on, and read later the outcome is settled with what
// it changed.
func TestSettle_PendingPastTheWaitThenSettledLater(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.svc.matchWait = time.Millisecond
	// another match of the device holds its lock (a large device the reader matches): the person's match waits behind it
	if err := e.svc.matches.acquire(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Pending || o.Follow == nil || o.Closed.Count != 0 {
		t.Fatalf("outcome %+v, want pending with follow", o)
	}
	now, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if now.State != oc.Pending || now.Follow == nil {
		t.Fatalf("read while the match waits: %+v", now)
	}
	e.svc.matches.release("a-1")
	if err := e.svc.matches.waitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if later.State != oc.Settled || later.Closed.Count != 1 || later.Closed.CVEs[0] != qnapRanged.CVE {
		t.Fatalf("read later %+v, want settled with the finding closed", later)
	}
	if _, err := e.svc.OutcomeSince(t.Context(), "a-404", o.Since.Time, 0, false, outcomeUser); !errors.Is(err, ErrUnknownAsset) {
		t.Fatalf("an unknown device: %v", err)
	}
}

// A match that fails says so in words, and read later too; the write itself stands.
func TestSettle_AFailedMatchSaysWhy(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.inv.mu.Lock()
	e.inv.matchErr = map[string]error{"a-1": errors.New("the device could not be read")}
	e.inv.mu.Unlock()
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(context.Context) ([]string, error) { return []string{"a-1"}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Failed || o.FailedWhy == "" || o.Follow != nil {
		t.Fatalf("outcome %+v, want failed with why", o)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 1, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if later.State != oc.Failed || later.FailedWhy == "" {
		t.Fatalf("read later %+v, want failed", later)
	}
}

// Someone else's change of the device's software since the write started is told (the counts include it).
func TestSettle_OtherChangesAreTold(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	var asked atomic.Value
	e.svc.cfg.OthersChanged = func(_ context.Context, devices []string, since time.Time, actor string) (bool, error) {
		asked.Store(strings.Join(devices, ",") + " " + actor + " " + since.Format(time.RFC3339))
		return true, nil
	}
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if !o.OtherChanges || asked.Load() != "a-1 "+outcomeUser+" "+t0.Add(time.Minute).Format(time.RFC3339) {
		t.Fatalf("outcome %+v, asked %v", o, asked.Load())
	}
}

// Findings' own change under Settle (Confirm product, Not this product) is matched by Settle, within its wait, not inline: the devices
// rematch noted are the ones it matches, and a device the person did not name counts from the history.
func TestSettle_FindingsOwnChangeIsMatchedBySettle(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	o, err := e.svc.Settle(t.Context(), nil, outcomeUser, func(ctx context.Context) ([]string, error) {
		e.scanDevice("6.2.0", "agent")
		e.svc.rematch(ctx, []string{"a-1"}, "a test")
		var n int
		if err := e.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM fnd_finding WHERE state = 'open'`).Scan(&n); err != nil || n != 1 {
			t.Errorf("rematch under Settle matched inline: %d open (%v)", n, err)
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Settled || o.Closed.Count != 1 || len(o.Devices) != 1 {
		t.Fatalf("outcome %+v, want the finding closed through the history", o)
	}
}

// The findings.match reader skips a device a person's match already read past its events (one match where there were two), and
// matches it when an event came after; a baseline (last 0) is always matched.
func TestMatchForEvents_SkipsADeviceMatchedPastItsEvents(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	var head atomic.Int64
	head.Store(40)
	e.svc.cfg.EventHead = func(context.Context) (int64, error) { return head.Load(), nil }
	var reads atomic.Int64
	e.inv.mu.Lock()
	e.inv.onMatch = func(string) { reads.Add(1) }
	e.inv.mu.Unlock()
	if _, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0")); err != nil {
		t.Fatal(err)
	}
	before := reads.Load()
	if _, err := e.svc.MatchForEvents(t.Context(), "a-1", t0, 40); err != nil {
		t.Fatal(err)
	}
	if reads.Load() != before {
		t.Fatal("the reader matched a device a person's match had read past its events")
	}
	if _, err := e.svc.MatchForEvents(t.Context(), "a-1", t0, 41); err != nil {
		t.Fatal(err)
	}
	if reads.Load() == before {
		t.Fatal("the reader skipped an event after the device's last match")
	}
	before = reads.Load()
	if _, err := e.svc.MatchForEvents(t.Context(), "a-1", t0, 0); err != nil {
		t.Fatal(err)
	}
	if reads.Load() == before {
		t.Fatal("a baseline was skipped")
	}
}

// A person's match is skipped when the reader matched the device past the write's events as the write committed (one match of the
// device where there were two); with no event to tell by it runs.
func TestSettle_APersonsMatchSkipsWhatTheReaderMatchedPastTheWrite(t *testing.T) {
	t.Parallel()
	for _, events := range []bool{true, false} {
		e := outcomeWorld(t)
		if events {
			e.svc.cfg.EventHead = func(context.Context) (int64, error) { return 40, nil }
		}
		var reads atomic.Int64
		e.inv.mu.Lock()
		e.inv.onMatch = func(string) { reads.Add(1) }
		e.inv.mu.Unlock()
		o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(ctx context.Context) ([]string, error) {
			e.scanDevice("6.2.0", "agent")
			// the reader handles the write's event as the write commits (SettleAfterCommit on a test bus; the box's reader at once)
			if _, err := e.svc.MatchForEvents(ctx, "a-1", t0, 0); err != nil {
				return nil, err
			}
			return []string{"a-1"}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if o.State != oc.Settled || o.Closed.Count != 1 {
			t.Fatalf("outcome %+v", o)
		}
		// a match reads the device twice (before and inside its write): the reader's 2, and the person's 2 more when it runs
		if want := map[bool]int64{true: 2, false: 4}[events]; reads.Load() != want {
			t.Fatalf("events %v: %d reads of the device, want %d", events, reads.Load(), want)
		}
	}
}

// A finding or question a merge or split moved to another device did not close or open; one new on a device the person did not name
// is left to the history; one gone closed.
func TestDiffSnapshots_AMovedFindingIsNoChange(t *testing.T) {
	t.Parallel()
	before := snapshot{
		findings:  map[string]snapFinding{"f-1": {asset: "a-1", cve: "CVE-2026-0001", open: true}, "f-3": {asset: "a-1", cve: "CVE-2026-0003", open: true}},
		questions: map[string]snapQuestion{"q-1": {asset: "a-1", kind: QuestionPlatform, open: true}},
	}
	after := snapshot{
		findings:  map[string]snapFinding{"f-1": {asset: "a-2", cve: "CVE-2026-0001", open: true}, "f-2": {asset: "a-2", cve: "CVE-2026-0002", open: true}},
		questions: map[string]snapQuestion{"q-1": {asset: "a-2", kind: QuestionPlatform, open: true}, "q-2": {asset: "a-2", kind: QuestionVersionNeeded, open: true}},
	}
	var o oc.Outcome
	asked, open := diffSnapshots(&o, before, after, []string{"a-1"}, nil)
	if o.Opened.Count != 0 || o.Reopened.Count != 0 || o.Closed.Count != 1 || o.Closed.CVEs[0] != "CVE-2026-0003" {
		t.Fatalf("findings %+v", o)
	}
	if o.Questions.Added != 0 || o.Questions.Open != 1 || *o.Questions.Removed != 0 || len(asked) != 0 || open[QuestionPlatform] != 1 {
		t.Fatalf("questions %+v", o.Questions)
	}
}

// waitLeft returns once no person's match of the device is asked for any more (its result is sent).
func (l *matchLedger) waitLeft(ctx context.Context, id string) {
	for {
		l.mu.Lock()
		l.init()
		n, ch := l.inflight[id], l.idle
		l.mu.Unlock()
		if n == 0 {
			return
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

// forget empties the ledger as a restart does, once no match runs.
func (l *matchLedger) forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = map[string]matchMark{}
}

// openFinding is the one finding of the ranged CVE on the NAS.
func (e *env) openFinding(t *testing.T) string {
	t.Helper()
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'a-1' AND cve = ?`, qnapRanged.CVE).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// A finding handled as accepted risk is still affected: the outcome tells it apart, never as closed, in the request and read later.
func TestSettle_AcceptedRiskIsNeverToldClosed(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	id := e.openFinding(t)
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(ctx context.Context) ([]string, error) {
		_, _, err := e.svc.Handle(ctx, []string{id}, ResolutionAccepted, "The vendor fix waits for the next window.", dayOf(t0).AddDate(0, 1, 0), outcomeUser)
		return nil, err
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.Handled.Count != 1 || o.Handled.CVEs[0] != qnapRanged.CVE || o.Closed.Count != 0 {
		t.Fatalf("outcome %+v, want the finding handled, not closed", o)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 0, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if later.Handled.Count != 1 || later.Closed.Count != 0 {
		t.Fatalf("read later %+v", later)
	}
}

// People's matches run at most PersonMatchSlots at once: with every slot taken a person's match does not start, the write answers
// pending, and the match runs once a slot is free.
func TestSettle_PeoplesMatchesAreBounded(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.svc.matchWait = time.Millisecond
	var reads atomic.Int64
	e.inv.mu.Lock()
	e.inv.onMatch = func(string) { reads.Add(1) }
	e.inv.mu.Unlock()
	slots := e.svc.matches.slot()
	for range PersonMatchSlots {
		slots <- struct{}{} // other people's matches run
	}
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Pending || reads.Load() != 0 {
		t.Fatalf("outcome %+v with %d reads, want pending and no match started", o, reads.Load())
	}
	<-slots
	if err := e.svc.matches.waitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if reads.Load() == 0 || later.State != oc.Settled || later.Closed.Count != 1 {
		t.Fatalf("after a slot was free: %d reads, %+v", reads.Load(), later)
	}
	<-slots
}

// A match of the device that runs, or events the reader has not handled, when the write starts will be in the counts: other_changes.
func TestSettle_AMatchInFlightIsAnotherChange(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.svc.matchWait = time.Millisecond
	if err := e.svc.matches.acquire(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	e.svc.matches.release("a-1")
	if err != nil {
		t.Fatal(err)
	}
	if !o.OtherChanges {
		t.Fatalf("outcome %+v: a match running when the write started is not told", o)
	}
	if err := e.svc.matches.waitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.matchWait = time.Minute // this match settles
	e.svc.cfg.PendingFor = func(_ context.Context, devices []string) (bool, error) {
		return len(devices) == 1 && devices[0] == "a-1", nil
	}
	o, err = e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if !o.OtherChanges || o.State != oc.Settled {
		t.Fatalf("outcome %+v: events waiting for the reader are not told", o)
	}
}

// Once the write is saved Settle never fails: a result it cannot read is an outcome failed that says the change is saved.
func TestSettle_ASavedWriteWhoseResultCannotBeReadIsAnOutcome(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	ctx, cancel := context.WithCancel(t.Context())
	o, err := e.svc.Settle(ctx, []string{"a-1"}, outcomeUser, func(context.Context) ([]string, error) {
		e.scanDevice("6.2.0", "agent")
		cancel() // the request goes away once the write is saved: the reads after it fail
		return []string{"a-1"}, nil
	})
	if err != nil {
		t.Fatalf("a saved write answered an error: %v", err)
	}
	if o.State != oc.Failed || !strings.Contains(o.FailedWhy, "The change is saved") {
		t.Fatalf("outcome %+v", o)
	}
	if err := e.svc.matches.waitIdle(t.Context()); err != nil { // the match itself goes on, cut loose from the request
		t.Fatal(err)
	}
}

// A device whose last match ran past the wait is answered at once: its result would not be in the answer, so the person does not wait for it.
func TestSettle_ADeviceThatMatchesSlowlyIsAnsweredAtOnce(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.svc.SetMatchWait(time.Hour)
	e.svc.matches.mark("a-1", matchMark{started: time.Now().Add(-2 * time.Hour)})
	if err := e.svc.matches.acquire(t.Context(), "a-1"); err != nil { // its match does not end before the answer
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second) // a save that waits ends here, failed
	defer cancel()
	o, err := e.svc.Settle(ctx, []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	e.svc.matches.release("a-1")
	if err != nil || o.State != oc.Pending || o.Follow == nil {
		t.Fatalf("outcome %+v (%v), want pending at once, with how to follow it", o, err)
	}
	if err := e.svc.matches.waitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	// that match was quick: the next save waits for its result again
	if o, err = e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.1.1")); err != nil || o.State != oc.Settled {
		t.Fatalf("the next save: outcome %+v (%v), want settled", o, err)
	}
}

// A match whose result the write's request has is no longer in flight: the read that follows the answer never says pending.
func TestSettle_AResultInHandIsNoLongerInFlight(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.svc.waitDone = func() <-chan time.Time { return nil } // no clock: matchNow returns only when the match does
	var stop atomic.Bool
	defer stop.Store(true)
	for range 4 { // others at the ledger, as on a busy box: a step that takes its lock again waits for them
		go func() {
			for !stop.Load() {
				e.svc.matches.state("another-device")
			}
		}()
	}
	for i := range 1000 { // the two steps once ran one after the other: a reader fell between them now and then
		if pending, failed := e.svc.matchNow(t.Context(), []string{"no-such-device"}, time.Now(), 0, nil); pending || failed != nil {
			t.Fatalf("pending %v, failed %v", pending, failed)
		}
		if inflight, _, _ := e.svc.matches.state("no-such-device"); inflight {
			t.Fatalf("match %d: its result was read and it still counts as running", i)
		}
	}
}

// One device failing while another still matches is failed, with how to follow the other: the failure is not hidden by pending.
func TestSettle_AFailureIsNotHiddenByAPendingMatch(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.inv.mu.Lock()
	e.inv.matchErr = map[string]error{"a-1": errors.New("the device could not be read")}
	e.inv.mu.Unlock()
	if err := e.svc.matches.acquire(t.Context(), "a-2"); err != nil {
		t.Fatal(err)
	}
	// the wait ends once a-1's match is done (failed), a-2's still waiting for its lock: on a state, never a clock
	end := make(chan time.Time, 1)
	e.svc.waitDone = func() <-chan time.Time {
		go func() {
			e.svc.matches.waitLeft(t.Context(), "a-1")
			end <- time.Time{}
		}()
		return end
	}
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(context.Context) ([]string, error) { return []string{"a-1", "a-2"}, nil })
	e.svc.matches.release("a-2")
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Failed || o.FailedWhy == "" || o.Follow == nil {
		t.Fatalf("outcome %+v, want failed with follow", o)
	}
	if err := e.svc.matches.waitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Read after a restart, a findings-only change nothing shows matched is not known, never settled; a write with events follows the
// reader's place.
func TestOutcomeSince_NothingConfirmsAMatchIsUnknown(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.matches.forget() // the box restarted: nothing in memory
	if later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 0, false, outcomeUser); err != nil || later.State != oc.Unknown {
		t.Fatalf("no event, nothing in memory: %+v %v", later, err)
	}
	past := false
	e.svc.cfg.MatchPast = func(int64) bool { return past }
	if later, _ := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 7, false, outcomeUser); later.State != oc.Pending {
		t.Fatalf("the reader behind: %+v", later)
	}
	past = true
	if later, _ := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 7, false, outcomeUser); later.State != oc.Settled || later.Closed.Count != 1 {
		t.Fatalf("the reader past the write: %+v", later)
	}
}

// Through a real event log and reader: the reader is matching the device (it holds the lock) when a person changes it; the person's
// match waits behind it and the device is matched once more for the change, whoever comes first, the other one skipped; the findings
// follow the current input, and read later the outcome is settled. After a restart (an empty ledger) the reader matches again.
func TestSettle_ARealReaderAndAPersonMatchTheChangeOnce(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	bus := events.NewBus(t.Context(), slog.New(slog.DiscardHandler), e.db)
	t.Cleanup(bus.Stop)
	const name = "inventory.software.changed"
	bus.Subscribe(events.Subscriber{Name: "findings.match", Events: []string{name}, Durable: true,
		Batch: func(ctx context.Context, ds []events.Delivery) (int, error) {
			for i, d := range ds {
				var ev struct {
					AssetID string `json:"asset_id"`
				}
				if err := d.Decode(&ev); err != nil {
					return i, err
				}
				if _, err := e.svc.MatchForEvents(ctx, ev.AssetID, d.At, d.Seq); err != nil && !errors.Is(err, ErrUnknownAsset) {
					return i, err
				}
			}
			return len(ds), nil
		}})
	bus.Start()
	e.svc.cfg.EventHead = bus.Head
	e.svc.cfg.MatchPast = func(seq int64) bool { return bus.Past("findings.match", seq) }
	e.svc.matchWait = time.Millisecond
	var reads atomic.Int64
	e.inv.mu.Lock()
	e.inv.onMatch = func(string) { reads.Add(1) }
	e.inv.mu.Unlock()
	announce := func(ctx context.Context) error {
		return e.db.Write(ctx, func(tx *sql.Tx) error {
			return bus.AddTx(ctx, tx, events.Event{Name: name, Data: map[string]any{"asset_id": "a-1"}})
		})
	}

	if err := e.svc.matches.acquire(t.Context(), "a-1"); err != nil { // the reader's match of an earlier change runs
		t.Fatal(err)
	}
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(ctx context.Context) ([]string, error) {
		e.scanDevice("6.2.0", "agent")
		return []string{"a-1"}, announce(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Pending || o.Follow == nil || o.Follow.After == 0 {
		t.Fatalf("outcome %+v, want pending with the event to follow", o)
	}
	if now, _ := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, false, outcomeUser); now.State != oc.Pending {
		t.Fatalf("read while both wait: %+v", now)
	}
	e.svc.matches.release("a-1")
	if err := e.svc.matches.waitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := bus.Idle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := reads.Load(); n != 2 { // one match (it reads the device twice: before and inside its write); the other skipped
		t.Fatalf("%d reads of the device: the change was matched more than once", n)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if later.State != oc.Settled || later.Closed.Count != 1 || e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`) != 0 {
		t.Fatalf("read later %+v: the findings do not follow the current input", later)
	}

	// after a restart the ledger is empty: the reader matches a new event of the device, skipping nothing
	e.svc.matches.forget()
	if err := announce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := bus.Idle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := reads.Load(); n != 4 {
		t.Fatalf("%d reads after a restart: the reader skipped a device nothing had matched", n)
	}
}

// A finding folded into another row of its CVE (a device merged into another, a source's parts joined into one row) did not close:
// the (device, CVE) counts, not the row; a new row of a CVE open there before did not open it; one folded into a row a person accepted
// is handled, never closed; a CVE whose every row closed did, once; a CVE that closes on one named device while it stays open on
// another closed there.
func TestDiffSnapshots_AFoldedFindingIsNoChangeOfItsCVE(t *testing.T) {
	t.Parallel()
	const x, y, z, w = "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"
	before := snapshot{findings: map[string]snapFinding{
		"f-a": {asset: "a-1", cve: x, open: true}, "f-b": {asset: "a-2", cve: x, open: true}, // the merge: a-2 folds into a-1
		"f-p1": {asset: "a-1", cve: y, open: true}, "f-p2": {asset: "a-1", cve: y, open: true}, // two parts of one source
		"f-z":  {asset: "a-1", cve: z, open: true},
		"f-wa": {asset: "a-1", cve: w, kept: true}, "f-wb": {asset: "a-2", cve: w, open: true}, // merged into a row a person accepted
	}, questions: map[string]snapQuestion{}}
	after := snapshot{findings: map[string]snapFinding{
		"f-a":  {asset: "a-1", cve: x, open: true},
		"f-p3": {asset: "a-1", cve: y, open: true}, // the parts joined into a new row
		"f-z":  {asset: "a-1", cve: z, kept: true},
		"f-wa": {asset: "a-1", cve: w, kept: true},
	}, questions: map[string]snapQuestion{}}
	merged := map[string]bool{"a-2": true}
	var o oc.Outcome
	diffSnapshots(&o, before, after, []string{"a-1", "a-2"}, merged)
	if o.Closed.Count != 0 || o.Opened.Count != 0 || o.Reopened.Count != 0 || o.Handled.Count != 2 || !slices.Equal(o.Handled.CVEs, []string{z, w}) {
		t.Fatalf("outcome %+v: a fold is no change of its CVE, an acceptance and a fold into one are handled", o)
	}
	after.findings["f-a"] = snapFinding{asset: "a-1", cve: x}
	o = oc.Outcome{}
	diffSnapshots(&o, before, after, []string{"a-1", "a-2"}, merged)
	if o.Closed.Count != 1 || o.Closed.CVEs[0] != x {
		t.Fatalf("outcome %+v: the CVE closed on every row is closed, once", o)
	}
	// no merge: a-1 closes x, a-2 keeps it open: closed on a-1
	before = snapshot{findings: map[string]snapFinding{"f-a": {asset: "a-1", cve: x, open: true}, "f-b": {asset: "a-2", cve: x, open: true}},
		questions: map[string]snapQuestion{}}
	after = snapshot{findings: map[string]snapFinding{"f-a": {asset: "a-1", cve: x}, "f-b": {asset: "a-2", cve: x, open: true}},
		questions: map[string]snapQuestion{}}
	o = oc.Outcome{}
	diffSnapshots(&o, before, after, []string{"a-1", "a-2"}, nil)
	if o.Closed.Count != 1 || o.Closed.CVEs[0] != x || o.Changed() == false {
		t.Fatalf("outcome %+v: a CVE closed on one device and open on another is closed there", o)
	}
}

// A device the reader still has old news for (a first catalogue load's baseline) is not matched in the request: its backlog would be
// news and alert. The outcome is pending, to follow past the event log's head.
func TestSettle_ADeviceWithOldNewsWaitingIsLeftToTheReader(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.svc.cfg.EventHead = func(context.Context) (int64, error) { return 40, nil }
	e.svc.cfg.BaselineFor = func(_ context.Context, devices []string) ([]string, error) { return devices, nil }
	var reads atomic.Int64
	e.inv.mu.Lock()
	e.inv.onMatch = func(string) { reads.Add(1) }
	e.inv.mu.Unlock()
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Pending || o.Follow == nil || o.Follow.After != 40 || reads.Load() != 0 || o.Closed.Count != 0 {
		t.Fatalf("outcome %+v with %d reads, want pending past 40 and no match in the request", o, reads.Load())
	}
	// the old news is in what the reader matches: the answer and the later read say it includes other changes
	if !o.OtherChanges || !o.Follow.OtherChanges {
		t.Fatalf("outcome %+v: the backlog is counted as the person's", o)
	}
	e.svc.cfg.MatchPast = func(int64) bool { return true }
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil { // the reader's match
		t.Fatal(err)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, o.Follow.OtherChanges, outcomeUser)
	if err != nil || later.State != oc.Settled || !later.OtherChanges {
		t.Fatalf("read later %+v %v: the backlog is counted as the person's", later, err)
	}
	// not known whether a device waits for old news: left to the reader all the same, never matched as news
	e.svc.cfg.BaselineFor = func(context.Context, []string) ([]string, error) { return nil, errors.New("the log could not be read") }
	o, err = e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.1.1"))
	if err != nil || o.State != oc.Pending || reads.Load() != 2 {
		t.Fatalf("outcome %+v %v with %d reads, want pending and no match in the request", o, err, reads.Load())
	}
}

// Read later, a finding created since the write on a device whose CVE was open then is a new row of it, not a new CVE; one that
// closed while another row of its CVE stays open there is no change.
func TestOutcomeSince_ANewRowOfAnOpenCVEIsNoChange(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	id := e.openFinding(t)
	since := *e.clock
	e.advance(time.Minute)
	// a second line of the product on the device: a new finding of the same CVE, the first closed as patched
	a := nas("6.1.1")
	a.Software[0].Source, a.Software[0].SeenAt = "agent", *e.clock
	a.Software = append(a.Software, Software{ID: "s-2", Display: "Photo Station", Vendor: "QNAP", Product: "Photo Station", Version: "6.1.0",
		KevKeys: []string{"qnap|photo station"}, Source: "agent", SeenAt: *e.clock})
	e.inv.mu.Lock()
	e.inv.match["a-1"] = a
	e.inv.mu.Unlock()
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`); n != 2 {
		t.Fatalf("%d open findings, want both lines", n)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", since, 0, false, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if later.Opened.Count != 0 {
		t.Fatalf("read later %+v: a new row of a CVE open before opened it", later)
	}
	if _, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionNotRelevant, "Not this line.", time.Time{}, outcomeUser); err != nil {
		t.Fatal(err)
	}
	if later, _ = e.svc.OutcomeSince(t.Context(), "a-1", since, 0, false, outcomeUser); later.Closed.Count != 0 {
		t.Fatalf("read later %+v: a row closed while its CVE stays open on the device closed it", later)
	}
}

// A match that panics is the device's failure, logged; the process goes on, and the slot and the device's lock are free again.
func TestSettle_APanickingMatchIsAFailure(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	var boom atomic.Bool
	boom.Store(true)
	e.inv.mu.Lock()
	e.inv.onMatch = func(string) {
		if boom.Load() {
			panic("a matcher bug")
		}
	}
	e.inv.mu.Unlock()
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Failed || o.FailedWhy == "" {
		t.Fatalf("outcome %+v, want failed", o)
	}
	if _, m, ok := e.svc.matches.state("a-1"); !ok || m.err == nil { // the ledger reads the panic back as a failure
		t.Fatalf("mark after the panic: %+v %v", m, ok)
	}
	boom.Store(false)
	if o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0")); err != nil || o.State != oc.Settled || o.Closed.Count != 1 {
		t.Fatalf("after the panic: %+v %v", o, err)
	}
}

// A match findings' own change queued for a device (its stamp dropped, its match not started yet) is another change for a person's
// write meanwhile.
func TestSettle_AQueuedMatchOfFindingsIsAnotherChange(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	done := e.svc.matches.queue([]string{"a-1"})
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	done("a-1")
	if err != nil {
		t.Fatal(err)
	}
	if !o.OtherChanges {
		t.Fatalf("outcome %+v: a queued match is not told", o)
	}
}

// When the service ends, a person's match waiting for a slot ends with it: a stop never waits for it.
func TestSettle_AWaitingMatchEndsWithTheService(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	life, stop := context.WithCancel(t.Context())
	e.svc.cfg.Life = life
	slots := e.svc.matches.slot()
	for range PersonMatchSlots {
		slots <- struct{}{}
	}
	t.Cleanup(func() {
		for range PersonMatchSlots {
			<-slots
		}
	})
	stop()
	e.svc.waitDone = func() <-chan time.Time { return nil } // no clock: Settle returns only when the match does
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if o.State != oc.Failed {
		t.Fatalf("outcome %+v, want the match ended with the service", o)
	}
}

// A match findings' own change asked for that panics never leaves the device counted as queued.
func TestRematch_APanickingMatchLeavesNothingQueued(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	e.inv.mu.Lock()
	e.inv.onMatch = func(string) { panic("a matcher bug") }
	e.inv.mu.Unlock()
	func() {
		defer func() { _ = recover() }()
		e.svc.rematch(t.Context(), []string{"a-1"}, "a test")
	}()
	if e.svc.matches.busy([]string{"a-1"}) {
		t.Fatal("the device stays queued after its match panicked")
	}
}

// A line with no version is ONE item to the person however many CVEs its version would decide: the toast of adding such a device says
// one new question, not one for each CVE, and says one question gone when the line gets its version.
func TestDiffSnapshots_ALineWaitingForItsVersionIsOneQuestion(t *testing.T) {
	t.Parallel()
	waiting := func(n int) map[string]snapQuestion {
		qs := map[string]snapQuestion{}
		for i := range n {
			qs[fmt.Sprintf("q-%02d", i)] = snapQuestion{asset: "a-1", kind: QuestionNoRangeData, open: true, line: "s-1", waits: true}
		}
		return qs
	}
	added := waiting(30)
	added["q-other"] = snapQuestion{asset: "a-1", kind: QuestionPlatform, open: true, line: "s-2"}
	var o oc.Outcome
	asked, open := diffSnapshots(&o, snapshot{questions: map[string]snapQuestion{}}, snapshot{questions: added}, []string{"a-1"}, nil)
	if o.Questions.Added != 2 || o.Questions.Open != 2 || *o.Questions.Removed != 0 || asked[QuestionNoRangeData] != 1 || open[QuestionNoRangeData] != 1 {
		t.Fatalf("30 CVEs waiting for one version and one platform question: %+v asked %v open %v", o.Questions, asked, open)
	}
	// the version arrives: the line's questions go, one question gone
	o = oc.Outcome{}
	diffSnapshots(&o, snapshot{questions: waiting(30)}, snapshot{questions: map[string]snapQuestion{}}, []string{"a-1"}, nil)
	if o.Questions.Added != 0 || *o.Questions.Removed != 1 || o.Questions.Open != 0 {
		t.Fatalf("the version came: %+v", o.Questions)
	}
	// more CVEs of the same waiting line are no new question
	o = oc.Outcome{}
	diffSnapshots(&o, snapshot{questions: waiting(3)}, snapshot{questions: waiting(30)}, []string{"a-1"}, nil)
	if o.Questions.Added != 0 || *o.Questions.Removed != 0 || o.Questions.Open != 1 {
		t.Fatalf("27 more CVEs of the waiting line: %+v", o.Questions)
	}
}

// questionWaits reads the question row the way the item list does (versionWaitingQuestion).
func TestQuestionWaits_ReadsAWaitingLineAsTheItemListDoes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		kind            QuestionKind
		version, reason string
		want            bool
	}{
		{QuestionVersionNeeded, "", "", true},
		{QuestionNoRangeData, "", UndecidedNoVersion, true},
		{QuestionNoRangeData, "", UndecidedEveryVersion, true},
		{QuestionNoRangeData, "7.2", UndecidedNoVersion, false},
		{QuestionPlatform, "", "", false},
	} {
		if got := questionWaits(c.kind, c.version, c.reason); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// A device that changes while it is matched (a report arrives) is read and matched again before anything is written, the writer free
// meanwhile: the newer reading is what counts, and the match inside the write is not needed.
func TestMatch_ADeviceThatChangesIsMatchedAgainOutsideTheWrite(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	sets := 0
	e.feeds.onMatchSet = func() { // the device was read; its update arrives while the catalogue is
		if sets++; sets == 1 {
			e.scanDevice("6.2.0", "agent")
		}
	}
	res, err := e.svc.OnMatchChanged(t.Context(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	if sets != 2 || e.svc.rematched.Load() != 0 {
		t.Errorf("the catalogue was read %d times, %d matches inside the write; want the whole match again and none inside", sets, e.svc.rematched.Load())
	}
	if res.Closed != 1 {
		t.Errorf("%+v: want the finding closed by the newer reading", res)
	}
}

// A device that changes on every try is matched inside the write at the last one: the match always ends, on the newest reading.
func TestMatch_ADeviceThatKeepsChangingIsMatchedInsideTheWriteAtLast(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	sets := 0
	e.feeds.onMatchSet = func() {
		sets++
		e.scanDevice([]string{"6.1.2", "6.1.3", "6.2.0", "9.9.9"}[min(sets, 4)-1], "agent")
	}
	res, err := e.svc.OnMatchChanged(t.Context(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	if sets != matchTries || e.svc.rematched.Load() != 1 || res.Closed != 1 {
		t.Errorf("%d tries, %d matches inside the write, %+v; want %d, 1 and the finding closed", sets, e.svc.rematched.Load(), res, matchTries)
	}
}

// Saves on one device that is being matched wait for it without a slot: another device's save is matched at once.
func TestSettle_SavesWaitingForOneDeviceLeaveTheSlotsToOthers(t *testing.T) {
	t.Parallel()
	e := outcomeWorld(t)
	if err := e.svc.matches.acquire(t.Context(), "a-1"); err != nil { // a long match of a-1 runs
		t.Fatal(err)
	}
	ended := make(chan time.Time)
	close(ended)
	e.svc.waitDone = func() <-chan time.Time { return ended }
	for range PersonMatchSlots {
		if o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, e.setVersion("6.2.0")); err != nil || o.State != oc.Pending {
			t.Fatalf("a save on the device being matched: %+v %v", o, err)
		}
	}
	e.svc.waitDone = func() <-chan time.Time { return nil } // no clock: Settle returns only when the match does
	o, err := e.svc.Settle(t.Context(), []string{"a-2"}, outcomeUser, func(context.Context) ([]string, error) { return []string{"a-2"}, nil })
	if err != nil || o.State != oc.Settled {
		t.Fatalf("another device's save: %+v %v", o, err)
	}
	e.svc.matches.release("a-1")
	if err := e.svc.matches.waitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}
