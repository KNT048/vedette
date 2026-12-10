package findings

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 0, outcomeUser)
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
	now, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, outcomeUser)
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
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	if later.State != oc.Settled || later.Closed.Count != 1 || later.Closed.CVEs[0] != qnapRanged.CVE {
		t.Fatalf("read later %+v, want settled with the finding closed", later)
	}
	if _, err := e.svc.OutcomeSince(t.Context(), "a-404", o.Since.Time, 0, outcomeUser); !errors.Is(err, ErrUnknownAsset) {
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
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, 1, outcomeUser)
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
	asked, open := diffSnapshots(&o, before, after, []string{"a-1"})
	if o.Opened.Count != 0 || o.Reopened.Count != 0 || o.Closed.Count != 1 || o.Closed.CVEs[0] != "CVE-2026-0003" {
		t.Fatalf("findings %+v", o)
	}
	if o.Questions.Added != 0 || o.Questions.Open != 1 || *o.Questions.Removed != 0 || len(asked) != 0 || open[QuestionPlatform] != 1 {
		t.Fatalf("questions %+v", o.Questions)
	}
}
