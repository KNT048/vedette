package findings

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRematch_OneRequestWaitsAtMost(t *testing.T) {
	e := newEnv(t)
	wakes := 0
	e.svc.cfg.Wake = func() { wakes++ }
	const by = "ana@example.com"

	r, err := e.svc.RequestRematch(t.Context(), by)
	if err != nil || r.Queued {
		t.Fatalf("a request on an idle box: %+v %v, want it to start at once", r, err)
	}
	if wakes != 1 || !e.svc.MatchRunning() {
		t.Fatalf("after a request: %d wakes, running %v; want 1 and true", wakes, e.svc.MatchRunning())
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.rematch_requested' AND user = '` + by + `'`); n != 1 {
		t.Errorf("%d audit rows, want 1", n)
	}
	if r, err := e.svc.RequestRematch(t.Context(), by); err != nil || r.Queued {
		t.Errorf("a second request while the first waits to start: %+v %v, want the same request, no error", r, err)
	}

	_, end := e.svc.pass.begin() // the job starts: the request is satisfied, the pass runs
	if !e.svc.MatchRunning() {
		t.Error("a running pass is not reported")
	}
	if e.svc.MatchQueued() {
		t.Error("a request the running pass satisfied is reported queued")
	}
	e.svc.lastPass.Store(int64(90 * time.Second))
	r, err = e.svc.RequestRematch(t.Context(), by)
	if err != nil || !r.Queued || r.EstimateSeconds != 90 {
		t.Errorf("a request while the pass runs: %+v %v, want it queued with the last pass's length", r, err)
	}
	if r, err := e.svc.RequestRematch(t.Context(), by); err != nil || !r.Queued {
		t.Errorf("a second request while one is queued: %+v %v, want the same queued request", r, err)
	}
	if wakes != 1 {
		t.Errorf("%d wakes, want 1 (a queued request is run by the job when the pass ends)", wakes)
	}
	if !e.svc.MatchQueued() {
		t.Error("the request waiting for the running pass is not reported queued")
	}
	end()
	if !e.svc.rematchQueued() {
		t.Error("the request made while the pass ran was lost")
	}
	if e.svc.MatchQueued() || !e.svc.MatchRunning() {
		t.Errorf("after the pass ended: queued %v, running %v; want the request starting (running), no longer queued", e.svc.MatchQueued(), e.svc.MatchRunning())
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.rematch_requested'`); n != 2 {
		t.Errorf("%d audit rows, want 2 (one for each request that was queued, none for a repeat)", n)
	}
}

func TestRematch_NoWayToStartIsSaid(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.RequestRematch(t.Context(), "ana@example.com"); !errors.Is(err, ErrMatchUnavailable) {
		t.Fatalf("got %v, want not_started", err)
	}
	if e.svc.MatchRunning() {
		t.Error("a request that could not start left the pass marked as asked")
	}
}

func TestRematch_TheHourlyJobMarksThePassRunning(t *testing.T) {
	e := newEnv(t)
	var during bool
	e.svc.cfg.Wake = func() {}
	for _, j := range Jobs(e.svc) {
		if j.Name == "reconcile" {
			e.feeds.onMatchSet = func() { during = e.svc.MatchRunning() }
			_ = j.Run(t.Context())
		}
	}
	if !during {
		t.Error("the pass did not read as running while Reconcile ran")
	}
	if e.svc.MatchRunning() {
		t.Error("the pass reads as running after the job ended")
	}
}

// readyProbe is a checker that only says, when asked if it can run, what it was asked in the middle of.
type readyProbe struct {
	PossibleChecker
	onReady func()
}

func (p readyProbe) Ready(context.Context) error {
	p.onReady()
	return errors.New("no AI profile")
}

func reconcileJob(t *testing.T, e *env) func(context.Context) error {
	t.Helper()
	for _, j := range Jobs(e.svc) {
		if j.Name == "reconcile" {
			return j.Run
		}
	}
	t.Fatal("no reconcile job")
	return nil
}

func TestRematch_ThePassIsRunningUntilTheJobEnds(t *testing.T) {
	e := newEnv(t)
	e.svc.cfg.Wake = func() {}
	var during bool
	e.svc.cfg.Checker = readyProbe{onReady: func() { during = e.svc.MatchRunning() }} // the work after the pass
	if err := reconcileJob(t, e)(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !during {
		t.Error("the pass read as finished while the job still ran its tail: a request then is dropped by the scheduler and stays asked")
	}
	if e.svc.MatchRunning() {
		t.Error("still running after the job ended")
	}
}

func TestRematch_APanicClearsThePass(t *testing.T) {
	e := newEnv(t)
	e.feeds.onMatchSet = func() { panic("boom") }
	func() {
		defer func() { _ = recover() }()
		_ = reconcileJob(t, e)(t.Context())
	}()
	if e.svc.MatchRunning() {
		t.Error("a panic in the pass left it marked as running")
	}
}
