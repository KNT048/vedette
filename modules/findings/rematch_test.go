package findings

import (
	"context"
	"errors"
	"testing"
)

func TestRematch_OnePassAtATime(t *testing.T) {
	e := newEnv(t)
	wakes := 0
	e.svc.cfg.Wake = func() { wakes++ }
	const by = "ana@example.com"

	if err := e.svc.RequestRematch(t.Context(), by); err != nil {
		t.Fatal(err)
	}
	if wakes != 1 || !e.svc.MatchRunning() {
		t.Fatalf("after a request: %d wakes, running %v; want 1 and true", wakes, e.svc.MatchRunning())
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.rematch_requested' AND user = '` + by + `'`); n != 1 {
		t.Errorf("%d audit rows, want 1", n)
	}
	if err := e.svc.RequestRematch(t.Context(), by); !errors.Is(err, ErrMatchBusy) {
		t.Errorf("a second request while the first waits: %v, want busy", err)
	}

	_, end := e.svc.pass.begin() // the job starts: the request is satisfied, the pass runs
	if !e.svc.MatchRunning() {
		t.Error("a running pass is not reported")
	}
	if err := e.svc.RequestRematch(t.Context(), by); !errors.Is(err, ErrMatchBusy) {
		t.Errorf("a request while the pass runs: %v, want busy", err)
	}
	end()
	if e.svc.MatchRunning() {
		t.Error("still running after the pass ended")
	}
	if err := e.svc.RequestRematch(t.Context(), by); err != nil {
		t.Errorf("a request after the pass: %v", err)
	}
	if wakes != 2 {
		t.Errorf("%d wakes, want 2 (a refused request wakes nothing)", wakes)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.rematch_requested'`); n != 2 {
		t.Errorf("%d audit rows, want 2 (a refused request writes none)", n)
	}
}

func TestRematch_NoWayToStartIsSaid(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.RequestRematch(t.Context(), "ana@example.com"); !errors.Is(err, ErrMatchUnavailable) {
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
