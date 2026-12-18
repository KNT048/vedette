package findings

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A pass a person asked for first has the inventory identify every device again (as that person), then matches every device in
// full: no device keeps its stamp, so a device nothing moved for is matched too. The hourly pass identifies nothing and keeps the
// stamps.
func TestRematch_APersonsPassIdentifiesThenMatchesEveryDevice(t *testing.T) {
	t.Parallel()
	w := newTwin(t)
	n := len(w.inv.match)
	var calls []string
	matched := false
	w.svc.cfg.Wake = func() {}
	w.svc.cfg.Identify = func(_ context.Context, actor string) error {
		if matched {
			t.Error("the devices were matched before they were identified again")
		}
		calls = append(calls, actor)
		return nil
	}
	if r, err := w.svc.runPass(t.Context()); err != nil || r.Unchanged != 0 {
		t.Fatalf("first pass: %+v %v", r, err)
	}
	w.advance(time.Hour)
	if r, err := w.svc.runPass(t.Context()); err != nil || r.Devices != n || r.Unchanged != n {
		t.Fatalf("the hourly pass, nothing changed: %+v %v, want all %d unchanged", r, err, n)
	}
	if len(calls) != 0 {
		t.Fatalf("the hourly pass identified the devices again: %v", calls)
	}

	const by = "ana@example.com"
	if _, err := w.svc.RequestRematch(t.Context(), by); err != nil {
		t.Fatal(err)
	}
	w.feeds.onMatchSet = func() { matched = true }
	w.advance(time.Minute)
	r, err := w.svc.runPass(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != by {
		t.Errorf("identify calls %v, want one as %s", calls, by)
	}
	if r.Devices != n || r.Unchanged != 0 {
		t.Errorf("a person's pass: %+v, want all %d devices matched in full", r, n)
	}
	if w.svc.MatchRunning() {
		t.Error("still running after the pass")
	}
}

// While the inventory identifies the devices again the pass reads as running; a request made then is queued and the job runs it right
// after, once.
func TestRematch_ARequestWhileIdentifyingRunsRightAfter(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.cfg.Wake = func() {}
	var during bool
	var queued RematchRequest
	var identified []string
	e.svc.cfg.Identify = func(ctx context.Context, by string) error {
		identified = append(identified, by)
		if len(identified) == 1 {
			during = e.svc.MatchRunning()
			queued, _ = e.svc.RequestRematch(ctx, "bo@example.com")
		}
		return nil
	}
	if _, err := e.svc.RequestRematch(t.Context(), "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := reconcileJob(t, e)(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !during {
		t.Error("the pass did not read as running while the devices were identified again")
	}
	if !queued.Queued {
		t.Errorf("a request while identifying: %+v, want it queued", queued)
	}
	if len(identified) != 2 || identified[1] != "bo@example.com" {
		t.Errorf("identified as %v, want the queued request run right after the first", identified)
	}
	if e.svc.MatchRunning() {
		t.Error("still running after the job ended")
	}
}

// An identification that fails still lets the match run (it matches what the inventory has) and its error is the job's; a panic in
// it clears the pass and the request.
func TestRematch_AFailingIdentifyClearsThePass(t *testing.T) {
	t.Parallel()
	t.Run("error", func(t *testing.T) {
		e := newEnv(t)
		e.svc.cfg.Wake = func() {}
		planted := errors.New("planted")
		e.svc.cfg.Identify = func(context.Context, string) error { return planted }
		matched := false
		e.feeds.onMatchSet = func() { matched = true }
		if _, err := e.svc.RequestRematch(t.Context(), "ana@example.com"); err != nil {
			t.Fatal(err)
		}
		if err := reconcileJob(t, e)(t.Context()); !errors.Is(err, planted) {
			t.Errorf("job error %v, want the identification's", err)
		}
		if !matched {
			t.Error("the match did not run after the identification failed")
		}
		if e.svc.MatchRunning() {
			t.Error("a failed identification left the pass running")
		}
	})
	t.Run("panic", func(t *testing.T) {
		e := newEnv(t)
		e.svc.cfg.Wake = func() {}
		e.svc.cfg.Identify = func(context.Context, string) error { panic("boom") }
		if _, err := e.svc.RequestRematch(t.Context(), "ana@example.com"); err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() { _ = recover() }()
			_ = reconcileJob(t, e)(t.Context())
		}()
		if e.svc.MatchRunning() {
			t.Error("a panic while identifying left the pass running or asked")
		}
		if _, err := e.svc.RequestRematch(t.Context(), "ana@example.com"); err != nil {
			t.Errorf("a request after the panic: %v", err)
		}
	})
}
