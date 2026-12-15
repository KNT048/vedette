package scan

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/nucleiout"
)

// INV-3: a second Scan now while a check runs is queued, never refused (409 already_running): it starts once the first ends, and
// its devices are checked then; the two never send at once.
func TestASecondScanNowQueues(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	started := r.eng.blockRuns()
	first := r.start("a-web01")
	<-started
	second, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-nas02"}, nil)
	if err != nil {
		t.Fatalf("a second Scan now was refused: %v", err)
	}
	if second.ID == first.ID || len(r.eng.sent()) != 1 {
		t.Fatalf("second %+v, %d jobs sent", second, len(r.eng.sent()))
	}
	if v := r.run(second.ID); second.Status != "queued" || v.Status != "queued" { // GET /scans/runs says it waits, never running
		t.Fatalf("the queued check reads %s, then %s", second.Status, v.Status)
	}
	r.eng.mu.Lock()
	r.eng.blocked = false
	r.eng.mu.Unlock()
	if _, err := r.svc.StopRun(r.ctx(), "it@acme.example", first.ID); err != nil {
		t.Fatal(err)
	}
	r.wait()
	if v := r.run(second.ID); v.Status != "done" {
		t.Fatalf("the queued check ended %s", v.Status)
	}
	if !slices.ContainsFunc(r.eng.sent(), func(j nucleiargv.Job) bool {
		return slices.ContainsFunc(j.Targets, func(x nucleiargv.Target) bool { return x.Host == "192.168.10.21" })
	}) {
		t.Fatalf("the queued check sent nothing to its device: %+v", r.eng.sent())
	}
}

// timeoutSpy records the Timeout of each job and whether its context carried a deadline of its own.
type timeoutSpy struct {
	Engine
	mu        sync.Mutex
	timeouts  []time.Duration
	deadlines int
}

func (s *timeoutSpy) Run(ctx context.Context, j Job) (nucleiout.Outcome, error) {
	s.mu.Lock()
	s.timeouts = append(s.timeouts, j.Timeout)
	if _, ok := ctx.Deadline(); ok {
		s.deadlines++
	}
	s.mu.Unlock()
	return s.Engine.Run(ctx, j)
}

// A device's 15 minutes count from when the scanner starts its job, never its wait in the scanner's queue: the bound goes with the
// job (Job.Timeout), and the job's context has no deadline of the device's.
func TestTheDeviceTimeoutCountsFromTheScannersStart(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	spy := &timeoutSpy{Engine: r.svc.cfg.Engine}
	r.svc.cfg.Engine = spy
	r.giveCheck("a-web01")
	v := r.start("a-web01")
	r.wait()
	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.timeouts) == 0 || spy.deadlines != 0 || slices.ContainsFunc(spy.timeouts, func(d time.Duration) bool { return d != deviceTimeout }) {
		t.Fatalf("timeouts %v, %d with a deadline (run %s)", spy.timeouts, spy.deadlines, r.run(v.ID).Status)
	}
}

// A device whose job waited 4 hours for the scanner and never ran is skipped with that cause: nothing was sent to it, the devices
// after it are still checked, and the run ends partly done, never done.
func TestADeviceWhoseJobWaitedTooLongMakesTheRunPartlyDone(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-web01", "a-nas02")
	ok := r.eng.reply
	r.eng.reply = func(j nucleiargv.Job) (Output, error) {
		if slices.ContainsFunc(j.Targets, func(x nucleiargv.Target) bool { return x.Host == "192.168.10.12" }) {
			return Output{}, fmt.Errorf("%w: waited 4 hours", ErrWaitedTooLong)
		}
		return ok(j)
	}
	v := r.start("a-web01", "a-nas02")
	r.wait()
	d, err := r.runs.Get(r.ctx(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	var waited, done int
	for _, s := range d.Steps {
		switch {
		case s.Status == run.Skipped && s.Cause != nil && *s.Cause == run.CauseWaitedTooLong:
			waited++
		case s.Status == run.Done:
			done++
		}
	}
	if d.Status != run.Partial || waited != 1 || done != 1 {
		t.Fatalf("run %s, %d steps waited too long, %d done: %+v", d.Status, waited, done, d.Steps)
	}
}

// A device whose job was stopped on its own while the run goes on (on the runs page, or a change of the device) has no result: its
// step ends stopped with the cause engine_unavailable, the devices after it are still checked, and the run ends partly done.
func TestADeviceWhoseJobWasStoppedAloneMakesTheRunPartlyDone(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-web01", "a-nas02")
	ok := r.eng.reply
	r.eng.reply = func(j nucleiargv.Job) (Output, error) {
		if slices.ContainsFunc(j.Targets, func(x nucleiargv.Target) bool { return x.Host == "192.168.10.12" }) {
			return Output{}, fmt.Errorf("%w: stopped", ErrJobStopped)
		}
		return ok(j)
	}
	v := r.start("a-web01", "a-nas02")
	r.wait()
	d, err := r.runs.Get(r.ctx(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	var stopped, done int
	for _, s := range d.Steps {
		switch {
		case s.Status == run.Stopped && s.Cause != nil && *s.Cause == run.CauseEngineUnavailable:
			stopped++
		case s.Status == run.Done:
			done++
		}
	}
	if d.Status != run.Partial || stopped != 1 || done != 1 {
		t.Fatalf("run %s, %d steps stopped alone, %d done: %+v", d.Status, stopped, done, d.Steps)
	}
}
