package run_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/run"
)

// steps is a kind whose run does what the test hands it with its Exec, then ends with the result the test gives.
type steps struct {
	work chan func(ctx context.Context, x *run.Exec) run.Result
}

func newSteps() *steps {
	return &steps{work: make(chan func(context.Context, *run.Exec) run.Result, 4)}
}

func (s *steps) kind(module, name, lane string, resumable bool) run.Kind {
	return run.Kind{Module: module, Name: name, Lane: lane, Resumable: resumable, Run: func(ctx context.Context, x *run.Exec) (run.Result, error) {
		select {
		case fn := <-s.work:
			return fn(ctx, x), nil
		case <-ctx.Done():
			return run.Result{Status: run.Partial}, nil
		}
	}}
}

// must fails the test on err.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// causeOf is a step's cause as a string, "" when it has none.
func causeOf(s run.Step) string {
	if s.Cause == nil {
		return ""
	}
	return string(*s.Cause)
}

// A run whose work returns done while a step it should have run did not (the engine could not run, no time was left, the run never
// reached it) ends partly done, its error counting those steps with the first one's why. Each such step keeps its cause.
func TestARunWithAStepThatDidNotRunNeverEndsDone(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	s := newSteps()
	p := b.process(nil, s.kind("exposure", "exposure_scan", "exposure", false))
	p.start(t)
	plan := spec("exposure", "exposure_scan", "Scan of 203.0.113.7")
	plan.Steps = []run.StepPlan{{Name: "Find open ports", Total: 1}, {Name: "Identify services", Total: 1}, {Name: "Web checks", Total: 1},
		{Name: "OpenVAS", Total: 1}, {Name: "Templates", Total: 1}}
	id := create(t, p, plan)
	s.work <- func(ctx context.Context, x *run.Exec) run.Result {
		must(t, x.StartStep(ctx, 1))
		must(t, x.Progress(ctx, 1, 1, 1))
		must(t, x.EndStep(ctx, 1, run.Done, ""))
		must(t, x.SkipStepFor(ctx, 2, run.CauseEngineUnavailable, "The scan worker is not connected"))
		must(t, x.SkipStep(ctx, 3, "No web service to check"))
		must(t, x.EndStepFor(ctx, 4, run.Partial, run.CauseNoTime, "The time for the scan ran out"))
		if err := x.SkipStepFor(ctx, 5, run.Cause("bored"), "x"); !errors.Is(err, run.ErrInvalid) {
			t.Errorf("an unknown cause: %v", err)
		}
		if err := x.EndStepFor(ctx, 5, run.Done, run.CauseNoTime, "x"); !errors.Is(err, run.ErrInvalid) {
			t.Errorf("a step done with a cause: %v", err)
		}
		return run.Result{} // step 5 is left queued: the run never reached it
	}
	p.waitEnded(t, id)
	d := b.get(p, id)
	if d.Status != run.Partial || d.Error == nil || *d.Error != "3 steps did not run: The scan worker is not connected" || d.StepsNotRun != 3 {
		t.Fatalf("run = %s %v, %d steps not run; want partial, 3 steps did not run with the first one's why", d.Status, d.Error, d.StepsNotRun)
	}
	want := []struct {
		st    run.Status
		cause string
	}{{run.Done, ""}, {run.Skipped, "engine_unavailable"}, {run.Skipped, "not_needed"}, {run.Partial, "no_time"}, {run.Skipped, "not_reached"}}
	for i, w := range want {
		if st := d.Steps[i]; st.Status != w.st || causeOf(st) != w.cause || st.EndedAt == nil {
			t.Errorf("step %d = %s %q ended %v, want %s %q", i+1, st.Status, causeOf(st), st.EndedAt, w.st, w.cause)
		}
	}
	for i, reason := range []string{"", "Not run: the scanner for this step was not available.", "Not needed: there was nothing for this step to do.",
		"Not finished: the time allowed for the run ran out.", "Not reached: the run ended before this step."} {
		if got := d.Steps[i].Reason; (reason == "") != (got == nil) || got != nil && *got != reason {
			t.Errorf("step %d reason %v, want %q", i+1, got, reason)
		}
	}
	if r := b.get(p, id); r.Summary != "Partly done: 3 steps did not run: The scan worker is not connected; 1 of 5" {
		t.Errorf("summary %q", r.Summary)
	}
	b.invariantsHold()

	one := create(t, p, plan)
	s.work <- func(ctx context.Context, x *run.Exec) run.Result {
		for seq := 1; seq <= 4; seq++ {
			must(t, x.SkipStep(ctx, seq, "Nothing to check"))
		}
		must(t, x.SkipStepFor(ctx, 5, run.CauseWaitedTooLong, "Waited 4 hours for the nuclei scanner"))
		return run.Result{}
	}
	p.waitEnded(t, one)
	if d := b.get(p, one); d.Status != run.Partial || d.Error == nil || *d.Error != "1 step did not run: Waited 4 hours for the nuclei scanner" {
		t.Errorf("one step not run: %s %v", d.Status, d.Error)
	}
	b.invariantsHold()
}

// Steps skipped because there was nothing for them to do keep the run done.
func TestNotNeededStepsKeepARunDone(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	s := newSteps()
	p := b.process(nil, s.kind("exposure", "exposure_scan", "exposure", false))
	p.start(t)
	plan := spec("exposure", "exposure_scan", "Scan of 203.0.113.7")
	plan.Steps = []run.StepPlan{{Name: "Find open ports", Total: 1}, {Name: "OpenVAS", Total: 1}, {Name: "Web checks", Total: 1}}
	id := create(t, p, plan)
	s.work <- func(ctx context.Context, x *run.Exec) run.Result {
		must(t, x.Progress(ctx, 1, 1, 1))
		must(t, x.EndStep(ctx, 1, run.Done, "2 open ports"))
		must(t, x.SkipStep(ctx, 2, "OpenVAS is turned off"))
		must(t, x.SkipStepFor(ctx, 3, run.CauseNotNeeded, "No web service to check"))
		return run.Result{}
	}
	p.waitEnded(t, id)
	d := b.get(p, id)
	if d.Status != run.Done || d.Error != nil || d.StepsNotRun != 0 {
		t.Fatalf("run = %s %v, %d steps not run; want done", d.Status, d.Error, d.StepsNotRun)
	}
	if causeOf(d.Steps[1]) != "not_needed" || causeOf(d.Steps[2]) != "not_needed" {
		t.Errorf("causes %q %q, want not_needed", causeOf(d.Steps[1]), causeOf(d.Steps[2]))
	}
	b.invariantsHold()
}

// A run that ended leaves no step waiting for a turn: a step whose work was all counted is done, any other is skipped as not reached.
// The same holds for a run stopped before it started, for one a restart stopped, and for a failed one.
func TestEndedRunsCloseTheirSteps(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	s := newSteps()
	k := s.kind("exposure", "exposure_scan", "exposure", false)
	p := b.process(nil, k)
	p.start(t)
	plan := spec("exposure", "exposure_scan", "Scan of 203.0.113.7")
	plan.Steps = []run.StepPlan{{Name: "Find open ports", Total: 2}, {Name: "Identify services", Total: 1}, {Name: "OpenVAS", Total: 1}}
	failed := create(t, p, plan)
	s.work <- func(ctx context.Context, x *run.Exec) run.Result {
		must(t, x.Progress(ctx, 1, 2, 2)) // its work counted, never ended by the kind
		must(t, x.StartStep(ctx, 2))
		return run.Result{Status: run.Failed, Error: "The scan worker went away"}
	}
	p.waitEnded(t, failed)
	d := b.get(p, failed)
	want := []struct {
		st    run.Status
		cause string
	}{{run.Done, ""}, {run.Failed, ""}, {run.Skipped, "not_reached"}}
	for i, w := range want {
		if st := d.Steps[i]; st.Status != w.st || causeOf(st) != w.cause || st.EndedAt == nil {
			t.Errorf("failed run, step %d = %s %q ended %v; want %s %q", i+1, st.Status, causeOf(st), st.EndedAt, w.st, w.cause)
		}
	}
	if d.Status != run.Failed {
		t.Errorf("the failed run ended %s", d.Status)
	}

	// stopped before it started: a kind that cannot go on from its steps closes them
	began := make(chan struct{})
	s.work <- func(ctx context.Context, _ *run.Exec) run.Result {
		close(began)
		<-ctx.Done()
		return run.Result{Status: run.Partial}
	}
	holder := create(t, p, spec("exposure", "exposure_scan", "Scan of 203.0.113.8"))
	select { // the holder runs (a run stopped while still queued never executes, so nothing would end it below)
	case <-began:
	case <-t.Context().Done():
		t.Fatal("the holder never started")
	}
	waiting := create(t, p, plan)
	must(t, p.Stop(t.Context(), waiting, "ann@example.com", ""))
	for i, st := range b.get(p, waiting).Steps {
		if st.Status != run.Skipped || causeOf(st) != "not_reached" || st.EndedAt == nil {
			t.Errorf("stopped before it started, step %d = %s %q", i+1, st.Status, causeOf(st))
		}
	}
	must(t, p.Stop(t.Context(), holder, "ann@example.com", ""))
	p.waitEnded(t, holder)
	b.invariantsHold()
}

// A run whose work returns done while a counted step is still running with work left ends partly done: that step is skipped as not
// reached, never made done. A running step that counts nothing still takes the run's done.
func TestARunDoneWithAStepHalfCountedEndsPartlyDone(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	s := newSteps()
	k := s.kind("exposure", "exposure_scan", "exposure", false)
	p := b.process(nil, k)
	p.start(t)
	plan := spec("exposure", "exposure_scan", "Scan of 203.0.113.9")
	plan.Steps = []run.StepPlan{{Name: "Find open ports", Total: 4}, {Name: "Read the banner"}}
	id := create(t, p, plan)
	s.work <- func(ctx context.Context, x *run.Exec) run.Result {
		must(t, x.Progress(ctx, 1, 1, 4)) // one of four counted, and the step never ended by the kind
		must(t, x.StartStep(ctx, 2))      // counts nothing
		return run.Result{Status: run.Done}
	}
	p.waitEnded(t, id)
	d := b.get(p, id)
	if d.Status != run.Partial {
		t.Errorf("the run ended %s, want partial", d.Status)
	}
	if st := d.Steps[0]; st.Status != run.Skipped || causeOf(st) != "not_reached" || st.EndedAt == nil {
		t.Errorf("the half-counted step = %s %q", st.Status, causeOf(st))
	}
	if st := d.Steps[1]; st.Status != run.Done || st.EndedAt == nil {
		t.Errorf("the step that counts nothing = %s", st.Status)
	}
	b.invariantsHold()
}

// A stopped run whose kind goes on from its steps keeps the steps it did not reach queued: Resume still shows, and the resumed run
// goes on from them. That holds for a run stopped while it ran and for one stopped before it started.
func TestAStoppedResumableRunKeepsItsQueuedStepsAndCanResume(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	s := newSteps()
	p := b.process(nil, s.kind("sensor-active", "lan_sweep", "nmap", true))
	p.start(t)
	plan := spec("sensor-active", "lan_sweep", "LAN sweep of three ranges")
	plan.Steps = []run.StepPlan{{Name: "192.0.2.0/24", Total: 256}, {Name: "198.51.100.0/24", Total: 256}, {Name: "203.0.113.0/24", Total: 256}}
	id := create(t, p, plan)
	queued := create(t, p, plan)
	must(t, p.Stop(t.Context(), queued, "ann@example.com", ""))
	s.work <- func(ctx context.Context, x *run.Exec) run.Result {
		must(t, x.StartStep(ctx, 1))
		must(t, x.Progress(ctx, 1, 256, 256))
		must(t, x.EndStep(ctx, 1, run.Done, ""))
		must(t, x.StartStep(ctx, 2))
		must(t, x.Progress(ctx, 2, 10, 256))
		must(t, p.Stop(ctx, x.ID(), "ann@example.com", ""))
		<-ctx.Done()
		return run.Result{Status: run.Partial}
	}
	p.waitEnded(t, id)
	for _, rid := range []string{id, queued} {
		d := b.get(p, rid)
		if d.Status != run.Stopped || !d.CanResume || d.Steps[2].Status != run.Queued || d.Steps[2].Cause != nil {
			t.Fatalf("stopped run = %s, can resume %v, last step %s %q; want stopped, resumable, its last step queued", d.Status, d.CanResume,
				d.Steps[2].Status, causeOf(d.Steps[2]))
		}
	}
	b.invariantsHold()
	must(t, p.Resume(t.Context(), id, "ann@example.com"))
	s.work <- func(ctx context.Context, x *run.Exec) run.Result {
		if !x.Resumed {
			t.Error("the resumed run does not know it ran before")
		}
		for seq := 2; seq <= 3; seq++ {
			must(t, x.Progress(ctx, seq, 256, 256))
			must(t, x.EndStep(ctx, seq, run.Done, ""))
		}
		return run.Result{}
	}
	p.waitEnded(t, id)
	if d := b.get(p, id); d.Status != run.Done || d.Done != 768 {
		t.Errorf("resumed run = %s, %d done", d.Status, d.Done)
	}
	b.invariantsHold()
}

// An engine step queued under a live run fails after waiting four hours in its engine's queue: its parent goes on and reports it. A
// step whose run is not live, and a run in a lane nobody registered, wait on.
func TestAQueuedEngineChildFailsAfterFourHours(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBox(t)
		g := newGated()
		p := b.process(nil, g.kind("exposure", "exposure_scan", "exposure", false), g.kind("sensor-active", "service_scan", "nmap", false),
			g.kind("sensor-active", "lan_sweep", "nmap", true), g.kind("sensor-active", "snmp_read", "snmp", false))
		lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
		p.start(t)
		sweep := create(t, p, background("sensor-active", "lan_sweep", "LAN sweep of 10.20.0.0/16"))
		g.waitStarted(t)
		snmp := create(t, p, background("sensor-active", "snmp_read", "SNMP read of printer"))
		g.waitStarted(t)
		parent := create(t, p, background("exposure", "exposure_scan", "Scan of 203.0.113.7"))
		g.waitStarted(t)
		child := background("sensor-active", "service_scan", "Services of 203.0.113.7")
		child.ParentID = parent
		childID := create(t, p, child)
		snmpChild := background("sensor-active", "snmp_read", "SNMP read of 203.0.113.7")
		snmpChild.ParentID = parent
		snmpChildID := create(t, p, snmpChild)

		b.clock.Advance(run.QueueLimit - time.Minute)
		time.Sleep(run.RetryEvery + time.Second) //nolint:forbidigo // the bubble's fake clock: one look of the dispatcher
		synctest.Wait()
		if r := b.get(p, childID); r.Status != run.Queued {
			t.Fatalf("before four hours the step is %s, want queued", r.Status)
		}
		b.clock.Advance(time.Minute)
		time.Sleep(run.RetryEvery) //nolint:forbidigo // the bubble's fake clock
		synctest.Wait()
		r := b.get(p, childID)
		if r.Status != run.Failed || r.Error == nil || *r.Error != "Waited 4 hours for the nmap scanner" || r.EndedAt == nil {
			t.Fatalf("after four hours the step is %s %v, want failed: Waited 4 hours for the nmap scanner", r.Status, r.Error)
		}
		if r := b.get(p, snmpChildID); r.Status != run.Queued {
			t.Errorf("a step in a lane nobody registered is %s, want queued", r.Status)
		}
		if r := b.get(p, parent); r.Status != run.Running {
			t.Errorf("the parent is %s, want running: it reports the step itself", r.Status)
		}
		b.invariantsHold()
		for _, id := range []string{sweep, snmp, parent} {
			must(t, p.Stop(t.Context(), id, run.System, ""))
			p.waitEnded(t, id)
		}
	})
}

// A run queued for hours on its own (not a step of a live run) is never failed by the four-hour net: it waits for its turn.
func TestATopLevelRunQueuedForHoursIsNotFailed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBox(t)
		g := newGated()
		p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false), g.kind("exposure", "exposure_scan", "exposure", false))
		lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
		p.start(t)
		holder := create(t, p, background("sensor-active", "device_check", "Check of printer"))
		g.waitStarted(t)
		top := create(t, p, background("sensor-active", "device_check", "Check of router"))
		waitingParent := background("exposure", "exposure_scan", "Scan of 203.0.113.7")
		waitingParent.WaitingFor = "the scan window (opens 23:00)"
		wp := create(t, p, waitingParent)
		under := background("sensor-active", "device_check", "Check of 203.0.113.7")
		under.ParentID = wp
		underID := create(t, p, under)
		b.clock.Advance(5 * time.Hour)
		time.Sleep(run.RetryEvery + time.Second) //nolint:forbidigo // the bubble's fake clock
		synctest.Wait()
		for _, id := range []string{top, underID} {
			if r := b.get(p, id); r.Status != run.Queued {
				t.Errorf("%s: %s after five hours, want queued", r.Title, r.Status)
			}
		}
		must(t, p.Stop(t.Context(), holder, run.System, ""))
		p.waitEnded(t, holder)
		g.waitStarted(t)
		must(t, p.Stop(t.Context(), top, run.System, ""))
		p.waitEnded(t, top)
		g.waitStarted(t)
		must(t, p.Stop(t.Context(), underID, run.System, ""))
		p.waitEnded(t, underID)
	})
}

// Every cause has a sentence of the box's own, written in one place.
func TestEveryCauseHasAReason(t *testing.T) {
	t.Parallel()
	for _, c := range run.Causes {
		if r := c.Reason(); r == "" || !strings.HasSuffix(r, ".") {
			t.Errorf("cause %s has reason %q, want a sentence", c, r)
		}
	}
	if got := run.CauseWaitedTooLong.Reason(); got != "Not run: it waited 4 hours for the scanner and was given up." {
		t.Errorf("waited too long: %q", got)
	}
	if got := run.Cause("bored").Reason(); got != "" {
		t.Errorf("an unknown cause has reason %q", got)
	}
}
