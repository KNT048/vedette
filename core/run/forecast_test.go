package run_test

import (
	"context"
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
)

// A forecast of a run that has the lane to itself says it starts now, and says nothing else.
func TestAForecastOfARunThatStartsAtOnceSaysNow(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	p.start(t)
	f, err := p.Forecast(t.Context(), checkOf("printer", true))
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsNow || f.Reason != nil || f.After != nil || f.Ahead != 0 || f.WaitS != nil || f.Message != "" {
		t.Fatalf("forecast %+v, want only starts now", f)
	}
}

// A lane with a person slot takes a person's run at once beside the background work in slot 0; a background run does not get the slot.
func TestAForecastUsesThePersonSlotLikeTheDispatcher(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
	p.start(t)
	create(t, p, checkOf("printer", false))
	g.waitStarted(t)
	person, err := p.Forecast(t.Context(), checkOf("camera", true))
	if err != nil {
		t.Fatal(err)
	}
	if person.Starts != run.StartsNow {
		t.Errorf("a person's run: %+v, want now (the people place is free)", person)
	}
	bg, err := p.Forecast(t.Context(), checkOf("camera", false))
	if err != nil {
		t.Fatal(err)
	}
	if bg.Starts != run.StartsAfter || bg.Reason == nil || *bg.Reason != run.ReasonEngineFull {
		t.Errorf("a background run: %+v, want after, engine_full (slot 0 is held)", bg)
	}
}

// A run that has to wait is forecast behind the run in its way with the runs queued before it and the time the kinds give, and the
// sentence is exactly the summary the run gets once it is created in that state.
func TestAForecastBehindARunSaysWhichHowManyAndHowLongAndIsTheSentenceOfTheQueuedRun(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	check := g.kind("sensor-active", "device_check", "nmap", false)
	check.Hold = func(context.Context, run.Run) (time.Duration, bool) { return 4 * time.Minute, true }
	p := b.process(nil, check)
	p.start(t)
	first := create(t, p, checkOf("printer", true))
	g.waitStarted(t)
	create(t, p, checkOf("router", true)) // queued behind the first

	f, err := p.Forecast(t.Context(), checkOf("camera", true))
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonEngineFull {
		t.Fatalf("forecast %+v, want after, engine_full", f)
	}
	if f.After == nil || f.After.ID != first || f.After.Title != "Check of printer" || f.Ahead != 1 {
		t.Errorf("after %+v ahead %d, want the first run and one run ahead", f.After, f.Ahead)
	}
	if f.WaitS == nil || *f.WaitS != 8*60 {
		t.Errorf("wait %v, want 480 s (the run in the way and the one ahead, 4 minutes each)", f.WaitS)
	}
	created := create(t, p, checkOf("camera", true))
	if got := b.get(p, created).Summary; f.Message != got {
		t.Errorf("forecast says %q, the created run says %q", f.Message, got)
	}
	if f.Message != "Queued behind “Check of printer” and 1 run queued before it (2nd in line); it starts in about 8 minutes" {
		t.Errorf("message %q", f.Message)
	}
}

// When a run in the way cannot tell how long it holds the lane the forecast has no time: never a guess, and never a bound as if it were one.
func TestAForecastWithoutATimeLeavesItNull(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false)) // no Hold
	p.start(t)
	create(t, p, checkOf("printer", true))
	g.waitStarted(t)
	f, err := p.Forecast(t.Context(), checkOf("router", true))
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsAfter || f.WaitS != nil || f.Message != "Queued behind “Check of printer”; it starts when that run ends" {
		t.Fatalf("forecast %+v", f)
	}
	created := create(t, p, checkOf("router", true))
	if got := b.get(p, created).Summary; f.Message != got {
		t.Errorf("forecast says %q, the created run says %q", f.Message, got)
	}
}

// Both places of a lane with a person slot held: a person's run is forecast as the line of two queues, by the same function as the summary.
func TestAForecastForAPersonWhenBothPlacesAreHeld(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	check := g.kind("sensor-active", "device_check", "nmap", false)
	holds := map[string]time.Duration{"Check of printer": 10 * time.Minute, "Check of router": 6 * time.Minute}
	check.Hold = func(_ context.Context, r run.Run) (time.Duration, bool) { d, ok := holds[r.Title]; return d, ok }
	p := b.process(nil, check)
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
	p.start(t)
	first := create(t, p, checkOf("printer", false))
	g.waitStarted(t)
	create(t, p, checkOf("router", true))
	g.waitStarted(t)
	f, err := p.Forecast(t.Context(), checkOf("camera", true))
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsAfter || f.After == nil || f.After.ID != first || f.WaitS == nil || *f.WaitS != 6*60 {
		t.Fatalf("forecast %+v, want after the first run, in 360 s (the people place frees first)", f)
	}
	created := create(t, p, checkOf("camera", true))
	if got := b.get(p, created).Summary; f.Message != got {
		t.Errorf("forecast says %q, the created run says %q", f.Message, got)
	}
}

// A lane's Admit that keeps a run queued although a place is free (the same device) is the forecast's reason and run in the way, with the
// module's own words, and the created run says the same words.
func TestAForecastShowsWhyALanesAdmitWouldKeepTheRunQueued(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true, Admit: func(_ context.Context, cand run.Run, live []run.Run) run.Admission {
		for _, l := range live {
			if l.Subject != nil && cand.Subject != nil && l.Subject.ID == cand.Subject.ID {
				return run.Admission{Why: "Waiting for “" + l.Title + "”: it is checking the same device", Reason: run.ReasonSameDevice, Behind: l.ID}
			}
		}
		return run.Admission{OK: true}
	}}})
	p.start(t)
	first := create(t, p, checkOf("printer", false))
	g.waitStarted(t)
	f, err := p.Forecast(t.Context(), checkOf("printer", true))
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonSameDevice || f.After == nil || f.After.ID != first || f.WaitS != nil {
		t.Fatalf("forecast %+v, want after the first run, same_device, no time", f)
	}
	created := create(t, p, checkOf("printer", true))
	if got := b.get(p, created).Summary; f.Message != got || got != "Waiting for “Check of printer”: it is checking the same device" {
		t.Errorf("forecast says %q, the created run says %q", f.Message, got)
	}
	other, err := p.Forecast(t.Context(), checkOf("camera", true))
	if err != nil || other.Starts != run.StartsNow {
		t.Errorf("another device: %+v %v, want now (the people place is free)", other, err)
	}
}

// A run made waiting (the scan worker has not reported) holds no place in line: the forecast says it waits and gives the line of a waiting run.
func TestAForecastOfARunMadeWaitingGivesTheLineOfAWaitingRun(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	check := g.kind("sensor-active", "device_check", "nmap", false)
	check.Unit = "devices"
	p := b.process(nil, check)
	p.start(t)
	s := checkOf("printer", true)
	s.Steps = []run.StepPlan{{Name: "printer", Total: 1}}
	s.WaitingFor = "the scan worker to be available"
	f, err := p.Forecast(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsAfter || f.Message != "Waiting for the scan worker to be available; 0 of 1 devices" {
		t.Fatalf("forecast %+v", f)
	}
	created := create(t, p, s)
	if got := b.get(p, created).Summary; f.Message != got {
		t.Errorf("forecast says %q, the created run says %q", f.Message, got)
	}
}

// A module that is off is the run's reason; nothing waits behind a run for it.
func TestAForecastOfARunOfAModuleThatIsOff(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	gt := &gate{}
	p := b.process(gt, g.kind("scan", "vuln_check", "scan", false))
	p.start(t)
	gt.setScan(false)
	f, err := p.Forecast(t.Context(), spec("scan", "vuln_check", "Vulnerability check of printer"))
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonModuleOff || f.Message != "Queued; it starts when its module is turned on again" {
		t.Fatalf("forecast %+v", f)
	}
}

// A forecast writes nothing: no run, no step, no log line, no audit row, and the queue is as it was.
func TestAForecastWritesNothing(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	p.start(t)
	create(t, p, checkOf("printer", true))
	g.waitStarted(t)
	count := func() (n [4]int) {
		t.Helper()
		for i, q := range []string{`SELECT count(*) FROM core_run`, `SELECT count(*) FROM core_run_step`, `SELECT count(*) FROM core_run_log`, `SELECT count(*) FROM core_audit`} {
			if err := b.db.Reader().QueryRowContext(t.Context(), q).Scan(&n[i]); err != nil {
				t.Fatal(err)
			}
		}
		return n
	}
	before := count()
	s := checkOf("router", true)
	s.Steps = []run.StepPlan{{Name: "router", Total: 1}}
	for range 3 {
		if _, err := p.Forecast(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	s.WaitingFor = "the scan window (opens 23:00)"
	if _, err := p.Forecast(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if after := count(); after != before {
		t.Fatalf("rows (runs, steps, log, audit) %v before, %v after a forecast", before, after)
	}
	b.invariantsHold()
}

// A forecast of a kind nobody registered is refused as the creation of one is.
func TestAForecastOfAnUnknownKindIsAnError(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	p := b.process(nil)
	p.start(t)
	if _, err := p.Forecast(t.Context(), spec("sensor-active", "nothing", "x")); err == nil {
		t.Fatal("no error for a kind that is not registered")
	}
}
