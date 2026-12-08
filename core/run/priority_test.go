package run_test

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
)

// background is a run nobody asked for (a new device appeared).
func background(module, kind, title string) run.Spec {
	return run.Spec{Module: module, Kind: kind, Title: title, Trigger: run.Event, RequestedBy: run.System}
}

// scheduled is a device check a schedule started (sensor-active's, whose engine lanes these tests use).
func scheduled(title string) run.Spec {
	return run.Spec{Module: "sensor-active", Kind: "device_check", Title: title, Trigger: run.Schedule, RequestedBy: run.System}
}

// startsInOrder releases the runs of g one at a time and fails unless they start in the order of want.
func startsInOrder(t *testing.T, p *process, g *gated, want ...string) {
	t.Helper()
	for i, id := range want {
		x := g.waitStarted(t)
		if x.ID() != id {
			t.Fatalf("start %d: %s, want %s", i+1, x.ID(), id)
		}
		g.release <- run.Result{}
		p.waitEnded(t, id)
	}
}

// The queue of a lane starts a person's run first, then a scheduled one, then background work; within one priority the oldest.
func TestDispatchOrdersByPriorityThenQueuedAt(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	bg1 := create(t, p, background("sensor-active", "device_check", "Check of printer"))
	b.clock.Advance(time.Second)
	sch := create(t, p, scheduled("Check of router"))
	b.clock.Advance(time.Second)
	bg2 := create(t, p, background("sensor-active", "device_check", "Check of NAS"))
	b.clock.Advance(time.Second)
	person1 := create(t, p, spec("sensor-active", "device_check", "Check of camera"))
	b.clock.Advance(time.Second)
	person2 := create(t, p, spec("sensor-active", "device_check", "Check of phone"))
	for id, want := range map[string]run.Priority{bg1: run.Background, sch: run.Scheduled, bg2: run.Background, person1: run.Person, person2: run.Person} {
		if r := b.get(p, id); r.Priority != want {
			t.Errorf("%s: priority %d, want %d", r.Title, r.Priority, want)
		}
	}
	p.start(t)
	startsInOrder(t, p, g, person1, person2, sch, bg1, bg2)
	b.invariantsHold()
}

// Background work queued hours ago still starts after a person's run queued now: age never outranks a person.
func TestABackgroundRunQueuedLongAgoDoesNotJumpAPersonsRun(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false), g.kind("sensor-active", "lan_sweep", "nmap", true))
	p.start(t)
	holder := create(t, p, background("sensor-active", "lan_sweep", "LAN sweep of 10.20.0.0/16"))
	if x := g.waitStarted(t); x.ID() != holder {
		t.Fatalf("started %s, want the sweep", x.ID())
	}
	old := create(t, p, background("sensor-active", "device_check", "Check of printer"))
	b.clock.Advance(6 * time.Hour)
	person := create(t, p, spec("sensor-active", "device_check", "Check of camera"))
	g.release <- run.Result{}
	p.waitEnded(t, holder)
	startsInOrder(t, p, g, person, old)
}

// A run under another takes the priority of the run above it, whatever its own trigger: the engine step of a person's scan is a
// person's run, the step of background work is background work. A spec may set it outright.
func TestAChildRunInheritsItsParentsPriority(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("exposure", "exposure_scan", "exposure", false), g.kind("sensor-active", "service_scan", "nmap", false))
	parent := create(t, p, spec("exposure", "exposure_scan", "Scan of 203.0.113.7"))
	child := background("sensor-active", "service_scan", "Services of 203.0.113.7")
	child.ParentID = parent
	childID := create(t, p, child)
	grandchild := background("sensor-active", "service_scan", "Services of 203.0.113.7, again")
	grandchild.ParentID = childID
	grandchildID := create(t, p, grandchild)
	bgParent := create(t, p, background("exposure", "exposure_scan", "Scan of 203.0.113.8"))
	bgChild := spec("sensor-active", "service_scan", "Services of 203.0.113.8")
	bgChild.ParentID = bgParent
	bgChildID := create(t, p, bgChild)
	set := background("sensor-active", "service_scan", "Services of 203.0.113.9")
	sch := run.Scheduled
	set.Priority = &sch
	setID := create(t, p, set)
	for id, want := range map[string]run.Priority{parent: run.Person, childID: run.Person, grandchildID: run.Person, bgParent: run.Background,
		bgChildID: run.Background, setID: run.Scheduled} {
		if r := b.get(p, id); r.Priority != want {
			t.Errorf("%s: priority %d, want %d", r.Title, r.Priority, want)
		}
	}
	bad := run.Priority(3)
	set.Priority = &bad
	if _, err := p.Create(t.Context(), set); err == nil {
		t.Error("a run with priority 3 was created")
	}
}

// A person who resumes background work ("Scan the LAN now" on a pass that waits for the window) makes it a person's run, with the
// runs under it that have not ended; the box resuming it changes nothing.
func TestAPersonResumingABackgroundRunRaisesItsPriority(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "lan_sweep", "nmap", true), g.kind("sensor-active", "device_check", "nmap", false))
	pass := background("sensor-active", "lan_sweep", "LAN sweep of 10.20.0.0/16")
	pass.WaitingFor = "the scan window (opens 23:00)"
	passID := create(t, p, pass)
	queued := background("sensor-active", "device_check", "Check of printer")
	queued.ParentID = passID
	queuedID := create(t, p, queued)
	ended := background("sensor-active", "device_check", "Check of router")
	ended.ParentID = passID
	endedID := create(t, p, ended)
	if err := p.Stop(t.Context(), endedID, run.System, ""); err != nil {
		t.Fatal(err)
	}
	other := create(t, p, background("sensor-active", "device_check", "Check of NAS"))

	if err := p.ResumeWaiting(t.Context(), passID); err != nil {
		t.Fatal(err)
	}
	if r := b.get(p, passID); r.Priority != run.Background {
		t.Fatalf("resumed by the box: priority %d, want background", r.Priority)
	}
	if err := p.Stop(t.Context(), passID, run.System, ""); err != nil {
		t.Fatal(err)
	}
	if err := p.Resume(t.Context(), passID, "ann@example.com"); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]run.Priority{passID: run.Person, endedID: run.Background, other: run.Background} {
		if r := b.get(p, id); r.Priority != want {
			t.Errorf("%s (%s): priority %d, want %d", r.Title, r.Status, r.Priority, want)
		}
	}
	// the stop of the pass stopped the check under it; a check queued under the pass after the person's resume is theirs too
	if r := b.get(p, queuedID); r.Status != run.Stopped {
		t.Fatalf("the check under the stopped pass: %s", r.Status)
	}
	again := background("sensor-active", "device_check", "Check of printer, again")
	again.ParentID = passID
	if r := b.get(p, create(t, p, again)); r.Priority != run.Person {
		t.Errorf("a check queued under the resumed pass: priority %d, want a person's", r.Priority)
	}
	b.invariantsHold()
}

// A person's resume raises the runs under the run that are queued, waiting or live, and leaves those that ended.
func TestAPersonResumingRaisesTheLiveRunsUnderIt(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "lan_sweep", "nmap", true), g.kind("sensor-active", "device_check", "nmap_b", false))
	pass := background("sensor-active", "lan_sweep", "LAN sweep of 10.20.0.0/16")
	pass.WaitingFor = "the scan window (opens 23:00)"
	passID := create(t, p, pass)
	queued := background("sensor-active", "device_check", "Check of printer")
	queued.ParentID = passID
	queuedID := create(t, p, queued)
	if err := p.Resume(t.Context(), passID, "ann@example.com"); err != nil {
		t.Fatal(err)
	}
	if r := b.get(p, queuedID); r.Priority != run.Person || r.Status != run.Queued {
		t.Errorf("the queued check under the pass: %s, priority %d, want queued and a person's", r.Status, r.Priority)
	}
}

// A queued run's place in line counts only the runs that start before it: a person's run is first in line however much background
// work waits, and the background work behind it counts it.
func TestQueuedSummaryCountsOnlyRunsAheadOfIt(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "lan_sweep", "nmap", true), g.kind("sensor-active", "device_check", "nmap", false))
	p.start(t)
	create(t, p, background("sensor-active", "lan_sweep", "LAN sweep of 10.20.0.0/16"))
	g.waitStarted(t)
	b.clock.Advance(time.Second)
	bg := create(t, p, background("sensor-active", "device_check", "Check of printer"))
	b.clock.Advance(time.Second)
	sch := create(t, p, scheduled("Check of router"))
	b.clock.Advance(time.Second)
	person := create(t, p, spec("sensor-active", "device_check", "Check of camera"))
	for id, want := range map[string]string{
		person: "Queued behind “LAN sweep of 10.20.0.0/16”; it starts when that run ends",
		sch:    "Queued behind “LAN sweep of 10.20.0.0/16” and 1 run queued before it (2nd in line); it starts when they end",
		bg:     "Queued behind “LAN sweep of 10.20.0.0/16” and 2 runs queued before it (3rd in line); it starts when they end",
	} {
		if r := b.get(p, id); r.Summary != want {
			t.Errorf("%s: %q, want %q", r.Title, r.Summary, want)
		}
	}
}
