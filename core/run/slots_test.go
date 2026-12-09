package run_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/run"
)

// lanes registers lane specs on p before it starts.
func lanes(t *testing.T, p *process, specs map[string]run.LaneSpec) {
	t.Helper()
	for name, l := range specs {
		if err := p.RegisterLane(name, l); err != nil {
			t.Fatal(err)
		}
	}
}

// slotOf is the slot run id holds now; -1 when it holds none.
func (b *box) slotOf(p *process, id string) int {
	b.t.Helper()
	r := b.get(p, id)
	if r.Slot == nil {
		return -1
	}
	return *r.Slot
}

// checkOf is a background check of a device, or a person's when person is set.
func checkOf(device string, person bool) run.Spec {
	s := background("sensor-active", "device_check", "Check of "+device)
	if person {
		s = spec("sensor-active", "device_check", "Check of "+device)
	}
	s.Subject = &run.Subject{Kind: "device", ID: device, Label: device}
	return s
}

// startedSet waits for n starts of g and returns the executions by run id.
func startedSet(t *testing.T, g *gated, n int) map[string]*run.Exec {
	t.Helper()
	got := map[string]*run.Exec{}
	for range n {
		x := g.waitStarted(t)
		got[x.ID()] = x
	}
	return got
}

// A lane with a person slot starts a person's run at once beside the background work that holds slot 0.
func TestAPersonsRunStartsInThePersonSlotBesideABackgroundRun(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
	p.start(t)
	bg := create(t, p, checkOf("printer", false))
	if x := g.waitStarted(t); x.ID() != bg {
		t.Fatalf("started %s, want the background check", x.ID())
	}
	person := create(t, p, checkOf("camera", true))
	if x := g.waitStarted(t); x.ID() != person {
		t.Fatalf("started %s, want the person's check", x.ID())
	}
	if s0, s1 := b.slotOf(p, bg), b.slotOf(p, person); s0 != 0 || s1 != 1 {
		t.Errorf("slots: background %d, person %d; want 0 and 1", s0, s1)
	}
	b.invariantsHold()
	g.release <- run.Result{}
	g.release <- run.Result{}
	p.waitEnded(t, bg)
	p.waitEnded(t, person)
	if s := b.slotOf(p, bg); s != -1 {
		t.Errorf("an ended run holds slot %d", s)
	}
	b.invariantsHold()
}

// Background and scheduled work never use the person slot: one runs at a time in the lane.
func TestTwoBackgroundRunsNeverShareALane(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
	p.start(t)
	first := create(t, p, checkOf("printer", false))
	g.waitStarted(t)
	second := create(t, p, checkOf("router", false))
	sch := checkOf("NAS", false)
	sch.Trigger = run.Schedule
	third := create(t, p, sch)
	p.Kick()
	for _, id := range []string{second, third} {
		r := b.get(p, id)
		if r.Status != run.Queued || r.BlockedBy == nil || r.BlockedBy.ID != first {
			t.Errorf("%s: %s, blocked by %+v; want queued behind the first", r.Title, r.Status, r.BlockedBy)
		}
	}
	g.release <- run.Result{}
	p.waitEnded(t, first)
	startsInOrder(t, p, g, third, second)
	b.invariantsHold()
}

// A lane's Admit can keep a run queued although a slot is free (the same device is being checked); the run says why while that slot
// stays free, the runs behind it that it admits go ahead, and the refused run starts once its Admit lets it.
func TestAnAdmitRefusalKeepsTheRunQueuedAndSaysWhy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBox(t)
		g := newGated()
		var mu sync.Mutex
		var asked [][]string // per call: the candidate, then the live runs it was shown
		admit := func(_ context.Context, cand run.Run, live []run.Run) run.Admission {
			mu.Lock()
			defer mu.Unlock()
			call := []string{cand.ID}
			for _, l := range live {
				call = append(call, l.ID)
			}
			asked = append(asked, call)
			for _, l := range live {
				if l.Subject != nil && cand.Subject != nil && l.Subject.ID == cand.Subject.ID {
					return run.Admission{Why: "Waiting for “" + l.Title + "”: it is checking the same device"}
				}
			}
			return run.Admission{OK: true}
		}
		p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
		lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true, Admit: admit}})
		p.start(t)
		bg := create(t, p, checkOf("printer", false))
		g.waitStarted(t)
		same := create(t, p, checkOf("printer", true))
		synctest.Wait() // the dispatcher looked at the queue
		const why = "Waiting for “Check of printer”: it is checking the same device"
		if r := b.get(p, same); r.Status != run.Queued || r.Summary != why || r.BlockedBy == nil || r.BlockedBy.ID != bg {
			t.Fatalf("the refused check: %s %q blocked by %+v", r.Status, r.Summary, r.BlockedBy)
		}
		mu.Lock()
		sawLive := slices.ContainsFunc(asked, func(c []string) bool { return c[0] == same && slices.Contains(c[1:], bg) })
		mu.Unlock()
		if !sawLive {
			t.Errorf("Admit was never shown the live check of the same device: %v", asked)
		}
		b.clock.Advance(time.Second)
		other := create(t, p, checkOf("camera", true))
		if x := g.waitStarted(t); x.ID() != other {
			t.Fatalf("started %s, want the person's check of another device", x.ID())
		}
		synctest.Wait()
		if r := b.get(p, same); r.Status != run.Queued {
			t.Fatalf("the refused check: %s", r.Status)
		}
		b.invariantsHold()
		// end the background check of the printer: the person's check of it starts in its place
		must(t, p.Stop(t.Context(), bg, run.System, ""))
		p.waitEnded(t, bg)
		if x := g.waitStarted(t); x.ID() != same || b.slotOf(p, same) != 0 {
			t.Fatalf("started %s in slot %d, want the check that waited for its device in slot 0", x.ID(), b.slotOf(p, same))
		}
		if r := b.get(p, same); r.Status != run.Running || r.Summary == why {
			t.Errorf("once started: %s %q", r.Status, r.Summary)
		}
		g.release <- run.Result{}
		g.release <- run.Result{}
		p.waitEnded(t, other)
		p.waitEnded(t, same)
		b.invariantsHold()
	})
}

// A lane registered without a person slot, and a lane never registered, run one run at a time whoever asked; RegisterLane refuses a
// bad name, a lane registered twice, and a registration after Start.
func TestALaneWithoutAPersonSlotRunsOneAtATime(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false), g.kind("sensor-active", "snmp_read", "snmp", false))
	if err := p.RegisterLane("Bad lane", run.LaneSpec{}); !errors.Is(err, run.ErrInvalid) {
		t.Errorf("a bad lane name: %v", err)
	}
	lanes(t, p, map[string]run.LaneSpec{"snmp": {}})
	if err := p.RegisterLane("snmp", run.LaneSpec{}); !errors.Is(err, run.ErrInvalid) {
		t.Errorf("a lane registered twice: %v", err)
	}
	p.start(t)
	if err := p.RegisterLane("nuclei", run.LaneSpec{PersonSlot: true}); err == nil {
		t.Error("a lane registered after Start")
	}
	for _, kind := range []string{"device_check", "snmp_read"} {
		bg := create(t, p, background("sensor-active", kind, "Background "+kind))
		if x := g.waitStarted(t); x.ID() != bg {
			t.Fatalf("started %s, want %s", x.ID(), bg)
		}
		person := create(t, p, spec("sensor-active", kind, "A person's "+kind))
		p.Kick()
		if r := b.get(p, person); r.Status != run.Queued || r.BlockedBy == nil || r.BlockedBy.ID != bg {
			t.Fatalf("%s: %s blocked by %+v, want queued behind the background run", r.Title, r.Status, r.BlockedBy)
		}
		g.release <- run.Result{}
		p.waitEnded(t, bg)
		startsInOrder(t, p, g, person)
	}
	b.invariantsHold()
}

// Two people's runs use both slots while slot 0 is free; background work waits for slot 0 even when slot 1 frees first.
func TestTwoPersonRunsUseBothSlotsWhenSlotZeroIsFree(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
	a := create(t, p, checkOf("printer", true))
	b.clock.Advance(time.Second)
	c := create(t, p, checkOf("camera", true))
	b.clock.Advance(time.Second)
	bg := create(t, p, checkOf("router", false))
	p.start(t)
	xs := startedSet(t, g, 2)
	if xs[a] == nil || xs[c] == nil || b.slotOf(p, a) != 0 || b.slotOf(p, c) != 1 {
		t.Fatalf("started %v; slots %d and %d, want both people's checks in slots 0 and 1", xs, b.slotOf(p, a), b.slotOf(p, c))
	}
	if r := b.get(p, bg); r.Status != run.Queued || r.BlockedBy == nil || r.BlockedBy.ID != a {
		t.Fatalf("the background check: %s blocked by %+v, want queued behind the check in slot 0", r.Status, r.BlockedBy)
	}
	b.invariantsHold()
	// end the check in slot 1: the background check still waits for slot 0
	cancelOne(t, p, c)
	p.Kick()
	if r := b.get(p, bg); r.Status != run.Queued {
		t.Fatalf("the background check took the person slot: %s", r.Status)
	}
	cancelOne(t, p, a)
	if x := g.waitStarted(t); x.ID() != bg || b.slotOf(p, bg) != 0 {
		t.Fatalf("started %s in slot %d, want the background check in slot 0", x.ID(), b.slotOf(p, bg))
	}
	g.release <- run.Result{}
	p.waitEnded(t, bg)
	b.invariantsHold()
}

// cancelOne stops run id and waits for its end.
func cancelOne(t *testing.T, p *process, id string) {
	t.Helper()
	if err := p.Stop(t.Context(), id, "ann@example.com", ""); err != nil {
		t.Fatal(err)
	}
	p.waitEnded(t, id)
}
