package run_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
)

// Engines lists each lane a module registered: the runs it runs now (by slot) and the runs queued in it by priority. A lane nobody
// registered is not an engine.
func TestEnginesCountsQueuedRunsByPriority(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false), g.kind("sensor-active", "snmp_read", "snmp", false),
		g.kind("exposure", "exposure_scan", "exposure", false))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}, "snmp": {}})
	p.start(t)
	bg := create(t, p, checkOf("printer", false))
	g.waitStarted(t)
	person := create(t, p, checkOf("camera", true))
	g.waitStarted(t)
	phone := create(t, p, checkOf("phone", true))
	create(t, p, scheduled("Check of router"))
	create(t, p, scheduled("Check of NAS"))
	create(t, p, checkOf("switch", false))
	create(t, p, spec("exposure", "exposure_scan", "Scan of 203.0.113.7"))
	g.waitStarted(t)

	got, err := p.Engines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "nmap" || got[1].ID != "snmp" {
		t.Fatalf("engines %+v, want nmap and snmp", got)
	}
	nmap := got[0]
	if len(nmap.Places) != 2 || nmap.Places[0].KeptFor != nil || nmap.Places[1].KeptFor == nil || *nmap.Places[1].KeptFor != "people" {
		t.Fatalf("nmap places %+v, want slot 0 open to all and slot 1 kept for people", nmap.Places)
	}
	if r := nmap.Places[0].Run; r == nil || r.ID != bg || r.Priority != "background" || r.RequestedBy != nil || r.Kind != "device_check" {
		t.Errorf("slot 0 %+v, want the background check, asked by nobody", r)
	}
	if r := nmap.Places[1].Run; r == nil || r.ID != person || r.Title != "Check of camera" || r.Priority != "person" || r.RequestedBy == nil || *r.RequestedBy != "ann@example.com" {
		t.Errorf("slot 1 %+v, want the person's check, asked by ann", r)
	}
	if w := nmap.Waiting; w.People != 1 || w.Scheduled != 2 || w.Background != 1 {
		t.Errorf("nmap waiting %+v, want 1 person's, 2 scheduled, 1 background", w)
	}
	if n := nmap.Waiting.Next; n == nil || n.ID != phone || n.Title != "Check of phone" || !strings.HasPrefix(n.Why, "Queued") {
		t.Errorf("next %+v, want the person's check of the phone with the box's words", n)
	}
	if s := got[1]; len(s.Places) != 1 || s.Places[0].KeptFor != nil || s.Places[0].Run != nil || s.Waiting.People+s.Waiting.Scheduled+s.Waiting.Background != 0 ||
		s.Waiting.Next != nil || s.BackgroundETAAt != nil {
		t.Errorf("an idle engine with one place %+v", s)
	}
}

// The next run of a lane is the first the dispatcher starts: a person's run queued after a scheduled one still goes first, and
// within a priority the oldest; a run waiting for something else holds no place in line.
func TestEnginesNextIsTheFirstRunTheLaneStarts(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	p := b.process(nil, g.kind("sensor-active", "device_check", "nmap", false), g.kind("sensor-active", "lan_sweep", "nmap", true))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {}})
	p.start(t)
	create(t, p, background("sensor-active", "lan_sweep", "LAN sweep of 10.20.0.0/16"))
	g.waitStarted(t)
	waiting := checkOf("NAS", true)
	waiting.WaitingFor = "the scan window (opens 23:00)"
	create(t, p, waiting)
	next := func() *run.Next {
		t.Helper()
		got, err := p.Engines(t.Context())
		if err != nil || len(got) != 1 {
			t.Fatalf("engines %+v %v", got, err)
		}
		return got[0].Waiting.Next
	}
	if n := next(); n != nil {
		t.Errorf("next %+v, want none: a waiting run holds no place in line", n)
	}
	create(t, p, checkOf("printer", false))
	b.clock.Advance(time.Minute)
	create(t, p, scheduled("Check of router"))
	b.clock.Advance(time.Minute)
	if n := next(); n == nil || n.Title != "Check of router" {
		t.Errorf("next %+v, want the scheduled check before the older background one", n)
	}
	first := create(t, p, checkOf("camera", true))
	b.clock.Advance(time.Minute)
	create(t, p, checkOf("phone", true))
	n := next()
	if n == nil || n.ID != first || !strings.HasPrefix(n.Why, "Queued behind “LAN sweep of 10.20.0.0/16”") {
		t.Errorf("next %+v, want the oldest person's check, behind the sweep", n)
	}
}

// A place says when its run is expected to end from its kind's EndsIn, and nothing when the kind cannot tell.
func TestEnginesSaysWhenARunInAPlaceEnds(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	check := g.kind("sensor-active", "device_check", "nmap", false)
	check.EndsIn = func(_ context.Context, r run.Run) (time.Duration, bool) {
		return 12 * time.Minute, r.Title == "Check of printer"
	}
	p := b.process(nil, check)
	lanes(t, p, map[string]run.LaneSpec{"nmap": {PersonSlot: true}})
	p.start(t)
	create(t, p, checkOf("printer", false))
	g.waitStarted(t)
	create(t, p, checkOf("camera", true))
	g.waitStarted(t)
	got, err := p.Engines(t.Context())
	if err != nil || len(got) != 1 {
		t.Fatalf("engines %+v %v", got, err)
	}
	places := got[0].Places
	if r := places[0].Run; r == nil || r.ETAAt == nil || *r.ETAAt != store.FormatTS(b.clock.Now().Add(12*time.Minute)) {
		t.Errorf("slot 0 %+v, want it ending in 12 minutes", r)
	}
	if r := places[1].Run; r == nil || r.ETAAt != nil {
		t.Errorf("slot 1 %+v, want no end time: its kind cannot tell", r)
	}
	if r := places[0].Run; r == nil || r.StartedAt == "" || r.Progress != nil {
		t.Errorf("slot 0 %+v, want a start time and no progress", r)
	}
}

// An engine says when its background work will be done, from the kinds' Hold of the background runs queued or waiting in it; nothing
// when one of them cannot tell.
func TestEnginesSaysHowLongBackgroundWorkHasLeft(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	g := newGated()
	holds := map[string]time.Duration{"Check of printer": 10 * time.Minute, "Check of router": 15 * time.Minute, "Check of NAS": 5 * time.Minute,
		"Check of camera": time.Hour}
	check := g.kind("sensor-active", "device_check", "nmap", false)
	check.Hold = func(_ context.Context, r run.Run) (time.Duration, bool) {
		d, ok := holds[r.Title]
		return d, ok
	}
	p := b.process(nil, check, g.kind("sensor-active", "lan_sweep", "nmap", true))
	lanes(t, p, map[string]run.LaneSpec{"nmap": {}})
	p.start(t)
	create(t, p, background("sensor-active", "lan_sweep", "LAN sweep of 10.20.0.0/16"))
	g.waitStarted(t)
	create(t, p, checkOf("printer", false))
	create(t, p, checkOf("router", false))
	waiting := checkOf("NAS", false)
	waiting.WaitingFor = "the scan window (opens 23:00)"
	create(t, p, waiting)
	create(t, p, checkOf("camera", true)) // a person's: not background work

	left := func() string {
		t.Helper()
		got, err := p.Engines(t.Context())
		if err != nil || len(got) != 1 {
			t.Fatalf("engines %+v %v", got, err)
		}
		if got[0].BackgroundETAAt == nil {
			return ""
		}
		return *got[0].BackgroundETAAt
	}
	if got, want := left(), store.FormatTS(b.clock.Now().Add(30*time.Minute)); got != want {
		t.Errorf("background done at %q, want %q (30 minutes from now)", got, want)
	}
	create(t, p, checkOf("unknown device", false))
	if got := left(); got != "" {
		t.Errorf("background done at %q with a run whose time is unknown, want nothing", got)
	}
}
