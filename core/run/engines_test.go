package run_test

import (
	"context"
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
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
	create(t, p, checkOf("phone", true))
	create(t, p, scheduled("sensor-active", "device_check", "Check of router"))
	create(t, p, scheduled("sensor-active", "device_check", "Check of NAS"))
	create(t, p, checkOf("switch", false))
	create(t, p, spec("exposure", "exposure_scan", "Scan of 203.0.113.7"))
	g.waitStarted(t)

	got, err := p.Engines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Lane != "nmap" || got[1].Lane != "snmp" {
		t.Fatalf("engines %+v, want nmap and snmp", got)
	}
	nmap := got[0]
	if len(nmap.Running) != 2 || nmap.Running[0].ID != bg || nmap.Running[1].ID != person || nmap.Running[1].Title != "Check of camera" {
		t.Errorf("nmap runs %+v, want the background check in slot 0 and the person's in slot 1", nmap.Running)
	}
	if q := nmap.Queued; q.Person != 1 || q.Scheduled != 2 || q.Background != 1 {
		t.Errorf("nmap queued %+v, want 1 person's, 2 scheduled, 1 background", q)
	}
	if s := got[1]; len(s.Running) != 0 || s.Queued.Person+s.Queued.Scheduled+s.Queued.Background != 0 || s.BackgroundLeft != "" {
		t.Errorf("an idle engine %+v", s)
	}
}

// An engine says how long its background work has left, from the kinds' Hold of the background runs queued or waiting in it; nothing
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
		return got[0].BackgroundLeft
	}
	if got := left(); got != "about 30 minutes" {
		t.Errorf("background left %q, want about 30 minutes", got)
	}
	create(t, p, checkOf("unknown device", false))
	if got := left(); got != "" {
		t.Errorf("background left with a run whose time is unknown: %q, want nothing", got)
	}
}
