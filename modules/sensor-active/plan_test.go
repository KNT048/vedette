package sensoractive_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// What the box will do with a device (DeviceOutlook) and in the next scan window (WindowPlan) is read from the rules the window's
// driver runs by. These tests hold a device in each state a person meets and compare the answer with those rules: a time the box cannot
// tell is nil.

// planEnv is the default env outside its window (Monday 12:00; the window is 01:00-05:00 every day) with the devices of the inventory
// listed by address, as the window's queue reads them.
func planEnv(t *testing.T, mut ...func(*env)) *env {
	t.Helper()
	all := append([]func(*env){outsideWindow, func(e *env) {
		delete(e.inv.assets, "a-far")
		e.inv.assets["a-third"] = netip.MustParseAddr("192.168.10.31")
		e.inv.assets["a-fourth"] = netip.MustParseAddr("192.168.10.32")
	}}, mut...)
	e := newEnv(t, fakeOpts{}, all...)
	e.inv.mu.Lock()
	for id, ip := range e.inv.assets {
		e.inv.addrs[ip] = id
	}
	e.inv.mu.Unlock()
	return e
}

// checked records that a check of device id ended at hoursAgo, leaving a probe of the shape.
func (e *env) checked(id, shape string, hoursAgo int) {
	e.t.Helper()
	at := store.FormatTS(e.baseTime().Add(-time.Duration(hoursAgo) * time.Hour))
	run := fmt.Sprintf("run-%s-%s-%d", id, shape, hoursAgo)
	e.exec(runRow(run, sa.RunCheck, "schedule", "done", at, id), probeRow(at, run, shape, "192.168.10.1", "ok: 1 hosts up"))
}

// weekly records the weekly scan of every port of device id at hoursAgo.
func (e *env) weekly(id string, hoursAgo int) {
	e.t.Helper()
	at := store.FormatTS(e.baseTime().Add(-time.Duration(hoursAgo) * time.Hour))
	e.exec(fmt.Sprintf(`INSERT INTO sa_all_ports (asset_id, last_at, outcome) VALUES ('%s', '%s', 'done')`, id, at))
}

// onDay is a time inside the scan window (01:00-05:00) of the given day of November: the round starts its devices after the window's
// first checks, so a device's weekly time is in the window, not at its opening.
func onDay(t *testing.T, what string, got *time.Time, day int) {
	t.Helper()
	if got == nil || got.Before(local(day, 1, 0)) || got.After(local(day, 5, 0)) {
		t.Errorf("%s: %v, want inside the window of the %dth", what, got, day)
	}
}

// weeklyRuns records two weekly runs of 50 minutes: the box then knows how long its round takes per device.
func (e *env) weeklyRuns() {
	e.t.Helper()
	for i := range 2 {
		at := e.baseTime().Add(-time.Duration(40+i) * time.Hour)
		e.exec(fmt.Sprintf(`INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, total, done, queued_at, started_at, ended_at, updated_at)
			VALUES ('weekly-%d', 'sensor-active', 'all_ports', 'nmap', 'a run', 'schedule', 'system', 'done', 1, 1, '%s', '%s', '%s', '%s')`,
			i, store.FormatTS(at), store.FormatTS(at), store.FormatTS(at.Add(50*time.Minute)), store.FormatTS(at.Add(50*time.Minute))))
	}
}

func sameAt(t *testing.T, what string, got *time.Time, want time.Time) {
	t.Helper()
	if got == nil || !got.Equal(want) {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}

// A device with no live check has no state; a waiting one says it waits and how many are before it; a running one says it runs, with
// the time its check is expected to end; one queued behind the lane's runs says how many are ahead.
func TestContract_INV46_DeviceOutlookNowRunningWaitingOrNone(t *testing.T) {
	t.Parallel()
	e := planEnv(t)
	o, err := e.svc.DeviceOutlook(e.ctx(), "a-web", nil)
	if err != nil || o.Now != nil {
		t.Fatalf("no live check: %+v, %v", o, err)
	}
	// outside the window the box's own checks wait for it, in the order they were queued
	for _, id := range []string{"a-web", "a-printer"} {
		if err := e.svc.Enqueue(e.ctx(), id, "discovered"); err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range []string{"a-web", "a-printer"} {
		o, err := e.svc.DeviceOutlook(e.ctx(), id, nil)
		if err != nil || o.Now == nil || o.Now.Running || o.Now.Ahead != i || o.Now.EndsAt != nil || o.Now.RunID == "" {
			t.Fatalf("%s waits for the window with %d ahead: %+v, %v", id, i, o.Now, err)
		}
		sameAt(t, id+" next check", o.NextCheckAt, local(10, 1, 0)) // a waiting check goes when the window opens
	}
	if err := e.db.Write(e.ctx(), func(tx dbTx) error { _, err := tx.ExecContext(e.ctx(), dropQueueSQL); return err }); err != nil {
		t.Fatal(err)
	}

	// the scanner: a person's check runs in slot 0, another beside it in the person slot, two more queue for slot 0
	held := newHeld(1, 2)
	e.withProber(held)
	if _, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	held.wait(t, 1)
	if _, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-printer"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	held.wait(t, 2)
	for _, id := range []string{"a-third", "a-fourth"} {
		if _, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{id}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	run, err := e.svc.DeviceOutlook(e.ctx(), "a-web", nil)
	if err != nil || run.Now == nil || !run.Now.Running || run.Now.Ahead != 0 || run.Now.EndsAt == nil || !run.Now.EndsAt.After(e.clock()) {
		t.Fatalf("a-web runs: %+v, %v", run.Now, err)
	}
	third, err := e.svc.DeviceOutlook(e.ctx(), "a-third", nil)
	if err != nil || third.Now == nil || third.Now.Running || third.Now.Ahead != 0 || third.Now.EndsAt == nil || !third.Now.EndsAt.After(*run.Now.EndsAt) {
		t.Fatalf("a-third is first in line, ends after the run it waits for: %+v (%+v), %v", third.Now, run.Now, err)
	}
	fourth, err := e.svc.DeviceOutlook(e.ctx(), "a-fourth", nil)
	if err != nil || fourth.Now == nil || fourth.Now.Running || fourth.Now.Ahead != 1 {
		t.Fatalf("a-fourth has a-third ahead: %+v, %v", fourth.Now, err)
	}
	close(held.release)
	waitManual(t, e)
	if o, err := e.svc.DeviceOutlook(e.ctx(), "a-web", nil); err != nil || o.Now != nil {
		t.Fatalf("after its check ended: %+v, %v", o.Now, err)
	}
}

// A device no check ever reached is checked in the window and gets its weekly scan then; a checked one when it is owed one or its
// weekly scan falls due, the earliest; a fragile, unclassified or never-scan device that had its look is not checked again by itself.
func TestContract_INV46_DeviceOutlookNextChecks(t *testing.T) {
	t.Parallel()
	e := planEnv(t, func(e *env) {
		for _, id := range []string{"a-printer", "a-third", "a-fourth", "a-web"} {
			e.inv.decision[id] = sa.Decision{Allowed: true, Rate: 100, Reason: "ok"}
		}
		e.inv.decision["a-fourth"] = sa.Decision{Allowed: true, Rate: 100, Fragile: true, Reason: "ok"}
		e.inv.assets["a-never"] = netip.MustParseAddr("192.168.10.33")
		e.inv.decision["a-never"] = sa.Decision{Never: true, Reason: "regular_scan_never"}
		e.inv.assets["a-unknown"] = netip.MustParseAddr("192.168.10.34")
		e.inv.decision["a-unknown"] = sa.Decision{Allowed: true, Rate: 100, Unclassified: true, Reason: "ok"}
	})
	// a-web: never checked. a-printer: checked normally two days ago, its weekly scan 3 days ago. a-third: only a gentle look 10 days
	// ago (owed its normal scan), weekly 1 day ago. a-fourth (fragile) and a-unknown: their look done, a weekly never due.
	e.weeklyRuns()
	e.checked("a-printer", "normal", 48)
	e.weekly("a-printer", 72)
	e.checked("a-third", "gentle", 240)
	e.weekly("a-third", 24)
	e.checked("a-fourth", "gentle", 72)
	e.checked("a-unknown", "gentle", 72)
	e.checked("a-never", "gentle", 72)

	window := local(10, 1, 0) // the next window opens on Tuesday at 01:00
	read := func(id string) sa.DeviceOutlook {
		t.Helper()
		o, err := e.svc.DeviceOutlook(e.ctx(), id, nil)
		if err != nil {
			t.Fatal(id, err)
		}
		return o
	}
	if o := read("a-web"); true {
		sameAt(t, "never checked: next check", o.NextCheckAt, window)
		onDay(t, "never checked: weekly scan", o.NextFullPortsAt, 10)
	}
	if o := read("a-printer"); true { // nothing is owed: its next scan is the weekly one, 4 days from now, then the next window
		onDay(t, "checked: weekly scan", o.NextFullPortsAt, 14)
		onDay(t, "checked: next check is the weekly scan", o.NextCheckAt, 14)
	}
	if o := read("a-third"); true { // owed its normal scan: the window's queue takes it before the weekly scan
		sameAt(t, "owed: next check", o.NextCheckAt, window)
		onDay(t, "owed: weekly scan", o.NextFullPortsAt, 16)
	}
	for _, id := range []string{"a-fourth", "a-unknown", "a-never"} {
		if o := read(id); o.NextCheckAt != nil || o.NextFullPortsAt != nil || o.Now != nil {
			t.Errorf("%s is not checked again by the box: %+v", id, o)
		}
	}
	if o, err := e.svc.DeviceOutlook(e.ctx(), "a-nobody", nil); err != nil || o.NextCheckAt != nil || o.NextFullPortsAt != nil || o.Now != nil {
		t.Errorf("an unknown device: %+v, %v", o, err)
	}

	// scanning off: nothing is planned
	e.inv.set(func(st *sa.Settings) { st.Enabled = false })
	if o := read("a-web"); o.NextCheckAt != nil || o.NextFullPortsAt != nil {
		t.Errorf("scanning off: %+v", o)
	}
	e.inv.set(func(st *sa.Settings) { st.Enabled = true })

	// inside the window the first check is now; the weekly scan needs room for a whole run (2 hours), so with an hour left it waits
	e.setBase(local(10, 2, 0))
	if o := read("a-web"); o.NextCheckAt == nil || o.NextCheckAt.After(e.clock().Add(time.Second)) || o.NextFullPortsAt == nil || o.NextFullPortsAt.Before(e.clock()) || o.NextFullPortsAt.After(local(10, 5, 0)) {
		t.Errorf("inside the window with room: %+v", o)
	}
	e.setBase(local(10, 4, 0))
	o := read("a-web")
	onDay(t, "an hour left: the weekly scan waits for the next window", o.NextFullPortsAt, 11)
	if o.NextCheckAt == nil || o.NextCheckAt.After(e.clock().Add(time.Second)) {
		t.Errorf("an hour left: the first check is still now: %v", o.NextCheckAt)
	}
}

// planWindow is Tuesday's window as a plan of it asks.
func planWindow() sa.PlanInput { return sa.PlanInput{From: local(10, 1, 0), To: local(10, 5, 0)} }

func step(t *testing.T, steps []sa.PlanStep, name string) sa.PlanStep {
	t.Helper()
	for _, s := range steps {
		if s.Step == name {
			return s
		}
	}
	t.Fatalf("no %s step in %+v", name, steps)
	return sa.PlanStep{}
}

// The window's steps are in the order Tick runs them. The first checks start when the window opens and take the time a check takes on
// this box; the weekly scans follow and have no time until the box has a weekly run of its own to read it from; the sweep starts when its
// schedule does; every step but SNMP gives way to a person's scan.
func TestContract_INV46_WindowPlanStepsInOrderWithTimesAndGivesWay(t *testing.T) {
	t.Parallel()
	e := planEnv(t)
	e.checked("a-printer", "normal", 48)
	e.weekly("a-printer", 200) // due before the window ends
	e.checked("a-third", "normal", 48)
	e.weekly("a-third", 24) // not due
	e.checked("a-fourth", "gentle", 400)
	e.weekly("a-fourth", 24)
	for _, id := range []string{"a-fourth", "a-third"} { // two checks wait in the queue
		if err := e.svc.Enqueue(e.ctx(), id, "discovered"); err != nil {
			t.Fatal(err)
		}
	}
	in := planWindow()
	sweepAt := local(10, 2, 0)
	in.SweepAt = &sweepAt
	steps, err := e.svc.WindowPlan(e.ctx(), in)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, s := range steps {
		order = append(order, s.Step)
		if s.Devices < 1 || !s.GivesWay {
			t.Errorf("%+v: no devices, or it does not give way", s)
		}
	}
	if fmt.Sprint(order) != "[first sweep checks weekly_full]" {
		t.Fatalf("steps %v, want [first sweep checks weekly_full]", order)
	}
	first := step(t, steps, "first")
	if first.Devices != 1 { // a-web: no check ever reached it
		t.Errorf("first: %+v", first)
	}
	sameAt(t, "first starts when the window opens", first.Start, in.From)
	if first.Minutes == nil || *first.Minutes < 1 {
		t.Errorf("first has the time a check takes on this box: %+v", first)
	}
	sweep := step(t, steps, "sweep")
	if sweep.Devices != 64 || sweep.Minutes == nil || *sweep.Minutes != 1 {
		t.Errorf("sweep covers the 64 addresses of the scope in a minute at 100 packets a second: %+v", sweep)
	}
	sameAt(t, "sweep starts with its schedule", sweep.Start, sweepAt)
	checks := step(t, steps, "checks")
	if checks.Devices != 2 || checks.Minutes == nil || checks.Start == nil || !checks.Start.After(sweepAt) {
		t.Errorf("checks: %+v", checks)
	}
	weekly := step(t, steps, "weekly_full")
	if weekly.Devices != 2 || weekly.Minutes != nil || weekly.Start == nil {
		t.Errorf("weekly: two devices are due (a-web never had one, a-printer's is a week old), the box has no weekly run to estimate from, and it starts after the checks: %+v", weekly)
	}
}

// The weekly scans are as many as the window has room for when the box knows how long one takes, and a step that cannot tell its time
// leaves every start after it empty.
func TestContract_INV46_WindowPlanWeeklyFitsTheWindowAndUnknownTimesLeaveLaterStartsEmpty(t *testing.T) {
	t.Parallel()
	e := planEnv(t)
	for _, id := range []string{"a-web", "a-printer", "a-third", "a-fourth"} {
		e.checked(id, "normal", 48)
		e.weekly(id, 400)
	}
	// two weekly runs that took 50 minutes each
	for i := range 2 {
		at := e.baseTime().Add(-time.Duration(40+i) * time.Hour)
		e.exec(fmt.Sprintf(`INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, total, done, queued_at, started_at, ended_at, updated_at)
			VALUES ('weekly-%d', 'sensor-active', 'all_ports', 'nmap', 'a run', 'schedule', 'system', 'done', 1, 1, '%s', '%s', '%s', '%s')`,
			i, store.FormatTS(at), store.FormatTS(at), store.FormatTS(at.Add(50*time.Minute)), store.FormatTS(at.Add(50*time.Minute))))
	}
	steps, err := e.svc.WindowPlan(e.ctx(), planWindow())
	if err != nil {
		t.Fatal(err)
	}
	// 4 devices are due, 50 minutes each; the window is 4 hours and a run needs 2 hours left to start: 4 hours - 2 hours = 2 hours of
	// starts, so three runs (0, 50 and 100 minutes in) start, the fourth would not
	w := step(t, steps, "weekly_full")
	if w.Devices != 3 || w.Minutes == nil || *w.Minutes != 150 || w.Start == nil {
		t.Fatalf("weekly: %+v", w)
	}
	// without a time for the weekly scans the plan says how many are due and no time
	e2 := planEnv(t)
	for _, id := range []string{"a-web", "a-printer"} {
		e2.checked(id, "normal", 48)
	}
	steps, err = e2.svc.WindowPlan(e2.ctx(), planWindow())
	if err != nil {
		t.Fatal(err)
	}
	if w := step(t, steps, "weekly_full"); w.Devices != 4 || w.Minutes != nil {
		t.Errorf("no weekly run to read from: %+v", w)
	}
}

// First checks take at most a quarter of the window (30 minutes) before the sweep; the devices that do not fit are checked after it.
func TestContract_INV46_WindowPlanFirstChecksTakeAShareOfTheWindowAndTheRestFollowTheSweep(t *testing.T) {
	t.Parallel()
	e := planEnv(t, func(e *env) {
		for i := range 30 {
			e.inv.assets[fmt.Sprintf("a-new%02d", i)] = netip.MustParseAddr(fmt.Sprintf("192.168.10.%d", 10+i))
		}
		delete(e.inv.assets, "a-web")
		delete(e.inv.assets, "a-printer")
		delete(e.inv.assets, "a-third")
		delete(e.inv.assets, "a-fourth")
	})
	steps, err := e.svc.WindowPlan(e.ctx(), planWindow())
	if err != nil {
		t.Fatal(err)
	}
	first, checks := step(t, steps, "first"), step(t, steps, "checks")
	if first.Devices >= 25 || first.Devices < 5 || first.Devices+checks.Devices != 30 {
		t.Fatalf("30 new devices: first %+v, checks %+v", first, checks)
	}
	if first.Minutes == nil || *first.Minutes > 40 {
		t.Errorf("the first checks are held to a share of the window: %+v", first)
	}
}

// No steps while scanning is off, a window that is shorter than nothing, or when there is nothing to do; a plan that is read again
// within the half minute is the same.
func TestContract_INV46_WindowPlanNothingToDo(t *testing.T) {
	t.Parallel()
	e := planEnv(t)
	e.inv.set(func(st *sa.Settings) { st.Enabled = false })
	if steps, err := e.svc.WindowPlan(e.ctx(), planWindow()); err != nil || len(steps) != 0 {
		t.Fatalf("scanning off: %+v, %v", steps, err)
	}
	e.inv.set(func(st *sa.Settings) { st.Enabled = true })
	if steps, err := e.svc.WindowPlan(e.ctx(), sa.PlanInput{From: local(10, 5, 0), To: local(10, 1, 0)}); err != nil || len(steps) != 0 {
		t.Fatalf("an empty window: %+v, %v", steps, err)
	}
	// every device is checked and has had its weekly scan: nothing is to be done, so no step (the sweep has no schedule in the window)
	for _, id := range []string{"a-web", "a-printer", "a-third", "a-fourth"} {
		e.checked(id, "normal", 48)
		e.weekly(id, 24)
	}
	steps, err := e.svc.WindowPlan(e.ctx(), planWindow())
	if err != nil || len(steps) != 0 {
		t.Fatalf("nothing to do: %+v, %v", steps, err)
	}
}

// The window's queue looks at what the devices are owed once per window: what becomes owed after it ran is queued when the next window
// opens, so neither a device's next check nor the open window's plan counts it as tonight's.
func TestContract_INV46_OwedAfterThisWindowsQueueWaitsForTheNextWindow(t *testing.T) {
	t.Parallel()
	inside := func(e *env) { e.setBase(local(10, 2, 0)) }
	// before the queue ran in the open window, a device no check reached is checked now and is in the plan's first step
	e := planEnv(t, inside)
	o, err := e.svc.DeviceOutlook(e.ctx(), "a-web", nil)
	if err != nil || o.NextCheckAt == nil || o.NextCheckAt.After(e.clock().Add(time.Second)) {
		t.Fatalf("the queue has not run in this window: %+v, %v", o.NextCheckAt, err)
	}
	steps, err := e.svc.WindowPlan(e.ctx(), planWindow())
	if err != nil || step(t, steps, "first").Devices != 4 {
		t.Fatalf("the plan counts every device no check reached: %+v, %v", steps, err)
	}
	// after it ran, a device that is not queued is for the next window
	e = planEnv(t, inside)
	sa.MarkOwedQueued(e.svc, local(10, 1, 0))
	o, err = e.svc.DeviceOutlook(e.ctx(), "a-web", nil)
	if err != nil {
		t.Fatal(err)
	}
	sameAt(t, "owed after the queue ran", o.NextCheckAt, local(11, 1, 0))
	if steps, err = e.svc.WindowPlan(e.ctx(), planWindow()); err != nil || has(steps, "first") || has(steps, "checks") {
		t.Fatalf("the open window's plan counts only what is queued: %+v, %v", steps, err)
	}
	// one that is queued is still in it
	if err := e.svc.Enqueue(e.ctx(), "a-web", "discovered"); err != nil {
		t.Fatal(err)
	}
	if steps, err = e.svc.WindowPlan(e.ctx(), sa.PlanInput{From: local(10, 1, 0), To: local(10, 5, 1)}); err != nil || step(t, steps, "first").Devices != 1 {
		t.Fatalf("a queued device is in the plan: %+v, %v", steps, err)
	}
}

func has(steps []sa.PlanStep, name string) bool {
	for _, s := range steps {
		if s.Step == name {
			return true
		}
	}
	return false
}

// A step before the sweep with no time leaves the sweep's start empty, whatever its schedule says.
func TestContract_INV46_SweepStartIsNullAfterAStepWithNoTime(t *testing.T) {
	t.Parallel()
	w := newSNMPWorld(t, &fakeReader{})
	w.set("a-sw", v2c("community-1")) // the SNMP round has no run of its own to read a time from
	at := local(10, 2, 0)
	steps, err := w.svc.WindowPlan(w.t.Context(), sa.PlanInput{From: local(10, 1, 0), To: local(10, 5, 0), SweepAt: &at})
	if err != nil {
		t.Fatal(err)
	}
	if s := step(t, steps, "snmp"); s.Minutes != nil || s.Start == nil {
		t.Fatalf("snmp: %+v", s)
	}
	if s := step(t, steps, "sweep"); s.Devices != 64 || s.Start != nil || s.Minutes == nil {
		t.Fatalf("the sweep has a length but no start: %+v", s)
	}
}

// Many devices are due their weekly scan: the round takes them one at a time, as many as the window has room for. A device's answer is
// its place in the plan's own order: the ones the window reaches get their time, the rest none, and the two agree.
func TestContract_INV46_NextFullPortsFollowsTheDevicesPlaceInTheRound(t *testing.T) {
	t.Parallel()
	e := planEnv(t, func(e *env) {
		for _, id := range []string{"a-web", "a-printer", "a-third", "a-fourth"} {
			delete(e.inv.assets, id)
		}
		for i := range 12 {
			e.inv.assets[fmt.Sprintf("a-d%02d", i)] = netip.MustParseAddr(fmt.Sprintf("192.168.10.%d", 40+i))
		}
	})
	for i := range 12 {
		id := fmt.Sprintf("a-d%02d", i)
		e.checked(id, "normal", 48)
		e.weekly(id, 400+i) // the higher the number, the older: the round takes a-d11 first
	}
	e.weeklyRuns() // a weekly run takes 50 minutes on this box
	steps, err := e.svc.WindowPlan(e.ctx(), planWindow())
	if err != nil {
		t.Fatal(err)
	}
	covered := step(t, steps, "weekly_full").Devices // 4 hours, 2 hours needed to start: three runs
	if covered != 3 {
		t.Fatalf("the plan covers %d devices, want 3", covered)
	}
	for rank := range 12 {
		id := fmt.Sprintf("a-d%02d", 11-rank)
		o, err := e.svc.DeviceOutlook(e.ctx(), id, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rank < covered {
			sameAt(t, id+" weekly", o.NextFullPortsAt, local(10, 1, 0).Add(time.Duration(rank)*50*time.Minute))
		} else if o.NextFullPortsAt != nil {
			t.Errorf("%s is not reached in the window the box can plan: %v", id, o.NextFullPortsAt)
		}
	}
}
