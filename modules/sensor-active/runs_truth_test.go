package sensoractive_test

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/progress"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// Run pages tell the truth on a real box: a person's check that something stopped says the one reason it stopped for, and goes on after
// a reason it can survive; queued checks add up in line; a check that waits for the scan worker starts when the worker reports and
// gives up in plain words when it never does.

// logOf is every line of run id's log, joined.
func logOf(t *testing.T, e *env, id string) string {
	t.Helper()
	d, err := e.svc.Runs().Get(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range d.Log {
		lines = append(lines, l.Text)
	}
	return strings.Join(lines, " | ")
}

// A person asked to check a device, not an address. The device left the address while its check ran (a sweep found it elsewhere, or
// another device took the address): the check says so and checks the device again at its new address, instead of ending "stopped"
// with a guess of three reasons.
func TestTruthAPersonsCheckOfADeviceThatMovedIsCheckedAtItsNewAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	moved := netip.MustParseAddr("192.168.10.21")
	var once sync.Once
	var mu sync.Mutex
	var probed [][]string
	e.withProber(probeFunc(func(ctx context.Context, argv []string) (sa.Output, error) {
		mu.Lock()
		probed = append(probed, targetsOf(argv))
		mu.Unlock()
		if slices.Contains(argv, "192.168.10.20") {
			once.Do(func() {
				e.inv.mu.Lock()
				e.inv.assets["a-web"] = moved
				e.inv.mu.Unlock()
				if err := e.svc.AssetChanged(store.Detach(ctx), "a-web"); err != nil {
					t.Error(err)
				}
			})
			<-ctx.Done() // the move stops the nmap on the old address
			return sa.Output{}, ctx.Err()
		}
		return sa.Output{XML: emptyScan}, nil
	}))
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := waitRun(t, e, m.ID, run.Done, run.Partial, run.Failed, run.Stopped)
	log := logOf(t, e, m.ID)
	if r.Status != run.Done || !strings.Contains(log, "no longer at the address") || !strings.Contains(log, "checked again") {
		t.Fatalf("the check: %+v; log: %s", r, log)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.ContainsFunc(probed, func(ts []string) bool { return slices.Contains(ts, moved.String()) }) {
		t.Fatalf("probed %q: the new address was never checked", probed)
	}
}

// A person's check stopped because the device's own safety rules changed under it (set to never be scanned) says exactly that, not
// "the window closed, the scope changed or the module was turned off", and is not tried again.
func TestTruthAPersonsCheckStoppedByTheDevicesRulesSaysWhy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	calls := 0
	var mu sync.Mutex
	e.withProber(probeFunc(func(ctx context.Context, _ []string) (sa.Output, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		e.inv.mu.Lock()
		e.inv.decision["a-web"] = sa.Decision{Reason: "regular_scan_never", Never: true}
		e.inv.mu.Unlock()
		if err := e.svc.AssetChanged(store.Detach(ctx), "a-web"); err != nil {
			t.Error(err)
		}
		<-ctx.Done()
		return sa.Output{}, ctx.Err()
	}))
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := waitRun(t, e, m.ID, run.Done, run.Partial, run.Failed, run.Stopped)
	if r.Status != run.Failed || r.Summary != "Failed: The check stopped because the device was set to never be scanned" {
		t.Fatalf("the check: %+v", r)
	}
	if log := logOf(t, e, m.ID); strings.Contains(log, "window closed") || strings.Contains(log, "checked again") {
		t.Fatalf("log: %s", log)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("nmap ran %d times, want once", calls)
	}
}

// Device checks queued one behind the other add up: each holds its slot about as long as a check takes on this box (the middle of the
// recent checks). Two run at once (both slots of the lane), so the 1st in line starts when the first of them ends, the 2nd when the
// other one does (the line moves as two queues), and the running checks say the same time left that the line adds up.
func TestTruthQueuedChecksAddUpInLine(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow, func(e *env) {
		e.inv.assets["a-third"] = netip.MustParseAddr("192.168.10.31")
		e.inv.assets["a-fourth"] = netip.MustParseAddr("192.168.10.32")
	})
	e.sweptBefore()
	err := e.db.Write(e.ctx(), func(tx *sql.Tx) error { // five checks of 8 minutes each, a day ago
		for i := range 5 {
			from := e.clock().Add(-24*time.Hour + time.Duration(i)*time.Hour).UTC()
			_, err := tx.ExecContext(e.ctx(), `INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, queued_at, started_at, ended_at, updated_at)
				VALUES (?1, 'sensor-active', 'device_check', 'nmap', 'Check', 'manual', 'ann@example.com', 'done', ?2, ?2, ?3, ?3)`,
				"old-"+string(rune('a'+i)), from.Format("2006-01-02T15:04:05.000Z"), from.Add(8*time.Minute).Format("2006-01-02T15:04:05.000Z"))
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	started, hold := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var atomicStarted atomic.Int32
	e.withProber(probeFunc(func(ctx context.Context, argv []string) (sa.Output, error) {
		if slices.Contains(argv, "192.168.10.20") || slices.Contains(argv, "192.168.10.30") {
			if n := atomicStarted.Add(1); n == 2 {
				once.Do(func() { close(started) })
			}
			select {
			case <-hold:
			case <-ctx.Done():
				return sa.Output{}, ctx.Err()
			}
		}
		return sa.Output{XML: emptyScan}, nil
	}))
	defer close(hold)
	first, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	beside, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-printer"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitClosed(t, started, "the two checks")
	a, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-third"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-fourth"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	read := func(id string) run.Run {
		t.Helper()
		r, err := e.svc.Runs().Read(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, id := range []string{first.ID, beside.ID} {
		if r := read(id); !strings.HasSuffix(r.Summary, "about 8 minutes left") {
			t.Fatalf("a running check: %q", r.Summary)
		}
	}
	if r := read(a.ID); !strings.HasSuffix(r.Summary, "; it starts in about 8 minutes") {
		t.Fatalf("1st in line: %q", r.Summary)
	}
	// the 1st in line takes the slot that is free first; the 2nd starts when the other running check ends, at the same time
	if r := read(b.ID); !strings.HasSuffix(r.Summary, "(2nd in line); it starts in about 8 minutes") {
		t.Fatalf("2nd in line: %q", r.Summary)
	}
}

// reportingWorker is a scan worker that has not reported since a restart until report: it tells the module when it reports
// (OnReport), as the Dispatcher does at every heartbeat, and may say nmap is missing.
type reportingWorker struct {
	mu       sync.Mutex
	reported bool
	noNmap   bool
	hook     func()
}

func (w *reportingWorker) report(noNmap bool) {
	w.mu.Lock()
	w.reported, w.noNmap = true, noNmap
	hook := w.hook
	w.mu.Unlock()
	if hook != nil {
		hook()
	}
}

func (w *reportingWorker) OnReport(fn func()) { w.mu.Lock(); w.hook = fn; w.mu.Unlock() }

func (w *reportingWorker) NmapMissing() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.reported && w.noNmap
}

func (w *reportingWorker) WorkerAbsent() bool { w.mu.Lock(); defer w.mu.Unlock(); return !w.reported }

func (w *reportingWorker) NmapHealth() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case !w.reported:
		return "the scan worker has not reported since core started; active discovery runs once it does"
	case w.noNmap:
		return "nmap is not installed in the scan container; active discovery cannot run until the scan image is rebuilt"
	}
	return ""
}

func (w *reportingWorker) Probe(context.Context, []string) (sa.Output, error) {
	if w.NmapHealth() != "" {
		return sa.Output{}, sa.ErrWorkerUnavailable
	}
	return sa.Output{XML: emptyScan}, nil
}

// A person's check asked while the scan worker had not reported since a restart starts as soon as the worker reports, not at the next
// tick of the window's driver.
func TestTruthACheckWaitingForTheWorkerStartsWhenItReports(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	w := &reportingWorker{}
	e.withProber(w)
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Waiting); r.Status != run.Waiting {
		t.Fatalf("before the worker reported: %+v", r)
	}
	w.report(false) // no Tick
	if r := waitRun(t, e, m.ID, run.Done, run.Failed, run.Partial, run.Stopped); r.Status != run.Done {
		t.Fatalf("after the worker reported: %+v", r)
	}
}

// A person's Stop holds: when the scan worker reports, the box reads the checks that wait for it and resumes them, and a Stop pressed
// between that read and the resume is not undone (a device check is a kind a person may resume, so a plain resume would queue it again).
func TestTruthAPersonsStopBetweenTheReadAndTheResumeHolds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	w := &reportingWorker{}
	e.withProber(w)
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Waiting); r.Status != run.Waiting {
		t.Fatalf("before the worker reported: %+v", r)
	}
	stopped := false
	sa.SetBeforeBoxResume(e.svc, func(id string) {
		if id != m.ID {
			return
		}
		stopped = true
		if err := e.svc.Runs().Stop(store.Detach(e.ctx()), id, "ann@example.com", ""); err != nil {
			t.Error(err)
		}
	})
	w.report(false)
	sa.WaitBackground(e.svc)
	if !stopped {
		t.Fatal("the heartbeat did not try to resume the waiting check")
	}
	r, err := e.svc.Runs().Read(e.ctx(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != run.Stopped || r.StopReason == nil || *r.StopReason != "Stopped by ann@example.com" {
		t.Fatalf("after the person's Stop and the heartbeat: %s (%s), want stopped by the person", r.Status, r.Summary)
	}
	if got := logOf(t, e, m.ID); strings.Contains(got, "Queued again") {
		t.Fatalf("the box queued the stopped check again: %s", got)
	}
}

// A heartbeat that arrives while the module closes starts nothing after Close returned: Close waits for a pass it let start, and a pass
// that comes after Close began is refused (the check that waits stays waiting for the next start).
func TestTruthAHeartbeatDuringCloseStartsNothingAfterIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	w := &reportingWorker{}
	e.withProber(w)
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Waiting); r.Status != run.Waiting {
		t.Fatalf("before the worker reported: %+v", r)
	}
	sa.SetBeforeBackground(e.svc, e.svc.Close) // Close runs, to its end, between the heartbeat and its pass
	w.report(false)
	sa.WaitBackground(e.svc)
	r, err := e.svc.Runs().Read(e.ctx(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != run.Waiting {
		t.Fatalf("a pass ran after Close returned: the check is %s (%s), want still waiting", r.Status, r.Summary)
	}
}

// A person's check gives up in plain words when the worker never comes back (30 minutes), or comes back saying nmap is missing (at once).
func TestTruthACheckWaitingForTheWorkerGivesUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow, func(e *env) { e.inv.assets["a-third"] = netip.MustParseAddr("192.168.10.31") })
	e.sweptBefore()
	w := &reportingWorker{}
	e.withProber(w)
	gone, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.setBase(e.baseTime().Add(29 * time.Minute))
	if err := e.svc.Tick(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, gone.ID, run.Waiting); r.Status != run.Waiting {
		t.Fatalf("after 29 minutes: %+v", r)
	}
	e.setBase(e.baseTime().Add(2 * time.Minute))
	if err := e.svc.Tick(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, gone.ID, run.Failed, run.Done, run.Partial, run.Stopped); r.Status != run.Failed ||
		!strings.HasPrefix(r.Summary, "Failed: The scan worker did not report for 30 minutes") {
		t.Fatalf("after 31 minutes: %+v", r)
	}
	noNmap, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-third"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.report(true)
	if r := waitRun(t, e, noNmap.ID, run.Failed, run.Done, run.Partial, run.Stopped); r.Status != run.Failed ||
		!strings.Contains(r.Summary, "nmap is not installed") {
		t.Fatalf("the worker reports nmap missing: %+v", r)
	}
}

// The 30 minutes a person's check waits for the scan worker count from when this process started too: after Vedette was off for hours,
// the check does not fail at the first tick, before the worker that starts with it had a chance to report.
func TestTruthACheckWaitingForTheWorkerIsNotGivenUpRightAfterARestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	e.withProber(&reportingWorker{})
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.setBase(e.baseTime().Add(3 * time.Hour)) // Vedette was off for three hours
	e.withProber(&reportingWorker{})           // it starts again, with a worker that has not reported yet
	if err := e.svc.Tick(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Waiting, run.Failed, run.Done, run.Partial, run.Stopped); r.Status != run.Waiting {
		t.Fatalf("at the first tick after the restart: %+v", r)
	}
	e.setBase(e.baseTime().Add(31 * time.Minute))
	if err := e.svc.Tick(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Failed, run.Done, run.Partial, run.Stopped); r.Status != run.Failed ||
		!strings.HasPrefix(r.Summary, "Failed: The scan worker did not report for 30 minutes") {
		t.Fatalf("31 minutes after the restart: %+v", r)
	}
}

// A device that keeps moving is tried at most 3 times, and only the tries that are followed by another one say "checked again": the
// last one ends the check with its reason.
func TestTruthAPersonsCheckOfADeviceThatKeepsMovingSaysCheckedAgainOnlyWhenItIs(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	var mu sync.Mutex
	next := 21
	e.withProber(probeFunc(func(ctx context.Context, _ []string) (sa.Output, error) {
		mu.Lock()
		addr := netip.MustParseAddr("192.168.10." + strconv.Itoa(next))
		next++
		mu.Unlock()
		e.inv.mu.Lock()
		e.inv.assets["a-web"] = addr
		e.inv.mu.Unlock()
		if err := e.svc.AssetChanged(store.Detach(ctx), "a-web"); err != nil {
			t.Error(err)
		}
		<-ctx.Done()
		return sa.Output{}, ctx.Err()
	}))
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := waitRun(t, e, m.ID, run.Done, run.Partial, run.Failed, run.Stopped)
	log := logOf(t, e, m.ID)
	if r.Status != run.Failed || !strings.Contains(r.Summary, "no longer at the address") {
		t.Fatalf("the check: %+v; log: %s", r, log)
	}
	if n := strings.Count(log, "checked again"); n != 2 {
		t.Fatalf("%d lines say the device is checked again, want 2 (3 tries); log: %s", n, log)
	}
}

// A person's check that starts again after its device moved shows where the new try is, not the last report of the try that was cut
// short: the line moves only forward within one try.
func TestTruthACheckThatStartsAgainShowsTheProgressOfTheNewTry(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	moved := netip.MustParseAddr("192.168.10.21")
	reported, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.withProber(probeFunc(func(ctx context.Context, argv []string) (sa.Output, error) {
		sink := progress.SinkFrom(ctx)
		if sink == nil {
			t.Error("no progress sink on the probe")
			return sa.Output{}, nil
		}
		if slices.Contains(argv, "192.168.10.20") {
			sink.Report(progress.Update{Phase: progress.PhasePorts, Percent: 60, NewPass: true})
			e.inv.mu.Lock()
			e.inv.assets["a-web"] = moved
			e.inv.mu.Unlock()
			if err := e.svc.AssetChanged(store.Detach(ctx), "a-web"); err != nil {
				t.Error(err)
			}
			<-ctx.Done()
			return sa.Output{}, ctx.Err()
		}
		first := false
		once.Do(func() { first = true })
		if first {
			sink.Report(progress.Update{Phase: progress.PhaseDiscovery, Percent: 10, NewPass: true})
			close(reported)
			<-release
		}
		return sa.Output{XML: emptyScan}, nil
	}))
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-reported
	r, err := e.svc.Runs().Read(e.ctx(), m.ID)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Summary, "try 2 of 3: pass 1 of 2: looking for the device; 0% of the check done") {
		t.Fatalf("while the new try runs: %q", r.Summary)
	}
	waitRun(t, e, m.ID, run.Done, run.Partial, run.Failed, run.Stopped)
}

// A check is expected to take as long as its own device's recent checks took, not the box's middle figure (a device with many open
// services takes far longer than the rest): the running check and the line behind it both use it, and a check that runs past it says
// so instead of an "about a minute left" that never moves.
func TestTruthAChecksTimeIsItsOwnDevices(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		add := func(id, device string, ago time.Duration, took time.Duration) error {
			from := e.clock().Add(-ago).UTC()
			_, err := tx.ExecContext(e.ctx(), `INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, subject_kind, subject_id, status,
				queued_at, started_at, ended_at, updated_at)
				VALUES (?1, 'sensor-active', 'device_check', 'nmap', 'Check', 'manual', 'ann@example.com', 'device', ?2, 'done', ?3, ?3, ?4, ?4)`,
				id, device, from.Format("2006-01-02T15:04:05.000Z"), from.Add(took).Format("2006-01-02T15:04:05.000Z"))
			return err
		}
		for i := range 5 { // the box's other devices: 3 minutes each
			if err := add("old-"+string(rune('a'+i)), "a-printer", time.Duration(i+2)*time.Hour, 3*time.Minute); err != nil {
				return err
			}
		}
		return add("old-web", "a-web", time.Hour, 8*time.Minute) // this device: 8 minutes
	})
	if err != nil {
		t.Fatal(err)
	}
	started, hold := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.withProber(probeFunc(func(ctx context.Context, argv []string) (sa.Output, error) {
		if slices.Contains(argv, "192.168.10.20") {
			once.Do(func() { close(started) })
			select {
			case <-hold:
			case <-ctx.Done():
				return sa.Output{}, ctx.Err()
			}
		}
		return sa.Output{XML: emptyScan}, nil
	}))
	defer close(hold)
	web, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitClosed(t, started, "the check of a-web")
	// a background check of another device waits behind it (the person slot takes a person's run only)
	bg := make(chan error, 1)
	go func() { bg <- e.svc.ScanDevice(e.ctx(), "a-printer", "discovered") }()
	var behind struct{ ID string }
	waitFor(t, "the background check to queue", func() bool {
		var id string
		err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT id FROM core_run WHERE kind = 'device_check' AND subject_id = 'a-printer' AND status = 'queued'`).Scan(&id)
		behind.ID = id
		return err == nil
	})
	read := func(id string) string {
		t.Helper()
		r, err := e.svc.Runs().Read(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		return r.Summary
	}
	if got := read(web.ID); !strings.HasSuffix(got, "about 8 minutes left") {
		t.Fatalf("the running check: %q", got)
	}
	if got := read(behind.ID); !strings.HasSuffix(got, "; it starts in about 8 minutes") {
		t.Fatalf("the check behind it: %q", got)
	}
	e.setBase(e.baseTime().Add(9 * time.Minute)) // it runs past its usual time
	if got := read(web.ID); !strings.HasSuffix(got, "taking longer than the usual 8 minutes") {
		t.Fatalf("the check past its usual time: %q", got)
	}
	if got := read(behind.ID); !strings.HasSuffix(got, "; it starts in about a minute") {
		t.Fatalf("the check behind it, past that time: %q", got)
	}
}
