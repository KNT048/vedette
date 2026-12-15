package sensoractive_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/sensorlink"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// What "Check this device now", "Scan the LAN now" and "Check now" on a device's SNMP would do (GET /runs/forecast) is read from the
// start path of each, up to the first write: these tests hold the lane in the states a person meets and compare the forecast with what the
// press then answers.

// writes counts what a start leaves behind: the runs, the audit rows, the probes and the log lines.
func writes(e *env) [4]int {
	e.t.Helper()
	return [4]int{e.count(`SELECT count(*) FROM core_run`), e.count(`SELECT count(*) FROM core_audit`), e.count(`SELECT count(*) FROM sa_probe`),
		e.count(`SELECT count(*) FROM core_run_log`)}
}

// A check of a free device starts now; one that waits is forecast behind the run in its way with its place in line, one of the same
// device says it waits for the check it already has; and in each case the sentence is the one the press answers with.
func TestForecastDeviceCheckNowAfterAndTheSameSentenceAsThePress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow, func(e *env) { e.inv.assets["a-third"] = netip.MustParseAddr("192.168.10.31") })
	held := newHeld(1, 2)
	e.withProber(held)
	before := writes(e)
	f, err := e.svc.ForecastCheck(e.ctx(), "ann@example.com", "a-web")
	if err != nil || f.Starts != run.StartsNow || f.Message != "" || f.Reason != nil {
		t.Fatalf("a free scanner: %+v, %v", f, err)
	}
	if writes(e) != before {
		t.Fatal("a forecast wrote something")
	}

	first, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	held.wait(t, 1)
	// the same device: the press answers with the check it already has, and so does the forecast
	f, err = e.svc.ForecastCheck(e.ctx(), "bob@example.com", "a-web")
	if err != nil || f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonSameDevice || f.After == nil || f.After.ID != first.ID {
		t.Fatalf("the same device: %+v, %v", f, err)
	}
	again, err := e.svc.StartManual(e.ctx(), "bob@example.com", []string{"a-web"}, nil, nil)
	if err != nil || again.ID != first.ID || again.Progress == nil || again.Progress.Message == nil || f.Message != *again.Progress.Message {
		t.Fatalf("the press of the same device answers %+v (%v), the forecast %q", again, err, f.Message)
	}
	// another device goes beside it in the person slot
	if f, err = e.svc.ForecastCheck(e.ctx(), "bob@example.com", "a-printer"); err != nil || f.Starts != run.StartsNow {
		t.Fatalf("the person slot is free: %+v, %v", f, err)
	}
	if _, err := e.svc.StartManual(e.ctx(), "bob@example.com", []string{"a-printer"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	held.wait(t, 2)
	// both places held: a third device waits behind the run in slot 0
	f, err = e.svc.ForecastCheck(e.ctx(), "bob@example.com", "a-third")
	if err != nil || f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonEngineFull || f.After == nil || f.After.ID != first.ID || f.Ahead != 0 {
		t.Fatalf("both places held: %+v, %v", f, err)
	}
	if f.WaitS == nil && f.Message == "" {
		t.Fatalf("no line: %+v", f)
	}
	second, err := e.svc.StartManual(e.ctx(), "bob@example.com", []string{"a-third"}, nil, nil)
	if err != nil || !second.Queued || second.Progress == nil || second.Progress.Message == nil || f.Message != *second.Progress.Message {
		t.Fatalf("the press answers %+v (%v), the forecast %q", second, err, f.Message)
	}
	close(held.release)
	waitManual(t, e)
}

// A forecast refuses a check for the reasons the press refuses it, as the same errors, and writes nothing while it does.
func TestForecastDeviceCheckRefusesWhatThePressRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow, func(e *env) {
		e.inv.addrs[netip.MustParseAddr("192.168.10.20")] = "a-web"
		e.inv.addrs[netip.MustParseAddr("10.9.9.9")] = "a-far"
		e.inv.assets["a-never"] = netip.MustParseAddr("192.168.10.40")
		e.inv.decision["a-never"] = sa.Decision{Never: true, Reason: "regular_scan_never"}
		e.inv.assets["a-hand"] = netip.MustParseAddr("192.168.10.41")
		e.inv.decision["a-hand"] = sa.Decision{Reason: "declared_by_hand", Scope: "by_hand", Consentable: true}
		e.inv.assets["a-box"] = netip.MustParseAddr("192.168.10.42")
		e.inv.decision["a-box"] = sa.Decision{Reason: "box", Scope: "box"}
		e.inv.protected = []netip.Addr{netip.MustParseAddr("192.168.10.42")}
		e.inv.assets["a-noip"] = netip.Addr{}
		e.inv.st.Exclusions = []string{"192.168.10.30"}
	})
	before := writes(e)
	same := func(target string) {
		t.Helper()
		_, pressed := e.svc.StartManual(e.ctx(), "admin@example.com", []string{target}, nil, nil)
		_, forecast := e.svc.ForecastCheck(e.ctx(), "admin@example.com", target)
		var a, b *sa.TargetError
		switch {
		case errors.As(pressed, &a):
			if !errors.As(forecast, &b) || *a != *b {
				t.Errorf("%s: the press refused with %v, the forecast with %v", target, pressed, forecast)
			}
		default:
			t.Errorf("%s: the press answered %v, the forecast %v, want a refusal", target, pressed, forecast)
		}
	}
	for _, target := range []string{"192.168.10.77", "a-nobody", "10.9.9.9", "a-printer", "a-box", "a-never", "a-hand", "a-noip"} {
		same(target)
	}
	if _, err := e.svc.ForecastCheck(e.ctx(), "admin@example.com", "a-nobody"); err == nil {
		t.Fatal("a device nobody knows is not refused")
	}
	if writes(e) != before {
		t.Fatalf("refused presses and forecasts wrote %v, from %v", writes(e), before)
	}
	e.inv.set(func(st *sa.Settings) { st.Enabled = false })
	if _, err := e.svc.ForecastCheck(e.ctx(), "admin@example.com", "a-web"); !errors.Is(err, sa.ErrScanningOff) {
		t.Fatalf("scanning off: %v", err)
	}
	e.inv.set(func(st *sa.Settings) { st.Enabled, st.ScopeConfirmed = true, false })
	if _, err := e.svc.ForecastCheck(e.ctx(), "admin@example.com", "a-web"); !errors.Is(err, sa.ErrScopeNotConfirmed) {
		t.Fatalf("scope not confirmed: %v", err)
	}
	e.svc.Stop()
	if _, err := e.svc.ForecastCheck(e.ctx(), "admin@example.com", "a-web"); !errors.Is(err, sa.ErrStopped) {
		t.Fatalf("module off: %v", err)
	}
}

// Scan the LAN now: a sweep behind two checks that hold both places is forecast with the place in line, as the press says it; one going on is
// the answer (the press and the forecast both refuse it as busy); one soon after another is too soon, with the time to wait.
func TestForecastLANSweepAfterBusyAndTooSoon(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	held := newHeld(1, 2)
	e.withProber(held)
	if f, err := e.svc.ForecastSweep(e.ctx(), "ann@example.com"); err != nil || f.Starts != run.StartsNow {
		t.Fatalf("a free scanner: %+v, %v", f, err)
	}
	if _, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	held.wait(t, 1)
	if _, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-printer"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	held.wait(t, 2)
	before := writes(e)
	f, err := e.svc.ForecastSweep(e.ctx(), "ann@example.com")
	if err != nil || f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonEngineFull || f.After == nil || f.Message == "" {
		t.Fatalf("both places held: %+v, %v", f, err)
	}
	if writes(e) != before {
		t.Fatal("a forecast wrote something")
	}
	sweep, err := e.svc.StartManual(e.ctx(), "ann@example.com", nil, nil, nil)
	if err != nil || !sweep.Queued || sweep.Progress == nil || sweep.Progress.Message == nil || f.Message != *sweep.Progress.Message {
		t.Fatalf("the press answers %+v (%v), the forecast %q", sweep, err, f.Message)
	}
	// a sweep that waits for the lane is the answer to a second ask
	if _, err := e.svc.ForecastSweep(e.ctx(), "ann@example.com"); !errors.Is(err, sa.ErrSlotBusy) {
		t.Fatalf("a sweep going on: %v, want ErrSlotBusy", err)
	}
	if _, err := e.svc.StartManual(e.ctx(), "ann@example.com", nil, nil, nil); !errors.Is(err, sa.ErrSlotBusy) {
		t.Fatalf("the press of a sweep going on: %v", err)
	}
	close(held.release)
	waitManual(t, e)

	var soon *sa.TooSoonError
	_, forecast := e.svc.ForecastSweep(e.ctx(), "ann@example.com")
	_, press := e.svc.StartManual(e.ctx(), "ann@example.com", nil, nil, nil)
	var pressSoon *sa.TooSoonError
	if !errors.As(forecast, &soon) || soon.RetryAfter <= 0 || soon.RetryAfter > sa.SweepGap || !errors.As(press, &pressSoon) {
		t.Fatalf("a second sweep at once: forecast %v, press %v", forecast, press)
	}
}

// A check asked while the scan worker has not reported is forecast waiting for it, in the words of a waiting run, and the created run says them.
func TestForecastDeviceCheckWaitsForAScanWorkerThatHasNotReported(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	e.withProber(&restartingWorker{})
	f, err := e.svc.ForecastCheck(e.ctx(), "ann@example.com", "a-web")
	if err != nil || f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonScannerRestarting {
		t.Fatalf("forecast %+v, %v", f, err)
	}
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil || m.Progress == nil || m.Progress.Message == nil || f.Message != *m.Progress.Message {
		t.Fatalf("the press answers %+v (%v), the forecast %q", m, err, f.Message)
	}
	if _, err := e.svc.ForecastSweep(e.ctx(), "ann@example.com"); !errors.Is(err, sa.ErrUnavailable) {
		t.Fatalf("a sweep needs the worker: %v", err)
	}
}

// "Check now" on a device's SNMP while the window's round reads: forecast behind the round, with the sentence the queued run gets; a read
// that nothing holds starts now; the press's own refusals come back as refused forecasts with the press's words; and nothing is written.
func TestForecastSNMPNowAfterTheRoundAndRefused(t *testing.T) {
	t.Parallel()
	inRound, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r := &fakeReader{answer: func(ctx context.Context, j sensorlink.SNMPJob) ([]sensorlink.SNMPAnswer, error) {
		if len(j.Targets) > 1 { // the round's batch
			once.Do(func() { close(inRound) })
			select {
			case <-goOn:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return juniperAnswers(j), nil
	}}
	w := newSNMPWorld(t, r)
	w.inv.mu.Lock()
	w.inv.assets["a-rt"] = netip.MustParseAddr("192.168.10.22")
	w.inv.addrs[netip.MustParseAddr("192.168.10.22")] = "a-rt"
	w.inv.approved["a-rt"] = true
	w.inv.mu.Unlock()
	w.set("a-sw", v2c("community-1"))
	w.set("a-rt", v2c("community-1"))
	count := func() [3]int {
		var n [3]int
		for i, q := range []string{`SELECT count(*) FROM core_run`, `SELECT count(*) FROM core_audit`, `SELECT count(*) FROM core_run_log`} {
			if err := w.db.Reader().QueryRowContext(t.Context(), q).Scan(&n[i]); err != nil {
				t.Fatal(err)
			}
		}
		return n
	}
	// nothing holds the lane
	if f, err := w.svc.ForecastSNMP(t.Context(), "ann@example.com", "a-sw"); err != nil || f.Starts != run.StartsNow || f.Message != "" {
		t.Fatalf("a free lane: %+v, %v", f, err)
	}
	// refusals: the ones the press answers as results come back as refused forecasts with the press's words
	f, err := w.svc.ForecastSNMP(t.Context(), "ann@example.com", "a-new")
	if apiCode(err) != "not_set_up" {
		t.Fatalf("a device with no SNMP set up: %+v, %v", f, err)
	}
	w.set("a-new", v2c("community-1"))
	w.inv.mu.Lock()
	w.inv.approved["a-new"] = false
	w.inv.mu.Unlock()
	f, err = w.svc.ForecastSNMP(t.Context(), "ann@example.com", "a-new")
	if err != nil || f.Starts != run.StartsRefused || f.Reason == nil || *f.Reason != sa.SNMPNotApproved {
		t.Fatalf("a device nobody approved: %+v, %v", f, err)
	}
	before := count()
	pressed, err := w.svc.CheckSNMP(t.Context(), "ann@example.com", "a-new")
	if err != nil || pressed.Message != f.Message || pressed.Reason != sa.SNMPNotApproved {
		t.Fatalf("the press answers %+v (%v), the forecast %q", pressed, err, f.Message)
	}
	w.inv.mu.Lock()
	w.inv.decision["a-sw"] = sa.Decision{Reason: "scanning_off"}
	w.inv.mu.Unlock()
	if f, err = w.svc.ForecastSNMP(t.Context(), "ann@example.com", "a-sw"); err != nil || f.Starts != run.StartsRefused || f.Reason == nil || *f.Reason != run.ReasonEngineOff {
		t.Fatalf("scanning off: %+v, %v", f, err)
	}
	w.inv.mu.Lock()
	delete(w.inv.decision, "a-sw")
	w.inv.mu.Unlock()
	if n := count(); n[0] != before[0] || n[1] != before[1]+1 { // the one press audits once; the forecasts nothing
		t.Fatalf("runs, audit rows and log lines %v before the press, %v after it and the forecasts that followed", before, n)
	}

	// the window's round holds the snmp lane: a Check now waits for it
	tick := make(chan error, 1)
	go func() { tick <- w.svc.Tick(t.Context()) }()
	waitClosed(t, inRound, "the round's batch")
	f, err = w.svc.ForecastSNMP(t.Context(), "ann@example.com", "a-sw")
	if err != nil || f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonEngineFull || f.After == nil || f.Message == "" {
		t.Fatalf("behind the round: %+v, %v", f, err)
	}
	during := count()
	if _, err := w.svc.ForecastSNMP(t.Context(), "ann@example.com", "a-sw"); err != nil || count() != during {
		t.Fatalf("a forecast while the round runs wrote something: %v, %v", count(), during)
	}
	check := make(chan error, 1)
	go func() { _, err := w.svc.CheckSNMP(t.Context(), "ann@example.com", "a-sw"); check <- err }()
	var queued run.Run
	waitFor(t, "the Check now to queue behind the round", func() bool {
		runs, _, err := w.svc.Runs().List(t.Context(), run.Filter{Module: sa.ModuleID, Kind: sa.RunSNMP})
		if err != nil {
			return false
		}
		i := slices.IndexFunc(runs, func(r run.Run) bool { return r.Trigger == run.Manual && r.Status == run.Queued })
		if i >= 0 {
			queued = runs[i]
		}
		return i >= 0
	})
	if queued.Summary != f.Message {
		t.Errorf("the queued run says %q, the forecast said %q", queued.Summary, f.Message)
	}
	if queued.BlockedBy == nil || f.After.ID != queued.BlockedBy.ID {
		t.Errorf("the forecast waits behind %+v, the queued run behind %+v", f.After, queued.BlockedBy)
	}
	close(goOn)
	if err := <-check; err != nil {
		t.Fatal(err)
	}
	if err := <-tick; err != nil {
		t.Fatal(err)
	}
}
