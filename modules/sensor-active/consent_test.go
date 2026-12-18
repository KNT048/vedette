package sensoractive_test

import (
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// INV-21: a device outside the automatic scope that a person may check with consent (outside the networks here) is refused without
// it, checked with it at once (the consent is recorded in the transaction that queues the check, so a check that starts at once has
// it), and an override no target names is refused. The consent crosses only what it may: never "never scan", an exclusion or the box.
func TestContract_INV21_APickCrossesTheScopeWithConsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow, func(e *env) {
		e.inv.addrs[netip.MustParseAddr("10.9.9.9")] = "a-far"
		e.inv.assets["a-never"] = netip.MustParseAddr("10.9.9.10")
		e.inv.decision["a-never"] = sa.Decision{Never: true, Reason: "regular_scan_never", Scope: "outside_networks"}
		e.inv.assets["a-excl"] = netip.MustParseAddr("192.168.10.31")
		e.inv.st.Exclusions = []string{"192.168.10.31"}
		e.inv.assets["a-box"] = netip.MustParseAddr("192.168.10.42")
		e.inv.decision["a-box"] = sa.Decision{Reason: "box", Scope: "box"}
		e.inv.assets["a-ign"] = netip.MustParseAddr("192.168.10.43")
		e.inv.decision["a-ign"] = sa.Decision{Reason: "regular_scan_never", Scope: "ignored"}
	})
	refused := func(targets, override []string, reason string) {
		t.Helper()
		_, err := e.svc.StartManual(e.ctx(), "admin@example.com", targets, override, nil)
		var te *sa.TargetError
		if !errors.As(err, &te) || te.Reason != reason {
			t.Fatalf("%q with %q: err = %v, want %s", targets, override, err, reason)
		}
	}
	refused([]string{"a-far"}, nil, sa.RefuseNeedsConsent)
	refused([]string{"a-web"}, []string{"a-far"}, sa.RefuseBadOverride)
	refused([]string{"a-never"}, []string{"a-never"}, sa.RefuseNotAllowed)
	refused([]string{"a-excl"}, []string{"a-excl"}, sa.RefuseOutOfScope)
	refused([]string{"a-box"}, []string{"a-box"}, sa.RefuseOutOfScope)
	refused([]string{"a-ign"}, []string{"a-ign"}, sa.RefuseIgnored)
	if n := len(e.nm.calls(t)); n != 0 {
		t.Fatalf("refused picks sent %d nmap commands", n)
	}

	var consented []string
	m, err := e.svc.StartManual(e.ctx(), "admin@example.com", []string{"10.9.9.9", "a-web"}, []string{"a-far"}, func(_ *sql.Tx, m sa.ManualRun) error {
		consented = m.Consented
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Consented, []string{"a-far"}) || !slices.Equal(consented, []string{"a-far"}) {
		t.Fatalf("the run and its audit row name the consented devices: %+v, %v", m.Consented, consented)
	}
	waitManual(t, e)
	var far bool
	for _, c := range e.nm.calls(t) {
		far = far || slices.Contains(targetsOf(c), "10.9.9.9")
	}
	if !far {
		t.Fatalf("the device the person consented to was not checked: %q", e.nm.calls(t))
	}
	// the consent was for that run only: a new pick without it is refused again
	refused([]string{"a-far"}, nil, sa.RefuseNeedsConsent)
}

// A consented check whose device moved since the person consented is refused, never followed to the new address; a restart before
// the check started forgets the consent, so the check is refused ("confirm again") rather than run without one.
func TestContract_INV21_ConsentHoldsForTheAddressAndNotAcrossARestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	e.sweptBefore()
	w := &reportingWorker{}
	e.withProber(w) // the scan worker has not reported: the check waits for it
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-far"}, []string{"a-far"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Waiting); r.Status != run.Waiting {
		t.Fatalf("before the worker reported: %+v", r)
	}
	// a wait (for the scan worker here) keeps the consent: the check resumes with it when the worker reports
	k := newEnv(t, fakeOpts{}, outsideWindow)
	k.sweptBefore()
	kw := &reportingWorker{}
	k.withProber(kw)
	km, err := k.svc.StartManual(k.ctx(), "ann@example.com", []string{"a-far"}, []string{"a-far"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitRun(t, k, km.ID, run.Waiting)
	kw.report(false)
	if r := waitRun(t, k, km.ID, run.Done, run.Failed, run.Partial, run.Stopped); r.Status != run.Done {
		t.Fatalf("a consented check that waited for the worker: %+v | %s", r, logOf(t, k, km.ID))
	}
	w2 := &reportingWorker{}
	e.withProber(w2) // core restarts: the consent held in memory is gone
	w2.report(false)
	sa.WaitBackground(e.svc)
	if r := waitRun(t, e, m.ID, run.Done, run.Failed, run.Partial, run.Stopped); r.Status != run.Failed || r.Error == nil ||
		!strings.Contains(*r.Error, "Pick the device again and confirm the check") || strings.Contains(*r.Error, "needs_consent") {
		t.Fatalf("a consented check after a restart that forgot its consent: %+v, want refused in words that say to confirm again", r)
	}
	for _, c := range e.nm.calls(t) {
		if slices.Contains(targetsOf(c), "10.9.9.9") {
			t.Fatalf("the device was scanned after the restart forgot the consent: %q", c)
		}
	}

	// the device moves between the press and the check: refused, not followed
	f := newEnv(t, fakeOpts{}, outsideWindow)
	f.sweptBefore()
	w3 := &reportingWorker{}
	f.withProber(w3)
	m, err = f.svc.StartManual(f.ctx(), "ann@example.com", []string{"a-far"}, []string{"a-far"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitRun(t, f, m.ID, run.Waiting)
	f.inv.mu.Lock()
	f.inv.assets["a-far"] = netip.MustParseAddr("10.9.9.77")
	f.inv.mu.Unlock()
	w3.report(false)
	sa.WaitBackground(f.svc)
	waitRun(t, f, m.ID, run.Done, run.Failed, run.Partial, run.Stopped)
	for _, c := range f.nm.calls(t) {
		if slices.Contains(targetsOf(c), "10.9.9.77") || slices.Contains(targetsOf(c), "10.9.9.9") {
			t.Fatalf("a device that moved after the consent was scanned: %q", c)
		}
	}
}

// The shape of a consented check comes from the device's own rules: fragile gets the gentle scan at one packet a second, a kind not
// known yet a version scan at a quarter of the rate, any other the normal scan; "never scan" is never crossed.
func TestPickedPlanWithConsent(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		dec  sa.Decision
		kind string
		rate int
		why  string
	}{
		{"outside, ordinary", sa.Decision{Reason: "out_of_scope", Consentable: true}, "normal", 100, ""},
		{"by hand, fragile", sa.Decision{Reason: "declared_by_hand", Consentable: true, Fragile: true}, "gentle", 1, ""},
		{"turned off, kind unknown", sa.Decision{Reason: "regular_scan_never", Consentable: true, Unclassified: true}, "versions", 25, ""},
		{"never scan", sa.Decision{Reason: "regular_scan_never", Never: true}, "", 0, "regular_scan_never"},
	} {
		kind, rate, why := sa.PickedPlan(c.dec, 100, true)
		if kind != c.kind || rate != c.rate || why != c.why {
			t.Errorf("%s: %s at %d (%q), want %s at %d (%q)", c.name, kind, rate, why, c.kind, c.rate, c.why)
		}
	}
	if _, _, why := sa.PickedPlan(sa.Decision{Reason: "out_of_scope", Consentable: true}, 100, false); why != "needs_consent" {
		t.Errorf("without consent: %q, want needs_consent", why)
	}
}

// INV-2, INV-12: with no network a device included one by one is still scanned (the networks are not a gate of a device's scan), while
// no sweep is made: Scan the LAN now is refused (ErrNoRanges) and a new box's first pass waits for the first network.
func TestContract_INV2_NoNetworkStillScansIncludedDevices(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, func(e *env) {
		e.inv.st.LANRanges = nil
		// included as a device: the inventory allows it wherever its address is
		e.inv.decision["a-far"] = sa.Decision{Allowed: true, Rate: 100, Reason: "ok", Scope: "included", IP: netip.MustParseAddr("10.9.9.9")}
	})
	if err := e.svc.ScanDevice(e.ctx(), "a-far", "discovered"); err != nil {
		t.Fatalf("an included device with no network: %v", err)
	}
	var hit bool
	for _, c := range e.nm.calls(t) {
		hit = hit || slices.Contains(targetsOf(c), "10.9.9.9")
	}
	if !hit {
		t.Fatal("the included device was not scanned")
	}
	if _, err := e.svc.StartManual(e.ctx(), "ann@example.com", nil, nil, nil); !errors.Is(err, sa.ErrNoRanges) {
		t.Fatalf("Scan the LAN now with no network: %v, want ErrNoRanges", err)
	}
	o := newEnv(t, fakeOpts{}, outsideWindow, func(e *env) { e.inv.st.LANRanges = nil })
	if err := o.svc.Tick(o.ctx()); err != nil {
		t.Fatal(err)
	}
	if n := o.count(`SELECT count(*) FROM core_run WHERE kind = 'lan_sweep'`); n != 0 {
		t.Fatalf("a first pass was made with no network: %d sweeps", n)
	}
}

// waitConsentGone waits for the service to forget the consent of run id. A run's end is recorded before its Ended runs, on the run's own
// goroutine, so a test that has seen the run end has not yet seen the consent go (a loaded machine, the race detector, widens the gap).
func waitConsentGone(t *testing.T, e *env, id, msg string) {
	t.Helper()
	give := time.After(30 * time.Second)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for sa.HasConsent(e.svc, id) {
		select {
		case <-give:
			t.Fatal(msg)
		case <-tick.C:
		}
	}
}

// INV-21: the consent ends with its run: once the run ended, and for a queued run a person stopped (a stop before the run started does
// not run its Ended: the next Tick drops it).
func TestContract_INV21_TheConsentEndsWithItsRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-far"}, []string{"a-far"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Done, run.Failed, run.Partial, run.Stopped); r.Status != run.Done {
		t.Fatalf("the consented check: %+v", r)
	}
	sa.WaitBackground(e.svc)
	waitConsentGone(t, e, m.ID, "the consent outlived its run")

	q := newEnv(t, fakeOpts{}, outsideWindow)
	q.sweptBefore()
	w := &reportingWorker{}
	q.withProber(w) // the check waits for the scan worker: it has not started
	qm, err := q.svc.StartManual(q.ctx(), "ann@example.com", []string{"a-far"}, []string{"a-far"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitRun(t, q, qm.ID, run.Waiting)
	if !sa.HasConsent(q.svc, qm.ID) {
		t.Fatal("a waiting check lost its consent")
	}
	if err := q.svc.Runs().Stop(q.ctx(), qm.ID, "ann@example.com", ""); err != nil {
		t.Fatal(err)
	}
	if err := q.svc.Tick(q.ctx()); err != nil {
		t.Fatal(err)
	}
	if sa.HasConsent(q.svc, qm.ID) {
		t.Fatal("a stopped queued check kept its consent")
	}
}

// INV-21: during a consented check a change of the device that keeps it where it was and a settings save that changes nothing for it
// do not stop it; an exclusion of its address does.
func TestContract_INV21_AConsentedCheckStopsOnlyForWhatItCannotCross(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, outsideWindow)
	g := newGate()
	e.withProber(g)
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-far"}, []string{"a-far"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.wait(t, 1) // the check is in nmap
	if err := e.svc.AssetChanged(e.ctx(), "a-far"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SettingsChanged(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.svc.Runs().Read(e.ctx(), m.ID); r.Status != run.Running {
		t.Fatalf("a device update and a settings save stopped the consented check: %+v", r)
	}
	e.inv.set(func(s *sa.Settings) { s.Exclusions = []string{"10.9.9.9"} })
	if err := e.svc.SettingsChanged(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if r := waitRun(t, e, m.ID, run.Done, run.Failed, run.Partial, run.Stopped); r.Status == run.Done {
		t.Fatalf("an exclusion added under the consented check did not stop it: %+v", r)
	}
}
