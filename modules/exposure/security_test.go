package exposure

import (
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Tests of the security review of the backend (H1, M1, L1 to L4, L6). The names say which item they pin. The prober's (H1, M1, L2, L6) moved to core/egressip with it.

func (e *env) ipTargets() []TargetView {
	e.t.Helper()
	all, err := e.svc.Targets(e.ctx())
	if err != nil {
		e.t.Fatal(err)
	}
	var out []TargetView
	for _, v := range all {
		if v.Kind == KindIP {
			out = append(out, v)
		}
	}
	return out
}

// The clock was ahead (a wrong RTC, then NTP corrected it). A time stored in the future must not keep an IP
// valid for longer than ValidDays, and must not stop the job.
func TestContract_INV4_ClockThatWasAhead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.prober.set(ipA)
	e.clock.now = t0.Add(365 * day)
	e.runJob() // the box saw the IP "a year from now"
	e.clock.now = t0
	ip := e.ipTargets()[0]
	exp, err := parseTS(str(ip.ExpiresAt))
	if err != nil {
		t.Fatal(err)
	}
	if exp.After(t0.Add(ValidDays*day + 5*time.Minute)) {
		t.Fatalf("expires %s, more than %d days from now", exp, ValidDays)
	}
	calls := e.prober.count()
	e.runJob() // last_run lies in the future: the check is due
	if e.prober.count() == calls {
		t.Fatal("the job did not run with a stored time in the future")
	}
	if b := e.settings(); b.LastRun == nil || b.LastRun.At != "2026-11-09T10:00:00.000Z" {
		t.Fatalf("last run = %+v", b.LastRun)
	}
	// seen again by the corrected clock: the stored sighting is now, so validity follows the real time
	ip = e.ipTargets()[0]
	if str(ip.VerifiedAt) != "2026-11-09T10:00:00.000Z" {
		t.Fatalf("verified_at = %s", str(ip.VerifiedAt))
	}
}

// The audit trail records changes, not every run (last_run covers the routine ones).
func TestContract_INV11_AuditOnlyChanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.prober.set(ipA)
	e.runJob() // the first run adds an IP: a change
	steady := func(label string, runs int) {
		t.Helper()
		before := len(e.audits())
		for range runs {
			e.advance(time.Hour)
			e.runJob()
		}
		if got := len(e.audits()) - before; got != 0 {
			t.Fatalf("%s: %d audit rows for %d routine runs: %v", label, got, runs, e.audits()[before:])
		}
	}
	steady("same IP seen again", 5)

	count := func(action string) int {
		n := 0
		for _, a := range e.audits() {
			if a.Action == action {
				n++
			}
		}
		return n
	}
	// ok -> fail is one row; staying down adds none; fail -> ok is one row
	e.prober.offline()
	e.advance(time.Hour)
	before := count("exposure.auto_detect")
	e.runJob()
	if count("exposure.auto_detect") != before+1 {
		t.Fatalf("ok to fail: %v", e.audits())
	}
	steady("services stay down", 4)
	e.prober.set(ipA)
	e.advance(time.Hour)
	before = count("exposure.auto_detect")
	e.runJob()
	if count("exposure.auto_detect") != before+1 {
		t.Fatalf("fail to ok: %v", e.audits())
	}
	steady("up again", 3)

	// an IP that had expired and is seen again is a change
	e.prober.offline()
	e.advance(91 * day)
	e.runJob()
	e.prober.set(ipA)
	e.advance(time.Hour)
	e.runJob()
	if count("exposure.verify_renew") != 1 {
		t.Fatalf("the renewal of an expired IP: %v", e.audits())
	}
	// a person's click is always one audited action
	before = len(e.audits())
	e.detect(ipA)
	if len(e.audits()) == before {
		t.Fatal("Detect now left no audit row")
	}
}

func TestContract_INV11_RefusedAddressIsAuditedOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.prober.set("10.1.2.3")
	for range 6 {
		e.runJob()
		e.advance(time.Hour)
	}
	var fails int
	for _, a := range e.audits() {
		if a.Action == "exposure.verify_fail" && a.User == SystemUser {
			fails++
		}
	}
	if fails != 1 {
		t.Fatalf("%d verify_fail rows for 6 runs: %v", fails, e.audits())
	}
	if slices.Contains(e.ipValues(), "10.1.2.3") {
		t.Fatal("a private address was stored")
	}
}

// Verifying an IP probes the network and writes the same rows as a detection, so it waits for one in progress.
func TestVerifyOfAnIPWaitsForTheDetectionInProgress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.detect(ipA)[0]
	calls := e.prober.count()
	e.svc.detectMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.Verify(e.ctx(), "operator@acme.example", ip.ID)
		done <- err
	}()
	select {
	case err := <-done:
		e.svc.detectMu.Unlock()
		t.Fatalf("Verify did not wait for the detection lock (err %v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	if e.prober.count() != calls {
		t.Fatal("Verify probed while a detection held the lock")
	}
	e.svc.detectMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if e.prober.count() == calls {
		t.Fatal("Verify never probed")
	}
}

// ---- H2 (INV-13): an IP the box no longer uses is not scanned ----

const scanModule = "scan@acme.example"

func (e *env) committedIP(ip string) TargetView {
	e.t.Helper()
	var v TargetView
	for _, x := range e.detect(ip) {
		if x.Value == ip {
			v = x
		}
	}
	v, err := e.commit(v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) scannable(id string) (bool, BlockedReason) {
	e.t.Helper()
	ok, why, err := e.svc.CheckScannable(e.ctx(), scanModule, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return ok, why
}

// A failed probe (no two of three agree, or the services are down) renews nothing, and refuses nothing inside the IP's 90 days.
func TestContract_INV13_FailedProbeRenewsNothing(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(*fakeProber){"down": func(p *fakeProber) { p.offline() }, "no agreement": func(p *fakeProber) { p.set("~") }} {
		e := newEnv(t)
		run := &fakeRunner{content: sampleContent()}
		e.svc.SetRunner(run)
		a := e.committedIP(ipA)
		e.advance(6 * time.Minute)
		set(e.prober)
		if ok, why := e.scannable(a.ID); !ok || why != "" {
			t.Fatalf("%s: %v %q", name, ok, why)
		}
		if _, err := e.svc.Scan(e.ctx(), "operator@acme.example", a.ID); err != nil || run.calls != 1 {
			t.Fatalf("%s: %v, runner calls %d", name, err, run.calls)
		}
		if got := e.target(a.ID); str(got.VerifiedAt) != store.FormatTS(t0) {
			t.Fatalf("%s: a failed check renewed the IP: %+v", name, got)
		}
	}
}

// An IP that still lacks the commitment is refused for that reason, without a probe.
func TestContract_INV13_NoProbeBeforeTheOtherConditions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.detect(ipA)[0]
	e.advance(6 * time.Minute)
	calls := e.prober.count()
	if ok, why := e.scannable(v.ID); ok || why != BlockedNoCommitment {
		t.Fatalf("%v %q", ok, why)
	}
	if e.prober.count() != calls {
		t.Fatal("probed for an IP that cannot be scanned anyway")
	}
}
