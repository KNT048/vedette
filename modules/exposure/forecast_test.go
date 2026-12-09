package exposure

import (
	"errors"
	"testing"

	corerun "github.com/knt048/vedette/core/run"
)

// ForecastScan (GET /runs/forecast, action external_scan) is StartScan up to its first write: the gate, the safety block, the module and
// the repeat rules, then where the run would stand. These tests hold the lane the way a person meets it and compare with the press.

// scanWrites counts what a start leaves behind: the runs, the audit rows, the scan rows and the log lines.
func scanWrites(e *env) [4]int {
	e.t.Helper()
	return [4]int{e.count(`SELECT count(*) FROM core_run`), e.count(`SELECT count(*) FROM core_audit`), e.count(`SELECT count(*) FROM exp_scan`),
		e.count(`SELECT count(*) FROM core_run_log`)}
}

// A target that may be scanned starts now when no scan holds the lane; one scan at a time runs, so another target is forecast behind it with
// the sentence the queued run then shows, and a target that already has a scan going is refused as busy with that scan as the run in the way.
func TestForecastScanNowAfterAndBusyWithTheSentenceOfThePress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := &waitRunner{fakeRunner: fakeRunner{content: sampleContent()}, in: make(chan struct{}), hold: make(chan struct{})}
	e.svc.SetRunner(r)
	a := scanReady(t, e)
	b := e.committedIP(ipA)
	who := Actor{Email: "operator@acme.example"}

	before := scanWrites(e)
	f, err := e.svc.ForecastScan(e.ctx(), who, a.ID)
	if err != nil || f.Starts != corerun.StartsNow || f.Reason != nil || f.Message != "" {
		t.Fatalf("a free lane: %+v, %v", f, err)
	}
	if scanWrites(e) != before {
		t.Fatal("a forecast wrote something")
	}

	first, err := e.svc.StartScan(e.ctx(), who, a.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	<-r.in
	// the same target: refused as the press refuses it, with the run in the way
	f, err = e.svc.ForecastScan(e.ctx(), who, a.ID)
	if err != nil || f.Starts != corerun.StartsRefused || f.Reason == nil || *f.Reason != corerun.ReasonBusy || f.After == nil || f.After.ID != first.ID {
		t.Fatalf("a target being scanned: %+v, %v", f, err)
	}
	_, pressed := e.svc.StartScan(e.ctx(), who, a.ID, "")
	var ae *APIError
	if !errors.As(pressed, &ae) || ae.Code != "busy" || ae.Message != f.Message {
		t.Fatalf("the press says %v, the forecast %q", pressed, f.Message)
	}
	// another target waits for the lane
	before = scanWrites(e)
	f, err = e.svc.ForecastScan(e.ctx(), who, b.ID)
	if err != nil || f.Starts != corerun.StartsAfter || f.Reason == nil || *f.Reason != corerun.ReasonEngineFull || f.After == nil || f.After.ID != first.ID || f.WaitS != nil {
		t.Fatalf("another target: %+v, %v", f, err)
	}
	if scanWrites(e) != before {
		t.Fatal("a forecast wrote something")
	}
	second, err := e.svc.StartScan(e.ctx(), who, b.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	queued, err := e.svc.cfg.Runs.Read(e.ctx(), second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if queued.Summary != f.Message || f.Message != "Queued behind “External scan of acme.example”; it starts when that run ends" {
		t.Fatalf("the queued scan says %q, the forecast said %q", queued.Summary, f.Message)
	}
	close(r.hold)
	e.waitScan(first.ID)
	e.waitScan(second.ID)
}

// Every refusal of the gate is the forecast's refusal too: the same error, so the same words; a scan soon after another is too soon, with the time
// until it may be asked again, in the press's own words.
func TestForecastScanRefusesWhatThePressRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.SetRunner(&fakeRunner{content: sampleContent()})
	who := Actor{Email: "operator@acme.example"}
	v, err := e.svc.AddDomain(e.ctx(), "admin@acme.example", "acme.example") // no ownership proof
	if err != nil {
		t.Fatal(err)
	}
	before := scanWrites(e)
	_, forecast := e.svc.ForecastScan(e.ctx(), who, v.ID)
	wantAPI(t, forecast, 409, "not_verified")
	if scanWrites(e) != before {
		t.Fatal("a refused forecast wrote something")
	}
	_, pressed := e.svc.StartScan(e.ctx(), who, v.ID, "")
	var a, b *APIError
	if !errors.As(pressed, &a) || !errors.As(forecast, &b) || a.Message != b.Message {
		t.Fatalf("the press says %v, the forecast %v", pressed, forecast)
	}
	_, err = e.svc.ForecastScan(e.ctx(), who, "no-such-target")
	wantAPI(t, err, 404, "not_found")

	// the first scan of a target nobody committed to: an administrator's press is the confirmation, so it is not refused; anyone else's is
	e2 := newEnv(t)
	e2.svc.SetRunner(&fakeRunner{content: sampleContent()})
	u := e2.addVerifiedDomain()
	_, err = e2.svc.ForecastScan(e2.ctx(), Actor{Email: "operator@acme.example"}, u.ID)
	wantAPI(t, err, 400, "commitment_required")
	if f, err := e2.svc.ForecastScan(e2.ctx(), Actor{Email: "admin@acme.example", Admin: true}, u.ID); err != nil || f.Starts != corerun.StartsNow {
		t.Fatalf("an administrator's first scan: %+v, %v", f, err)
	}
	if n := e2.count(`SELECT count(*) FROM exp_consent`); n != 0 {
		t.Fatalf("a forecast recorded %d commitments", n)
	}

	// a scan a moment ago
	e3 := newEnv(t)
	e3.svc.SetRunner(&fakeRunner{content: sampleContent()})
	w := scanReady(t, e3)
	run, err := e3.svc.StartScan(e3.ctx(), who, w.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	e3.waitScan(run.ID)
	f, err := e3.svc.ForecastScan(e3.ctx(), who, w.ID)
	if err != nil || f.Starts != corerun.StartsRefused || f.Reason == nil || *f.Reason != corerun.ReasonTooSoon || f.RetryAfterS == nil || *f.RetryAfterS <= 0 || *f.RetryAfterS > int(ScanEvery.Seconds()) {
		t.Fatalf("a second scan at once: %+v, %v", f, err)
	}
	_, pressed = e3.svc.StartScan(e3.ctx(), who, w.ID, "")
	wantAPI(t, pressed, 429, "rate_limited")
	if !errors.As(pressed, &a) || a.Message != f.Message {
		t.Fatalf("the press says %v, the forecast %q", pressed, f.Message)
	}
	e3.advance(ScanEvery)
	if f, err := e3.svc.ForecastScan(e3.ctx(), who, w.ID); err != nil || f.Starts != corerun.StartsNow {
		t.Fatalf("after the gap: %+v, %v", f, err)
	}
}
