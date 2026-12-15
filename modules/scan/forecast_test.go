package scan

import (
	"errors"
	"testing"

	"github.com/knt048/vedette/core/run"
)

// ForecastRun (GET /runs/forecast, action vuln_check) is StartRun up to its first write: the same refusals, the same run asked of the
// scan lane. These tests hold the lane the way a person meets it and compare the forecast with what the press then does.

// A check of a device with something to check starts now when no check holds the lane, and the forecast says nothing else.
func TestForecastRunStartsNow(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-web01")
	f, err := r.svc.ForecastRun(r.ctx(), "it@acme.example", []string{"a-web01"})
	if err != nil || f.Starts != run.StartsNow || f.Reason != nil || f.Message != "" || f.After != nil || f.WaitS != nil {
		t.Fatalf("forecast %+v, %v", f, err)
	}
}

// A check asked while another holds the lane is queued behind it, never refused; the forecast names the run in the way and says the
// sentence the queued run then shows (this kind cannot tell how long a check takes, so there is no time), and writes nothing.
func TestForecastRunWaitsBehindACheckAndIsTheSentenceOfTheQueuedRun(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-web01", "a-nas02")
	started := r.eng.blockRuns()
	first := r.start("a-web01")
	<-started
	before := [3]int{r.count(`SELECT count(*) FROM core_run`), r.count(`SELECT count(*) FROM core_audit`), r.count(`SELECT count(*) FROM core_run_log`)}
	f, err := r.svc.ForecastRun(r.ctx(), "it@acme.example", []string{"a-nas02"})
	if err != nil {
		t.Fatal(err)
	}
	if f.Starts != run.StartsAfter || f.Reason == nil || *f.Reason != run.ReasonEngineFull || f.After == nil || f.After.ID != first.ID || f.Ahead != 0 || f.WaitS != nil {
		t.Fatalf("forecast %+v, want after the first check, engine_full, no time", f)
	}
	for range 2 {
		if _, err := r.svc.ForecastRun(r.ctx(), "it@acme.example", []string{"a-nas02"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := [3]int{r.count(`SELECT count(*) FROM core_run`), r.count(`SELECT count(*) FROM core_audit`), r.count(`SELECT count(*) FROM core_run_log`)}; got != before {
		t.Fatalf("runs, audit rows and log lines %v before, %v after the forecasts", before, got)
	}
	second, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-nas02"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := r.runs.Read(r.ctx(), second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if queued.Summary != f.Message || f.Message != "Queued behind “"+titleOf(t, r, first.ID)+"”; it starts when that run ends" {
		t.Fatalf("the queued check says %q, the forecast said %q", queued.Summary, f.Message)
	}
	r.eng.mu.Lock()
	r.eng.blocked = false
	r.eng.mu.Unlock()
	if _, err := r.svc.StopRun(r.ctx(), "it@acme.example", first.ID); err != nil {
		t.Fatal(err)
	}
	r.wait()
}

// titleOf is the title of run id.
func titleOf(t *testing.T, r *runEnv, id string) string {
	t.Helper()
	d, err := r.runs.Read(r.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d.Title
}

// The forecast refuses a check for the reasons the press refuses it, as the same errors, and starts nothing.
func TestForecastRunRefusesWhatThePressRefuses(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-web01")
	same := func(ids []string, status int, code string) {
		t.Helper()
		_, pressed := r.svc.StartRun(r.ctx(), "it@acme.example", ids, nil)
		_, forecast := r.svc.ForecastRun(r.ctx(), "it@acme.example", ids)
		wantAPI(t, pressed, status, code)
		wantAPI(t, forecast, status, code)
		var a, b *APIError
		if !errors.As(pressed, &a) || !errors.As(forecast, &b) || a.Message != b.Message {
			t.Errorf("%v: the press says %v, the forecast %v", ids, pressed, forecast)
		}
	}
	same([]string{"a-srv"}, 400, "nothing_to_check") // nothing a check could confirm, rule out or check again
	same(nil, 400, "no_targets")
	same([]string{"a-nobody"}, 400, "unknown_target")
	r.eng = nil
	r.svc.cfg.Engine = nil
	_, err := r.svc.ForecastRun(r.ctx(), "it@acme.example", []string{"a-web01"})
	if !errors.Is(err, ErrScannerUnavailable) {
		t.Fatalf("no scanner: %v", err)
	}
	if n := r.count(`SELECT count(*) FROM core_run`); n != 0 {
		t.Fatalf("%d runs started by refused presses and forecasts", n)
	}
}
