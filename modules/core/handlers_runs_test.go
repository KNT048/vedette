package core_test

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"testing"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/server/servertest"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/core"
)

type runsComposite struct {
	server.Fallback
	*core.RunHandlers
}

// newRunsStack serves the runs routes over a real run manager that is not started, so the runs it holds stay queued.
func newRunsStack(t *testing.T) (*stack, *run.Manager) {
	t.Helper()
	db := migrated(t)
	log := slog.New(slog.DiscardHandler)
	reg, err := modreg.New(t.Context(), modreg.Config{DB: db, Audit: audit.New(nil), Manifests: modules.Manifests, Version: "test", Log: log})
	if err != nil {
		t.Fatal(err)
	}
	m, err := run.New(run.Config{DB: db, Audit: audit.New(nil), Gate: reg, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	noop := func(context.Context, *run.Exec) (run.Result, error) { return run.Result{}, nil }
	if err := m.RegisterLane("nmap", run.LaneSpec{PersonSlot: true}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []run.Kind{
		{Module: "sensor-active", Name: "lan_sweep", Lane: "nmap", Resumable: true, AdminResume: true, Run: noop},
		{Module: "sensor-active", Name: "device_check", Lane: "checks", Run: noop},
	} {
		if err := m.Register(k); err != nil {
			t.Fatal(err)
		}
	}
	s := &stack{t: t, db: db, reg: reg}
	s.h, err = server.New(server.Config{API: runsComposite{Fallback: server.Fallback{Log: log}, RunHandlers: core.NewRunHandlers(m)}, Auth: &servertest.Auth{Users: servertest.StandardUsers()}, Modules: reg, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return s, m
}

// The Runs tab and the run page answer with every engine's module off (core serves them); Stop and Resume are an operator's (Resume
// an administrator's for a kind whose start is),
// audited, and answer the run page; an ended run cannot be stopped and a run with no work left cannot be resumed.
func TestRuns_ListPageStopAndResume(t *testing.T) {
	t.Parallel()
	s, m := newRunsStack(t)
	turnOff(t, s, "sensor-passive", "sensor-active", "agent-intake", "scan", "exposure", "honeypot")
	sweep, err := m.Create(t.Context(), run.Spec{Module: "sensor-active", Kind: "lan_sweep", Title: "LAN sweep of 192.0.2.0/24", Trigger: run.Schedule, RequestedBy: run.System,
		Steps: []run.StepPlan{{Name: "192.0.2.0/24", Total: 256}}})
	if err != nil {
		t.Fatal(err)
	}
	check, err := m.Create(t.Context(), run.Spec{Module: "sensor-active", Kind: "device_check", Title: "Check 192.0.2.20", Trigger: run.Manual, RequestedBy: "admin@acme.example",
		Subject: &run.Subject{Kind: "device", ID: "a-printer", Label: "Office printer"}})
	if err != nil {
		t.Fatal(err)
	}

	code, list := s.call("GET", "/runs?limit=1", "viewer", "")
	if code != http.StatusOK || list["total"] != 2.0 || len(list["items"].([]any)) != 1 {
		t.Fatalf("GET /runs?limit=1 = %d %v", code, list)
	}
	if code, list = s.call("GET", "/runs?subject_kind=device&subject_id=a-printer", "viewer", ""); code != http.StatusOK || list["total"] != 1.0 {
		t.Fatalf("a device's runs = %d %v", code, list)
	}
	if code, list = s.call("GET", "/runs?status=queued&q=sweep", "viewer", ""); code != http.StatusOK || list["total"] != 1.0 {
		t.Fatalf("queued sweeps = %d %v", code, list)
	}
	code, page := s.call("GET", "/runs/"+sweep, "viewer", "")
	if code != http.StatusOK || page["status"] != "queued" || page["can_stop"] != false || page["total"] != 256.0 || len(page["steps"].([]any)) != 1 || page["summary"] == "" {
		t.Fatalf("run page for a viewer = %d %v (a viewer may not stop it)", code, page)
	}
	if code, page = s.call("GET", "/runs/"+sweep, "operator", ""); code != http.StatusOK || page["can_stop"] != true || page["can_resume"] != false {
		t.Fatalf("run page for an operator = %d %v", code, page)
	}
	if code, _ := s.call("GET", "/runs/run-unknown", "viewer", ""); code != http.StatusNotFound {
		t.Fatalf("unknown run = %d", code)
	}

	if code, _ := s.call("POST", "/runs/"+sweep+"/stop", "viewer", ""); code != http.StatusForbidden {
		t.Fatalf("a viewer's stop = %d, want 403", code)
	}
	code, page = s.call("POST", "/runs/"+sweep+"/stop", "operator", "")
	// the operator may not resume a sweep (an administrator's to start): the answer says so for the person asking
	if code != http.StatusOK || page["status"] != "stopped" || page["stop_reason"] != "Stopped by it@acme.example" || page["can_resume"] != false ||
		page["summary"] != "Stopped by it@acme.example; 0 of 256 done" {
		t.Fatalf("stop = %d %v", code, page)
	}
	if code, page = s.call("GET", "/runs/"+sweep, "admin", ""); code != http.StatusOK || page["can_resume"] != true {
		t.Fatalf("the stopped sweep for an administrator = %d %v", code, page)
	}
	if code, body := s.call("POST", "/runs/"+sweep+"/stop", "operator", ""); code != http.StatusConflict || body["error"].(map[string]any)["code"] != "not_running" {
		t.Fatalf("second stop = %d %v", code, body)
	}
	if code, _ := s.call("POST", "/runs/"+sweep+"/resume", "operator", ""); code != http.StatusForbidden {
		t.Fatalf("an operator's resume of a sweep only an admin starts = %d, want 403", code)
	}
	if code, page = s.call("POST", "/runs/"+sweep+"/resume", "admin", ""); code != http.StatusOK || page["status"] != "queued" {
		t.Fatalf("resume = %d %v", code, page)
	}
	// A device check cannot go on from where it stopped.
	if code, _ = s.call("POST", "/runs/"+check+"/stop", "admin", ""); code != http.StatusOK {
		t.Fatalf("stop of the check = %d", code)
	}
	if code, body := s.call("POST", "/runs/"+check+"/resume", "admin", ""); code != http.StatusConflict || body["error"].(map[string]any)["code"] != "not_resumable" {
		t.Fatalf("resume of a check = %d %v", code, body)
	}
	if n := count(t, s.db, `SELECT count(*) FROM core_audit WHERE action IN ('scanning.run_stop', 'scanning.run_resume')`); n != 3 {
		t.Errorf("audit rows of stop and resume = %d, want 3", n)
	}
}

// The run page answers a step that did not run as skipped, with why.
func TestRuns_ASkippedStepIsAnswered(t *testing.T) {
	t.Parallel()
	s, m := newRunsStack(t)
	id, err := m.Create(t.Context(), run.Spec{Module: "sensor-active", Kind: "device_check", Title: "Check 192.0.2.20", Trigger: run.Manual, RequestedBy: "admin@acme.example",
		Steps: []run.StepPlan{{Name: "Find open ports", Total: 1}, {Name: "OpenVAS", Total: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE core_run_step SET status = 'skipped', note = 'OpenVAS is turned off.', ended_at = '2026-11-26T10:00:00.000Z' WHERE run_id = ? AND seq = 2`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	code, page := s.call("GET", "/runs/"+id, "viewer", "")
	if code != http.StatusOK {
		t.Fatalf("GET /runs/%s = %d %v", id, code, page)
	}
	steps := page["steps"].([]any)
	if st := steps[1].(map[string]any); st["status"] != "skipped" || st["note"] != "OpenVAS is turned off." || st["ended_at"] == nil {
		t.Fatalf("skipped step = %v", st)
	}
	if st := steps[0].(map[string]any); st["status"] != "queued" {
		t.Fatalf("first step = %v", st)
	}
}

// GET /runs/engines answers each engine lane with its queue by priority, for a viewer, while the engines' modules are off.
func TestRuns_EnginesAnswersTheQueueOfEachEngine(t *testing.T) {
	t.Parallel()
	s, m := newRunsStack(t)
	turnOff(t, s, "sensor-active")
	for _, sp := range []run.Spec{
		{Module: "sensor-active", Kind: "lan_sweep", Title: "LAN sweep of 192.0.2.0/24", Trigger: run.Schedule, RequestedBy: run.System},
		{Module: "sensor-active", Kind: "lan_sweep", Title: "LAN sweep of 198.51.100.0/24", Trigger: run.Event, RequestedBy: run.System},
		{Module: "sensor-active", Kind: "lan_sweep", Title: "LAN sweep of 203.0.113.0/24", Trigger: run.Manual, RequestedBy: "admin@acme.example"},
		{Module: "sensor-active", Kind: "device_check", Title: "Check 192.0.2.20", Trigger: run.Manual, RequestedBy: "admin@acme.example"},
	} {
		if _, err := m.Create(t.Context(), sp); err != nil {
			t.Fatal(err)
		}
	}
	code, body := s.call("GET", "/runs/engines", "viewer", "")
	if code != http.StatusOK {
		t.Fatalf("GET /runs/engines = %d %v", code, body)
	}
	items := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("engines %v, want the one registered lane", items)
	}
	e := items[0].(map[string]any)
	w := e["waiting"].(map[string]any)
	places := e["places"].([]any)
	next, _ := w["next"].(map[string]any)
	if e["id"] != "nmap" || len(places) != 2 || places[1].(map[string]any)["kept_for"] != "people" || places[0].(map[string]any)["run"] != nil ||
		w["people"] != 1.0 || w["scheduled"] != 1.0 || w["background"] != 1.0 || next["title"] != "LAN sweep of 203.0.113.0/24" || next["why"] != "Queued; it starts when its module is turned on again" || e["background_eta_at"] != nil {
		t.Fatalf("engine %v", e)
	}
	if code, _ := s.call("GET", "/runs/engines", "", ""); code != http.StatusUnauthorized {
		t.Errorf("GET /runs/engines without a session = %d, want 401", code)
	}
}
