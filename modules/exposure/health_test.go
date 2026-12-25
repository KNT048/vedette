package exposure

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store"
)

// healthSQL writes a row a health check reads.
func healthSQL(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	if err := db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// healthRun inserts a finished run.
func healthRun(t *testing.T, db *store.DB, id, module, kind, trigger, status, msg, subject string, at time.Time) {
	t.Helper()
	var sk, sid, em any
	if subject != "" {
		sk, sid = "target", subject
	}
	if msg != "" {
		em = msg
	}
	ts := store.FormatTS(at)
	healthSQL(t, db, `INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, subject_kind, subject_id, status, error, queued_at, ended_at, updated_at)
		VALUES (?, ?, ?, 'x', 'x', ?, 'system', ?, ?, ?, ?, ?, ?, ?)`, id, module, kind, trigger, sk, sid, status, em, ts, ts, ts)
}

// healthFound runs the named check and returns "code object" of each problem that is known.
func healthFound(t *testing.T, checks []health.Check, name string) []string {
	t.Helper()
	for _, c := range checks {
		if c.Name != name {
			continue
		}
		got, known, err := c.Run(t.Context())
		if err != nil || !known {
			t.Fatalf("%s: known %v, %v", name, known, err)
		}
		out := []string{}
		for _, p := range got {
			if !p.Unknown {
				out = append(out, strings.TrimSpace(string(p.Code)+" "+p.ObjectID))
			}
		}
		return out
	}
	t.Fatalf("no check %s", name)
	return nil
}

// healthIs fails unless the named check finds exactly want.
func healthIs(t *testing.T, checks []health.Check, name string, want ...string) {
	t.Helper()
	got := healthFound(t, checks, name)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s: %q, want %q", name, got, want)
	}
}

func TestHealthAutomaticScans(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.addVerifiedDomain().ID
	if _, err := e.commit(id); err != nil {
		t.Fatal(err)
	}
	checks := e.svc.HealthChecks()
	at := e.clock.Now()
	run := func(n, status string, after time.Duration) {
		healthRun(t, e.db, n, ModuleID, RunKind, "schedule", status, "the runner broke", id, at.Add(after))
	}
	run("r1", "failed", 0)
	run("r2", "failed", 24*time.Hour)
	healthIs(t, checks, "exposure/targets") // nobody set up automatic scans
	if _, err := e.sched.Save(e.ctx(), ScheduleKey(id), schedule.Setting{Enabled: true, Rule: DefaultSchedule()}, "admin@acme.example"); err != nil {
		t.Fatal(err)
	}
	healthIs(t, checks, "exposure/targets", "exposure.failed "+id)
	run("r3", "done", 48*time.Hour)
	run("r4", "partial", 72*time.Hour)
	run("r5", "partial", 73*time.Hour)
	healthIs(t, checks, "exposure/targets") // two in an hour
	run("r6", "partial", 96*time.Hour)
	healthIs(t, checks, "exposure/targets", "exposure.partial "+id)
	e.clock.now = e.clock.now.Add(120 * 24 * time.Hour) // the proof runs out
	healthIs(t, checks, "exposure/targets", "exposure.blocked "+id)
	healthIs(t, checks, "exposure/openvas")
}

// A target that was never scanned (its first scan not confirmed yet, as after adding it) did not stop working.
func TestHealthATargetStillBeingSetUpIsNotBlocked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.addVerifiedDomain().ID
	if _, err := e.sched.Save(e.ctx(), ScheduleKey(id), schedule.Setting{Enabled: true, Rule: DefaultSchedule()}, "admin@acme.example"); err != nil {
		t.Fatal(err)
	}
	healthIs(t, e.svc.HealthChecks(), "exposure/targets")
}

// stallRunner holds a scan until it is told to go on.
type stallRunner struct{ began, release chan struct{} }

func (r *stallRunner) Scan(ctx context.Context, _ ScanTarget) (Content, error) {
	close(r.began)
	select {
	case <-r.release:
	case <-ctx.Done():
	}
	return Content{}, nil
}

// A target switched off, or deleted, whose running scan cannot be stopped says so: before, the answer was that all was done.
func TestSwitchingOffSaysWhenTheScanGoesOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ips := e.detect(ipA)
	if _, err := e.commit(ips[0].ID); err != nil {
		t.Fatal(err)
	}
	r := &stallRunner{began: make(chan struct{}), release: make(chan struct{})}
	e.svc.SetRunner(r)
	target, err := loadTarget(e.ctx(), e.db.Reader(), ips[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	runID, _, err := e.svc.queueScan(e.ctx(), "admin@acme.example", target)
	if err != nil {
		t.Fatal(err)
	}
	<-r.began
	e.exec(`CREATE TRIGGER no_stop BEFORE UPDATE OF status ON core_run WHEN NEW.status = 'stopping' BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
	off := false
	_, err = e.svc.EditNode(e.ctx(), "admin@acme.example", ips[0].ID, NodeEdit{Enabled: &off})
	wantAPI(t, err, 409, "scan_not_stopped")
	wantAPI(t, e.svc.Delete(e.ctx(), "admin@acme.example", ips[0].ID), 409, "scan_not_stopped")
	if got := e.target(ips[0].ID); got.ID == "" {
		t.Fatal("the target was deleted while its scan runs")
	}
	close(r.release)
	e.waitScan(runID)
}

// A scan that cannot read the names of earlier scans reaches fewer names, and says so.
type renamingRunner struct{ e *env }

func (r renamingRunner) Scan(ctx context.Context, _ ScanTarget) (Content, error) {
	return Content{}, r.e.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `ALTER TABLE exp_host RENAME COLUMN source_was TO source`)
		return err
	})
}

func TestUnreadKnownNamesAreSaid(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.addVerifiedDomain().ID
	if _, err := e.commit(id); err != nil {
		t.Fatal(err)
	}
	e.svc.SetRunner(renamingRunner{e})
	e.exec(`ALTER TABLE exp_host RENAME COLUMN source TO source_was`)
	snap, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(notChecked(snap), notKnownNames) {
		t.Fatalf("not checked = %q", notChecked(snap))
	}
}

// A stop of OpenVAS's containers that fails after the module is switched off is tried until it works.
func TestModuleOffTriesToStopOpenVASAgain(t *testing.T) {
	t.Parallel()
	e, h := gbEnv(t)
	e.enable()
	h.with(func(h *fakeGB) { h.downErr = &NotRun{Reason: "podman is not answering"} })
	e.svc.gb().downRetry = time.Millisecond
	e.svc.gbModuleOff(e.ctx())
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for tries := 0; tries < 3; <-tick.C {
		h.with(func(h *fakeGB) { tries = h.downs })
	}
	h.with(func(h *fakeGB) { h.downErr = nil })
	e.svc.gb().upWG.Wait() // returns only once a stop worked
}

// A report that cannot be stored is not lost in silence: the run is partly done and says why.
func TestAReportThatCannotBeKeptIsSaid(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.exec(`CREATE TRIGGER no_report BEFORE UPDATE OF summary ON exp_scan WHEN json_extract(NEW.summary, '$.report') IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
	e.scanIP(gbOpen())
	var status, msg string
	if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT status, COALESCE(error, '') FROM core_run WHERE kind = ?`, RunKind).Scan(&status, &msg); err != nil {
		t.Fatal(err)
	}
	if status != "partial" || msg != noReport {
		t.Fatalf("run = %s %q", status, msg)
	}
}
