package scan

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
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
		sk, sid = "device", subject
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

func TestHealthScheduledChecks(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	db, checks := r.db, r.svc.HealthChecks()
	at := time.Date(2026, 11, 1, 23, 0, 0, 0, time.UTC)
	healthSQL(t, db, `INSERT INTO core_schedule (id, owner_module, owner_key, enabled, freq, every_minutes, tz, window_mode, updated_by, updated_at, fault_streak)
		VALUES ('sch-h', 'scan', 'scan.vuln', 1, 'interval', 60, 'org', 'none', 'system', '2026-01-01T00:00:00.000Z', 0)
		ON CONFLICT (owner_key) DO UPDATE SET enabled = 1, fault_streak = excluded.fault_streak`)
	healthRun(t, db, "r1", "scan", "vuln_check", "schedule", "failed", "the engine broke", "", at)
	healthRun(t, db, "r2", "scan", "vuln_check", "schedule", "failed", "the engine broke", "", at.Add(time.Hour))
	healthRun(t, db, "r3", "scan", "vuln_check", "schedule", "stopped", "", "", at.Add(2*time.Hour))
	healthRun(t, db, "r4", "scan", "vuln_check", "schedule", "failed", noteLost, "", at.Add(3*time.Hour))
	healthIs(t, checks, "scan/checks")                                                         // two failures: a stop and a restart do not count
	healthRun(t, db, "r5", "scan", "vuln_check", "event", "done", "", "", at.Add(4*time.Hour)) // a rescan is not the scheduled check
	healthRun(t, db, "r6", "scan", "vuln_check", "schedule", "failed", "the engine broke", "", at.Add(5*time.Hour))
	healthIs(t, checks, "scan/checks", "scan.failed scan.vuln")
	healthRun(t, db, "r7", "scan", "vuln_check", "manual", "done", "", "", at.Add(6*time.Hour))
	healthIs(t, checks, "scan/checks")
	healthRun(t, db, "r8", "scan", "vuln_check", "schedule", "partial", "3 devices were not reached", "", at.Add(7*time.Hour))
	healthIs(t, checks, "scan/checks")
	healthRun(t, db, "r9", "scan", "vuln_check", "schedule", "partial", "3 devices were not reached", "", at.Add(8*time.Hour))
	healthIs(t, checks, "scan/checks", "scan.partial scan.vuln")
	healthSQL(t, db, `UPDATE core_schedule SET enabled = 0, next_due_at = NULL`)
	healthIs(t, checks, "scan/checks")
}

func TestHealthKEVMissed(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.findings.list = nil
	db := r.db
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	add := func(id, cve, result string) {
		healthSQL(t, db, `INSERT INTO scan_event (id, ts, cve, product, result) VALUES (?, ?, ?, 'p', ?)`, id, store.FormatTS(at), cve, result)
	}
	add("e1", "CVE-2026-0001", "expired_scanner")
	add("e2", "CVE-2026-0002", "expired_no_template") // running a check would not cover it
	add("e3", "CVE-2026-0003", "clear")
	r.svc.cfg.Findings = nil
	healthIs(t, r.svc.HealthChecks(), "scan/kev", "scan.kev_missed CVE-2026-0001")
	healthRun(t, db, "r1", "scan", "vuln_check", "schedule", "done", "", "", at.Add(8*24*time.Hour))
	healthIs(t, r.svc.HealthChecks(), "scan/kev")
}
