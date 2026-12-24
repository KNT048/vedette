package sensoractive_test

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/store"
	sa "github.com/knt048/vedette/modules/sensor-active"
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

func TestHealthSweep(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{})
	db, checks := e.db, e.svc.HealthChecks()
	at := time.Date(2026, 11, 1, 22, 0, 0, 0, time.UTC)
	healthSQL(t, db, `INSERT INTO core_schedule (id, owner_module, owner_key, enabled, freq, every_minutes, tz, window_mode, updated_by, updated_at, fault_streak)
		VALUES ('sch-h', 'sensor-active', 'inventory.sweep', 1, 'interval', 60, 'org', 'none', 'system', '2026-01-01T00:00:00.000Z', 2)
		ON CONFLICT (owner_key) DO UPDATE SET enabled = 1, fault_streak = excluded.fault_streak`)
	healthIs(t, checks, "sensor-active/scans") // two skips for a fault
	healthSQL(t, db, `INSERT INTO core_schedule (id, owner_module, owner_key, enabled, freq, every_minutes, tz, window_mode, updated_by, updated_at, fault_streak)
		VALUES ('sch-h', 'sensor-active', 'inventory.sweep', 1, 'interval', 60, 'org', 'none', 'system', '2026-01-01T00:00:00.000Z', 3)
		ON CONFLICT (owner_key) DO UPDATE SET enabled = 1, fault_streak = excluded.fault_streak`)
	healthIs(t, checks, "sensor-active/scans", "scan.failed inventory.sweep")
	healthSQL(t, db, `INSERT INTO core_schedule (id, owner_module, owner_key, enabled, freq, every_minutes, tz, window_mode, updated_by, updated_at, fault_streak)
		VALUES ('sch-h', 'sensor-active', 'inventory.sweep', 1, 'interval', 60, 'org', 'none', 'system', '2026-01-01T00:00:00.000Z', 0)
		ON CONFLICT (owner_key) DO UPDATE SET enabled = 1, fault_streak = excluded.fault_streak`)
	found := func(id string, n int, day int) {
		healthRun(t, db, id, "sensor-active", "lan_sweep", "schedule", "done", "", "", at.AddDate(0, 0, day))
		for i := range n {
			healthSQL(t, db, `INSERT INTO core_run_item (run_id, seq, subject_kind, label, outcome) VALUES (?, ?, 'host', 'h', 'found')`, id, i+1)
		}
	}
	found("s1", 20, 1)
	found("s2", 24, 2)
	found("s3", 18, 3)
	healthIs(t, checks, "sensor-active/scans")
	found("s4", 1, 4)
	healthIs(t, checks, "sensor-active/scans", "scan.empty inventory.sweep")
	for i := range 6 { // the empty sweeps go on: they do not become what is usual
		found(fmt.Sprintf("s%d", 5+i), 1, 5+i)
		healthIs(t, checks, "sensor-active/scans", "scan.empty inventory.sweep")
	}
}

// One device that fails, or SNMP devices that are silent, say nothing about the scanner.
func TestHealthDeviceRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{})
	db, checks := e.db, e.svc.HealthChecks()
	at := time.Date(2026, 11, 1, 22, 0, 0, 0, time.UTC)
	for i, dev := range []string{"a-web", "a-web", "a-web"} {
		healthRun(t, db, "c"+dev+string(rune('0'+i)), "sensor-active", "device_check", "event", "failed", "nmap failed", dev, at.Add(time.Duration(i)*time.Hour))
		healthRun(t, db, "n"+string(rune('0'+i)), "sensor-active", "snmp_read", "schedule", "failed", "No device answered over SNMP: printer", "", at.Add(time.Duration(i)*time.Hour))
	}
	healthIs(t, checks, "sensor-active/scans")
	healthRun(t, db, "d1", "sensor-active", "device_check", "event", "failed", "nmap failed", "a-printer", at.Add(4*time.Hour))
	healthRun(t, db, "d2", "sensor-active", "device_check", "event", "failed", "nmap failed", "a-far", at.Add(5*time.Hour))
	healthIs(t, checks, "sensor-active/scans", "scan.failed device_check")
}

// A refused account is told at once; a silent device only after three working days of asking a device that answered before.
func TestHealthSNMP(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{})
	add := func(id, status, answered, checked string) {
		var a, c any
		if answered != "" {
			a = answered + "T22:00:00.000Z"
		}
		if checked != "" {
			c = checked + "T22:00:00.000Z"
		}
		healthSQL(t, e.db, `INSERT INTO sa_snmp_device (asset_id, read_from, read_from_default, version, secret_id, created_at, updated_at, last_status, last_answer_at, last_checked_at)
			VALUES (?, '10.0.0.1', 1, 'v2c', 's', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', ?, ?, ?)`, id, status, a, c)
	}
	checks := e.svc.HealthChecks()
	add("a-ok", "ok", "2026-11-05", "2026-11-05")
	add("a-never", "no_answer", "", "2026-11-12")
	add("a-weekend", "no_answer", "2026-11-05", "2026-11-09") // Thursday to Monday: two working days
	healthIs(t, checks, "sensor-active/snmp")
	add("a-silent", "no_answer", "2026-11-05", "2026-11-11")
	add("a-refused", "auth_failed", "", "2026-11-12")
	healthIs(t, checks, "sensor-active/snmp", "snmp.no_answer a-silent", "snmp.refused a-refused")
}

func TestHealthScanner(t *testing.T) {
	t.Parallel()
	d := sa.NewDispatcher(sa.DispatcherOptions{})
	if down, templates := d.ScannerProblem(); down == "" || templates != "" {
		t.Fatalf("no heartbeat yet: %q %q", down, templates)
	}
	if _, err := d.ActiveHeartbeat(t.Context(), &sensorlink.ActiveHeartbeat{Version: "1.0.0",
		Nuclei: sensorlink.HeartbeatNuclei{Present: true}}); err != nil {
		t.Fatal(err)
	}
	if down, templates := d.ScannerProblem(); down != "" || templates == "" {
		t.Fatalf("a worker without a template pack: %q %q", down, templates)
	}
	// A damaged pack shows only when a job runs: a worker with a pack and no job yet is not judged.
	if _, err := d.ActiveHeartbeat(t.Context(), &sensorlink.ActiveHeartbeat{Version: "1.0.0",
		Nuclei: sensorlink.HeartbeatNuclei{Present: true, Pack: sensorlink.HeartbeatPack{Version: "1", SHA256: strings.Repeat("a", 64)}}}); err != nil {
		t.Fatal(err)
	}
	e := bareEnv(t, fakeOpts{})
	s, err := sa.New(sa.Config{DB: e.db, Inventory: e.inv, Observe: e.sink, Software: e.sink, Services: e.sink, Events: e.ev, NmapPath: e.nm.path, Prober: d, Clock: e.clock, Location: e.loc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	for _, c := range s.HealthChecks() {
		if c.Name != "sensor-active/scanner" {
			continue
		}
		// The heartbeat answers for the pack: no scan has to run first.
		if got, known, err := c.Run(t.Context()); err != nil || !known || len(got) != 0 {
			t.Fatalf("a worker with a pack: %+v, %v, %v", got, known, err)
		}
		// The pack a job found damaged before the start is not said to be fine.
		if err := health.Mark(t.Context(), e.db, "bad_template_pack", strings.Repeat("a", 64), time.Now()); err != nil {
			t.Fatal(err)
		}
		got, known, err := c.Run(t.Context())
		if err != nil || !known || len(got) != 1 || got[0].Code != "scan.templates_unusable" || !got[0].Unknown {
			t.Fatalf("the same damaged pack: %+v, %v, %v", got, known, err)
		}
	}
}
