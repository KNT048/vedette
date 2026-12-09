package run_test

import (
	"database/sql"
	"os"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
)

// The migration that brings priorities, lane slots and step causes gives the runs a box already has what the new code reads: a
// person's run goes first, a scheduled one next, a child run as its root; a live run holds slot 0; the vulnerability checks move to
// a lane of their own; and no ended run keeps a step that waits for a turn, except a stopped run that a person can still resume.
func TestMigrationBackfillsPriorityAndSettlesStaleSteps(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	fsys := os.DirFS(coreMigrations)
	if err := store.MigrateTo(ctx, db, "core", fsys, 2); err != nil {
		t.Fatal(err)
	}
	const ts = "2026-03-02T10:00:00.000Z"
	runs := []struct{ id, module, kind, lane, trigger, by, status, parent string }{
		{"person", "exposure", "exposure_scan", "exposure", "manual", "ann@example.com", "running", ""},
		{"child", "sensor-active", "service_scan", "nmap", "manual", "system", "queued", "person"},
		{"grandchild", "sensor-active", "service_scan", "nmap_x", "event", "system", "queued", "child"},
		{"boxmanual", "sensor-active", "lan_sweep", "nmap", "manual", "system", "queued", ""},
		{"scheduled", "scan", "vuln_check", "nuclei", "schedule", "system", "stopping", ""},
		{"event", "sensor-active", "device_check", "nmap", "event", "system", "running", ""},
		{"done", "sensor-active", "device_check", "nmap", "event", "system", "done", ""},
		{"failed", "sensor-active", "all_ports", "nmap", "event", "system", "failed", ""},
		{"stopped", "sensor-active", "lan_sweep", "nmap", "manual", "ann@example.com", "stopped", ""},
	}
	type step struct {
		run          string
		seq          int
		status       string
		total, done  int
		wantStatus   string
		wantCause    *string
		wantEndedSet bool
	}
	notReached := "not_reached"
	steps := []step{
		{"done", 1, "done", 1, 1, "done", nil, true},
		{"done", 2, "queued", 3, 3, "done", nil, true},            // all its work was done: it is done
		{"done", 3, "queued", 0, 0, "skipped", &notReached, true}, // nothing done: never reached
		{"done", 4, "running", 2, 1, "skipped", &notReached, true},
		{"done", 5, "waiting", 2, 0, "skipped", &notReached, true},
		{"failed", 1, "queued", 1, 0, "skipped", &notReached, true},
		{"failed", 2, "queued", 2, 2, "done", nil, true},
		{"stopped", 1, "done", 1, 1, "done", nil, true},
		{"stopped", 2, "queued", 1, 0, "queued", nil, false}, // a stopped run keeps its cursor: Resume still shows
		{"event", 1, "queued", 1, 0, "queued", nil, false},   // a live run is left alone
	}
	err := db.Write(ctx, func(tx *sql.Tx) error {
		for _, r := range runs {
			var parent, ended any
			if r.parent != "" {
				parent = r.parent
			}
			if r.status == "done" || r.status == "failed" || r.status == "stopped" {
				ended = ts
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, parent_id, status,
				queued_at, ended_at, updated_at) VALUES (?, ?, ?, ?, 'A run', ?, ?, ?, ?, ?, ?, ?)`,
				r.id, r.module, r.kind, r.lane, r.trigger, r.by, parent, r.status, ts, ended, ts); err != nil {
				return err
			}
		}
		for _, s := range steps {
			var ended any
			if s.status == "done" {
				ended = ts
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO core_run_step (run_id, seq, name, status, total, done, ended_at) VALUES (?, ?, 'A step', ?, ?, ?, ?)`,
				s.run, s.seq, s.status, s.total, s.done, ended); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test is about the core migration run
	if err := store.Migrate(ctx, db, "core", fsys); err != nil {
		t.Fatal(err)
	}

	want := map[string]struct {
		priority int
		slot     *int
		lane     string
	}{
		"person":     {0, ptr(0), "exposure"},
		"child":      {0, nil, "nmap"},
		"grandchild": {0, nil, "nmap_x"},
		"boxmanual":  {2, nil, "nmap"},
		"scheduled":  {1, ptr(0), "scan"},
		"event":      {2, ptr(0), "nmap"},
		"done":       {2, nil, "nmap"},
		"failed":     {2, nil, "nmap"},
		"stopped":    {0, nil, "nmap"},
	}
	for id, w := range want {
		var priority int
		var slot *int
		var lane string
		if err := db.Reader().QueryRowContext(ctx, `SELECT priority, slot, lane FROM core_run WHERE id = ?`, id).Scan(&priority, &slot, &lane); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if priority != w.priority || !samePtr(slot, w.slot) || lane != w.lane {
			t.Errorf("%s: priority %d, slot %v, lane %s; want %d, %v, %s", id, priority, show(slot), lane, w.priority, show(w.slot), w.lane)
		}
	}
	for _, s := range steps {
		var status string
		var cause, ended *string
		if err := db.Reader().QueryRowContext(ctx, `SELECT status, cause, ended_at FROM core_run_step WHERE run_id = ? AND seq = ?`, s.run, s.seq).
			Scan(&status, &cause, &ended); err != nil {
			t.Fatal(err)
		}
		if status != s.wantStatus || !samePtr(cause, s.wantCause) || (ended != nil) != s.wantEndedSet {
			t.Errorf("step %d of %s: %s, cause %v, ended %v; want %s, cause %v, ended %v", s.seq, s.run, status, show(cause), ended != nil,
				s.wantStatus, show(s.wantCause), s.wantEndedSet)
		}
	}
	// The database keeps one live run per slot of a lane, and a row that names no slot counts as slot 0 (a writer that predates slots).
	err = db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, queued_at, updated_at)
			VALUES ('second', 'sensor-active', 'lan_sweep', 'nmap', 'A run', 'manual', 'system', 'running', ?, ?)`, ts, ts)
		return err
	})
	if !store.IsUniqueViolation(err) {
		t.Errorf("a second live run without a slot in a lane whose slot 0 is held: %v, want a unique violation", err)
	}
}

func ptr[T any](v T) *T { return &v }

func samePtr[T comparable](a, b *T) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func show[T any](p *T) any {
	if p == nil {
		return "nil"
	}
	return *p
}

// A step skipped before steps had a cause gets the cause its note states, and a run that ended done while such a step should have
// run is partly done: an external scan that once reported every step finished while service identification never ran (nmap busy)
// no longer reads as done.
func TestMigrationGivesOldSkippedStepsTheirCause(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	fsys := os.DirFS(coreMigrations)
	if err := store.MigrateTo(ctx, db, "core", fsys, 3); err != nil {
		t.Fatal(err)
	}
	const ts = "2026-03-02T10:00:00.000Z"
	steps := []struct {
		run, note, want string
	}{
		{"scan", "Service identification (nmap -sV) did not run: the scan container's nmap was busy with another scan. Scan again.", "engine_unavailable"},
		{"scan", "Safe templates for exploited vulnerabilities did not run: service identification did not run or did not finish", "upstream_not_run"},
		{"scan", "Not run: Find open ports did not finish.", "upstream_not_run"},
		{"scan", "OpenVAS did not scan: it is still starting (its images may still be downloading); it will run in the next scan.", "engine_unavailable"},
		{"scan", "Templates did not run. The address stopped answering.", "engine_unavailable"},
		{"quiet", "Not needed: the port scan found no open TCP port of this address, so there was no service to identify and no port for nmap's scripts.", "not_needed"},
		{"quiet", "Safe templates for exploited vulnerabilities did not run: no services were identified.", "not_needed"},
		{"quiet", "OpenVAS did not scan again: its results of the run an hour ago are reused.", "not_needed"},
		{"quiet", "Deep scan with the disruptive checks: turned off: denial-of-service checks", "not_needed"},
		{"short", "Passive web scan (ZAP) did not finish within 8 minutes, so the page was not checked.", "no_time"},
	}
	err := db.Write(ctx, func(tx *sql.Tx) error {
		for _, id := range []string{"scan", "quiet", "short"} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, queued_at, ended_at, updated_at)
				VALUES (?, 'exposure', 'exposure_scan', 'exposure', 'A run', 'manual', 'ann@example.com', 'done', ?, ?, ?)`, id, ts, ts, ts); err != nil {
				return err
			}
		}
		for i, s := range steps {
			if _, err := tx.ExecContext(ctx, `INSERT INTO core_run_step (run_id, seq, name, status, note, ended_at) VALUES (?, ?, 'A step', 'skipped', ?, ?)`,
				s.run, i+1, s.note, ts); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test is about the core migration run
	if err := store.Migrate(ctx, db, "core", fsys); err != nil {
		t.Fatal(err)
	}
	for i, s := range steps {
		var cause string
		if err := db.Reader().QueryRowContext(ctx, `SELECT cause FROM core_run_step WHERE run_id = ? AND seq = ?`, s.run, i+1).Scan(&cause); err != nil {
			t.Fatal(err)
		}
		if cause != s.want {
			t.Errorf("%q: cause %s, want %s", s.note, cause, s.want)
		}
	}
	for id, want := range map[string]struct{ status, errText string }{
		"scan":  {"partial", "5 steps did not run: " + steps[0].note},
		"quiet": {"done", ""},
		"short": {"partial", "1 step did not run: " + steps[len(steps)-1].note},
	} {
		var status string
		var errText *string
		if err := db.Reader().QueryRowContext(ctx, `SELECT status, error FROM core_run WHERE id = ?`, id).Scan(&status, &errText); err != nil {
			t.Fatal(err)
		}
		if got := ""; status != want.status || (errText != nil && *errText != want.errText) || (errText == nil) != (want.errText == "") {
			if errText != nil {
				got = *errText
			}
			t.Errorf("run %s: %s %q, want %s %q", id, status, got, want.status, want.errText)
		}
	}
}

// A single-step run of an older release (the weekly scan of every port of a device, an SNMP round) left its one step open when it
// ended. That step is the run's whole work, so after every migration it ended as the run did: a failed scan's step failed with the
// run's error, a round partly done is partly done with its count, and a done run whose step had not counted all its work is done,
// not partly done for a step "not reached". A stopped run and a run of several steps keep their steps as before.
func TestMigrationEndsTheOneStepOfAnOlderRunAsTheRunEnded(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	fsys := os.DirFS(coreMigrations)
	if err := store.MigrateTo(ctx, db, "core", fsys, 2); err != nil {
		t.Fatal(err)
	}
	const ts, started = "2026-12-08T15:02:13.610Z", "2026-12-08T15:02:12.120Z"
	runs := []struct {
		id, module, kind, status, errText string
		steps, total, done                int
	}{
		{"ports", "sensor-active", "all_ports", "failed", "No answer from the device on any port.", 1, 1, 0},
		{"round", "sensor-active", "snmp_read", "partial", "No answer over SNMP from FPT and 3 more", 1, 7, 3},
		{"quiet", "sensor-active", "snmp_read", "done", "", 1, 4, 2},
		{"stopped", "sensor-active", "all_ports", "stopped", "", 1, 1, 0},
		{"several", "sensor-active", "snmp_read", "failed", "The round failed.", 2, 1, 0},
		// another kind's single step closed as not reached may really not have been reached: left as it is
		{"check", "sensor-active", "device_check", "failed", "The check failed.", 1, 1, 0},
		{"vuln", "scan", "vuln_check", "failed", "The scan was lost when Vedette restarted.", 1, 1, 0},
		{"vulndone", "scan", "vuln_check", "done", "", 1, 4, 2},
	}
	err := db.Write(ctx, func(tx *sql.Tx) error {
		for _, r := range runs {
			var errText any
			if r.errText != "" {
				errText = r.errText
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, error,
				queued_at, started_at, ended_at, updated_at) VALUES (?, ?, ?, 'nmap', 'A run', 'schedule', 'system', ?, ?, ?, ?, ?, ?)`,
				r.id, r.module, r.kind, r.status, errText, started, started, ts, ts); err != nil {
				return err
			}
			for seq := 1; seq <= r.steps; seq++ {
				if _, err := tx.ExecContext(ctx, `INSERT INTO core_run_step (run_id, seq, name, status, total, done) VALUES (?, ?, 'A step', 'queued', ?, ?)`,
					r.id, seq, r.total, r.done); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test is about the core migration run
	if err := store.Migrate(ctx, db, "core", fsys); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ run, step, cause, note string }{
		"ports":    {"failed", "failed", "", "No answer from the device on any port."},
		"round":    {"partial", "partial", "", "No answer over SNMP from FPT and 3 more"},
		"quiet":    {"done", "done", "", ""},
		"stopped":  {"stopped", "queued", "", ""},
		"several":  {"failed", "skipped", "not_reached", "Not reached: the run ended before this step."},
		"check":    {"failed", "skipped", "not_reached", "Not reached: the run ended before this step."},
		"vuln":     {"failed", "skipped", "not_reached", "Not reached: the run ended before this step."},
		"vulndone": {"partial", "skipped", "not_reached", "Not reached: the run ended before this step."},
	}
	for id, w := range want {
		var runStatus, stepStatus string
		var cause, note, stepStarted *string
		if err := db.Reader().QueryRowContext(ctx, `SELECT r.status, s.status, s.cause, s.note, s.started_at FROM core_run r
			JOIN core_run_step s ON s.run_id = r.id AND s.seq = 1 WHERE r.id = ?`, id).Scan(&runStatus, &stepStatus, &cause, &note, &stepStarted); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		str := func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		}
		if runStatus != w.run || stepStatus != w.step || str(cause) != w.cause || str(note) != w.note {
			t.Errorf("%s: run %s, step %s cause %q note %q; want run %s, step %s cause %q note %q", id, runStatus, stepStatus, str(cause), str(note),
				w.run, w.step, w.cause, w.note)
		}
		if ended := w.step == "failed" || w.step == "partial" || w.step == "done"; ended && str(stepStarted) != started {
			t.Errorf("%s: step started %q, want the run's start %q", id, str(stepStarted), started)
		}
	}
}
