package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// keysOf is the sorted keys of a JSON object (nil when v is not one).
func keysOf(v any) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return slices.Sorted(maps.Keys(m))
}

// backupRun stores an ended run of the scheduled backup (what its lane writes when a backup is made or fails).
func (s *stack) backupRun(id, kind, status, endedAt string) {
	s.t.Helper()
	s.exec(`INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, error, queued_at, started_at, ended_at, updated_at)
		VALUES (?, 'core', ?, ?, 'Backup of the box''s data', 'schedule', 'system', ?, CASE WHEN ? = 'failed' THEN 'host: /var/lib/vedette is full' END, ?, ?, ?, ?)`,
		id, kind, kind, status, status, endedAt, endedAt, endedAt, endedAt)
}

// A viewer reads the box's disk, how the newest scheduled backup ended and when the last match pass ran, and nothing else: times,
// a yes/no and byte counts. Without a session the answer is 401.
func TestCoreStatusForAViewer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := newStackWith(t, func(d *deps) { d.DataDir = dir })
	s.exec(`INSERT INTO fnd_coverage_run (ran_at, counts) VALUES ('2026-12-07T09:30:00.000Z', '{}')`)
	s.backupRun("run-backup-1", "backup", "done", "2026-12-05T03:01:00.000Z")
	s.backupRun("run-backup-2", "backup", "failed", "2026-12-06T03:02:00.000Z")
	s.backupRun("run-backup-3", "backup", "stopped", "2026-12-07T03:03:00.000Z") // stopped by a restart: says nothing about backups
	s.backupRun("run-other-1", "discovery", "done", "2026-12-07T04:00:00.000Z")  // another kind of run

	code, b := s.do("GET", "/core/status", "viewer", "")
	// The API writes a time of whole seconds without a fraction (RFC 3339).
	if code != 200 {
		t.Fatalf("GET /core/status as a viewer: %d %v", code, b)
	}
	if got := keysOf(b); !slices.Equal(got, []string{"disk", "match", "scheduled_backup"}) {
		t.Fatalf("keys %v", got)
	}
	if got := keysOf(b["disk"]); !slices.Equal(got, []string{"free_bytes", "total_bytes"}) {
		t.Fatalf("disk keys %v", got)
	}
	if free, total := at(b, "disk", "free_bytes").(float64), at(b, "disk", "total_bytes").(float64); total <= 0 || free < 0 || free > total {
		t.Errorf("disk %v", b["disk"])
	}
	if got := keysOf(b["scheduled_backup"]); !slices.Equal(got, []string{"last_at", "ok"}) {
		t.Fatalf("scheduled_backup keys %v", got)
	}
	if at(b, "scheduled_backup", "last_at") != "2026-12-06T03:02:00Z" || at(b, "scheduled_backup", "ok") != false {
		t.Errorf("a failed newest backup: %v", b["scheduled_backup"])
	}
	if got := keysOf(b["match"]); !slices.Equal(got, []string{"last_at", "queued", "running"}) || at(b, "match", "running") != false || at(b, "match", "queued") != false || at(b, "match", "last_at") != "2026-12-07T09:30:00Z" {
		t.Errorf("match %v", b["match"])
	}
	if all := fmt.Sprint(b); strings.Contains(all, "run-") || strings.Contains(all, "/var/lib") || strings.Contains(all, dir) {
		t.Errorf("a run id, the host's error or a path leaked: %s", all)
	}

	s.backupRun("run-backup-4", "backup", "done", "2026-12-08T03:01:00.000Z")
	if _, b = s.do("GET", "/core/status", "viewer", ""); at(b, "scheduled_backup", "last_at") != "2026-12-08T03:01:00Z" || at(b, "scheduled_backup", "ok") != true {
		t.Errorf("a backup made after the failure: %v", b["scheduled_backup"])
	}

	if code, _ := s.do("GET", "/core/status", "", ""); code != 401 {
		t.Errorf("GET /core/status without a session: %d", code)
	}
}

// Each part is null when its source is missing: no data directory, no scheduled backup that ended, no match pass; and the match pass
// is null while the findings module is off, even with a pass stored.
func TestCoreStatusPartsAreNullWithoutTheirSource(t *testing.T) {
	t.Parallel()
	s := newStack(t) // no DataDir
	s.backupRun("run-backup-1", "backup", "stopped", "2026-12-07T03:03:00.000Z")

	code, b := s.do("GET", "/core/status", "viewer", "")
	if code != 200 || !slices.Equal(keysOf(b), []string{"disk", "match", "scheduled_backup"}) {
		t.Fatalf("GET /core/status: %d %v", code, b)
	}
	for _, k := range []string{"disk", "scheduled_backup", "match"} {
		if b[k] != nil {
			t.Errorf("%s = %v, want null", k, b[k])
		}
	}

	s.exec(`INSERT INTO fnd_coverage_run (ran_at, counts) VALUES ('2026-12-07T09:30:00.000Z', '{}')`)
	if _, b = s.do("GET", "/core/status", "viewer", ""); at(b, "match", "last_at") != "2026-12-07T09:30:00Z" {
		t.Fatalf("match with findings on: %v", b["match"])
	}
	s.setModule("findings", false)
	if code, b = s.do("GET", "/core/status", "viewer", ""); code != 200 || b["match"] != nil {
		t.Errorf("match with findings off: %d %v", code, b["match"])
	}
}
