package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
)

type everything struct{}

func (everything) Enabled(string) bool        { return true }
func (everything) Installed(health.Need) bool { return true }

// answersFrom says where the answer to each condition comes from. "stored": the database or the system is read, so a box that
// has just started knows. "memory": what the process saw since its start, or something that needs time after a start: the check
// must say Unknown until it can judge. A new condition has to be put in one of the two.
var answersFrom = map[string][]health.Code{
	"memory": {
		"agent.quiet", "ai.failing", "audit.broken", "backup.late", "cert.renew_failed", "honeypot.degraded", "honeypot.down", "internet.down",
		"job.failing", "job.stuck", "logs.lines_dropped", "logs.listener_down", "logs.source_never_sent", "logs.source_silent",
		"logs.threat_match_off", "matching.stopped", "mirror.silent", "module.start_failed", "openvas.failing", "response.blocklist_unavailable",
		"scan.templates_unusable", "scan.worker_down", "sensor.offline", "siem.not_delivering", "sso.failing",
	},
	"stored": {
		"ai.budget", "ai.paused", "ai.watch_held", "ai.watch_off", "channel.failing", "logs.deleted_early", "logs.storage_paused", "backup.failed", "cert.owner_expiring", "disk.low", "events.dropped", "events.stuck", "exposure.blocked",
		"exposure.failed", "exposure.partial", "feed.failing", "feed.key_refused", "host.unreachable", "net.revert_failed",
		"os.check_stale", "os.security_updates", "os.support_ended", "release.advisory", "release.withdrawn",
		"report.not_sent", "response.breaker", "response.failed", "restore.incomplete", "scan.empty", "scan.failed", "scan.kev_missed",
		"scan.partial", "scan.truncated", "secret.lost", "signin.failures", "signin.new_address", "snmp.no_answer", "snmp.refused",
		"threatdata.stale", "update.failed", "update.not_restored", "wazuh.down", "wazuh.refused",
	},
}

// A restart with a condition open never says it works again: a process that has just started has not seen it work.
func TestAProcessThatJustStartedSaysNothingWorksAgain(t *testing.T) {
	ctx := t.Context()
	s := newStackWith(t, func(d *deps) { d.DataDir = t.TempDir() })
	s.idle()
	sched := jobs.New(slog.New(slog.DiscardHandler), s.d.Reg, time.Now)
	if err := sched.Add(jobs.Job{Module: "core", Name: "slow", Every: time.Hour, Run: func(context.Context) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	sensorRenewals.failed.Store(0)
	sensorRenewals.tried.Store(false)
	s.d.SensorStart, s.d.ScanStart = &startWatch{}, &startWatch{busyOnly: true}
	reg, err := healthChecks(ctx, *s.d, healthParts{sched: sched, renew: &selfSignedRenewer{}, audit: audit.NewWatch(s.d.DB, nil)})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range reg.Checks() {
		for _, code := range c.Codes {
			known := 0
			for _, codes := range answersFrom {
				for _, have := range codes {
					if have == code {
						known++
					}
				}
			}
			if known != 1 {
				t.Errorf("%s of %s: say in answersFrom whether a box that just started can answer it", code, c.Name)
			}
		}
	}

	// What was open when the box stopped: the conditions held in memory that this box can have.
	open := []struct{ code, object, check string }{
		{"cert.renew_failed", "box", "core/cert-renew"},
		{"cert.renew_failed", "sensor", "core/cert-renew"},
		{"module.start_failed", "sensor-passive", "core/containers"},
		{"module.start_failed", "mcp-server", "mcp-server/listener"},
		{"audit.broken", "", "core/audit_chain"},
		{"audit.broken", "ai-activity", "ai/activity"},
		{"response.blocklist_unavailable", "", "response/blocklist"},
		{"matching.stopped", "", "findings/matching"},
		{"job.failing", "core/slow", "core/jobs"},
		{"job.stuck", "core/slow", "core/jobs"},
		{"ai.paused", "", "ai/pause"}, // stored, and not paused: it does end, so the test sees an end when there is one
	}
	at := store.FormatTS(time.Now().Add(-time.Hour))
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_org (id, name, timezone, setup_complete, data_mode, install_id) VALUES (1, 'Example', 'UTC', 1, 'clean', 'ins-test')`); err != nil { // nothing runs before the first setup
			return err
		}
		for i, o := range open {
			if _, err := tx.ExecContext(ctx, `INSERT INTO core_health_episode (id, code, object_id, object, check_name, level, detail, link,
				devices, first_seen, opened_at, incident_id, send_state, updated_at)
				VALUES (?, ?, ?, '', ?, 'medium', '', '', '[]', ?, ?, ?, 'sent', ?)`,
				fmt.Sprintf("he_%d", i), o.code, o.object, o.check, at, at, fmt.Sprintf("inc_%d", i), at); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	e, err := health.New(health.Config{DB: s.d.DB, Registry: reg, Box: everything{}, Version: "test", Log: slog.New(slog.DiscardHandler),
		Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for range 45 { // past the quiet time after what reads as an update
		if err := e.Pass(ctx); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
	}
	for i, o := range open {
		var reason sql.NullString
		if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT end_reason FROM core_health_episode WHERE id = ?`, fmt.Sprintf("he_%d", i)).Scan(&reason); err != nil {
			t.Fatal(err)
		}
		switch control := o.code == "ai.paused"; {
		case control && reason.String != string(health.EndRecovered):
			t.Errorf("the control did not end (%q): the passes prove nothing", reason.String)
		case !control && reason.String == string(health.EndRecovered): // any other end sends no message
			t.Errorf("%s %s of %s ended as %s right after a start", o.code, o.object, o.check, reason.String)
		}
	}
}
