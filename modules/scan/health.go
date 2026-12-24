package scan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store"
)

const (
	failedRuns  = 3 // scheduled checks in a row that failed or were skipped for a fault
	partialRuns = 2
	linkRuns    = "/scans?tab=runs"
)

// HealthChecks reports the scheduled vulnerability checks (scan.failed, scan.partial, scan.truncated) and the checks for an
// exploited CVE that never ran (scan.kev_missed). The scanner itself is reported by sensor-active, which talks to it.
func (s *Service) HealthChecks() []health.Check {
	need := []health.Need{health.NeedScanner}
	return []health.Check{
		{
			Name: "scan/checks", Area: health.AreaScanning, Module: ModuleID, Needs: need,
			Codes: []health.Code{"scan.failed", "scan.partial", "scan.truncated"}, Run: s.checkProblems,
			Ended: func(ctx context.Context, _ health.Code, _ string) (health.EndReason, error) {
				st, ok, err := schedule.ReadState(ctx, s.cfg.DB.Reader(), ScheduleKey)
				if err != nil || (ok && st.Enabled) {
					return health.EndRecovered, err
				}
				return health.EndTurnedOff, nil
			},
		},
		{Name: "scan/kev", Area: health.AreaScanning, Module: ModuleID, Needs: need, Codes: []health.Code{"scan.kev_missed"}, Run: s.kevProblems},
	}
}

func (s *Service) checkProblems(ctx context.Context) ([]health.Problem, bool, error) {
	q := s.cfg.DB.Reader()
	st, ok, err := schedule.ReadState(ctx, q, ScheduleKey)
	if err != nil {
		return nil, false, err
	}
	if !ok || !st.Enabled {
		return nil, true, nil
	}
	runs, err := schedule.Trail(ctx, q, ModuleID, runKindName, "")
	if err != nil {
		return nil, false, err
	}
	// The rescans for new exploited flaws are not the scheduled check: they neither count nor end its row.
	runs = slices.DeleteFunc(runs, func(r schedule.Ended) bool { return r.Trigger == run.Event })
	failed, partial := schedule.Unfinished(runs, func(r schedule.Ended) bool { return r.Error == stopNow || r.Error == noteLost })
	p := health.Problem{ObjectID: ScheduleKey, Object: "Vulnerability check", Link: linkRuns}
	var out []health.Problem
	if len(failed)+st.FaultStreak >= failedRuns {
		p.Code, p.Detail = "scan.failed", st.SkipReason
		if len(failed) > 0 && failed[0].Error != "" {
			p.Detail = clipDetail(failed[0].Error)
		}
		out = append(out, p)
	}
	if len(partial) >= partialRuns {
		p.Code, p.Detail = "scan.partial", clipDetail(partial[0].Error)
		out = append(out, p)
	}
	var total sql.NullInt64
	err = q.QueryRowContext(ctx, `SELECT total FROM core_run WHERE module = ? AND kind = ? AND trigger = 'schedule' ORDER BY queued_at DESC, rowid DESC LIMIT 1`,
		ModuleID, runKindName).Scan(&total)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("scan: read the last scheduled check: %w", err)
	}
	if total.Int64 >= MaxRunTargets {
		p.Code, p.Detail = "scan.truncated", fmt.Sprintf("The last scheduled check took %d devices, the most one run takes.", MaxRunTargets)
		out = append(out, p)
	}
	return out, true, nil
}

func clipDetail(s string) string {
	r := []rune(s)
	if len(r) > 300 {
		return string(r[:299]) + "…"
	}
	return s
}

// kevProblems reports the rescans that were given up because the scanner or the time zone was not available for seven days,
// until a check of the devices has run since. A CVE with no safe check is not one: running a check would not cover it.
func (s *Service) kevProblems(ctx context.Context) ([]health.Problem, bool, error) {
	q := s.cfg.DB.Reader()
	var covered sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT max(ended_at) FROM core_run WHERE module = ? AND kind = ? AND status = ? AND trigger <> 'event'`,
		ModuleID, runKindName, string(run.Done)).Scan(&covered); err != nil {
		return nil, false, fmt.Errorf("scan: read the last check: %w", err)
	}
	rows, err := q.QueryContext(ctx, `SELECT cve, ts FROM scan_event WHERE result IN ('expired_scanner', 'expired_zone') ORDER BY ts DESC LIMIT 20`)
	if err != nil {
		return nil, false, fmt.Errorf("scan: read the rescans given up: %w", err)
	}
	var cves []string
	for rows.Next() {
		var cve, ts string
		if err := rows.Scan(&cve, &ts); err != nil {
			_ = rows.Close()
			return nil, false, fmt.Errorf("scan: read the rescans given up: %w", err)
		}
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || (covered.Valid && covered.String > store.FormatTS(at.Add(pendingFor))) {
			continue
		}
		cves = append(cves, cve)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, false, fmt.Errorf("scan: read the rescans given up: %w", err)
	}
	var out []health.Problem
	for _, cve := range cves {
		if s.cfg.Findings != nil { // no device has it any more: nothing is left unknown
			open, err := s.cfg.Findings.OpenFindingsOfCVE(ctx, cve)
			if err != nil {
				return nil, false, fmt.Errorf("scan: read the findings: %w", err)
			}
			if len(open) == 0 {
				continue
			}
		}
		out = append(out, health.Problem{Code: "scan.kev_missed", ObjectID: cve, Object: cve, Link: linkRuns})
	}
	return out, true, nil
}
