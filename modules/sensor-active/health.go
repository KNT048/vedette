package sensoractive

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/sensorlink"
)

// The rules of the catalogue for the scans of this module.
const (
	failedRuns    = 3 // scheduled passes in a row that failed or were skipped for a fault
	partialRuns   = 2
	emptyShare    = 5 // a sweep found fewer than a fifth of the usual devices
	emptyUsual    = 5 // and the usual is at least this many, or a small network would flap
	emptyHistory  = 5 // the passes the usual is the median of
	silentDays    = 3 // working days a device that answered SNMP has not
	healthDetail  = 300
	linkEngines   = "/scans?tab=engines"
	linkRuns      = "/scans?tab=runs"
	noAnswerAll   = "No device answered over SNMP"
	noAnswerSome  = "No answer over SNMP"
	noteDeviceOff = "The device is no longer in the inventory"
)

// workerState is what the health checks ask of a prober that is a scan worker (the Dispatcher).
type workerState interface {
	ScannerProblem() (down, templates string)
	// PackState is the template pack of the worker's heartbeat (current), the one a job found damaged since the start (bad,
	// "" for none), and whether a nuclei job came back since the start: a damaged pack shows only then.
	PackState() (current, bad string, tried bool)
}

// PackState implements workerState.
func (d *Dispatcher) PackState() (current, bad string, tried bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	current = d.nuclei.Pack.SHA256
	if d.packInvalid && d.packInvalidSHA == current {
		bad = current
	}
	return current, bad, d.nucleiTried
}

// badPackMark is where the damaged pack is remembered over a restart.
const badPackMark = "bad_template_pack"

// ScannerProblem says, each "" when there is none, why the scan worker cannot run jobs and why its check definitions cannot
// be used.
func (d *Dispatcher) ScannerProblem() (down, templates string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.expireLocked(now)
	nmapOverrun, _ := d.stuckLocked(sensorlink.KindNmap)
	nucleiOverrun, _ := d.stuckLocked(sensorlink.KindNuclei)
	switch {
	case !d.fresh(now):
		return "The scan worker has not reported.", ""
	case nmapOverrun || nucleiOverrun:
		return "The scan worker ran a job past its time limit and has not stopped it.", ""
	case d.packInvalid && d.nuclei.Pack.SHA256 == d.packInvalidSHA:
		return "", "The template pack in the scan image failed its integrity check."
	case !d.nuclei.Present:
		return "", "The scan image has no working nuclei."
	case d.nuclei.Pack.SHA256 == "":
		return "", "The scan image has no usable template pack."
	}
	return "", ""
}

// HealthChecks reports the scanner (scan.worker_down, scan.templates_unusable), the scheduled passes (scan.failed,
// scan.partial, scan.empty) and the devices that refuse or stopped answering SNMP. All read stored state or memory.
func (s *Service) HealthChecks() []health.Check {
	need := []health.Need{health.NeedScanner}
	return []health.Check{
		{ // under the vulnerability checks' switch: the passes of this module report a dead worker as skips, those checks do not
			Name: "sensor-active/scanner", Area: health.AreaScanning, Module: "scan", Needs: need,
			Codes: []health.Code{"scan.worker_down", "scan.templates_unusable"}, Run: s.scannerProblems,
		},
		{
			Name: "sensor-active/scans", Area: health.AreaScanning, Module: ModuleID, Needs: need,
			Codes: []health.Code{"scan.failed", "scan.partial", "scan.empty"}, Run: s.scanProblems,
			Ended: func(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
				if id != ScheduleKey {
					return health.EndRecovered, nil
				}
				on, err := s.sweepOn(ctx)
				if err != nil || on {
					return health.EndRecovered, err
				}
				return health.EndTurnedOff, nil
			},
		},
		{
			Name: "sensor-active/snmp", Area: health.AreaScanning, Module: ModuleID, Needs: need,
			Codes: []health.Code{"snmp.refused", "snmp.no_answer"}, Run: s.snmpProblems,
			Ended: func(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
				var n int
				if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sa_snmp_device WHERE asset_id = ?`, id).Scan(&n); err != nil {
					return "", fmt.Errorf("sensoractive: read the snmp device: %w", err)
				}
				if n == 0 {
					return health.EndRemoved, nil
				}
				return health.EndRecovered, nil
			},
		},
	}
}

func (s *Service) scannerProblems(ctx context.Context) ([]health.Problem, bool, error) {
	w, ok := s.prober.(workerState)
	if !ok {
		return nil, true, nil
	}
	down, templates := w.ScannerProblem()
	var out []health.Problem
	if down != "" {
		out = append(out, health.Problem{Code: "scan.worker_down", Detail: down, Link: linkEngines})
		out = append(out, health.Problem{Code: "scan.templates_unusable", Unknown: true}) // cannot be read while the worker is away
	}
	if templates != "" {
		out = append(out, health.Problem{Code: "scan.templates_unusable", Detail: templates, Link: linkEngines})
	}
	current, bad, tried := w.PackState()
	known, err := health.Marked(ctx, s.db, badPackMark)
	if err != nil {
		return nil, false, err
	}
	switch {
	case bad != "" || tried: // a job said how the pack is
		if bad != known {
			if err := health.Mark(ctx, s.db, badPackMark, bad, s.clock()); err != nil {
				return nil, false, err
			}
		}
	case down == "" && templates == "" && known != "" && known == current:
		// The pack a job found damaged before the start is still there: what was told holds until a job says otherwise.
		out = append(out, health.Problem{Code: "scan.templates_unusable", Unknown: true})
	}
	return out, true, nil
}

// sweepOn says whether the LAN sweep is meant to run: its schedule is on and the settings allow a pass.
func (s *Service) sweepOn(ctx context.Context) (bool, error) {
	st, ok, err := schedule.ReadState(ctx, s.db.Reader(), ScheduleKey)
	if err != nil || !ok || !st.Enabled || s.off.Load() {
		return false, err
	}
	set, err := s.inv.Settings(ctx)
	if err != nil {
		return false, err
	}
	return set.sweepAllowed() == nil, nil
}

func (s *Service) scanProblems(ctx context.Context) ([]health.Problem, bool, error) {
	var out []health.Problem
	on, err := s.sweepOn(ctx)
	if err != nil {
		return nil, false, err
	}
	if on {
		st, _, err := schedule.ReadState(ctx, s.db.Reader(), ScheduleKey)
		if err != nil {
			return nil, false, err
		}
		runs, err := schedule.Trail(ctx, s.db.Reader(), ModuleID, RunSweep, "")
		if err != nil {
			return nil, false, err
		}
		failed, partial := schedule.Unfinished(runs, nil)
		p := health.Problem{ObjectID: ScheduleKey, Object: "Network sweep", Link: linkRuns}
		if len(failed)+st.FaultStreak >= failedRuns {
			p.Code, p.Detail = "scan.failed", why(failed, st.SkipReason)
			out = append(out, p)
		}
		if len(partial) >= partialRuns {
			p.Code, p.Detail = "scan.partial", why(partial, "")
			out = append(out, p)
		}
		detail, err := s.sweepEmpty(ctx, runs)
		if err != nil {
			return nil, false, err
		}
		if detail != "" {
			p.Code, p.Detail = "scan.empty", detail
			out = append(out, p)
		}
	}
	// The window's SNMP rounds: a round no device answered is told per device (snmp.no_answer).
	rounds, err := schedule.Trail(ctx, s.db.Reader(), ModuleID, RunSNMP, "")
	if err != nil {
		return nil, false, err
	}
	failed, _ := schedule.Unfinished(rounds, func(r schedule.Ended) bool {
		return strings.HasPrefix(r.Error, noAnswerAll) || strings.HasPrefix(r.Error, noAnswerSome)
	})
	if len(failed) >= failedRuns {
		out = append(out, health.Problem{Code: "scan.failed", ObjectID: RunSNMP, Object: "SNMP reads", Detail: why(failed, ""), Link: linkRuns})
	}
	// The checks of single devices: one device that fails says nothing about the scanner, three in a row on three devices does.
	checks, err := schedule.Trail(ctx, s.db.Reader(), ModuleID, RunCheck, "")
	if err != nil {
		return nil, false, err
	}
	failed, _ = schedule.Unfinished(checks, func(r schedule.Ended) bool { return r.Error == noteDeviceOff })
	devices := map[string]bool{}
	for _, r := range failed {
		devices[r.SubjectID] = true
	}
	if len(devices) >= failedRuns {
		out = append(out, health.Problem{Code: "scan.failed", ObjectID: RunCheck, Object: "Device checks", Detail: why(failed, ""), Link: linkRuns})
	}
	return out, true, nil
}

// why is what the newest of the failed runs says, else why the last pass was skipped.
func why(runs []schedule.Ended, skip string) string {
	text := skip
	if len(runs) > 0 && runs[0].Error != "" {
		text = runs[0].Error
	}
	return clip(text, healthDetail)
}

// sweepEmpty says when the newest finished pass found almost nothing next to the passes of the same ranges before it.
func (s *Service) sweepEmpty(ctx context.Context, runs []schedule.Ended) (string, error) {
	var done []string
	for _, r := range runs {
		if r.Status == run.Done {
			done = append(done, r.ID)
		}
	}
	if len(done) < 3 {
		return "", nil
	}
	ranges, found, err := s.sweepFound(ctx, done[0])
	if err != nil {
		return "", err
	}
	// The usual count is of the passes before, oldest first, leaving out those that were themselves almost empty: a row of
	// empty sweeps must not become the usual and read as a recovery.
	var before []int
	for _, id := range slices.Backward(done[1:]) { // done is newest first
		r, n, err := s.sweepFound(ctx, id)
		if err != nil {
			return "", err
		}
		if r != ranges || almostNone(n, before) {
			continue
		}
		before = append(before, n)
		before = before[max(0, len(before)-emptyHistory):]
	}
	if !almostNone(found, before) {
		return "", nil
	}
	usual := median(before)
	return fmt.Sprintf("The last sweep found %d devices; it usually finds about %d.", found, usual), nil
}

func median(counts []int) int {
	sorted := slices.Sorted(slices.Values(counts))
	return sorted[len(sorted)/2]
}

// almostNone says n devices are almost none next to the passes before.
func almostNone(n int, before []int) bool {
	if len(before) < 2 {
		return false
	}
	usual := median(before)
	return usual >= emptyUsual && n*emptyShare < usual
}

// sweepFound returns the ranges a pass swept (its steps) and how many hosts it found (its items).
func (s *Service) sweepFound(ctx context.Context, id string) (string, int, error) {
	var ranges sql.NullString
	var n int
	err := s.db.Reader().QueryRowContext(ctx, `SELECT
		(SELECT group_concat(name, ',') FROM (SELECT name FROM core_run_step WHERE run_id = ?1 ORDER BY name)),
		(SELECT count(*) FROM core_run_item WHERE run_id = ?1 AND subject_kind IN ('device', 'host'))`, id).Scan(&ranges, &n)
	if err != nil {
		return "", 0, fmt.Errorf("sensoractive: read what a sweep found: %w", err)
	}
	return ranges.String, n, nil
}

func (s *Service) snmpProblems(ctx context.Context) ([]health.Problem, bool, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT asset_id, last_status, COALESCE(last_answer_at, ''), COALESCE(last_checked_at, '')
		FROM sa_snmp_device WHERE last_status IN ('auth_failed', 'unknown_user', 'no_answer') ORDER BY asset_id`)
	if err != nil {
		return nil, false, fmt.Errorf("sensoractive: read the snmp devices: %w", err)
	}
	type row struct{ id, status, answered, checked string }
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.status, &r.answered, &r.checked); err != nil {
			_ = rows.Close()
			return nil, false, fmt.Errorf("sensoractive: read the snmp devices: %w", err)
		}
		list = append(list, r)
	}
	if err := rows.Close(); err != nil {
		return nil, false, fmt.Errorf("sensoractive: read the snmp devices: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("sensoractive: read the snmp devices: %w", err)
	}
	var out []health.Problem
	for _, r := range list {
		code := health.Code("snmp.refused")
		if r.status == sensorlink.SNMPStatusNoAnswer {
			answered, err1 := time.Parse(time.RFC3339Nano, r.answered)
			checked, err2 := time.Parse(time.RFC3339Nano, r.checked)
			if err1 != nil || err2 != nil || workingDays(answered.In(s.zone()), checked.In(s.zone())) < silentDays {
				continue // never answered, or not yet three working days of asking
			}
			code = "snmp.no_answer"
		}
		name := s.deviceLabel(ctx, r.id)
		out = append(out, health.Problem{Code: code, ObjectID: r.id, Object: name, Link: "/devices/" + r.id, Devices: []health.Device{{ID: r.id, Name: name}}})
	}
	return out, true, nil
}

// workingDays counts the Mondays to Fridays after the day of from, up to the day of to.
func workingDays(from, to time.Time) int {
	day := time.Date(from.Year(), from.Month(), from.Day(), 12, 0, 0, 0, from.Location())
	last := time.Date(to.Year(), to.Month(), to.Day(), 12, 0, 0, 0, to.Location())
	n := 0
	for day.Before(last) && n < silentDays {
		day = day.AddDate(0, 0, 1)
		if day.Weekday() != time.Saturday && day.Weekday() != time.Sunday {
			n++
		}
	}
	return n
}
