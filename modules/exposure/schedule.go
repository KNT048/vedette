package exposure

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
)

// The automatic scans of a target are the shared schedule ScheduleKey(id) (core/schedule) with the checks of exp_schedule_setting
// (autosettings.go). A target has none until an administrator sets them up on its page (PUT /exposure/tree/{id}/auto-scan, which saves
// both in one write): nothing gives a target a schedule by itself, not adding it, not a restart. Targets added before this release
// keep the schedule they were given. When the box's public IP changes, the new IP target takes over the schedule of the box's earlier
// IP target, with its safe checks only (carryAutoScan). The ticker starts a scan when it comes due, and "Run once now" of the schedule
// starts one at once: both are runs of the schedule (core_run.schedule_id) and use the automatic checks, whoever pressed.
//
// A due scan is queued like Scan now, as a run of the exposure lane, after the same checks of the stored state the status shows
// (scheduledBlock), and checked again right before it starts (the proof, the box's own IP, the safety block: runScan).

// The schedule's owner limits: an external scan of a target takes minutes to hours and loads its services, so it runs at most every
// MinScheduleMinutes, and only an administrator changes it (it decides what the box sends on its own).
const (
	MinScheduleMinutes = 6 * 60
	scheduleLimitWhy   = "An external scan can take hours and loads the target's services, so it runs at most every 6 hours."
)

// DefaultSchedule is the schedule the editor proposes when an administrator sets up automatic scans (the owner's default; nothing is
// saved with it by itself): weekly, Monday at 02:30, inside the box's scan window.
func DefaultSchedule() schedule.Rule { return schedule.WeeklyAt("02:30", 1).InWindow() }

// registerSchedules registers both schedule owners of the module: the targets' scans and the public IP detection. A service built
// with Schedules always has both. Without a schedule service no target is scanned by itself.
func (s *Service) registerSchedules() error {
	if s.cfg.Schedules == nil {
		return nil
	}
	if err := s.cfg.Schedules.Register(s.PublicIPScheduleOwner()); err != nil {
		return err
	}
	return s.cfg.Schedules.Register(schedule.Owner{
		Module: ModuleID, Key: ScheduleOwner, PerSubject: true, AdminOnly: true, Default: DefaultSchedule(),
		Limits: schedule.Limits{MinEveryMinutes: MinScheduleMinutes, Reason: scheduleLimitWhy},
		Subject: func(ctx context.Context, id string) (bool, error) {
			_, err := loadTarget(ctx, s.cfg.DB.Reader(), id)
			if errors.Is(err, ErrNotFound) {
				return false, nil
			}
			return err == nil, err
		},
		Start: s.startScheduled,
	})
}

// dropSchedule deletes the schedule of target id in tx (its runs stay).
func (s *Service) dropSchedule(ctx context.Context, tx *sql.Tx, id string) error {
	if s.cfg.Schedules == nil {
		return nil
	}
	return schedule.DeleteTx(ctx, tx, ScheduleKey(id))
}

// startScheduled is the Start of the targets' schedules, inside the schedule's transaction: it queues a scan of the target as a run
// of its schedule (trigger schedule, by the system; or manual, by the person who pressed Run once now) after the checks of the stored
// state (scheduledBlock, the same the status reads), or skips with the reason the person reads. A schedule nobody saved has no
// automatic scans to run. The checks that ask the network run when the scan starts, never here.
func (s *Service) startScheduled(ctx context.Context, tx *sql.Tx, f schedule.Fire) (string, error) {
	t, err := loadTarget(ctx, tx, f.Subject)
	if errors.Is(err, ErrNotFound) {
		return "", schedule.Skip("The target was deleted.")
	}
	if err != nil {
		return "", err
	}
	if f.ScheduleID == "" {
		return "", schedule.Skip("Automatic scans of " + t.Value + " are not set up. Set them up on its page, or start a scan there.")
	}
	now := s.clock()
	if why := s.scheduledBlock(ctx, t, now); why != "" {
		return "", schedule.Skip(why)
	}
	if _, live := s.activeRunTx(ctx, tx, t.ID); live {
		return "", schedule.Skip("A scan of " + t.Value + " was already queued or running.")
	}
	if last, ok := s.lastAsked(ctx, tx, t.ID); ok && now.Sub(last) < ScanEvery && !last.After(now) {
		return "", schedule.Skip(fmt.Sprintf("%s was scanned at %s, less than %d minutes before.", t.Value, s.momentText(last), int(ScanEvery.Minutes())))
	}
	by := f.By
	if f.Trigger == corerun.Schedule {
		by = corerun.System
	}
	return s.createScanRun(ctx, tx, t, f.Trigger, by, f.ScheduleID, SetAutomatic)
}

// scheduledBlock is why an automatic scan of t would not be queued now, from the stored state only ("" when it would): scanning not
// set up, the module off, and the target's own reasons (targetBlock). startScheduled skips with it and the status of the automatic
// scans shows it (autoScanOf); nothing here depends on the transaction of a due time (a live run, the last scan).
func (s *Service) scheduledBlock(ctx context.Context, t Target, now time.Time) string {
	_, why := s.scheduledBlockOf(ctx, t, now)
	return why
}

// scheduledBlockOf is scheduledBlock with the gate's reason when the block is the target's proof or confirmation ("" otherwise).
func (s *Service) scheduledBlockOf(ctx context.Context, t Target, now time.Time) (BlockedReason, string) {
	if s.scanRunner() == nil || s.cfg.Runs == nil {
		return "", "Scanning is not set up on this box."
	}
	s.runMu.Lock()
	off := s.off || s.closed
	s.runMu.Unlock()
	if off {
		return "", "Its module is off."
	}
	return s.targetBlockOf(ctx, t, now)
}

// targetBlock is the part of scheduledBlock that is the target's own: switched off, its proof or confirmation (the gate's own
// refusal), its address on the shared exclusion list (or the list unreadable), its settings unreadable. ScheduledTargets reads it too.
func (s *Service) targetBlock(ctx context.Context, t Target, now time.Time) string {
	_, why := s.targetBlockOf(ctx, t, now)
	return why
}

func (s *Service) targetBlockOf(ctx context.Context, t Target, now time.Time) (BlockedReason, string) {
	if !t.Enabled {
		return "", t.Value + " is switched off, so it is not scanned."
	}
	if r := t.blocked(now); r != "" {
		var ae *APIError
		if errors.As(s.refusal(t, r, now), &ae) {
			return r, ae.Message
		}
		return r, t.Value + " cannot be scanned now."
	}
	if err := s.checkSafety(ctx, t); err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			return "", ae.Message
		}
		return "", t.Value + " cannot be scanned now."
	}
	if t.Deep.Problem != nil {
		return "", errSettingsUnreadable(t).Message
	}
	return "", ""
}

// scanSpec is the run of a scan of t.
func scanSpec(t Target, trigger corerun.Trigger, by, scheduleID string) corerun.Spec {
	return corerun.Spec{Module: ModuleID, Kind: RunKind, Title: "External scan of " + t.Value,
		Trigger: trigger, RequestedBy: by, ScheduleID: scheduleID, Subject: &corerun.Subject{Kind: "target", ID: t.ID, Label: t.Value}}
}

// createScanRun creates, in tx, the run of a scan of t with its exp_scan row; the run starts when the lane is free. set is the
// settings it uses, kept with the run (exp_scan.auto): a run its schedule queued stays automatic even when the schedule goes first.
func (s *Service) createScanRun(ctx context.Context, tx *sql.Tx, t Target, trigger corerun.Trigger, by, scheduleID string, set ScanSet) (string, error) {
	runID, err := s.cfg.Runs.CreateTx(ctx, tx, scanSpec(t, trigger, by, scheduleID))
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exp_scan (run_id, target_id, mode, auto) VALUES (?, ?, ?, ?)`, runID, t.ID, modeWord(t.mode()), boolInt(set == SetAutomatic)); err != nil {
		return "", fmt.Errorf("recording the scan: %w", err)
	}
	return runID, nil
}

// ScheduledTarget is a target the box scans by itself when its schedule comes due, and whether that scan runs OpenVAS.
type ScheduledTarget struct {
	ID      string
	OpenVAS bool // its automatic scan keeps OpenVAS: runMode of the automatic set
}

// ScheduledTargets lists the targets whose schedule would queue a scan now (targetBlock: switched on, proved, the proof not expired,
// the commitment of the current version, not on the exclusion list, settings that can be read); each with whether its automatic scan
// keeps OpenVAS. The schedule itself (on, paused, its next start in the window) is the shared schedule ScheduleKey(id), read by the caller.
// Settings › Scanning reads it for the next run of the zap and openvas cards.
func (s *Service) ScheduledTargets(ctx context.Context) ([]ScheduledTarget, error) {
	ts, err := listTargets(ctx, s.cfg.DB.Reader())
	if err != nil {
		return nil, fmt.Errorf("exposure: the scheduled targets: %w", err)
	}
	now := s.clock()
	out := []ScheduledTarget{}
	for _, t := range ts {
		if s.targetBlock(ctx, t, now) != "" {
			continue
		}
		out = append(out, ScheduledTarget{ID: t.ID, OpenVAS: runMode(t, SetAutomatic).OpenVAS})
	}
	return out, nil
}
