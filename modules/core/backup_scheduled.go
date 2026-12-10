package core

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/apierr"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/host/api"
)

// Scheduled backups (S-CORE-1): a box whose administrator never presses Download backup still has a recent copy on the box to
// restore from. The schedule is a core/schedule owner (BackupScheduleOwner, by default every day at 03:00 in the organization's
// zone, at any hour: it is not a scan); each due time queues a run of its own lane (BackupRunKind), so it shows on the Runs tab with
// its log. The run makes what Download backup makes (makeBackup), but as a backup of kind scheduled: the host keeps it with the
// decryption key (a restore on this box is then complete), never lets it leave the box, and keeps the newest 7 in a group of their
// own (host-api 6.11). Nothing leaves the box: there is no other destination.
//
// A failed run says why on its run page, and the administrators' alert channels get one alert for it; the first backup that works
// after a failure sends one "scheduled backups work again". The notice ids are made of the run ids, so the same failure is never
// told twice; notify being off loses the notice and never the backup.

// BackupScheduleKey is the owner key of the scheduled backup in core/schedule.
const BackupScheduleKey = "core.backup"

// BackupRunKind is the core_run.kind of a scheduled backup; it has a lane of its own.
const BackupRunKind = "backup"

const (
	coreModule      = "core"
	backupRunLane   = "backup"
	backupRunTitle  = "Backup of the box's data"
	scheduledLabel  = "Scheduled backup"
	backupWaitPoll  = 15 * time.Second // how often a scheduled backup that waits for an update, an OS install or a restore looks again
	backupRunsAsked = 20               // the latest backup runs read for the status and for the run before this one
)

// backupLimits: every day or every week at a time, at any hour. The box keeps the newest 7 scheduled backups.
var backupLimits = schedule.Limits{Freqs: []schedule.Freq{schedule.Daily, schedule.Weekly}, Windows: []schedule.WindowMode{schedule.WindowNone},
	Reason: "The box keeps the last 7 scheduled backups, so a daily backup covers a week."}

// BackupScheduleOwner is what core registers with core/schedule on a box with the operating system helper: on by default,
// every day at 03:00. Register BackupRunKind on the run manager too.
func (h *OSHandlers) BackupScheduleOwner() schedule.Owner {
	return schedule.Owner{Module: coreModule, Key: BackupScheduleKey, AdminOnly: true, Limits: backupLimits,
		Default: schedule.DailyAt("03:00"), DefaultOn: true, Start: h.startScheduledBackup}
}

// BackupRunKind is the kind of run of a scheduled backup: one lane of its own, so it never waits behind a scan.
func (h *OSHandlers) BackupRunKind() corerun.Kind {
	return corerun.Kind{Module: coreModule, Name: BackupRunKind, Lane: backupRunLane, Run: h.runScheduledBackup}
}

// startScheduledBackup queues the backup run inside the schedule's transaction. While a software update, an OS install or a
// restore runs, the due time is held (it starts as soon as that ends): those restart core or replace its data, and an update
// makes a backup of its own.
func (h *OSHandlers) startScheduledBackup(ctx context.Context, tx *sql.Tx, f schedule.Fire) (string, error) {
	if h.host == nil || h.runMgr == nil {
		return "", schedule.Skip("This install has no operating system helper, so it keeps no backups.")
	}
	if why := h.backupHeld(ctx); why != "" {
		return "", schedule.Hold(why)
	}
	by := f.By
	if by == "" {
		by = corerun.System
	}
	return h.runMgr.CreateTx(ctx, tx, corerun.Spec{Module: coreModule, Kind: BackupRunKind, Title: backupRunTitle, Trigger: f.Trigger, RequestedBy: by, ScheduleID: f.ScheduleID})
}

// backupHeld is why a backup cannot start now, from what core has recorded (no host call: the schedule's transaction is open);
// "" when nothing holds it. An install run this process has not read yet is found by the run itself (waitBackupTurn).
func (h *OSHandlers) backupHeld(ctx context.Context) string {
	if h.updateRunning(ctx) {
		return "A Vedette update is running; the backup starts when it ends."
	}
	if h.restoreRunning(ctx) {
		return "A backup is being restored; the backup starts when it ends."
	}
	h.runMu.Lock()
	installing := h.run != nil && h.run.running()
	h.runMu.Unlock()
	if installing {
		return "An operating system update is running; the backup starts when it ends."
	}
	return ""
}

// runScheduledBackup is the work of a backup run: wait for its turn, make the backup, tell the administrators how it went. A
// failure ends the run failed with a reason fit for its page; a stop (a person, or the box stopping) is not a failure to tell.
func (h *OSHandlers) runScheduledBackup(ctx context.Context, x *corerun.Exec) (corerun.Result, error) {
	r, err := x.Run(ctx)
	if err != nil {
		return corerun.Result{}, err
	}
	var res api.BackupResult
	for {
		if err := h.waitBackupTurn(ctx, x); err != nil {
			return corerun.Result{}, err
		}
		_ = x.Log(ctx, corerun.Info, "Copying the database and the decryption key")
		res, err = h.scheduledBackup(ctx, r.RequestedBy)
		h.dlMu.Unlock() // waitBackupTurn took it: no download started while this backup was made
		// An update, an OS install or a restore that took the helper while the database was being copied is not a failure:
		// the backup waits for it, as it would have had that work started a moment earlier.
		if err != nil && ctx.Err() == nil && isBusy(err) && h.heldNow(ctx) {
			continue
		}
		break
	}
	if err != nil {
		if ctx.Err() != nil {
			return corerun.Result{}, context.Cause(ctx)
		}
		reason := backupFailure(err)
		_ = x.Log(ctx, corerun.Error, reason)
		h.tellBackupFailed(ctx, x.ID(), reason)
		return corerun.Result{Status: corerun.Failed, Error: reason}, nil
	}
	_ = x.Log(ctx, corerun.Info, fmt.Sprintf("Kept on the box: %.1f MB, listed under Backups on this box as Scheduled", float64(res.Size)/1e6))
	h.tellBackupWorks(ctx, x.ID())
	return corerun.Result{}, nil
}

// isBusy reports whether err is the helper's or core's "busy" refusal.
func isBusy(err error) bool {
	ae, ok := apierr.As(err)
	return ok && ae.Code == codeBusy
}

// heldNow reports whether an update, an OS install or a restore holds the backup now (backupHeld, or an install run this process
// had not read yet).
func (h *OSHandlers) heldNow(ctx context.Context) bool { return h.backupHeld(ctx) != "" || h.busy(ctx) }

// waitBackupTurn returns once nothing holds the backup, with dlMu held (the caller unlocks it), or with the cause of ctx ending.
// It says in the run's log what it waits for, once per reason.
func (h *OSHandlers) waitBackupTurn(ctx context.Context, x *corerun.Exec) error {
	told := ""
	for {
		why := h.backupHeld(ctx)
		if why == "" && h.busy(ctx) { // an install run this process had not read yet
			why = "An operating system update is running; the backup starts when it ends."
		}
		if why == "" {
			if h.dlMu.TryLock() {
				return nil
			}
			why = "A backup is being downloaded; this one starts when it is made."
		}
		if why != told {
			_ = x.Log(ctx, corerun.Info, why)
			told = why
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(h.backupWait):
		}
	}
}

// scheduledBackup makes the backup, audited as data.backup_scheduled by who asked (the system, or the person who pressed Run now).
func (h *OSHandlers) scheduledBackup(ctx context.Context, by string) (api.BackupResult, error) {
	c := systemCaller
	if by != "" && by != corerun.System {
		c = caller{Principal: server.Principal{Email: by}}
	}
	var res api.BackupResult
	err := h.act(ctx, c, false, "data.backup_scheduled", "backup", "database and decryption key, kept on the box", func(id, actor string) error {
		var err error
		res, err = h.makeBackup(ctx, api.BackupCreateArgs{Kind: "scheduled", IncludeSecrets: true, Label: scheduledLabel}, true, id, actor)
		return err
	})
	return res, err
}

// backupFailure is the reason of a failed backup in words: the message of an API error (each says what to do), else a plain line.
func backupFailure(err error) string {
	if ae, ok := apierr.As(err); ok && ae.Message != "" {
		return ae.Message
	}
	return "The backup could not be made. The details are in the box log."
}

// ---- telling the administrators ----

// tellBackupFailed sends the one alert of a failed backup run. When the backup run before it failed for the same reason, the
// administrators were told already and nothing they did changed it: no new alert until a backup works or the reason changes (a
// helper older than core, or a full disk, would otherwise send the same alert every night). The Data page keeps showing it.
func (h *OSHandlers) tellBackupFailed(ctx context.Context, runID, reason string) {
	if prev, err := h.previousBackupRun(ctx, runID); err == nil && prev != nil && prev.Status == corerun.Failed && prev.Error != nil && *prev.Error == reason {
		h.log.InfoContext(ctx, "core: the scheduled backup failed again for the same reason; the administrators were told already", "run", runID)
		return
	}
	h.sendAlert(ctx, "core-backup-failed-"+runID, "A scheduled backup failed",
		"The scheduled backup of "+h.auditStamp(ctx, h.now())+" failed: "+reason+" The box still has its earlier backups (Settings, Data and backups). Until a backup works, a restore goes back to the last one that did.")
}

// tellBackupWorks sends "scheduled backups work again" when the backup run before this one (a person's stop and a restart do not
// count) failed. Its id is made of the failed run's id, so it is sent once for that failure.
func (h *OSHandlers) tellBackupWorks(ctx context.Context, runID string) {
	prev, err := h.previousBackupRun(ctx, runID)
	if err != nil {
		h.log.WarnContext(ctx, "core: the backup run before this one could not be read; no recovery notice", "error", err)
		return
	}
	if prev == nil || prev.Status != corerun.Failed {
		return
	}
	h.sendAlert(ctx, "core-backup-works-"+prev.ID, "Scheduled backups work again",
		"The scheduled backup of "+h.auditStamp(ctx, h.now())+" was made and is kept on the box (Settings, Data and backups).")
}

// sendAlert hands a notice to Alert. Notify being off, or any error, is only logged: the backup is what matters.
func (h *OSHandlers) sendAlert(ctx context.Context, id, title, text string) {
	if h.alert == nil {
		return
	}
	if err := h.alert(store.Detach(ctx), id, title, text); err != nil {
		h.log.WarnContext(ctx, "core: the notice about scheduled backups was not sent", "notice", id, "error", err)
	}
}

// previousBackupRun is the latest ended backup run other than runID that is done or failed; nil when there is none.
func (h *OSHandlers) previousBackupRun(ctx context.Context, runID string) (*corerun.Run, error) {
	runs, _, err := h.runMgr.List(ctx, corerun.Filter{Module: coreModule, Kind: BackupRunKind, Limit: backupRunsAsked})
	if err != nil {
		return nil, err
	}
	for i := range runs {
		if runs[i].ID != runID && (runs[i].Status == corerun.Done || runs[i].Status == corerun.Failed) {
			return &runs[i], nil
		}
	}
	return nil, nil
}

// ---- status on the Data page ----

// scheduledStatus is what the Data page says about scheduled backups.
type scheduledStatus struct {
	// Last is the newest scheduled backup the helper keeps; nil when there is none.
	Last *api.Backup
	// Failed is the latest backup run when it failed (nothing worked since); nil otherwise.
	Failed *corerun.Run
}

// backupStatus reads the scheduled backup status: the newest scheduled backup in the host's list bl, and the latest ended backup run
// when it failed. A run manager that cannot be read only leaves the failure out.
func (h *OSHandlers) backupStatus(ctx context.Context, bl api.BackupList) scheduledStatus {
	var st scheduledStatus
	for i, b := range bl.Backups {
		if b.Kind == "scheduled" && (st.Last == nil || b.CreatedAt.After(st.Last.CreatedAt)) {
			st.Last = &bl.Backups[i]
		}
	}
	if h.runMgr == nil {
		return st
	}
	prev, err := h.previousBackupRun(ctx, "")
	if err != nil {
		h.log.WarnContext(ctx, "core: the backup runs could not be read", "error", err)
		return st
	}
	if prev != nil && prev.Status == corerun.Failed {
		st.Failed = prev
	}
	return st
}

// hostOutdatedMsg is the reason of a scheduled backup that a helper older than core refused (it does not know the kind).
const hostOutdatedMsg = "The operating system helper on this box is older than Vedette and cannot make scheduled backups. Update Vedette (Settings, Updates); the next scheduled backup then works."
