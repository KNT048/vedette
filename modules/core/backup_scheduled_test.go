package core_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/core"
)

// Scheduled backups through the real stack: the schedule owner queues a run, the run makes a backup of kind scheduled through
// the in-process vedette-host, a failure ends the run failed with a reason and one alert, the next backup that works sends one
// "work again", and the Data page reads it all from GET /core/data/backups.

// fire calls the owner's Start inside a transaction, as the schedule's ticker does when the schedule comes due.
func (e *osEnv) fire(t *testing.T) (string, error) {
	t.Helper()
	o := e.handler.BackupScheduleOwner()
	var id string
	err := e.env.DB.Write(t.Context(), func(tx *sql.Tx) error {
		var err error
		id, err = o.Start(t.Context(), tx, schedule.Fire{OwnerKey: core.BackupScheduleKey, Trigger: corerun.Schedule, By: corerun.System, DueAt: e.clock.Now(), Rule: o.Default})
		return err
	})
	return id, err
}

// ended waits for run id to end and returns it.
func (e *osEnv) ended(t *testing.T, id string) corerun.Run {
	t.Helper()
	var r corerun.Run
	eventuallyOS(t, "the backup run to end", func() bool {
		var err error
		r, err = e.runs.Read(t.Context(), id)
		return err == nil && r.Status.Ended()
	})
	return r
}

func (e *osEnv) sentAlerts() []string {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	return slices.Clone(e.alerts)
}

func TestScheduledBackupOwnerIsDailyAt3AndAdminOnly(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{scheduled: true})
	o := e.handler.BackupScheduleOwner()
	if o.Key != core.BackupScheduleKey || o.Module != "core" || !o.AdminOnly || !o.DefaultOn || o.PerSubject {
		t.Fatalf("owner %+v", o)
	}
	if o.Default.Freq != schedule.Daily || o.Default.At == nil || *o.Default.At != "03:00" || o.Default.Window != schedule.WindowNone {
		t.Errorf("default rule %+v", o.Default)
	}
	if !slices.Equal(o.Limits.Freqs, []schedule.Freq{schedule.Daily, schedule.Weekly}) || !slices.Equal(o.Limits.Windows, []schedule.WindowMode{schedule.WindowNone}) || o.Limits.Reason == "" {
		t.Errorf("limits %+v", o.Limits)
	}
	if k := e.handler.BackupRunKind(); k.Module != "core" || k.Name != core.BackupRunKind || k.Lane != "backup" {
		t.Errorf("kind %+v", k)
	}
}

func TestScheduledBackupRunFailureAlertsOnceAndTheNextSuccessSaysItWorksAgain(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{scheduled: true})
	e.alertErr = errors.New("notify is off") // a notice that cannot be sent never breaks the backup

	// the schedule comes due: a run, which makes a scheduled backup with the key, kept on the box only
	id, err := e.fire(t)
	if err != nil || id == "" {
		t.Fatalf("start: %q %v", id, err)
	}
	if r := e.ended(t, id); r.Status != corerun.Done || r.Module != "core" || r.Kind != core.BackupRunKind || r.Trigger != corerun.Schedule {
		t.Fatalf("run %+v", r)
	}
	bl, err := e.hh.Client.StateBackups(t.Context())
	if err != nil || len(bl.Backups) != 1 || bl.Backups[0].Kind != "scheduled" || !bl.Backups[0].IncludesSecrets || bl.Backups[0].Downloadable {
		t.Fatalf("backups = %+v %v", bl, err)
	}
	if d := e.snapshotDirs(); len(d) != 0 {
		t.Errorf("snapshot directories left after the run: %v", d)
	}
	if got := e.actions(); countAction(got, "data.backup_scheduled") != 1 {
		t.Errorf("audit rows: %v", got)
	}
	r := e.admin.get("/core/data/backups")
	if r.Code != 200 || getVal(r, "scheduled", "last") == nil || getVal(r, "scheduled", "failure") != nil || getVal(r, "backups") == nil {
		t.Fatalf("GET /core/data/backups = %d %s", r.Code, r.Raw)
	}
	if k := getArr(r, "backups"); len(k) != 1 || k[0].(map[string]any)["kind"] != "scheduled" {
		t.Errorf("the Restore list: %s", r.Raw)
	}
	if a := e.sentAlerts(); len(a) != 0 {
		t.Fatalf("alerts after a backup that worked: %v", a)
	}

	// the disk is full: the run fails with the reason, one alert names it, the snapshot goes
	e.free.Store(0)
	failed, err := e.fire(t)
	if err != nil {
		t.Fatal(err)
	}
	fr := e.ended(t, failed)
	if fr.Status != corerun.Failed || fr.Error == nil || !strings.Contains(*fr.Error, "not enough free disk space") {
		t.Fatalf("failed run %+v", fr)
	}
	if a := e.sentAlerts(); !slices.Equal(a, []string{"core-backup-failed-" + failed}) {
		t.Fatalf("alerts after a failure: %v", a)
	}
	if d := e.snapshotDirs(); len(d) != 0 {
		t.Errorf("snapshot directories left after a failed run: %v", d)
	}
	if got := e.actions(); countAction(got, "data.backup_scheduled_failed") != 1 {
		t.Errorf("audit rows: %v", got)
	}
	r = e.admin.get("/core/data/backups")
	if getVal(r, "scheduled", "failure", "run_id") != failed || !strings.Contains(r.str("scheduled", "failure", "reason"), "free disk space") || getVal(r, "scheduled", "last") == nil {
		t.Fatalf("status after a failure: %s", r.Raw)
	}

	// still full the next night: the run fails for the same reason, and the administrators, told already, get no new alert
	failed2, err := e.fire(t)
	if err != nil {
		t.Fatal(err)
	}
	if fr := e.ended(t, failed2); fr.Status != corerun.Failed {
		t.Fatalf("second failed run %+v", fr)
	}
	if a := e.sentAlerts(); !slices.Equal(a, []string{"core-backup-failed-" + failed}) {
		t.Fatalf("alerts after the same failure again: %v", a)
	}

	// the disk has room again: the next backup works and says so once; the one after says nothing
	e.free.Store(100 << 30)
	ok, err := e.fire(t)
	if err != nil {
		t.Fatal(err)
	}
	if r := e.ended(t, ok); r.Status != corerun.Done {
		t.Fatalf("run after the failure %+v", r)
	}
	want := []string{"core-backup-failed-" + failed, "core-backup-works-" + failed2}
	if a := e.sentAlerts(); !slices.Equal(a, want) {
		t.Fatalf("alerts after the recovery: %v", a)
	}
	again, err := e.fire(t)
	if err != nil {
		t.Fatal(err)
	}
	e.ended(t, again)
	if a := e.sentAlerts(); !slices.Equal(a, want) {
		t.Fatalf("a second backup that worked sent a notice: %v", a)
	}
	if r := e.admin.get("/core/data/backups"); getVal(r, "scheduled", "failure") != nil {
		t.Fatalf("the failure is still shown after backups worked again: %s", r.Raw)
	}
}

func TestScheduledBackupIsHeldWhileAnUpdateRuns(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{scheduled: true})
	running := `{"id":"upd-1","action":"apply","component":"software","to":"1.2.0","status":"running","steps":[],"started_at":"2026-11-09T11:59:00Z","user":"system","actor":"system"}`
	e.setting("core_update_run", running)

	// the due time is held, not used up: no run
	_, err := e.fire(t)
	var held *schedule.HoldError
	if !errors.As(err, &held) || !strings.Contains(held.Reason, "update") {
		t.Fatalf("start while an update runs: %v", err)
	}
	if runs, n, err := e.runs.List(t.Context(), corerun.Filter{Module: "core", Kind: core.BackupRunKind}); err != nil || n != 0 {
		t.Fatalf("runs while held: %v %d %v", runs, n, err)
	}

	// a run already queued when the update starts waits for it, then makes the backup
	id, err := e.runs.Create(t.Context(), corerun.Spec{Module: "core", Kind: core.BackupRunKind, Title: "Backup", Trigger: corerun.Manual, RequestedBy: "admin@acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	eventuallyOS(t, "the run to say it waits for the update", func() bool {
		d, err := e.runs.Get(t.Context(), id)
		return err == nil && slices.ContainsFunc(d.Log, func(l corerun.LogLine) bool { return strings.Contains(l.Text, "update is running") })
	})
	if bl, err := e.hh.Client.StateBackups(t.Context()); err != nil || len(bl.Backups) != 0 {
		t.Fatalf("a backup was made while the update ran: %+v %v", bl, err)
	}
	e.setting("core_update_run", strings.Replace(running, `"running"`, `"done"`, 1))
	if r := e.ended(t, id); r.Status != corerun.Done {
		t.Fatalf("run after the update %+v", r)
	}
	if bl, err := e.hh.Client.StateBackups(t.Context()); err != nil || len(bl.Backups) != 1 || bl.Backups[0].Kind != "scheduled" {
		t.Fatalf("backups = %+v %v", bl, err)
	}
	// a person's Run now is audited under their name
	if !slices.Contains(e.auditUsers("data.backup_scheduled"), "admin@acme.example") {
		t.Error("the backup a person started is not audited under their name")
	}
	if _, err := e.fire(t); err != nil {
		t.Fatalf("start after the update: %v", err)
	}
}

// newScheduledHookEnv wires scheduled backups on a core that talks to a hookHost.
func newScheduledHookEnv(t *testing.T) (*osEnv, *hookHost) {
	t.Helper()
	hh := &hookHost{}
	e := newOSEnv(t, osOpts{host: hh, scheduled: true})
	hh.real.Store(e.hh.Client)
	return e, hh
}

// A helper older than core refuses the kind it does not know: the run says to update Vedette, not "could not do this", and the
// same cause the next night sends no second alert.
func TestScheduledBackupOnAnOlderHelperSaysToUpdateAndAlertsOnce(t *testing.T) {
	t.Parallel()
	e, hh := newScheduledHookEnv(t)
	hh.onBackupCreate = func(ctx context.Context, args api.BackupCreateArgs, requestID, actor string) (api.Run, error) {
		if args.Kind == "scheduled" {
			return api.Run{}, &hostclient.Error{Status: 400, Code: api.CodeInvalidArgs, Message: "kind: must be manual, pre_update, pre_os_update or pre_restore"}
		}
		return hh.h().BackupCreate(ctx, args, requestID, actor)
	}
	var ids []string
	for range 2 {
		id, err := e.fire(t)
		if err != nil {
			t.Fatal(err)
		}
		r := e.ended(t, id)
		if r.Status != corerun.Failed || r.Error == nil || !strings.Contains(*r.Error, "older than Vedette") || !strings.Contains(*r.Error, "Update Vedette") {
			t.Fatalf("run on an older helper %+v", r)
		}
		ids = append(ids, id)
	}
	if a := e.sentAlerts(); !slices.Equal(a, []string{"core-backup-failed-" + ids[0]}) {
		t.Fatalf("alerts: %v", a)
	}
	if d := e.snapshotDirs(); len(d) != 0 {
		t.Errorf("snapshot directories left: %v", d)
	}
}

// An update that takes the helper while the database is being copied makes the backup wait for it, not fail: no alert, and the
// night's backup is made once the update is over.
func TestScheduledBackupWaitsForAnUpdateThatStartsDuringIt(t *testing.T) {
	t.Parallel()
	e, hh := newScheduledHookEnv(t)
	running := `{"id":"upd-2","action":"apply","component":"software","to":"1.2.0","status":"running","steps":[],"started_at":"2026-11-09T11:59:00Z","user":"system","actor":"system"}`
	var first atomic.Bool
	hh.onBackupCreate = func(ctx context.Context, args api.BackupCreateArgs, requestID, actor string) (api.Run, error) {
		if first.CompareAndSwap(false, true) { // the update took the helper a moment before this backup asked
			e.setting("core_update_run", running) //nolint:contextcheck // a test helper that writes with the test's own context
			return api.Run{}, &hostclient.Error{Status: 409, Code: api.CodeBusy, Message: "busy", RunID: "upd-run"}
		}
		return hh.h().BackupCreate(ctx, args, requestID, actor)
	}
	id, err := e.fire(t)
	if err != nil {
		t.Fatal(err)
	}
	eventuallyOS(t, "the run to say it waits for the update", func() bool {
		d, err := e.runs.Get(t.Context(), id)
		return err == nil && slices.ContainsFunc(d.Log, func(l corerun.LogLine) bool { return strings.Contains(l.Text, "update is running") })
	})
	e.setting("core_update_run", strings.Replace(running, `"running"`, `"done"`, 1))
	if r := e.ended(t, id); r.Status != corerun.Done {
		t.Fatalf("run %+v", r)
	}
	if a := e.sentAlerts(); len(a) != 0 {
		t.Fatalf("alerts: %v", a)
	}
	if bl, err := e.hh.Client.StateBackups(t.Context()); err != nil || len(bl.Backups) != 1 || bl.Backups[0].Kind != "scheduled" {
		t.Fatalf("backups = %+v %v", bl, err)
	}
}
