package reports

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
)

func (e *env) markDue() {
	e.t.Helper()
	mustNoErr(e.t, e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := e.svc.startSend(e.ctx(), tx, schedule.Fire{OwnerKey: ScheduleKey(DefinitionID), Subject: DefinitionID, Trigger: run.Schedule, By: run.System, DueAt: e.clock.Now()})
		return err
	}))
}

func (e *env) scheduleOn() {
	e.t.Helper()
	mustNoErr(e.t, e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO core_schedule (id, owner_module, owner_key, enabled, freq, weekdays, at_time, tz, window_mode, updated_by, updated_at)
			VALUES ('sch-r', 'reports', ?, 1, 'weekly', '[1]', '08:00', 'org', 'none', 'system', '2026-01-01T00:00:00.000Z')`, ScheduleKey(DefinitionID))
		return err
	}))
}

func (e *env) notSent() int {
	e.t.Helper()
	got, known, err := e.svc.HealthChecks()[0].Run(e.ctx())
	if err != nil || !known {
		e.t.Fatal(known, err)
	}
	return len(slices.DeleteFunc(got, func(p health.Problem) bool { return p.Unknown }))
}

// A scheduled send that reaches nobody is tried again in the same history row, and reported once no try is left.
func TestAFailedScheduledSendIsTriedAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	e.saveRecipients("boss@acme.example")
	e.scheduleOn()
	e.mail.err = errors.New("connection refused")
	e.markDue()
	mustNoErr(t, e.svc.RunPending(e.ctx()))
	mustNoErr(t, e.svc.RunPending(e.ctx())) // not yet
	if e.notSent() != 0 {
		t.Fatal("reported while a retry waits")
	}
	// What was told before stays open meanwhile: the check says it does not know.
	if got, _, err := e.svc.HealthChecks()[0].Run(e.ctx()); err != nil || len(got) != 1 || !got[0].Unknown {
		t.Fatalf("while a retry waits: %+v, %v", got, err)
	}
	for _, wait := range retryAfter {
		e.clock.Advance(wait)
		mustNoErr(t, e.svc.RunPending(e.ctx()))
	}
	if n := e.count(`SELECT count(*) FROM rep_history WHERE status = 'failed'`); n != 1 {
		t.Fatalf("history rows = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'report.send'`); n != 1+len(retryAfter) {
		t.Fatalf("tries = %d", n)
	}
	if e.notSent() != 1 || e.count(`SELECT count(*) FROM rep_definition WHERE send_due_at IS NOT NULL`) != 0 {
		t.Fatal("not reported after the last try")
	}

	// the next one goes through on its second try
	e.clock.Advance(7 * 24 * time.Hour)
	e.markDue()
	mustNoErr(t, e.svc.RunPending(e.ctx()))
	e.mail.err = nil
	e.clock.Advance(retryAfter[0])
	mustNoErr(t, e.svc.RunPending(e.ctx()))
	if e.mail.count() != 1 || e.notSent() != 0 || e.count(`SELECT count(*) FROM rep_history`) != 2 {
		t.Fatalf("sends %d, problems %d", e.mail.count(), e.notSent())
	}
}

// A due time found too late is in the history, and reported.
func TestADroppedSendIsKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	e.saveRecipients("boss@acme.example")
	e.scheduleOn()
	if e.notSent() != 0 {
		t.Fatal("a new schedule")
	}
	e.markDue()
	e.clock.Advance(48 * time.Hour)
	mustNoErr(t, e.svc.RunPending(e.ctx()))
	list, err := e.svc.History(e.ctx())
	mustNoErr(t, err)
	if len(list) != 1 || list[0].Status != "failed" || *list[0].Error != errLate || e.mail.count() != 0 || e.notSent() != 1 {
		t.Fatalf("history = %+v", list)
	}
}

func TestASkippedScheduledReportIsReported(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.scheduleOn()
	mustNoErr(t, e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `UPDATE core_schedule SET fault_streak = 1, skip_fault = 1, last_skip_reason = 'The email channel is not ready.', last_skip_at = '2026-01-01T00:00:00.000Z'`)
		return err
	}))
	if e.notSent() != 1 {
		t.Fatal("a skip for a fault is not reported")
	}
}

// A mail that went out and could not be written to the history is not mailed again.
func TestASentReportThatCannotBeRecordedIsNotMailedAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	e.saveRecipients("boss@acme.example")
	e.scheduleOn()
	mustNoErr(t, e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `CREATE TRIGGER rep_history_full BEFORE INSERT ON rep_history BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
		return err
	}))
	e.markDue()
	if err := e.svc.RunPending(e.ctx()); err == nil {
		t.Fatal("the failed write is not said")
	}
	for _, wait := range retryAfter {
		e.clock.Advance(wait)
		mustNoErr(t, e.svc.RunPending(e.ctx()))
	}
	if n := e.mail.count(); n != 1 {
		t.Fatalf("mails = %d", n)
	}
}
