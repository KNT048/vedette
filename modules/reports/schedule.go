package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store"
)

// scheduleLimits is what the report's schedule allows: weekly or monthly, at any time, outside the scan window (a report is not a
// scan). A report covers a week or a month, so an interval or a single run would not match a period.
var scheduleLimits = schedule.Limits{Freqs: []schedule.Freq{schedule.Weekly, schedule.Monthly}, Windows: []schedule.WindowMode{schedule.WindowNone},
	Reason: "A report covers a week or a month."}

// ScheduleOwner is what the report registers with core/schedule (key reports.def:<id>). It is off until an administrator turns it on
// (a clean install sends nothing), Monday 08:00 in the organisation's zone by default. When it comes due nothing is mailed inside the
// schedule's transaction: Start marks the definition (send_due_at) and the send job mails it, because sending talks to a mail server.
func (s *Service) ScheduleOwner() schedule.Owner {
	return schedule.Owner{Module: ModuleID, Key: ScheduleOwnerKey, PerSubject: true, AdminOnly: true, Limits: scheduleLimits,
		Default: schedule.WeeklyAt("08:00", 1), DefaultOn: false,
		Subject: func(_ context.Context, id string) (bool, error) { return id == DefinitionID, nil },
		Start:   s.startSend}
}

// startSend marks the definition for the send job, inside the schedule's transaction. It skips, saying why, when there is no recipient
// or the email channel is not ready, so the schedule shows the reason instead of a failed send in the history.
func (s *Service) startSend(ctx context.Context, tx *sql.Tx, f schedule.Fire) (string, error) {
	var rec string
	err := tx.QueryRowContext(ctx, `SELECT recipients FROM rep_definition WHERE id = ?`, f.Subject).Scan(&rec)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("reports: reading the recipients: %w", err)
	}
	var to []string
	if rec != "" {
		if err := json.Unmarshal([]byte(rec), &to); err != nil {
			return "", fmt.Errorf("reports: reading the recipients: %w", err)
		}
	}
	if len(to) == 0 {
		return "", schedule.Fault("The report has no recipient. Add an email in Reports, Settings.")
	}
	if s.cfg.Mail == nil {
		return "", schedule.Fault("The email channel is not ready. Set it up in Settings, Alert channels.")
	}
	if ok, _ := s.cfg.Mail.Ready(ctx); !ok {
		return "", schedule.Fault("The email channel is not ready. Set it up in Settings, Alert channels.")
	}
	var by any // nil: the schedule
	if f.Trigger == run.Manual && f.By != "" && f.By != run.System {
		by = f.By
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rep_definition SET send_due_at = ?, send_by = ? WHERE id = ?`, ts(f.DueAt), by, f.Subject); err != nil {
		return "", fmt.Errorf("reports: marking the send: %w", err)
	}
	return "", nil
}

// catchUp is how late the job may still send a due time it found marked (the box or the module was off): once, and only within this
// window. A report that arrives days late would show the wrong period.
const catchUp = 24 * time.Hour

// retryAfter are the waits before a scheduled send that reached nobody is tried again.
var retryAfter = []time.Duration{5 * time.Minute, 30 * time.Minute, 2 * time.Hour}

// retry is a failed scheduled send whose due mark was put back.
type retry struct {
	due, row string // the mark, and the id of the history row its tries share
	tries    int
	next     time.Time
}

// RunPending is the body of the send job: every definition the schedule marked is unmarked, then sent (POST-2). The mark is
// cleared before the send, so a crash cannot send it twice. A scheduled send that reached nobody is marked again and tried
// after retryAfter, in the same history row; one that reached some recipients is not repeated.
func (s *Service) RunPending(ctx context.Context) error {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT id, send_due_at, send_by FROM rep_definition WHERE send_due_at IS NOT NULL`)
	if err != nil {
		return fmt.Errorf("reports: reading the due sends: %w", err)
	}
	type due struct {
		id, at string
		by     sql.NullString
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.at, &d.by); err != nil {
			_ = rows.Close()
			return fmt.Errorf("reports: reading the due sends: %w", err)
		}
		list = append(list, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("reports: reading the due sends: %w", err)
	}
	var errs []error
	for _, d := range list {
		r := s.retries[d.id]
		if r != nil && r.due != d.at { // the schedule came due again: a new report
			r = nil
			delete(s.retries, d.id)
		}
		if r != nil && s.clock().Before(r.next) {
			continue
		}
		var n int64
		err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE rep_definition SET send_due_at = NULL, send_by = NULL WHERE id = ? AND send_due_at = ?`, d.id, d.at)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("reports: clearing a due send: %w", err))
			continue
		}
		if n == 0 { // another run of the job took it
			continue
		}
		if at := parseTS(d.at); !at.IsZero() && s.clock().Sub(at) > catchUp {
			delete(s.retries, d.id)
			if r == nil { // a retry already left its failed row
				s.cfg.Log.WarnContext(ctx, "reports: a scheduled send is more than a day late and is dropped", "due", d.at)
				if err := s.recordDropped(ctx); err != nil {
					errs = append(errs, fmt.Errorf("reports: recording a dropped send: %w", err))
				}
			}
			continue
		}
		trigger, by := triggerSched, ""
		if d.by.Valid {
			trigger, by = triggerManual, d.by.String
		}
		if r == nil {
			r = &retry{due: d.at, row: store.NewID("rep")}
		} else {
			var sent int // a person sent it by hand while the retry waited
			if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM rep_history WHERE definition_id = ? AND status = 'sent' AND ts >= ?`,
				d.id, d.at).Scan(&sent); err != nil {
				errs = append(errs, fmt.Errorf("reports: reading the history: %w", err))
			} else if sent > 0 {
				delete(s.retries, d.id)
				continue
			}
		}
		item, err := s.send(ctx, trigger, by, r.row)
		if err != nil {
			errs = append(errs, err)
		}
		// An item with an error is a mail that went and was not recorded: never send that one again.
		failed := item.Status == "" && err != nil || item.Status == "failed" && (item.Error == nil || *item.Error != errSendPart)
		if trigger != triggerSched || !failed || r.tries >= len(retryAfter) {
			delete(s.retries, d.id)
			continue
		}
		r.next = s.clock().Add(retryAfter[r.tries])
		r.tries++
		if s.retries == nil {
			s.retries = map[string]*retry{}
		}
		s.retries[d.id] = r
		if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE rep_definition SET send_due_at = ? WHERE id = ? AND send_due_at IS NULL`, d.at, d.id)
			return err
		}); err != nil {
			errs = append(errs, fmt.Errorf("reports: keeping a send to try again: %w", err))
		}
	}
	return errors.Join(errs...)
}
