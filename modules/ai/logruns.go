package ai

// The queue and the results of the AI watch and the AI check (table ai_log_run): the only ledger of the two jobs. A row waits until it is
// due, runs alone (one run of these jobs at a time), and ends done, failed or dropped. There is one waiting row per kind and subject, so
// asking again moves it. A result holds references to stored lines and at most a few sentences of the model, never a line.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// The kinds of run: a look at what is new, a second run that looks for the harmless explanation of a finding, the check of an incident,
// and the test of a model. The run that learns to read a device is runLearn (loglearn.go).
const (
	runWatch   = "watch"
	runConfirm = "confirm"
	runCheck   = "check"
	runTest    = "test"
)

// The states of a run.
const (
	runWaiting = "waiting"
	runRunning = "running"
	runDone    = "done"
	runFailed  = "failed"
	runDropped = "dropped"
)

// Why a run waits again, failed or was dropped (ai_log_run.reason). The first are what retryLogRun is told (logRunCause).
const (
	causeTransient = "transient"        // a failure that may pass: the provider, the network, the box
	causeTimeout   = "timeout"          // the model did not answer in time
	causeBadAnswer = "bad_answer"       // the answer could not be used
	causeReadsLess = "reads_too_little" // the model cut the prompt: no later try reads more
	causeNotSent   = "not_sent"         // nothing was sent (budget, pause): not a try

	reasonTooSlow  = "too_slow" // two timeouts in a row
	reasonRestart  = "restart"  // the box stopped while it ran
	reasonReplaced = "replaced" // another row of the same kind and subject took its place
)

const (
	// maxDueAhead is the furthest ahead a run is ever queued. A waiting row due later than that was queued before the clock was set back,
	// and counts as due.
	maxDueAhead = 2 * time.Hour
	// retryFor is how long a failure that may pass is tried again, from the first try.
	retryFor = 6 * time.Hour
	// badAnswerWait is the wait before the one more try of an answer that could not be used, notSentWait before a run that sent nothing
	// is looked at again.
	badAnswerWait = 2 * time.Minute
	notSentWait   = 5 * time.Minute

	maxLogRuns    = 2000
	logRunsKept   = 90 * 24 * time.Hour
	maxRunSubject = 96
	maxRunPerson  = 320
)

// retryWaits are the waits after the 1st, 2nd, 3rd and every later failure that may pass.
var retryWaits = []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour}

// logRun is one row of ai_log_run.
type logRun struct {
	ID, Kind string
	Subject  string // the story of a check, the watch run of a confirm, the profile of a test, "" of a watch
	StoryRev int64  // the revision and the steps of the story that was read
	Steps    int
	AskedBy  string // a person; "" the box itself
	Urgent   bool
	State    string
	Reason   string    // a code: why it waits, failed or was dropped
	DueAt    time.Time // zero when queued: now
	Tries    int
	Result   json.RawMessage
	Profile  string
	Model    string
	Tokens   int // charged: cached input counts one tenth

	Created, Started, Finished time.Time // zero: not yet; Finished of a waiting row is its last failed try
}

const logRunCols = `id, kind, subject, story_rev, steps, asked_by, urgent, state, reason, due_at, tries, result, profile, model, tokens, created_at, started_at, finished_at`

func scanLogRun(row interface{ Scan(...any) error }) (logRun, error) {
	var (
		r                 logRun
		urgent            int
		result, due, made string
		started, finished sql.NullString
	)
	if err := row.Scan(&r.ID, &r.Kind, &r.Subject, &r.StoryRev, &r.Steps, &r.AskedBy, &urgent, &r.State, &r.Reason, &due, &r.Tries, &result, &r.Profile, &r.Model, &r.Tokens, &made, &started, &finished); err != nil {
		return logRun{}, err //nolint:wrapcheck // sql.ErrNoRows is told apart by the callers, who wrap
	}
	r.Urgent, r.Result = urgent == 1, json.RawMessage(result)
	r.DueAt, r.Created, r.Started, r.Finished = parseTS(due), parseTS(made), parseTS(started.String), parseTS(finished.String)
	return r, nil
}

// parseTS reads a stored time; "" or a value that cannot be read is the zero time.
func parseTS(s string) time.Time {
	t, _ := time.Parse("2006-01-02T15:04:05.000Z", s)
	return t
}

func getLogRun(ctx context.Context, q queryer, where string, args ...any) (logRun, bool, error) {
	r, err := scanLogRun(q.QueryRowContext(ctx, `SELECT `+logRunCols+` FROM ai_log_run WHERE `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return logRun{}, false, nil
	}
	if err != nil {
		return logRun{}, false, fmt.Errorf("ai: read a run of the logs: %w", err)
	}
	return r, true, nil
}

// queueLogRun queues a run, or moves the one that waits for the same kind and subject, and returns the row as stored. A person's run is
// due now, takes the place of a row the box queued (so it counts as asked from now), and is never moved later by the box. A run stays
// urgent once it was.
func (s *Service) queueLogRun(ctx context.Context, r logRun) (logRun, error) {
	now := s.cfg.Clock()
	r.AskedBy, r.Subject = clipBytes(r.AskedBy, maxRunPerson), clipBytes(r.Subject, maxRunSubject)
	due := r.DueAt
	if due.IsZero() || r.AskedBy != "" {
		due = now
	}
	if latest := now.Add(maxDueAhead); due.After(latest) {
		due = latest
	}
	var out logRun
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		cur, waits, err := getLogRun(ctx, tx, `state = 'waiting' AND kind = ? AND subject = ?`, r.Kind, r.Subject)
		if err != nil {
			return err
		}
		urgent := r.Urgent || (waits && cur.Urgent)
		id := cur.ID
		switch {
		case waits && r.AskedBy != "" && (cur.AskedBy == "" || r.Kind != runTest):
			// a person's press is a run of its own: its tries and its time count from now (a test goes on with the cases it did)
			if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET state = 'dropped', reason = ? WHERE id = ?`, reasonReplaced, cur.ID); err != nil {
				return fmt.Errorf("ai: replace a waiting run: %w", err)
			}
			waits = false
		case waits:
			by, tries, reason := cur.AskedBy, cur.Tries, cur.Reason
			switch {
			case r.AskedBy != "": // asked again: start over
				by, tries, reason = r.AskedBy, 0, ""
				if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET started_at = NULL WHERE id = ?`, cur.ID); err != nil {
					return fmt.Errorf("ai: move a waiting run: %w", err)
				}
			case cur.AskedBy != "" && cur.DueAt.Before(due):
				due = cur.DueAt
			}
			if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET story_rev = ?, steps = ?, asked_by = ?, urgent = ?, due_at = ?, tries = ?, reason = ? WHERE id = ?`,
				r.StoryRev, r.Steps, by, b2i(urgent), FormatTS(due), tries, reason, cur.ID); err != nil {
				return fmt.Errorf("ai: move a waiting run: %w", err)
			}
		}
		if !waits {
			id = store.NewID("lr")
			if _, err := tx.ExecContext(ctx, `INSERT INTO ai_log_run (id, kind, subject, story_rev, steps, asked_by, urgent, state, due_at, created_at, result) VALUES (?, ?, ?, ?, ?, ?, ?, 'waiting', ?, ?, ?)`,
				id, r.Kind, r.Subject, r.StoryRev, r.Steps, r.AskedBy, b2i(urgent), FormatTS(due), FormatTS(now), cmpStr(string(r.Result), `{}`)); err != nil {
				return fmt.Errorf("ai: queue a run: %w", err)
			}
		}
		out, _, err = getLogRun(ctx, tx, `id = ?`, id)
		return err
	})
	return out, err //nolint:wrapcheck // wrapped above, or the store's own error
}

// claimLogRun takes the next due run and marks it running: none while one runs. The order is the test of a model (nothing else may run
// before it), then confirmations, urgent checks, other checks, the watch. may, when set, says which of the due runs may start now (the
// budget); the others stay waiting.
func (s *Service) claimLogRun(ctx context.Context, may func(logRun) bool) (logRun, bool, error) {
	now := s.cfg.Clock()
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT `+logRunCols+` FROM ai_log_run WHERE state = 'waiting' AND (due_at <= ? OR due_at > ?)
		AND NOT EXISTS (SELECT 1 FROM ai_log_run WHERE state = 'running')
		ORDER BY CASE kind WHEN 'test' THEN 0 WHEN 'confirm' THEN 1 WHEN 'check' THEN 3 - urgent WHEN 'learn' THEN 5 + (asked_by = '') ELSE 4 END, due_at, created_at, rowid`,
		FormatTS(now), FormatTS(now.Add(maxDueAhead)))
	if err != nil {
		return logRun{}, false, fmt.Errorf("ai: read the queue of the logs: %w", err)
	}
	var due []logRun
	for rows.Next() {
		r, err := scanLogRun(rows)
		if err != nil {
			_ = rows.Close()
			return logRun{}, false, fmt.Errorf("ai: read the queue of the logs: %w", err)
		}
		due = append(due, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return logRun{}, false, fmt.Errorf("ai: read the queue of the logs: %w", err)
	}
	for _, r := range due {
		if may != nil && !may(r) {
			continue
		}
		var out logRun
		var ok bool
		err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET state = 'running', started_at = coalesce(started_at, ?)
				WHERE id = ? AND state = 'waiting' AND NOT EXISTS (SELECT 1 FROM ai_log_run WHERE state = 'running')`, FormatTS(now), r.ID)
			if err != nil {
				return fmt.Errorf("ai: claim a run: %w", err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil // moved or claimed meanwhile
			}
			out, ok, err = getLogRun(ctx, tx, `id = ?`, r.ID)
			return err
		})
		return out, ok, err //nolint:wrapcheck // wrapped above, or the store's own error
	}
	return logRun{}, false, nil
}

// finishLogRun ends a run in tx (the Store of its job, or a write of its own): done, failed or dropped, with its reason, its result, the
// profile and model that answered, its charged tokens and the revision and steps it saw. The rows past what is kept go with it.
func (s *Service) finishLogRun(ctx context.Context, tx *sql.Tx, r logRun) error {
	result := r.Result
	if len(result) == 0 {
		result = json.RawMessage(`{}`)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET state = ?, reason = ?, result = ?, profile = ?, model = ?, tokens = ?, story_rev = ?, steps = ?, finished_at = ? WHERE id = ?`,
		r.State, r.Reason, string(result), clipBytes(r.Profile, 96), clipBytes(r.Model, 200), max(r.Tokens, 0), r.StoryRev, r.Steps, FormatTS(s.cfg.Clock()), r.ID); err != nil {
		return fmt.Errorf("ai: finish a run: %w", err)
	}
	return s.purgeLogRuns(ctx, tx)
}

// jobKinds are the kinds of run that say how the model of a job does, and jobOfRun the job of a kind. A learn run is of the watch's job
// (its gates and its share of the month) and says nothing about the model: it is optional work, and what happens to it stays its own.
func jobKinds(job Job) (string, string) {
	if job == JobLogInvestigate {
		return runCheck, runConfirm
	}
	return runWatch, runTest
}

func jobOfRun(kind string) Job {
	if kind == runCheck || kind == runConfirm {
		return JobLogInvestigate
	}
	return JobLogDigest
}

// modelRef names a model as the rows of the queue do; the zero value when there is none.
type modelRef struct{ profile, model string }

// modelNow is the model a run of the job would ask first now.
func (s *Service) modelNow(job Job) modelRef {
	if s.router == nil {
		return modelRef{}
	}
	if cands, _ := s.router.Candidates(job); len(cands) > 0 {
		return modelRef{cands[0].ID, cands[0].Model}
	}
	return modelRef{}
}

// noteModel keeps on a row which model a try that failed was asked of.
func (s *Service) noteModel(ctx context.Context, id string, m modelRef) error {
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { //nolint:wrapcheck // wrapped below, or the store's own error
		if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET profile = ?, model = ? WHERE id = ?`, clipBytes(m.profile, 96), clipBytes(m.model, 200), id); err != nil {
			return fmt.Errorf("ai: keep the model of a run: %w", err)
		}
		return nil
	})
}

// lastTry is the reason of the job's newest try of the model m that ended, failed or not; "" when it ended well or none was made. A
// try of another model says nothing about this one; a run that ended well, by whichever model, does. A test of this model that ended
// well counts for both jobs: the check has no test of its own, and a model that just answered in time is no longer known as too slow.
func lastTry(ctx context.Context, q queryer, job Job, m modelRef) (string, error) {
	a, b := jobKinds(job)
	var reason string
	err := q.QueryRowContext(ctx, `SELECT reason FROM ai_log_run WHERE finished_at IS NOT NULL
		AND (kind IN (?, ?) AND (profile = ? AND model = ? OR state = 'done' AND kind <> 'test') OR kind = 'test' AND state = 'done' AND profile = ? AND model = ?)
		ORDER BY finished_at DESC, rowid DESC LIMIT 1`, a, b, m.profile, m.model, m.profile, m.model).Scan(&reason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("ai: read the last try of %s: %w", job, err)
	}
	return reason, nil
}

// logJobTooSlow says the job was stopped by two timeouts in a row: its model cannot keep up, so nothing more of it runs until a run of
// it (a test) ends otherwise. An error of the read is not a reason to stop.
func (s *Service) logJobTooSlow(ctx context.Context, job Job) bool {
	reason, err := lastTry(ctx, s.cfg.DB.Reader(), job, s.modelNow(job))
	return err == nil && reason == reasonTooSlow
}

// retryLogRun settles a run that is running and got no usable answer, and returns it as stored: waiting again for a later try, or failed.
// A failure that may pass is tried after 2, 10, 30 minutes and then hourly for six hours; a bad answer once more; a model that reads too
// little not again; two timeouts in a row of one job end as too slow; a run that sent nothing waits and is not a try. One that waits
// again while a newer row of the same kind and subject waits is dropped.
func (s *Service) retryLogRun(ctx context.Context, id, cause string) (logRun, error) {
	now := s.cfg.Clock()
	var out logRun
	var row logRun
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT kind, profile FROM ai_log_run WHERE id = ?`, id).Scan(&row.Kind, &row.Profile); err != nil {
		return out, fmt.Errorf("ai: read the run to try again: %w", err)
	}
	// a try that was sent and names no model was of the one that would run now
	if row.Profile == "" && cause != causeNotSent {
		if err := s.noteModel(ctx, id, s.modelNow(jobOfRun(row.Kind))); err != nil {
			return out, err
		}
	}
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		r, ok, err := getLogRun(ctx, tx, `id = ? AND state = 'running'`, id)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("ai: the run to try again is not running")
		}
		state, reason, due, tries := runWaiting, cause, now.Add(notSentWait), r.Tries
		var finished any
		if !r.Finished.IsZero() {
			finished = FormatTS(r.Finished)
		}
		if cause != causeNotSent {
			finished, tries = FormatTS(now), tries+1
			switch cause {
			case causeReadsLess:
				state = runFailed
			case causeBadAnswer:
				due = now.Add(badAnswerWait)
				if r.Reason == causeBadAnswer {
					state = runFailed
				}
			default:
				if cause == causeTimeout && r.Kind == runLearn {
					if r.Reason == causeTimeout { // of its own tries: what other runs did says nothing about this one
						state, reason = runFailed, reasonTooSlow
						break
					}
				} else if cause == causeTimeout {
					last, err := lastTry(ctx, tx, jobOfRun(r.Kind), modelRef{r.Profile, r.Model})
					if err != nil {
						return err
					}
					if last == causeTimeout {
						state, reason = runFailed, reasonTooSlow
						break
					}
				}
				due = now.Add(retryWaits[min(tries, len(retryWaits))-1])
				if due.Sub(r.Started) > retryFor {
					state = runFailed
				}
			}
		}
		if state == runWaiting {
			if _, waits, err := getLogRun(ctx, tx, `state = 'waiting' AND kind = ? AND subject = ?`, r.Kind, r.Subject); err != nil {
				return err
			} else if waits {
				state, reason = runDropped, reasonReplaced
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET state = ?, reason = ?, due_at = ?, tries = ?, finished_at = ? WHERE id = ?`,
			state, reason, FormatTS(due), tries, finished, id); err != nil {
			return fmt.Errorf("ai: settle a run: %w", err)
		}
		out, _, err = getLogRun(ctx, tx, `id = ?`, id)
		return err
	})
	return out, err //nolint:wrapcheck // wrapped above, or the store's own error
}

// logRunCause reads what the error of a call says about trying its run again (retryLogRun).
func logRunCause(err error) string {
	if errors.Is(err, ErrPromptCut) {
		return causeReadsLess
	}
	if e, ok := apierr.As(err); ok {
		switch e.Code {
		case "ai_timeout":
			return causeTimeout
		case "ai_bad_format", "ai_cut_off", "blocked_by_hook", "run_limit":
			return causeBadAnswer
		case "budget_reached", "ai_paused", "rate_limited":
			return causeNotSent
		}
	}
	return causeTransient
}

// recoverLogRuns runs at the start: a row left running was cut by a stop of the box. It waits again once, due now; a second stop fails
// it, so a run that takes the box down is not run for ever. One whose kind and subject wait already gives way to that row. The rows past
// what is kept go too, so a box that runs nothing more keeps none for ever.
func (s *Service) recoverLogRuns(ctx context.Context) error {
	now := FormatTS(s.cfg.Clock())
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { //nolint:wrapcheck // wrapped below, or the store's own error
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE ai_log_run SET state = 'failed', finished_at = ? WHERE state = 'running' AND reason = ?`, []any{now, reasonRestart}},
			{`UPDATE ai_log_run SET state = 'dropped', reason = ? WHERE state = 'running' AND EXISTS (SELECT 1 FROM ai_log_run w WHERE w.state = 'waiting' AND w.kind = ai_log_run.kind AND w.subject = ai_log_run.subject)`, []any{reasonReplaced}},
			{`UPDATE ai_log_run SET state = 'waiting', reason = ?, due_at = ? WHERE state = 'running'`, []any{reasonRestart, now}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return fmt.Errorf("ai: recover the runs a stop cut: %w", err)
			}
		}
		return s.purgeLogRuns(ctx, tx)
	})
}

// latestLogRun is the newest run of a kind and subject.
func (s *Service) latestLogRun(ctx context.Context, kind, subject string) (logRun, bool, error) {
	return getLogRun(ctx, s.cfg.DB.Reader(), `kind = ? AND subject = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`, kind, subject)
}

// logRunPage is one page of the runs of a kind that ended well (the notes of the watch), newest first, and how many there are.
func (s *Service) logRunPage(ctx context.Context, kind string, offset, limit int) ([]logRun, int, error) {
	var total int
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM ai_log_run WHERE kind = ? AND state = 'done'`, kind).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("ai: count the runs of the logs: %w", err)
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT `+logRunCols+` FROM ai_log_run WHERE kind = ? AND state = 'done' ORDER BY finished_at DESC, rowid DESC LIMIT ? OFFSET ?`, kind, limit, max(offset, 0))
	if err != nil {
		return nil, 0, fmt.Errorf("ai: read the runs of the logs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []logRun
	for rows.Next() {
		r, err := scanLogRun(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("ai: read the runs of the logs: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("ai: read the runs of the logs: %w", err)
	}
	return out, total, nil
}

// purgeLogRuns removes the ended runs that are older than 90 days or past the newest 2,000 rows. A row that waits or runs stays.
func (s *Service) purgeLogRuns(ctx context.Context, tx *sql.Tx) error {
	// The newest result of each test stays past its age: it holds as long as the model is as it was (logexam.go).
	if _, err := tx.ExecContext(ctx, `DELETE FROM ai_log_run WHERE state IN ('done', 'failed', 'dropped') AND (coalesce(finished_at, created_at) < ? OR id IN (SELECT id FROM ai_log_run ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?))
		AND rowid NOT IN (SELECT max(rowid) FROM ai_log_run WHERE kind = 'test' AND (state = 'done' OR state = 'failed' AND reason IN ('too_slow', 'reads_too_little')) GROUP BY subject)`,
		FormatTS(s.cfg.Clock().Add(-logRunsKept)), maxLogRuns); err != nil {
		return fmt.Errorf("ai: purge the runs of the logs: %w", err)
	}
	return nil
}
