package schedule

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/run"
)

// State is what a health check reads of one schedule.
type State struct {
	ID      string
	Enabled bool
	// FaultStreak counts the due times skipped for something broken since the last start; SkipReason says why the last was.
	FaultStreak int
	FaultSince  time.Time
	SkipReason  string
}

// ReadState returns the schedule of key; ok false when none is saved.
func ReadState(ctx context.Context, q querier, key string) (State, bool, error) {
	r, err := getRow(ctx, q, key)
	if errors.Is(err, errNoRow) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	st := State{ID: r.ID, Enabled: r.Enabled, FaultStreak: r.FaultStreak}
	if r.FaultSince != nil {
		st.FaultSince = *r.FaultSince
	}
	if r.SkipFault && r.LastSkipReason != nil {
		st.SkipReason = *r.LastSkipReason
	}
	return st, true, nil
}

// Ended is a finished run, as a health check counts it.
type Ended struct {
	ID, SubjectID, Error string
	Trigger              run.Trigger
	Status               run.Status
	At                   time.Time
}

// trailRuns is how many finished runs a trail reads: more than any rule counts, so stopped runs among them do not hide the rest.
const trailRuns = 30

// Trail returns the newest finished runs of a kind, newest first; subject "" is every subject.
func Trail(ctx context.Context, q querier, module, kind, subject string) ([]Ended, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, COALESCE(subject_id, ''), COALESCE(error, ''), trigger, status, ended_at FROM core_run
		WHERE module = ? AND kind = ? AND ended_at IS NOT NULL AND (? = '' OR subject_id = ?) ORDER BY ended_at DESC, id DESC LIMIT ?`,
		module, kind, subject, subject, trailRuns)
	if err != nil {
		return nil, fmt.Errorf("schedule: read the runs of %s: %w", kind, err)
	}
	defer func() { _ = rows.Close() }()
	var out []Ended
	for rows.Next() {
		var e Ended
		var at sql.NullString
		if err := rows.Scan(&e.ID, &e.SubjectID, &e.Error, &e.Trigger, &e.Status, &at); err != nil {
			return nil, fmt.Errorf("schedule: read the runs of %s: %w", kind, err)
		}
		if e.At, err = parseTS(at.String); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Unfinished counts, newest first, the scheduled runs in a row that failed and those that were partly done. A run that was
// stopped (by a person or a restart), one neutral says nothing about, and a person's run that did not succeed neither count nor
// end the row; a successful run of any trigger ends both.
func Unfinished(runs []Ended, neutral func(Ended) bool) (failed, partial []Ended) {
	openFailed, openPartial := true, true
	for _, r := range runs {
		switch {
		case r.Status == run.Done:
			return failed, partial
		case r.Status == run.Stopped, r.Trigger == run.Manual, r.Status == run.Partial && (r.Error == "" || r.Error == run.ModuleOffReason),
			neutral != nil && neutral(r):
		case r.Status == run.Failed:
			openPartial = false
			if openFailed {
				failed = append(failed, r)
			}
		case r.Status == run.Partial:
			openFailed = false
			if openPartial {
				partial = append(partial, r)
			}
		}
	}
	return failed, partial
}
