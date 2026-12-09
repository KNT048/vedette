package run

import (
	"context"
	"time"
)

// Standing is where one live run stands in its lane, for a page that tells a person what the box will do with it. Every number is the
// box's own; a time it cannot tell is nil, never a guess.
type Standing struct {
	// Running: the run holds a place now (running or stopping); false: it waits (queued, or waiting for a window or a person).
	Running bool
	// Ahead is how many runs the box takes before this one: 0 while it runs; queued: the runs queued before it in its lane (the order the
	// dispatcher starts them in); waiting: those, and the runs of its lane and priority that wait and were made before it.
	Ahead int
	// EndsAt is when the run is expected to end: a running run, its kind's EndsIn from now; a queued one, when it starts (as far as the
	// kinds ahead of it tell, Kind.Hold) plus its own Hold. Nil when the box cannot tell, and for a run that waits for a window or a person.
	EndsAt *time.Time
}

// Standing reads where live run r stands now. r is a run as Read gives it (queued, waiting, running or stopping); a run that has ended
// stands nowhere (the zero Standing). Nothing is written.
func (m *Manager) Standing(ctx context.Context, r Run) Standing {
	now := m.cfg.Clock()
	switch r.Status {
	case Running, Stopping:
		out := Standing{Running: true}
		if k, ok := m.kind(r.Module, r.Kind); ok && k.EndsIn != nil {
			if d, ok := k.EndsIn(ctx, r); ok {
				at := now.Add(d)
				out.EndsAt = &at
			}
		}
		return out
	case Queued:
		p := m.place(ctx, r)
		out := Standing{Ahead: p.ahead}
		if p.cause != "" && !p.known {
			return out
		}
		start := now.Add(p.wait)
		if p.cause == "" {
			start = now
		}
		if d, ok := m.holdOf(ctx, &r); ok {
			at := start.Add(d)
			out.EndsAt = &at
		}
		return out
	case Waiting:
		out := Standing{Ahead: len(m.queuedAhead(ctx, r))}
		var before int
		err := m.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM core_run r WHERE r.status = ?1 AND r.lane = ?2 AND r.priority = ?3 AND r.id <> ?4
			AND (r.queued_at < ?5 OR (r.queued_at = ?5 AND r.rowid < (SELECT rowid FROM core_run WHERE id = ?4)))`,
			string(Waiting), r.Lane, int(r.Priority), r.ID, r.QueuedAt).Scan(&before)
		if err == nil {
			out.Ahead += before
		}
		return out
	}
	return Standing{}
}
