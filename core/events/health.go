package events

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store"
)

// skippedFor is how long a given-up change is reported: its episode is closed by a person, and a later one is told again.
const skippedFor = 24 * time.Hour

// HealthChecks reports the durable readers of the log that fail on the same entry (events.stuck) and the changes one gave up
// (events.dropped), from their stored places. A reader that is not subscribed (its module is off) is left out.
func (b *Bus) HealthChecks() []health.Check {
	return []health.Check{{
		Name: "core/events", Area: health.AreaBox, Module: "core", Codes: []health.Code{"events.stuck", "events.dropped"},
		Run: b.healthProblems,
		Ended: func(_ context.Context, _ health.Code, name string) (health.EndReason, error) {
			if !b.subscribed(name) {
				return health.EndTurnedOff, nil
			}
			return health.EndRecovered, nil
		},
	}}
}

func (b *Bus) subscribed(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.byName[name] != nil
}

func (b *Bus) healthProblems(ctx context.Context) ([]health.Problem, bool, error) {
	since := store.FormatTS(b.now().Add(-skippedFor))
	rows, err := b.db.Reader().QueryContext(ctx, `SELECT subscriber, failing_since IS NOT NULL, skipped_at FROM core_event_cursor
		WHERE failing_since IS NOT NULL OR skipped_at >= ? ORDER BY subscriber`, since)
	if err != nil {
		return nil, false, fmt.Errorf("events: read the readers' places: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []health.Problem
	for rows.Next() {
		var name string
		var failing bool
		var skippedAt sql.NullString
		if err := rows.Scan(&name, &failing, &skippedAt); err != nil {
			return nil, false, fmt.Errorf("events: read the readers' places: %w", err)
		}
		if !b.subscribed(name) {
			continue
		}
		if failing {
			out = append(out, health.Problem{Code: "events.stuck", ObjectID: name, Object: name})
		}
		if skippedAt.Valid && skippedAt.String >= since {
			out = append(out, health.Problem{Code: "events.dropped", ObjectID: name, Object: name})
		}
	}
	return out, true, rows.Err()
}
