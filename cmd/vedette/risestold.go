package main

import (
	"context"
	"database/sql"
	"time"

	"github.com/knt048/vedette/core/selfcheck"
	"github.com/knt048/vedette/core/store"
)

func init() {
	selfcheck.Register(selfcheck.Invariant{Name: "notify.rises_told", Count: func(ctx context.Context, db *sql.DB) (int64, error) {
		return risesUntoldAt(ctx, db, time.Now())
	}})
}

// risesTellGrace is how long a rise may wait for its notice before the selfcheck counts it: the notify reader of the event log hands
// it within seconds, and retries a busy writer for minutes.
const risesTellGrace = 15 * time.Minute

// risesUntoldAt counts the rises the urgency pass told as news (findings' history keeps how each rise is told: detail.tell) that have
// no notice of their finding at that layer or a more urgent one, at now: a lost alert. Left out: a rise younger than risesTellGrace;
// a finding no longer open, or less urgent now than the rise (notify tells a finding as it is when the event is handled); a device a
// person ignored; a rise while notify was off (its events pass unhandled); a rise stored before findings kept how it is told.
func risesUntoldAt(ctx context.Context, db *sql.DB, now time.Time) (int64, error) {
	var n int64
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM fnd_finding_event e
		JOIN fnd_finding f ON f.id = e.finding_id
		JOIN inv_asset a ON a.id = f.asset_id
		WHERE e.kind = 'urgency_changed' AND json_extract(e.detail, '$.tell') = 'news' AND e.ts < ?
			AND f.state = 'open' AND f.urgency BETWEEN 1 AND json_extract(e.detail, '$.layer')
			AND a.ignored_at IS NULL
			AND EXISTS (SELECT 1 FROM core_module m WHERE m.id = 'notify' AND m.enabled = 1 AND (m.enabled_at IS NULL OR m.enabled_at <= e.ts))
			AND NOT EXISTS (SELECT 1 FROM notify_notice_finding t WHERE t.finding_id = e.finding_id AND t.layer BETWEEN 1 AND json_extract(e.detail, '$.layer'))`,
		store.FormatTS(now.Add(-risesTellGrace))).Scan(&n)
	return n, err
}
