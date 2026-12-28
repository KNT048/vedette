package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Bounds of the stored events and of what the rules keep about them (INV-26). Ingest never counts rows: the purge job enforces them.
const (
	secKeepMax    = 30 * 24 * time.Hour // the longest an event lives, whatever its source keeps
	secUnreadKeep = 24 * time.Hour      // the youngest an event the rules have not read can be removed
	maxSecRows    = 300000
	maxStories    = 2000
	storyKeep     = 72 * time.Hour      // after its last step
	askKeep       = 30 * 24 * time.Hour // the same while its question is open
	maxLinks      = 10000
	linkKeep      = 72 * time.Hour
	maxHabits     = 20000
	habitKeep     = 90 * 24 * time.Hour
	quotaKeep     = 8 * 24 * time.Hour
)

// purgeEvents applies the bounds: an event lives as long as its source keeps lines, at most 30 days, and goes with its source; past
// the row limit the oldest refused sign-ins go first. An event the rules have not read stays for a day. It deletes in chunks, as
// Purge does.
func (s *Service) purgeEvents(ctx context.Context, pol map[string]namedPolicy) error {
	now := s.now()
	declared, err := s.sourceIDs(ctx)
	if err != nil {
		return err
	}
	var cursor int64
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT cursor FROM logs_sec_state WHERE id = 1`).Scan(&cursor); err != nil {
		return fmt.Errorf("logs: reading the events state: %w", err)
	}
	sources, err := texts(ctx, s.cfg.Volume.Reader(), `SELECT source_id FROM logs_sec_events UNION SELECT source_id FROM logs_sec_quota`)
	if err != nil {
		return err
	}
	young := store.FormatTS(now.Add(-secUnreadKeep))
	for _, id := range sources {
		keep := secKeepMax
		if p, ok := pol[id]; ok {
			keep = min(keep, p.keep())
		}
		if id != "" && id != MirrorSourceID && !declared[id] { // the source was deleted
			if _, err := s.deleteEvents(ctx, -1, `source_id = ?`, id); err != nil {
				return err
			}
			if err := s.volumeExec(ctx, `DELETE FROM logs_sec_quota WHERE source_id = ?`, id); err != nil {
				return err
			}
			continue
		}
		if _, err := s.deleteEvents(ctx, -1, `source_id = ? AND at < ? AND (seq <= ? OR at < ?)`, id, store.FormatTS(now.Add(-keep)), cursor, young); err != nil {
			return err
		}
	}
	var rows int
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT count(*) FROM logs_sec_events`).Scan(&rows); err != nil {
		return fmt.Errorf("logs: counting events: %w", err)
	}
	over := rows - s.secRows
	for _, which := range []string{`type = 'signin' AND ok = 0 AND (seq <= ? OR at < ?)`, `seq <= ? OR at < ?`} {
		if over <= 0 {
			break
		}
		n, err := s.deleteEvents(ctx, over, which, cursor, young)
		if err != nil {
			return err
		}
		over -= n
	}
	if err := s.purgeRuleState(ctx, now); err != nil {
		return err
	}
	if err := s.purgeNews(ctx, now, declared); err != nil {
		return err
	}
	return s.purgeKnown(ctx, now, declared)
}

// deleteEvents removes the oldest events of where, at most want (-1: all), a chunk a transaction.
func (s *Service) deleteEvents(ctx context.Context, want int, where string, args ...any) (total int, err error) {
	for want < 0 || total < want {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n := s.chunk
		if want >= 0 {
			n = min(n, want-total)
		}
		// Nothing to delete takes no writer.
		var some bool
		if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_sec_events WHERE `+where+`)`, args...).Scan(&some); err != nil {
			return total, fmt.Errorf("logs: purging events: %w", err)
		}
		if !some {
			return total, nil
		}
		var gone int64
		if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM logs_sec_events WHERE id IN (SELECT id FROM logs_sec_events WHERE `+where+` ORDER BY id LIMIT ?)`, append(append([]any{}, args...), n)...) //nolint:gosec // generated placeholders only
			if err != nil {
				return err
			}
			gone, err = res.RowsAffected()
			return err
		}); err != nil {
			return total, fmt.Errorf("logs: purging events: %w", err)
		}
		total += int(gone)
		if int(gone) < n {
			break
		}
	}
	return total, nil
}

// purgeRuleState bounds what the rules keep: stories 72 hours after their last step (past the limit the least serious and oldest
// first), links, habits and the quota counts by age and number. Events that wait (logs_hold) are bounded by the rules, which apply
// one at once when the table is full: deleting it here would lose it.
func (s *Service) purgeRuleState(ctx context.Context, now time.Time) error {
	ts := func(d time.Duration) string { return store.FormatTS(now.Add(-d)) }
	// A story that was never told is no incident: its rows lose the mark with it, so no page links to one that does not exist. A story
	// whose question is open waits longer for the answer.
	const gone = `SELECT id FROM logs_story WHERE last_at < ? AND (json_extract(state, '$.question') IS NULL OR last_at < ?)
		UNION ALL SELECT id FROM (SELECT id FROM logs_story ORDER BY level DESC, last_at DESC LIMIT -1 OFFSET ?)`
	err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE logs_sec_events SET story = '' WHERE story <> '' AND story IN (SELECT id FROM logs_story WHERE json_extract(state, '$.told') IS NOT 1 AND id IN (` + gone + `))`, []any{ts(storyKeep), ts(askKeep), maxStories}},
			{`DELETE FROM logs_story WHERE id IN (` + gone + `)`, []any{ts(storyKeep), ts(askKeep), maxStories}},
			{`DELETE FROM logs_link WHERE at < ?`, []any{ts(linkKeep)}},
			{`DELETE FROM logs_link WHERE (kind, key) IN (SELECT kind, key FROM logs_link ORDER BY at DESC LIMIT -1 OFFSET ?)`, []any{maxLinks}},
			{`DELETE FROM logs_habit WHERE last_at < ?`, []any{ts(habitKeep)}},
			{`DELETE FROM logs_habit WHERE (kind, who, value) IN (SELECT kind, who, value FROM logs_habit ORDER BY last_at DESC LIMIT -1 OFFSET ?)`, []any{maxHabits}},
			{`DELETE FROM logs_sec_quota WHERE hour < ?`, []any{now.Add(-quotaKeep).Unix() / 3600}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("logs: purging what the rules keep: %w", err)
	}
	return nil
}

// purgeKnown drops what people said that ran out, and what they said about a deleted source. The main database is written only when
// there is something.
func (s *Service) purgeKnown(ctx context.Context, now time.Time, declared map[string]bool) error {
	where, args := `until_at <= ?`, []any{store.FormatTS(now)}
	named, err := texts(ctx, s.cfg.Config.Reader(), `SELECT DISTINCT source_id FROM logs_known WHERE source_id <> ''`)
	if err != nil {
		return err
	}
	var deleted []any
	for _, id := range named {
		if id != MirrorSourceID && !declared[id] {
			deleted = append(deleted, id)
		}
	}
	if len(deleted) > 0 {
		where += ` OR source_id IN (?` + strings.Repeat(", ?", len(deleted)-1) + `)`
		args = append(args, deleted...)
	}
	var some bool
	if err := s.cfg.Config.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_known WHERE `+where+`)`, args...).Scan(&some); err != nil {
		return fmt.Errorf("logs: purging what is known: %w", err)
	}
	if !some {
		return nil
	}
	if err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM logs_known WHERE `+where, args...) //nolint:gosec // generated placeholders only
		return err
	}); err != nil {
		return fmt.Errorf("logs: purging what is known: %w", err)
	}
	return nil
}

// texts reads a query of one text column.
func texts(ctx context.Context, db querier, q string, args ...any) (out []string, err error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("logs: reading: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("logs: reading: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
