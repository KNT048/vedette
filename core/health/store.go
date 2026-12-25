package health

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The values of core_health_episode.send_state besides the SendStates of a Delivery.
const (
	sendRaise  SendState = "raise"  // the level rose: tell it again
	sendEnding SendState = "ending" // ended: the incident is still to be resolved
	sendEnded  SendState = "ended"
)

// episode is a row of core_health_episode.
type episode struct {
	id, objectID, object, check      string
	code                             Code
	level                            Level
	detail, link, devices            string
	firstSeen, opened, ended, closed time.Time
	nextTry, updated                 time.Time
	reason                           EndReason
	incident                         string
	send                             SendState
	tries                            int
}

func newEpisode(p Problem, objectID, check string, level Level, now time.Time) *episode {
	r := &episode{id: store.NewID("he"), code: p.Code, objectID: objectID, check: check, level: level, firstSeen: now}
	r.fill(p)
	return r
}

// fill takes what may change between passes from a problem, cut to what the columns hold.
func (r *episode) fill(p Problem) {
	r.object, r.detail, r.link = clip(p.Object, 300), clip(p.Detail, 2000), p.Link
	if len(r.link) > 500 {
		r.link = ""
	}
	devices := p.Devices
	if len(devices) > 50 {
		devices = devices[:50]
	}
	r.devices = "[]"
	if b, err := json.Marshal(devices); err == nil && len(devices) > 0 && len(b) <= 16384 {
		r.devices = string(b)
	}
}

const episodeColumns = `id, code, object_id, object, check_name, level, detail, link, devices, first_seen, opened_at, ended_at,
	end_reason, incident_id, send_state, closed_at, tries, next_try_at, updated_at`

func scanEpisode(sc interface{ Scan(...any) error }) (*episode, error) {
	var r episode
	var first, updated string
	var opened, ended, reason, incident, send, closed, next sql.NullString
	if err := sc.Scan(&r.id, &r.code, &r.objectID, &r.object, &r.check, &r.level, &r.detail, &r.link, &r.devices, &first, &opened,
		&ended, &reason, &incident, &send, &closed, &r.tries, &next, &updated); err != nil {
		return nil, fmt.Errorf("health: read an episode: %w", err)
	}
	r.firstSeen, r.updated = parseTime(first), parseTime(updated)
	r.opened, r.ended, r.closed, r.nextTry = parseTime(opened.String), parseTime(ended.String), parseTime(closed.String), parseTime(next.String)
	r.reason, r.incident, r.send = EndReason(reason.String), incident.String, SendState(send.String)
	return &r, nil
}

func queryEpisodes(ctx context.Context, db *sql.DB, query string, args ...any) ([]*episode, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("health: read episodes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*episode
	for rows.Next() {
		r, err := scanEpisode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func openRows(ctx context.Context, db *sql.DB) ([]*episode, error) {
	return queryEpisodes(ctx, db, `SELECT `+episodeColumns+` FROM core_health_episode WHERE ended_at IS NULL ORDER BY first_seen, id`)
}

func notedSince(ctx context.Context, db *sql.DB, code Code, objectID string, since time.Time) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM core_health_episode WHERE code = ? AND object_id = ? AND opened_at >= ?)`,
		string(code), objectID, store.FormatTS(since)).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("health: read notes: %w", err)
	}
	return n == 1, nil
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return store.FormatTS(t)
}

func nullText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func saveEpisode(ctx context.Context, tx *sql.Tx, r *episode, now time.Time) error {
	r.updated = now
	_, err := tx.ExecContext(ctx, `INSERT INTO core_health_episode (`+episodeColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET object = excluded.object, level = excluded.level, detail = excluded.detail,
			link = excluded.link, devices = excluded.devices, first_seen = excluded.first_seen, opened_at = excluded.opened_at,
			ended_at = excluded.ended_at, end_reason = excluded.end_reason, incident_id = excluded.incident_id,
			send_state = excluded.send_state, closed_at = excluded.closed_at, tries = excluded.tries,
			next_try_at = excluded.next_try_at, updated_at = excluded.updated_at`,
		r.id, string(r.code), r.objectID, r.object, r.check, string(r.level), r.detail, r.link, r.devices, store.FormatTS(r.firstSeen),
		nullTime(r.opened), nullTime(r.ended), nullText(string(r.reason)), nullText(r.incident), nullText(string(r.send)),
		nullTime(r.closed), r.tries, nullTime(r.nextTry), store.FormatTS(now))
	if err != nil {
		return fmt.Errorf("health: save the episode of %s: %w", r.code, err)
	}
	return nil
}

// state is core_health_state.
type state map[string]string

// value is the value of key, the one this pass is about to store first.
func (s state) value(w *changes, key string) string {
	if v, ok := w.state[key]; ok {
		return v
	}
	return s[key]
}

func loadState(ctx context.Context, db *sql.DB) (state, error) {
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM core_health_state`)
	if err != nil {
		return nil, fmt.Errorf("health: read state: %w", err)
	}
	defer func() { _ = rows.Close() }()
	s := state{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("health: read state: %w", err)
		}
		s[k] = v
	}
	return s, rows.Err()
}

// changes is what one pass writes, in one transaction and only when there is something to write.
type changes struct {
	save        []*episode // inserted or updated, in order
	remove      []string   // pending episodes that did not last
	state       map[string]string
	dropPending bool
}

func (w *changes) update(r *episode) {
	for _, have := range w.save {
		if have == r {
			return
		}
	}
	w.save = append(w.save, r)
}

func (w *changes) insert(r *episode) { w.update(r) }

func (w *changes) drop(r *episode) { w.remove = append(w.remove, r.id) }

// end ends an episode. One that never opened leaves no trace.
func (w *changes) end(r *episode, reason EndReason, now time.Time) {
	if r.opened.IsZero() {
		w.drop(r)
		return
	}
	r.ended, r.reason, r.nextTry = now, reason, time.Time{}
	switch {
	case r.incident == "":
	case r.closed.IsZero():
		r.send = sendEnding
	default:
		r.send = sendEnded
	}
	w.update(r)
}

// settle starts the quiet after an update or a restore.
func (w *changes) settle(now time.Time) {
	w.state[keyQuietUntil] = store.FormatTS(now.Add(settleFor))
	w.state[keySummaryUntil] = store.FormatTS(now.Add(settleFor + summaryLag))
}

// commit writes the changes, with the time of this pass when it is due.
func (e *Engine) commit(ctx context.Context, w *changes, now time.Time) error {
	beat := now.Sub(e.lastBeat) >= beatEvery || now.Before(e.lastBeat)
	if beat {
		w.state[keyLastPass] = store.FormatTS(now)
	}
	if !e.started {
		b, err := json.Marshal(e.starts)
		if err != nil {
			return fmt.Errorf("health: starts: %w", err)
		}
		w.state[keyStarts] = string(b)
	}
	if len(w.save) > 0 || len(w.remove) > 0 || len(w.state) > 0 || w.dropPending {
		err := e.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			if w.dropPending {
				if _, err := tx.ExecContext(ctx, `DELETE FROM core_health_episode WHERE opened_at IS NULL`); err != nil {
					return fmt.Errorf("health: drop pending: %w", err)
				}
			}
			for _, r := range w.save {
				if err := saveEpisode(ctx, tx, r, now); err != nil {
					return err
				}
			}
			for _, id := range w.remove { // after the saves: a pending episode may be both changed and dropped in one pass
				if _, err := tx.ExecContext(ctx, `DELETE FROM core_health_episode WHERE id = ?`, id); err != nil {
					return fmt.Errorf("health: drop a pending episode: %w", err)
				}
			}
			for k, v := range w.state {
				if err := setState(ctx, tx, k, v, now); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("health: write: %w", err)
		}
	}
	if beat {
		e.lastBeat = now
	}
	e.started = true
	return nil
}

func setState(ctx context.Context, tx *sql.Tx, key, value string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO core_health_state (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, key, value, store.FormatTS(now))
	if err != nil {
		return fmt.Errorf("health: save state %s: %w", key, err)
	}
	return nil
}

func setupComplete(ctx context.Context, db *sql.DB) (bool, error) {
	var done int
	err := db.QueryRowContext(ctx, `SELECT setup_complete FROM core_org WHERE id = 1`).Scan(&done)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("health: read setup: %w", err)
	}
	return done == 1, nil
}

// parseTime reads a stored time; the zero time for none.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// Mark keeps for good what was seen about a part of the box (that it has reported once, what it found damaged), and
// Marked reads it: what a box knows about its parts outlives a restart. An empty value forgets.
func Mark(ctx context.Context, db *store.DB, name, value string, now time.Time) error {
	return db.Write(ctx, func(tx *sql.Tx) error { return setState(ctx, tx, "mark:"+name, value, now) })
}

// Marked is what Mark kept under name, "" for nothing.
func Marked(ctx context.Context, db *store.DB, name string) (string, error) {
	st, err := loadState(ctx, db.Reader())
	return st["mark:"+name], err
}
