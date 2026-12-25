package health

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/knt048/vedette/core/store"
)

const sinkTimeout = time.Minute

// backoff is how long to wait before an alert is tried again after tries attempts.
func backoff(tries int) time.Duration {
	steps := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}
	return steps[min(tries, len(steps)-1)]
}

// alertOf is the alert of an episode: the words of the catalogue and what is particular to it.
func alertOf(r *episode) Alert {
	entry, _ := Lookup(r.code)
	what := entry.Meaning
	if r.detail != "" {
		what += " " + r.detail
	}
	return Alert{EpisodeID: r.id, Code: r.code, ObjectID: r.objectID, Object: r.object, Level: r.level, Title: entry.Title, What: what,
		Action: entry.Action, Link: r.link, Devices: decodeDevices(r.devices), Since: r.firstSeen}
}

// Reconcile makes the Sink agree with the episodes (HINV-10, HINV-11): open alerts that have no incident get one, those no
// channel has are tried again, a level that rose is sent again, and ended ones are resolved. Run calls it after each pass;
// what it cannot finish within sinkTimeout waits for the next one.
func (e *Engine) Reconcile(ctx context.Context) error {
	if e.cfg.Sink == nil || !e.setupDone.Load() {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.cfg.Clock().UTC().Truncate(time.Millisecond)
	rows, err := queryEpisodes(ctx, e.cfg.DB.Reader(), `SELECT `+episodeColumns+` FROM core_health_episode
		WHERE (ended_at IS NULL AND opened_at IS NOT NULL) OR send_state = 'ending' ORDER BY opened_at, id`)
	if err != nil {
		return err
	}
	st, err := loadState(ctx, e.cfg.DB.Reader())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sinkTimeout)
	defer cancel()
	retry := e.retry.Swap(false)
	var changed, opening, unsent []*episode
	due := retry
	for _, r := range rows {
		entry, ok := Lookup(r.code)
		if !ok || !entry.Alert {
			continue
		}
		switch {
		case !r.ended.IsZero():
			if err := e.cfg.Sink.End(ctx, r.incident, r.reason); err != nil {
				e.sinkFailed(ctx, "end", err)
				continue
			}
			r.send = sendEnded
			changed = append(changed, r)
		case !r.closed.IsZero():
		case r.incident == "":
			if retry || !now.Before(r.nextTry) {
				opening = append(opening, r)
			}
		case r.send == sendRaise:
			if err := e.cfg.Sink.Raise(ctx, r.incident, alertOf(r)); err != nil {
				e.sinkFailed(ctx, "raise", err)
				continue
			}
			r.send = SendPending
			changed = append(changed, r)
		default:
			d, err := e.cfg.Sink.Delivery(ctx, r.incident)
			if err != nil {
				e.sinkFailed(ctx, "read", err)
				continue
			}
			before := *r
			r.send = d.State
			switch {
			case d.Closed:
				r.closed = now
			case d.State == SendFailed || d.State == SendWithheld:
				if r.nextTry.IsZero() {
					r.nextTry = now.Add(backoff(r.tries))
				} else if !now.Before(r.nextTry) {
					due = true
				}
				unsent = append(unsent, r)
			default:
				r.tries, r.nextTry = 0, time.Time{}
			}
			if *r != before {
				changed = append(changed, r)
			}
		}
	}
	// Everything no channel has goes together as soon as one of them is due, so a channel that comes on gets one message.
	if due && len(unsent) > 0 {
		ids := make([]string, len(unsent))
		for i, r := range unsent {
			ids[i] = r.incident
		}
		err := e.cfg.Sink.Resend(ctx, ids)
		if err != nil {
			e.sinkFailed(ctx, "resend", err)
		}
		for _, r := range unsent {
			if !errors.Is(err, ErrSinkOff) {
				r.tries++
			}
			r.nextTry = now.Add(backoff(r.tries))
			changed = appendOnce(changed, r)
		}
	}
	summary := parseTime(st[keySummaryUntil])
	if now.Before(summary) { // what is found just after an update or a restore waits, to go as one message
		opening = slices.DeleteFunc(opening, func(r *episode) bool { return r.code != codeRestarting })
	}
	clearSummary := !summary.IsZero() && !now.Before(summary)
	if len(opening) > 0 {
		changed = e.openIncidents(ctx, opening, clearSummary && len(opening) > 1 || len(opening) >= burstAt, changed, now)
	}
	if len(changed) == 0 && !clearSummary {
		return nil
	}
	err = e.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, r := range changed {
			if err := saveEpisode(ctx, tx, r, now); err != nil {
				return err
			}
		}
		if clearSummary {
			if _, err := tx.ExecContext(ctx, `DELETE FROM core_health_state WHERE key = ?`, keySummaryUntil); err != nil {
				return fmt.Errorf("health: end the summary window: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("health: save delivery: %w", err)
	}
	return nil
}

func appendOnce(list []*episode, r *episode) []*episode {
	for _, have := range list {
		if have == r {
			return list
		}
	}
	return append(list, r)
}

func (e *Engine) openIncidents(ctx context.Context, opening []*episode, summary bool, changed []*episode, now time.Time) []*episode {
	alerts := make([]Alert, len(opening))
	for i, r := range opening {
		alerts[i] = alertOf(r)
	}
	ids, err := e.cfg.Sink.Open(ctx, alerts, summary)
	if err == nil && len(ids) != len(opening) {
		err = fmt.Errorf("%d incidents for %d alerts", len(ids), len(opening))
	}
	for i, r := range opening {
		switch {
		case err == nil:
			r.incident, r.send, r.tries, r.nextTry = ids[i], SendPending, 0, time.Time{}
		case errors.Is(err, ErrSinkOff):
			if r.nextTry = now.Add(backoff(1)); r.send == SendFailed {
				continue // already stored as waiting
			}
			r.send = SendFailed
		default:
			r.send, r.nextTry = SendFailed, now.Add(backoff(r.tries))
			r.tries++
		}
		changed = append(changed, r)
	}
	if err != nil {
		e.sinkFailed(ctx, "open", err)
	}
	return changed
}

func (e *Engine) sinkFailed(ctx context.Context, what string, err error) {
	if errors.Is(err, ErrSinkOff) {
		return
	}
	e.cfg.Log.WarnContext(ctx, "health: the alert channels refused", "step", what, "error", err)
}

// direct sends an alert that cannot be stored.
func (e *Engine) direct(ctx context.Context, code Code, now time.Time) error {
	if e.cfg.Sink == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(store.Detach(ctx), sinkTimeout)
	defer cancel()
	entry, _ := Lookup(code)
	return e.cfg.Sink.SendDirect(ctx, Alert{EpisodeID: "direct-" + string(code), Code: code, Level: entry.Level(), Title: entry.Title,
		What: entry.Meaning, Action: entry.Action, Since: now})
}
