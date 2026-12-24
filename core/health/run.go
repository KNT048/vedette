package health

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Retention of the system log.
const (
	episodeDays = 365
	maxEpisodes = 20_000
	lineDays    = 30
	maxLines    = 2_000

	stalledAfter = 10 // minutes without a finished pass
	brokenAfter  = 5 * time.Minute
	tidyEvery    = 24 * time.Hour
)

// Run makes a pass every minute until ctx ends, with a watchdog beside it (HINV-13).
func (e *Engine) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { e.watch(ctx) })
	defer wg.Wait()
	t := time.NewTimer(firstPass)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := e.Pass(ctx); err != nil && ctx.Err() == nil {
			e.cfg.Log.ErrorContext(ctx, "health: the checks could not be recorded", "error", err)
		} else if err := e.Reconcile(ctx); err != nil && ctx.Err() == nil {
			e.cfg.Log.ErrorContext(ctx, "health: alerts could not be recorded", "error", err)
		}
		if now := e.cfg.Clock(); now.Sub(e.lastTidy) >= tidyEvery {
			if err := e.Prune(ctx); err != nil && ctx.Err() == nil {
				e.cfg.Log.WarnContext(ctx, "health: could not remove old entries", "error", err)
			} else {
				e.lastTidy = now
			}
		}
		t.Reset(passEvery)
	}
}

// watch tells when no pass finishes for stalledAfter minutes. It takes no lock the pass holds.
func (e *Engine) watch(ctx context.Context) {
	t := time.NewTicker(passEvery)
	defer t.Stop()
	var w watchdog
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.look(ctx, &w)
		}
	}
}

// watchdog counts its own looks, not the clock, so a box that slept or a clock that jumped is not a stall.
type watchdog struct {
	passes int64
	still  int
}

// look is one look of the watchdog, a minute after the last.
func (e *Engine) look(ctx context.Context, w *watchdog) {
	n := e.passes.Load()
	if n != w.passes || !e.setupDone.Load() {
		w.passes, w.still = n, 0
		return
	}
	if w.still++; w.still != stalledAfter {
		return
	}
	e.cfg.Log.ErrorContext(ctx, "health: the checks have stopped")
	if err := e.direct(ctx, "checks.stalled", e.cfg.Clock()); err != nil {
		e.cfg.Log.ErrorContext(ctx, "health: could not send that the checks stopped", "error", err)
	}
}

// watchStorage sends storage.failing straight to the channels when passes have failed to write for brokenAfter: the database
// cannot hold the episode. A busy database is not a broken one.
func (e *Engine) watchStorage(ctx context.Context, now time.Time, err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "SQLITE_BUSY") {
		e.broken, e.brokenTold = time.Time{}, false
		return
	}
	if e.broken.IsZero() {
		e.broken = now
	}
	e.lastBeat = time.Time{} // try a write on every pass until one works
	if e.brokenTold || now.Sub(e.broken) < brokenAfter {
		return
	}
	if err := e.direct(ctx, "storage.failing", e.broken); err != nil {
		e.cfg.Log.ErrorContext(ctx, "health: could not send that data is not saved", "error", err)
		return
	}
	e.brokenTold = true
}

// Prune removes ended episodes and technical lines past their retention.
func (e *Engine) Prune(ctx context.Context) error {
	now := e.cfg.Clock()
	return e.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM core_health_episode WHERE ended_at < ?`, []any{store.FormatTS(now.AddDate(0, 0, -episodeDays))}},
			{`DELETE FROM core_health_episode WHERE id IN (SELECT id FROM core_health_episode WHERE ended_at IS NOT NULL
				ORDER BY ended_at DESC, id LIMIT -1 OFFSET ?)`, []any{maxEpisodes}},
			{`DELETE FROM core_health_line WHERE last_at < ?`, []any{store.FormatTS(now.AddDate(0, 0, -lineDays))}},
			{`DELETE FROM core_health_line WHERE id IN (SELECT id FROM core_health_line ORDER BY last_at DESC, id LIMIT -1 OFFSET ?)`, []any{maxLines}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return fmt.Errorf("health: prune: %w", err)
			}
		}
		return nil
	})
}
