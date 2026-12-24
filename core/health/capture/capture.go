// Package capture keeps the technical warning and error lines of the process for the system log (core_health_line): the log
// handler folds them in memory, and a job stores the fold each minute.
package capture

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
)

// How often the technical lines are stored and how much of them is kept.
const (
	// Every is how often the fold is stored.
	Every = time.Minute
	// Keep and MaxLines bound core_health_line.
	Keep     = 30 * 24 * time.Hour
	MaxLines = 2000

	maxPending = 500  // different lines held between two flushes
	maxRaw     = 8000 // bytes of a message or an error held before it is scrubbed
	maxMessage = 300
	maxError   = 1000
)

type key struct{ module, level, message string }

type entry struct {
	message, err string // as logged: scrubbed when stored
	count        int
	first, last  time.Time
}

// Capture is the in-memory fold. The zero value is not usable: see New.
type Capture struct {
	mu      sync.Mutex
	pending map[key]*entry
	dropped int
	pruned  time.Time
}

// New returns an empty Capture.
func New() *Capture { return &Capture{pending: map[key]*entry{}} }

// Wrap returns a handler that passes every record to next and keeps the warnings and errors.
func (c *Capture) Wrap(next slog.Handler) slog.Handler { return &handler{next: next, c: c} }

type handler struct {
	next    slog.Handler
	c       *Capture
	module  string // from With("module", …)
	err     string // from With("error", …)
	grouped bool
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelWarn || h.next.Enabled(ctx, l)
}

// Handle only adds to the fold: it never writes, logs or waits for anything but the fold's own lock.
func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		module, errText := h.module, h.err
		if !h.grouped {
			r.Attrs(func(a slog.Attr) bool {
				switch a.Key {
				case "module":
					module = a.Value.String()
				case "error", "err":
					errText = a.Value.Resolve().String()
				}
				return true
			})
		}
		if module == "" {
			module = moduleOf(r.PC)
		}
		h.c.add(module, r.Level, r.Message, errText, r.Time)
	}
	if !h.next.Enabled(ctx, r.Level) {
		return nil
	}
	return h.next.Handle(ctx, r) //nolint:wrapcheck // the wrapped handler's own error
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	n := *h
	n.next = h.next.WithAttrs(attrs)
	if !h.grouped {
		for _, a := range attrs {
			switch a.Key {
			case "module":
				n.module = a.Value.String()
			case "error", "err":
				n.err = a.Value.Resolve().String()
			}
		}
	}
	return &n
}

func (h *handler) WithGroup(name string) slog.Handler {
	n := *h
	n.next, n.grouped = h.next.WithGroup(name), h.grouped || name != ""
	return &n
}

// moduleOf names the module of the code that logged: the loggers of the process carry no module of their own.
func moduleOf(pc uintptr) string {
	if pc == 0 {
		return "core"
	}
	f, _ := runtime.CallersFrames([]uintptr{pc}).Next()
	if _, rest, ok := strings.Cut(f.Function, "/modules/"); ok {
		name, _, _ := strings.Cut(rest, "/")
		name, _, _ = strings.Cut(name, ".")
		return name
	}
	return "core"
}

// numbersRE: lines that differ only in their numbers (a port, a count, an address) are one line.
var numbersRE = regexp.MustCompile(`[0-9]+`)

func (c *Capture) add(module string, level slog.Level, message, errText string, at time.Time) {
	message, errText = clip(message, maxRaw), clip(errText, maxRaw)
	name := "warn"
	if level >= slog.LevelError {
		name = "error"
	}
	k := key{module: clip(module, 32), level: name, message: clip(numbersRE.ReplaceAllString(message, "0"), maxMessage)}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.merge(k, &entry{message: message, err: errText, count: 1, first: at, last: at})
}

// merge adds e to the fold under k; c.mu is held.
func (c *Capture) merge(k key, e *entry) {
	old := c.pending[k]
	if old == nil {
		if len(c.pending) >= maxPending {
			c.dropped += e.count
			return
		}
		c.pending[k] = e
		return
	}
	old.count += e.count
	if e.first.Before(old.first) {
		old.first = e.first
	}
	if !e.last.Before(old.last) {
		old.last = e.last
		if e.err != "" {
			old.err = e.err
		}
	}
}

// Job stores the fold each minute. log must not be a logger that Wrap made, so a failure here does not feed itself.
func (c *Capture) Job(db *store.DB, log *slog.Logger) jobs.Job {
	return jobs.Job{Module: "core", Name: "health-lines", Every: Every, Run: func(ctx context.Context) error {
		err := c.Flush(ctx, db, time.Now())
		if err != nil {
			log.WarnContext(ctx, "the technical lines could not be stored; kept for the next run", "error", err)
		}
		return err
	}}
}

// Flush stores what was folded since the last call and bounds the table. It writes nothing when there is nothing new and the
// table was pruned within the hour. What could not be stored stays in the fold.
func (c *Capture) Flush(ctx context.Context, db *store.DB, now time.Time) error {
	c.mu.Lock()
	pending, dropped := c.pending, c.dropped
	c.pending, c.dropped = map[key]*entry{}, 0
	prune := now.Sub(c.pruned) >= time.Hour
	c.mu.Unlock()
	if dropped > 0 {
		k := key{module: "core", level: "warn", message: "more different technical lines than are kept in a minute"}
		pending[k] = &entry{message: k.message, count: dropped, first: now, last: now}
	}
	if len(pending) == 0 && !prune {
		return nil
	}
	err := db.Write(ctx, func(tx *sql.Tx) error {
		for k, e := range pending {
			sum := sha256.Sum256([]byte(k.module + "\x00" + k.level + "\x00" + Scrub(k.message)))
			message := clip(Scrub(e.message), maxMessage)
			if message == "" {
				message = "(no message)"
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO core_health_line (id, module, level, message, error, count, first_at, last_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET count = count + excluded.count, last_at = excluded.last_at,
				error = CASE WHEN excluded.error = '' THEN error ELSE excluded.error END`,
				hex.EncodeToString(sum[:16]), k.module, k.level, message, clip(Scrub(e.err), maxError), e.count, store.FormatTS(e.first), store.FormatTS(e.last))
			if err != nil {
				return fmt.Errorf("capture: store a line: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM core_health_line WHERE last_at < ?`, store.FormatTS(now.Add(-Keep))); err != nil {
			return fmt.Errorf("capture: prune: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM core_health_line WHERE id IN (SELECT id FROM core_health_line ORDER BY last_at DESC, id LIMIT -1 OFFSET ?)`, MaxLines); err != nil {
			return fmt.Errorf("capture: prune: %w", err)
		}
		return nil
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		for k, e := range pending {
			c.merge(k, e)
		}
		return fmt.Errorf("capture: %w", err)
	}
	if prune {
		c.pruned = now
	}
	return nil
}

// clip cuts s to at most n bytes without splitting a character.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
