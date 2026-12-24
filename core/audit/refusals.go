package audit

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/knt048/vedette/core/store"
)

// ActionRefused is the line of a write the box refused with 403.
const ActionRefused = "auth.refused"

// maxRefusalKeys bounds the memory of the fold: past it the counts of earlier hours are dropped.
const maxRefusalKeys = 1000

type refusalKey struct {
	user, op string
	hour     time.Time
}

// Refusals records the writes the box refused. The same person refused at the same operation is folded per hour: a line at the
// first, the 10th, the 100th and so on, so a script that loops cannot push the history out of the log.
type Refusals struct {
	db  *store.DB
	log *Log
	out *slog.Logger

	mu    sync.Mutex
	count map[refusalKey]int
}

// NewRefusals returns a Refusals that writes through log. out may be nil.
func NewRefusals(db *store.DB, log *Log, out *slog.Logger) *Refusals {
	if out == nil {
		out = slog.New(slog.DiscardHandler)
	}
	return &Refusals{db: db, log: log, out: out, count: map[refusalKey]int{}}
}

// Refused records that user was refused at the operation op. ctx carries the origin. A failure to write is logged, never returned:
// the refusal stands either way.
func (r *Refusals) Refused(ctx context.Context, user, op string) {
	k := refusalKey{user: user, op: op, hour: r.log.now().UTC().Truncate(time.Hour)}
	r.mu.Lock()
	if _, seen := r.count[k]; !seen && len(r.count) >= maxRefusalKeys {
		for old := range r.count {
			if old.hour.Before(k.hour) {
				delete(r.count, old)
			}
		}
		if len(r.count) >= maxRefusalKeys {
			r.mu.Unlock()
			return // a thousand different person and operation pairs in one hour: the lines already written say enough
		}
	}
	r.count[k]++
	n := r.count[k]
	r.mu.Unlock()
	if !powerOfTen(n) {
		return
	}
	detail := ""
	if n > 1 {
		detail = fmt.Sprintf("%d times this hour", n)
	}
	ctx = store.Detach(ctx)
	err := r.db.Write(ctx, func(tx *sql.Tx) error {
		return r.log.Append(ctx, tx, Entry{User: user, Action: ActionRefused, Target: op, Detail: detail})
	})
	if err != nil {
		r.out.WarnContext(ctx, "audit: could not record a refused request", "operation", op, "error", err)
	}
}

func powerOfTen(n int) bool {
	for n >= 10 && n%10 == 0 {
		n /= 10
	}
	return n == 1
}
