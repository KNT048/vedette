package health

import (
	"context"
	"time"
)

// Watch makes n looks of a new watchdog.
func (e *Engine) Watch(ctx context.Context, n int) {
	var w watchdog
	for range n {
		e.look(ctx, &w)
	}
}

// Watching is a watchdog's memory between looks.
type Watching = watchdog

// Look is one look of the watchdog.
func (e *Engine) Look(ctx context.Context, w *Watching) { e.look(ctx, w) }

// Begin is what Run does first: it records the start and says how long the first pass waits.
func (e *Engine) Begin(ctx context.Context) time.Duration { return e.begin(ctx) }
