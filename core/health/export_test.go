package health

import "context"

// Watch makes n looks of a new watchdog.
func (e *Engine) Watch(ctx context.Context, n int) {
	var w watchdog
	for range n {
		e.look(ctx, &w)
	}
}
