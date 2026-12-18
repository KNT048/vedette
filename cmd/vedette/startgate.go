package main

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/knt048/vedette/core/events"
)

// catalogueGateWait is how long the first match after a start waits for the catalogue's identification of the stored lines.
const catalogueGateWait = 10 * time.Minute

// catalogueGate holds matching after a start until inventory has identified the stored software lines under this build's catalogue
// (inventory's CatalogueSettled: no wait when the catalogue did not change). It opens once, when the wait ends or runs out, and stays
// open: a device is then never matched on lines the catalogue is about to rewrite and matched again with the opposite result.
type catalogueGate struct {
	settled  func(ctx context.Context) error
	mu       sync.Mutex
	open     bool
	deadline time.Time
	now      func() time.Time
}

func newCatalogueGate(settled func(ctx context.Context) error) *catalogueGate {
	return &catalogueGate{settled: settled, now: time.Now}
}

// wait returns when matching may start. An error is the caller's own context ending (it asks again) or the wait running out (the gate
// opens: the match goes on with the lines as they are).
func (g *catalogueGate) wait(ctx context.Context) error {
	if g == nil || g.settled == nil {
		return nil
	}
	g.mu.Lock()
	if g.open {
		g.mu.Unlock()
		return nil
	}
	if g.deadline.IsZero() {
		g.deadline = g.now().Add(catalogueGateWait)
	}
	deadline := g.deadline
	g.mu.Unlock()
	wctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	err := g.settled(wctx)
	if err == nil || ctx.Err() == nil { // settled, or the wait ran out
		g.mu.Lock()
		g.open = true
		g.mu.Unlock()
	}
	return err
}

// wakeOnFailure is handle, and when it fails wakes the job that repairs what the reader missed: the feeds' news reader is a hint (a
// failure is logged and its event passed), so the device matches would wait for the next hourly pass. The pass matches every device
// the news moved (its stamp changed), now.
func wakeOnFailure(handle func(ctx context.Context, e events.Event) error, wake func()) func(ctx context.Context, e events.Event) error {
	return func(ctx context.Context, e events.Event) error {
		err := handle(ctx, e)
		if err != nil {
			wake()
		}
		return err
	}
}

// hold is wait for a reader or a pass: nil when matching may go on, which includes the wait running out (logged once, the gate is then
// open for good: nothing is ever held longer than catalogueGateWait); an error only when the caller's own context ended.
func (g *catalogueGate) hold(ctx context.Context, log *slog.Logger) error {
	err := g.wait(ctx)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return err
	}
	log.WarnContext(ctx, "findings: the catalogue's identification of the lines did not end in time; matching on the lines as they are", "error", err)
	return nil
}
