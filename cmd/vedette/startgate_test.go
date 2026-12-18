package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
)

func TestCatalogueGate_OpensOnceSettledAndStaysOpen(t *testing.T) {
	t.Parallel()
	calls := 0
	g := newCatalogueGate(func(context.Context) error { calls++; return nil })
	for range 3 {
		if err := g.wait(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("asked inventory %d times, want once", calls)
	}
}

func TestCatalogueGate_HoldsUntilTheCatalogueJobEnds(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	g := newCatalogueGate(func(ctx context.Context) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := g.wait(short); err == nil { // the caller's own context ended: held, and still closed
		t.Fatal("the gate let a match through before the catalogue job ended")
	}
	close(release)
	if err := g.wait(t.Context()); err != nil {
		t.Fatalf("after the job: %v", err)
	}
}

func TestCatalogueGate_OpensWhenTheWaitRunsOut(t *testing.T) {
	t.Parallel()
	g := newCatalogueGate(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	g.now = func() time.Time { return time.Now().Add(-catalogueGateWait) } // the deadline is already here
	if err := g.wait(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the wait running out", err)
	}
	if err := g.wait(t.Context()); err != nil {
		t.Fatalf("the gate stayed shut after it ran out: %v", err)
	}
}

func TestWakeOnFailure_AFailedHintWakesTheRepairingJob(t *testing.T) {
	t.Parallel()
	woken := 0
	fail := wakeOnFailure(func(context.Context, events.Event) error { return errors.New("busy") }, func() { woken++ })
	if err := fail(t.Context(), events.Event{}); err == nil || woken != 1 {
		t.Fatalf("a failed hint: err %v, woken %d, want the error and one wake", err, woken)
	}
	ok := wakeOnFailure(func(context.Context, events.Event) error { return nil }, func() { woken++ })
	if err := ok(t.Context(), events.Event{}); err != nil || woken != 1 {
		t.Fatalf("a hint that worked: err %v, woken %d, want no new wake", err, woken)
	}
}

// The wait ends at the gate's deadline: the timeout is logged and matching goes on (hold returns nil), never held longer.
func TestCatalogueGate_ATimeoutIsLoggedAndMatchingRuns(t *testing.T) {
	t.Parallel()
	g := newCatalogueGate(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	g.now = func() time.Time { return time.Now().Add(-catalogueGateWait) }
	var out strings.Builder
	log := slog.New(slog.NewTextHandler(&out, nil))
	if err := g.hold(t.Context(), log); err != nil {
		t.Fatalf("a timeout held matching: %v", err)
	}
	if !strings.Contains(out.String(), "did not end in time") {
		t.Fatalf("the timeout was not logged: %q", out.String())
	}
	out.Reset()
	if err := g.hold(t.Context(), log); err != nil || out.Len() != 0 {
		t.Fatalf("after it ran out: %v, log %q; want an open gate and no more noise", err, out.String())
	}
}

// The caller's own context ending is not a timeout: the reader is handed its events again.
func TestCatalogueGate_ACancelledCallerIsHeldNotOpened(t *testing.T) {
	t.Parallel()
	g := newCatalogueGate(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := g.hold(ctx, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("a cancelled reader went on matching")
	}
}
