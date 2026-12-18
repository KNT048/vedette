package main

import (
	"context"
	"errors"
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
