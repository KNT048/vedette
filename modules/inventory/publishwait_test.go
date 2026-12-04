package inventory_test

import (
	"context"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A sensor's batch is answered once inventory has committed it, not once every subscriber of its events has finished: a subscriber that
// takes long (findings matches a large device again on a new OS) must not hold the sensor or the agent that sent the batch. The events
// are in the log with the change, and the slow subscriber still gets them.
func TestRecordDoesNotWaitForTheSubscribersOfItsEvents(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const work = 2 * time.Second // the bubble's fake clock
		var bus *events.Bus
		e := newEnv(t, func(c *inventory.Config) {
			bus = events.NewBus(t.Context(), slog.New(slog.DiscardHandler), c.DB)
			bus.Start()
			c.Events = bus
		})
		t.Cleanup(bus.Stop)
		var got atomic.Int32
		for i, durable := range []bool{true, false} {
			s := events.Subscriber{Name: []string{"slow-durable", "slow-hint"}[i], Events: []string{inventory.EventAssetDiscovered, inventory.EventAssetUpdated},
				Handle: func(ctx context.Context, _ events.Event) error {
					select {
					case <-time.After(work):
						got.Add(1)
					case <-ctx.Done():
					}
					return nil
				}}
			if durable {
				s.Durable = true
			} else {
				s.ReconciledBy = events.AtStart
			}
			bus.Subscribe(s)
		}
		ip := netip.MustParseAddr("192.0.2.1")
		start := time.Now()
		if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: "Alpine Linux 3.20", Source: observe.Agent, Confidence: 0.9}}); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took >= work {
			t.Fatalf("Record answered after %v: it waited for a subscriber that works %v", took, work)
		}
		if n := e.count(`SELECT count(*) FROM inv_asset`); n != 1 {
			t.Fatalf("%d devices recorded, want 1", n)
		}
		if err := bus.Idle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got.Load() == 0 {
			t.Fatal("the slow subscribers never got the device's event")
		}
	})
}
