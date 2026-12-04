package findings

import (
	"context"
	"database/sql"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/events"
)

// busPub is the event log as the binary wires it for findings (cmd/vedette findingsPublisher).
type busPub struct{ bus *events.Bus }

func (p busPub) AddTx(ctx context.Context, tx *sql.Tx, name string, payload any) error {
	return p.bus.AddTx(ctx, tx, events.Event{Name: name, Data: payload})
}

// Several findings rise into an exploited layer in one write of the urgency pass and their subscriber takes a while for each (the
// writer is shared, the box is small): it keeps an event only if its context is still live when it is done, as a database write on
// the handler's context does. Every rise must still be told: the rises are written to the event log with the write, and each one is
// handed to the subscriber on a deadline of its own, again after a failure, so a slow subscriber delays the alerts but loses none.
func TestRateUrgency_EveryRiseOfOneWriteIsToldWhenSubscribersAreSlow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cves := []string{offList, "CVE-2026-100002", "CVE-2026-100003"}
		e := newUrgencyEnv(t)
		for _, c := range cves[1:] {
			e.feeds.vulns = append(e.feeds.vulns, catalogueOnly(c, "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "7.2.0", "7.2.9"))
		}
		e.reconciled()
		now := *e.clock
		for _, c := range cves {
			e.setSignals(c,
				Signal{Kind: SignalPublicExploit, Source: "metasploit", FirstSeen: now.Add(-48 * time.Hour), Qualifies: true},
				Signal{Kind: SignalExploited, Source: "rapid7-blog", FirstSeen: now.Add(-time.Hour), Qualifies: true})
		}
		want := make([]string, 0, len(cves))
		for _, c := range cves {
			want = append(want, e.finding(c).ID)
		}

		bus := events.NewBus(t.Context(), slog.New(slog.DiscardHandler), e.db)
		t.Cleanup(bus.Stop)
		bus.Start()
		var mu sync.Mutex
		var told []string
		bus.Subscribe(events.Subscriber{Name: "slow", Events: []string{EventUrgencyRaised}, Durable: true, Timeout: 5 * time.Second,
			Handle: func(ctx context.Context, ev events.Event) error {
				select {
				case <-time.After(2 * time.Second): // the bubble's fake clock
				case <-ctx.Done():
					return ctx.Err()
				}
				var r UrgencyRaisedEvent
				if err := events.Decode(ev.Data, &r); err != nil {
					return err
				}
				mu.Lock()
				defer mu.Unlock()
				told = append(told, r.FindingID)
				return nil
			}})
		e.svc.cfg.Publisher = busPub{bus}
		if r := e.rate(); r.Raised != len(cves) {
			t.Fatalf("raised %d, want %d", r.Raised, len(cves))
		}
		if err := bus.Idle(t.Context()); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		got := slices.Sorted(slices.Values(told))
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("told %v; want every rise %v told", got, want)
		}
	})
}
