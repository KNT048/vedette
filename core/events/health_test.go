package events_test

import (
	"context"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
)

func TestHealthReaders(t *testing.T) {
	t.Parallel()
	e := newUnstarted(t)
	e.bus.Subscribe(events.Subscriber{Name: "findings.match", Events: []string{"inventory.asset.changed"}, Durable: true,
		Handle: func(context.Context, events.Event) error { return nil }})
	check := e.bus.HealthChecks()[0]
	codes := func() []string {
		got, known, err := check.Run(t.Context())
		if err != nil || !known {
			t.Fatalf("known = %v, err = %v", known, err)
		}
		var out []string
		for _, p := range got {
			out = append(out, string(p.Code)+" "+p.ObjectID)
		}
		return out
	}
	if got := codes(); len(got) != 0 {
		t.Fatalf("a new box: %v", got)
	}
	now := store.FormatTS(time.Now())
	old := store.FormatTS(time.Now().Add(-48 * time.Hour))
	e.write(`INSERT INTO core_event_cursor (subscriber, seq, names, failing_since, skipped, skipped_at, updated_at)
		VALUES ('findings.match', 1, '[]', '` + now + `', 1, '` + now + `', '` + now + `'),
		('notify.off', 1, '[]', '` + now + `', 1, '` + now + `', '` + now + `')`) // a reader whose module is off
	if got := codes(); len(got) != 2 || got[0] != "events.stuck findings.match" || got[1] != "events.dropped findings.match" {
		t.Fatalf("stuck and dropped: %v", got)
	}
	e.write(`UPDATE core_event_cursor SET failing_since = NULL, skipped_at = '` + old + `'`)
	if got := codes(); len(got) != 0 {
		t.Fatalf("moving again, the skip long past: %v", got)
	}
}
