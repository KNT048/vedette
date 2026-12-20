package notify_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/notify"
)

// lapses is a fake inventory: the times a newer reading replaced a value people entered, all on one device.
type lapses struct {
	mu sync.Mutex
	at []time.Time
}

func (l *lapses) add(t time.Time) { l.mu.Lock(); l.at = append(l.at, t); l.mu.Unlock() }

func (l *lapses) since(_ context.Context, from, to time.Time) (int, string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, t := range l.at {
		if !t.Before(from) && t.Before(to) {
			n++
		}
	}
	if n == 0 {
		return 0, "", nil
	}
	return n, "a-1", nil
}

// Inventory INV-73: a version a person entered that a newer reading replaced is one line of the next daily summary, linked to the
// device, and never again; a day without one has no line (and nothing else to tell sends nothing).
func TestDailySummaryTellsEachReplacedVersionOnce(t *testing.T) {
	t.Parallel()
	l := &lapses{}
	e := newEnv(t, func(c *notify.Config) {
		c.Findings = &liveFindings{}
		c.Summary = notify.SummarySources{Replaced: l.since}
	})
	e.telegram(notify.Low)
	e.plain()
	summaryDue(e) // nothing replaced: no message
	if n := len(e.net.to("api.telegram.org")); n != 0 {
		t.Fatalf("%d messages with nothing replaced, want 0", n)
	}
	e.clock.Add(time.Hour)
	l.add(e.clock.Now())
	e.clock.Add(23 * time.Hour)
	summaryDue(e)
	msgs := e.net.to("api.telegram.org")
	if len(msgs) != 1 {
		t.Fatalf("%d messages after one lapse, want the summary", len(msgs))
	}
	body := msgs[0].Body
	if want := "1 version or OS a person entered was replaced by what the device now reports: its device page shows it on the row."; strings.Count(body, want) != 1 ||
		!strings.Contains(body, "Details: https://box.example:8443/devices/a-1") {
		t.Fatalf("summary lacks the one replaced line: %s", body)
	}
	e.clock.Add(24 * time.Hour)
	summaryDue(e)
	if n := len(e.net.to("api.telegram.org")); n != 1 {
		t.Fatalf("%d messages: the replaced version was told again", n)
	}
}
