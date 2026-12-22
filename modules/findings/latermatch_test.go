package findings

import (
	"testing"
	"time"
)

func TestLaterMatch_OneMatchForManyCVEs(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	l := laterMatch{devices: map[string]bool{}}
	pc := map[string]bool{"pc": true}
	matches := 0
	for range 100 { // one CVE of the same computer every 5 seconds; a match takes 12
		now = now.Add(5 * time.Second)
		if due := l.add(pc, false, now); len(due) > 0 {
			matches++
			l.ran(now, now.Add(12*time.Second))
			now = now.Add(12 * time.Second)
		}
	}
	if matches < 8 || matches > 12 {
		t.Errorf("%d matches for 100 CVEs, want about 10", matches)
	}
	if !l.devices["pc"] {
		t.Error("the news of the last CVEs is lost: nothing waits for the end of the run")
	}
	if due := l.add(map[string]bool{"nas": true}, true, now); len(due) != 2 {
		t.Errorf("an exploited CVE matches %v at once, want the waiting device too", due)
	}
	if due := l.add(map[string]bool{}, false, now.Add(time.Hour)); due != nil {
		t.Errorf("no news, matched %v", due)
	}
}
