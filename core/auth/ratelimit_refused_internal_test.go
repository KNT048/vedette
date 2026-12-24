package auth

import (
	"testing"
	"time"
)

// An attempt turned away while blocked is remembered under its address: it reaches no audit line.
func TestRefusedAttemptsAreRememberedByAddress(t *testing.T) {
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	s := &Service{limit: newLimiter(func() time.Time { return now })}
	for range loginMaxFailures + 3 {
		_, _ = s.limit.begin("203.0.113.5", "ann@x.example")
		_, _ = s.limit.begin(twofaKey, "ann@x.example")
	}
	got := s.RefusedSignIns(now.Add(-time.Hour))
	if len(got) != 1 || len(got["203.0.113.5"]) != 3 {
		t.Fatalf("%v", got)
	}
	if got := s.RefusedSignIns(now.Add(time.Second)); len(got) != 0 {
		t.Fatalf("older than asked: %v", got)
	}
}
