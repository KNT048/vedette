package feedguard

import (
	"testing"
	"time"
)

func TestAbnormal(t *testing.T) {
	for _, c := range []struct {
		closing, standing int
		want              bool
	}{
		{0, 0, false},
		{2, 2, false},     // a withdrawal of one or two claims applies, even when it is everything
		{3, 100, false},   // 3%: a normal correction
		{3, 15, true},     // 20%
		{3, 16, false},    // under 20%
		{10, 40, true},    // 25%
		{24, 1000, false}, // 2.4%
		{25, 1000, true},  // many at once, whatever the share
	} {
		if got := Abnormal(c.closing, c.standing); got != c.want {
			t.Errorf("Abnormal(%d, %d) = %v, want %v", c.closing, c.standing, got, c.want)
		}
	}
}

// A change cut into daily releases of two closes each is held once the Window's closes add up; closes older than the Window no
// longer count. The same version with other content is held whatever it closes; the content applied already is not judged.
func TestLedger(t *testing.T) {
	day := time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)
	var l Ledger
	if v := l.Judge(day, "a", false, nil, 10); v.Hold {
		t.Fatalf("first release: %+v", v)
	}
	l.Applied(day, "a", nil)
	if v := l.Judge(day, "a", true, nil, 10); !v.Unchanged || v.Hold {
		t.Fatalf("the applied content: %+v", v)
	}
	// day 1: 2 of 10 close, applied
	v := l.Judge(day.Add(24*time.Hour), "b", false, []string{"CVE-1", "CVE-2"}, 10)
	if v.Hold {
		t.Fatalf("day 1: %+v", v)
	}
	l.Applied(day.Add(24*time.Hour), "b", []string{"CVE-1", "CVE-2"})
	// day 2: 2 more of the 8 left: 4 of 10 in the Window
	v = l.Judge(day.Add(48*time.Hour), "c", false, []string{"CVE-3", "CVE-4"}, 8)
	if !v.Hold || v.Closing != 4 || v.Standing != 10 {
		t.Fatalf("day 2, the split change: %+v", v)
	}
	// the same two a Window later: day 1's closes no longer count
	if v := l.Judge(day.Add(24*time.Hour+Window), "c", false, []string{"CVE-3", "CVE-4"}, 8); v.Hold {
		t.Fatalf("after the Window: %+v", v)
	}
	// the version applied with other content
	if v := l.Judge(day.Add(49*time.Hour), "d", true, nil, 8); !v.Hold || !v.SameVersion {
		t.Fatalf("same version, other content: %+v", v)
	}
}
