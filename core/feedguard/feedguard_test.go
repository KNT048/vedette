package feedguard

import "testing"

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
