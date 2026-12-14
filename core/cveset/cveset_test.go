package cveset

import (
	"errors"
	"testing"
)

// A set holds the CVE ids it was made of, whatever their order and repeats, and nothing else: another year with the same sequence, a
// longer sequence, a distribution's own id. Encode and Decode keep it exactly; a cut, padded or reordered blob, or one larger than
// asked for, is refused whole.
func TestSet_HoldsExactlyItsIDsAndRoundTrips(t *testing.T) {
	t.Parallel()
	var keys []uint64
	for _, c := range []string{"CVE-2026-31431", "CVE-2014-0160", "CVE-2026-31431", "CVE-2024-1234567", "CVE-2014-0001"} {
		k, ok := Key(c)
		if !ok {
			t.Fatalf("%s: no key", c)
		}
		keys = append(keys, k)
	}
	for _, bad := range []string{"TEMP-0000000-ABCDEF", "CVE-26-1234", "CVE-2026-123", "cve-2026-31431", "CVE-2026-31431x", "CVE-1990-1234"} {
		if _, ok := Key(bad); ok {
			t.Errorf("%s: a key", bad)
		}
	}
	s := Of(keys)
	if s.Len() != 4 {
		t.Fatalf("len %d, want 4", s.Len())
	}
	for _, c := range []struct {
		cve  string
		want bool
	}{
		{"CVE-2026-31431", true}, {"CVE-2014-0160", true}, {"CVE-2024-1234567", true}, {"CVE-2014-0001", true},
		{"CVE-2025-31431", false}, {"CVE-2026-314310", false}, {"CVE-2024-123456", false}, {"TEMP-0000000-ABCDEF", false},
	} {
		if got := s.Has(c.cve); got != c.want {
			t.Errorf("%s: %v, want %v", c.cve, got, c.want)
		}
	}
	b := s.Encode()
	back, err := Decode(b, 4)
	if err != nil || back.Len() != 4 || !back.Has("CVE-2024-1234567") || back.Has("CVE-2025-31431") {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	if u := Union(s, Of([]uint64{mustKey(t, "CVE-2025-31431")}), Set{}); u.Len() != 5 || !u.Has("CVE-2025-31431") || !u.Has("CVE-2014-0001") {
		t.Errorf("union %+v", u)
	}
	for name, blob := range map[string][]byte{
		"cut":           b[:len(b)-1],
		"padded":        append(append([]byte{}, b...), 0),
		"larger":        b,
		"repeated":      Set{keys: []uint64{5, 5}}.Encode(),
		"empty":         nil,
		"count too big": {0xff, 0xff, 0xff, 0xff, 0x0f},
	} {
		limit := 4
		if name == "larger" {
			limit = 3
		}
		if _, err := Decode(blob, limit); !errors.Is(err, ErrBad) {
			t.Errorf("%s: %v, want ErrBad", name, err)
		}
	}
	if e, err := Decode(Set{}.Encode(), 0); err != nil || e.Len() != 0 {
		t.Errorf("empty set: %v %+v", err, e)
	}
}

func mustKey(t *testing.T, cve string) uint64 {
	t.Helper()
	k, ok := Key(cve)
	if !ok {
		t.Fatalf("%s: no key", cve)
	}
	return k
}
