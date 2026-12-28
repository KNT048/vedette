package versionscheme

import "testing"

// Two builds of one release are ordered by their stage, their letter or their number, as an installed version is; two texts it cannot place are
// not ordered.
func TestCompareStage(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"3.13.0a1", "3.13.0a3", -1, true},
		{"3.13.0a3", "3.13.0b1", -1, true},
		{"3.13.0rc2", "3.13.0", -1, true},
		{"3.13", "3.13.0", 0, true},
		{"5.0.0-rc.16", "v5.0.0", -1, true},
		{"11.0.0-M1", "11.0.0", -1, true},
		{"2.5.0", "2.5.0p1", -1, true},
		{"2026.4.1", "2026.4.1 HF3", -1, true},
		{"2026.4.1 HF3", "2026.4.1-hf10", -1, true},
		{"1.1.1", "1.1.1w", -1, true},
		{"1.1.1w", "1.1.1zk", -1, true},
		{"1.0.2zg", "1.0.2zh", -1, true},
		{"11.6.14", "11.6.14+security-04", -1, true},
		{"11.6.14+security-01", "11.6.14+security-04", -1, true},
		{"12.4.3-03245", "12.4.3-03434", -1, true},
		{"14.1-73.37", "14.1-73.9", 1, true},
		{"1.27.0-0", "1.27.0-rc.3", -1, true}, // the first build of a release
		{"3.13-0", "3.13.0a1", -1, true},
		{"1.27.0-0", "1.27.0", -1, true},
		{"6.0.0-0", "6.0.0-4", -1, true},
		{"3.0.0-alpha-0", "3.0.0-alpha-1", -1, true},

		{"3.13.0", "3.13.1", 0, false},         // another release: its numbers order it
		{"12.4.3", "12.4.3-03434", 0, false},   // a release beside one build of it
		{"14.1-73", "14.1-73.9", 0, false},     // builds numbered in two ways
		{"1.0-1", "1.0_2", 0, false},           // nor these
		{"1.1.1-fips", "1.1.1", 0, false},      // a word that is no stage
		{"1.2.3", "1.2.3.v20260102", 0, false}, // a day
	} {
		got, ok := CompareStage(c.a, c.b)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("CompareStage(%q, %q) = %d %v, want %d %v", c.a, c.b, got, ok, c.want, c.ok)
		}
		if back, ok := CompareStage(c.b, c.a); ok != c.ok || ok && back != -c.want {
			t.Errorf("CompareStage(%q, %q) = %d %v, want %d %v", c.b, c.a, back, ok, -c.want, c.ok)
		}
	}
}
