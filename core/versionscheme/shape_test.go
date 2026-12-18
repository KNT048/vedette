package versionscheme

import "testing"

func TestShape(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"1.0.4.152", "N", true},
		{"V5.5.83 build 190221", "N", true},
		{"3.0.6 Build 20200805 Rel.55968", "N", true},
		{"1.14b06", "NLN", true},
		{`5.21\(AAZF.7\)C0`, "NLNLN", true},
		{"5.21(AAZF.7)C0", "NLNLN", true},
		{"9.9.9a", "NL", true},
		{"2.77", "N", true},
		{"latest", "", false},
		{"", "", false},
		{"1.0/2", "", false},
		{"1.0~rc1", "", false},
		{"1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18", "", false},
	} {
		got, ok := Shape(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Shape(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCompareShaped(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		c    int
		ok   bool
	}{
		{"1.0.4.152", "1.0.7.81", -1, true},
		{"1.0.7.81", "1.0.7.81", 0, true},
		{"1.0.7.82", "1.0.7.81", 1, true},
		{"1.0", "1.0.0.0", 0, true},
		{"V5.5.83 build 190221", "5.5.83", 1, true}, // a build joiner is no group of its own; the build number follows the release
		{"V5.5.83 build 190221", "V5.5.83 build 190300", -1, true},
		{"1.14b06", "1.14b07", -1, true},
		{"1.14b06", "1.15b01", -1, true},
		{"5.21(AAZF.7)C0", "5.21(AAZF.10)C0", -1, true}, // one train: its numbers order
		{"5.21(AAZF.7)C0", "5.21(ABCD.7)C0", 0, false},  // two trains: a code is no number
		{"1.14b06", "1.14c01", 0, false},                // region and branch codes are not ordinal
		{"fw1110.00", "fw1110.30", -1, true},
		{"1.14b06", "1.14", 0, false},            // another notation: no order
		{"1.0.7.81", "5.21(AAZF.7)C0", 0, false}, // a Zyxel bound against a plain version
		{"9.9.9", "9.9.9a", 0, false},            // a letter the other lacks
		{"2.77", "2.9", 1, true},                 // numbers, not text
		{"junk", "1.0", 0, false},
	} {
		c, ok := CompareShaped(tc.a, tc.b)
		if ok != tc.ok || ok && c != tc.c {
			t.Errorf("CompareShaped(%q, %q) = %d, %v; want %d, %v", tc.a, tc.b, c, ok, tc.c, tc.ok)
		}
	}
}

func TestSameShape(t *testing.T) {
	if !SameShape("1.0.4.152", "1.0.7.81") || SameShape("1.0.4.152", "1.14b06") || SameShape("x", "1.0") {
		t.Fatal("SameShape")
	}
}
