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
		{"9.9.9", "9.9.9a", 0, false},            // a letter the other lacks, on the same release
		{"9.9.10", "9.9.9a", 1, true},            // a later release than the lettered one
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

// Two all-numeric versions are one notation only when their groups agree: a single number never orders against a dotted version (an HP
// date code "20170728" is no release "4.11.2.1"), a date or build code of six or more digits never against a short number, and dotted
// versions order when one is the other with trailing groups left off ("1.0.4" against "1.0.4.152").
func TestSameShape_NumericGroupsMustAgree(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"20170728", "4.11.2.1", false}, // an HP date code against a FutureSmart release
		{"4.11.2.1", "20170728", false},
		{"20170728", "20180101", true}, // two date codes
		{"20170728", "3", false},       // a date code against a short number
		{"3", "4", true},
		{"7", "1.2", false}, // a single number against a dotted one
		{"1.0.4", "1.0.4.152", true},
		{"V5.5.83 build 190221", "5.5.83", true},
		{"80.000.60.000", "80.000.61.000", true},
		{"1.14b06", "1.14b07", true},
		{"201707b28", "4.11b2", false},        // the rule holds inside every run
		{"2308214_000565", "4.11.2.1", false}, // a date code with a tail is no release either
		{"20170728.1", "4.11.2.1", false},
		{"2308214_000565", "2309001_000600", true},
	} {
		if got := SameShape(tc.a, tc.b); got != tc.same {
			t.Errorf("SameShape(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.same)
		}
		if _, ok := CompareShaped(tc.a, tc.b); ok != tc.same {
			t.Errorf("CompareShaped(%q, %q) ok = %v, want %v", tc.a, tc.b, ok, tc.same)
		}
	}
}

// A maker writes a region, branch or build letter after the release ("1.20(L)") that the device leaves off ("1.23"): the releases are
// still ordered, an equal release compares equal, and a longer word or one in the middle is no qualifier.
func TestCompareShaped_TrailingQualifier(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.23", "1.20(L)", 1, true},
		{"1.19", "1.20(L)", -1, true},
		{"1.20", "1.20(L)", 0, false}, // the same release with and without the qualifier: not ordered
		{"2.2", "2.1a", 1, true},
		{"1.23", "1.20 beta", 0, false}, // a word longer than a qualifier
		{"1.14", "1.14b06", 0, false},   // a letter between numbers is a build, not a qualifier
	} {
		got, ok := CompareShaped(c.a, c.b)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("CompareShaped(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}
