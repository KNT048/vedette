package versionscheme

import "testing"

// An ASA release in the device's notation is the dotted release Cisco's advisories and NVD compare; any other text is not read.
func TestASARelease(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"9.16(4)57", "9.16.4.57", true}, // an interim build: Cisco's fixed-release tables write 9.16.4.57
		{"9.16(4)85", "9.16.4.85", true},
		{"9.12(2)", "9.12.2", true}, // a maintenance release without an interim build
		{"8.0(2)", "8.0.2", true},
		{"7.2(1)4", "7.2.1.4", true},
		{"9.20(3)7", "9.20.3.7", true},
		{"9.16.4.57", "", false}, // already dotted: a device does not state it so
		{"9.16(4)", "9.16.4", true},
		{"9.16(4)57 ", "", false}, // the statement's group never carries a blank
		{"15.2(4)M3", "", false},  // classic IOS: a letter train, not an ASA release
		{"7.0(3)I7(8)", "", false},
		{"10.2(3)", "10.2.3", true}, // the shape alone: only a row that names the notation reads it
		{"9.16(4)57a", "", false},
		{"9.16()57", "", false},
		{"", "", false},
	} {
		got, ok := ASARelease(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ASARelease(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// NVD writes some ASA bounds in Cisco's parenthesis notation (CVE-2016-6366 "before 9.1.7\(9\)", CVE-2016-6367 "before 8.4\(3\)"):
// each is the dotted release it names; a plain dotted bound and any other text are read as given.
func TestASABound(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{`9.1.7\(9\)`, "9.1.7.9", true},
		{`9.2.4\(14\)`, "9.2.4.14", true},
		{`9.4.3\(8\)`, "9.4.3.8", true},
		{`8.4\(3\)`, "8.4.3", true},
		{`9.5\(3\)`, "9.5.3", true},
		{"9.1(7.9)", "9.1.7.9", true},
		{"9.16(4)57", "9.16.4.57", true},
		{"9.16.4.85", "", false},
		{"9.1", "", false},
		{`15.2\(4\)m3`, "", false}, // classic IOS: not an ASA release
		{`9.1.7\(9\)a`, "", false},
		{"", "", false},
	} {
		got, ok := ASABound(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ASABound(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}
