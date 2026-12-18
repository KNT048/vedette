package versionscheme

import (
	"slices"
	"testing"
)

// Juniper's records list the fixed release of each maintenance branch after lessThan ("18.4R1-S7, 18.4R3-S2": CVE-2020-1631). Fixes are
// per R branch, so the list is two stretches of the line, [18.4, 18.4R1-S7) and [18.4R2, 18.4R3-S2): R2 sits between the two fixes and is
// affected. Each row below is a real string of Juniper's records (positive column), and each refusal a real string the grammar must not
// read (negative column): an item of another line, an X-D list (no branch definition), a list in no order, a trailing comma.
func TestJunosBranches(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, start, list string
		want              []Branch // nil: not read
	}{
		{"CVE-2020-1631 18.4", "18.4", "18.4R1-S7, 18.4R3-S2", []Branch{{"18.4", "18.4R1-S7"}, {"18.4R2", "18.4R3-S2"}}},
		{"a plain last release next to a service release", "18.4", "18.4R1-S7, 18.4R3", []Branch{{"18.4", "18.4R1-S7"}, {"18.4R2", "18.4R3"}}},
		{"CVE-2020-1631 19.1", "19.1", "19.1R1-S5, 19.1R3-S1", []Branch{{"19.1", "19.1R1-S5"}, {"19.1R2", "19.1R3-S1"}}},
		{"two neighbouring branches", "17.4", "17.4R2-S11, 17.4R3-S2", []Branch{{"17.4", "17.4R2-S11"}, {"17.4R3", "17.4R3-S2"}}},
		{"a plain release fixes its branch from its first", "18.4", "18.4R1-S7, 18.4R2", []Branch{{"18.4", "18.4R1-S7"}}},
		{"a plain release past a gap", "12.3", "12.3R2-S1, 12.3R5", []Branch{{"12.3", "12.3R2-S1"}, {"12.3R3", "12.3R5"}}},
		{"three branches", "14.1", "14.1R2-S8, 14.1R4-S12, 14.1R8", []Branch{{"14.1", "14.1R2-S8"}, {"14.1R3", "14.1R4-S12"}, {"14.1R5", "14.1R8"}}},
		{"a respin is kept in the fix", "24.2", "24.2R1-S1, 24.2R2-S5.5", []Branch{{"24.2", "24.2R1-S1"}, {"24.2R2", "24.2R2-S5.5"}}},
		{"CVE-2020-1662 starting at a release", "18.3R2", "18.3R2-S4, 18.3R3-S2", []Branch{{"18.3R2", "18.3R2-S4"}, {"18.3R3", "18.3R3-S2"}}},
		{"CVE-2018-0037 starting at a release", "15.1R5", "15.1R6-S6, 15.1R7", []Branch{{"15.1R5", "15.1R6-S6"}}},

		{"the critique's counter-example: descending", "13.3", "13.3R10, 13.3R4-S11", nil},
		{"X-D list (no branch definition)", "12.3X48", "12.3X48-D101, 12.3X48-D105", nil},
		{"X-D list, three", "15.1X53", "15.1X53-D66, 15.1X53-D233, 15.1X53-D471", nil},
		{"an item of another line", "18.3", "18.2R2-S6, 18.3R2", nil},
		{"F and R in one list", "15.1", "15.1F6-S13, 15.1R7-S4", nil},
		{"blank separated", "15.1", "15.1R4-S9 15.1R7", nil},
		{"trailing comma", "18.4", "18.4R1-S7, 18.4R2,", nil},
		{"one branch twice", "19.3", "19.3R2-S4, 19.3R2-S4, 19.3R3", nil},
		{"two fixes of one branch", "17.4", "17.4R2-S11, 17.4R3-S2, 17.4R3-S3", nil},
		{"Junos OS Evolved", "25.2", "25.2R1-S1-EVO, 25.2R2-EVO", nil},
		{"one item is no list", "22.4", "22.4R3-S8", nil},
		{"no start", "", "18.4R1-S7, 18.4R3-S2", nil},
		{"start 0", "0", "18.4R1-S7, 18.4R3-S2", nil},
		{"start past the first fix", "18.4R3", "18.4R1-S7, 18.4R3-S2", nil},
		{"start on another line", "17.4", "18.4R1-S7, 18.4R3-S2", nil},
		{"start an X line", "18.4X1", "18.4R1-S7, 18.4R3-S2", nil},
		{"lower case", "18.4", "18.4r1-s7, 18.4r3-s2", nil},
		{"words in the list", "13.3", "13.3 prior to 13.3R10, 13.3R4-S11", nil},
		{"a wildcard item", "22.2", "22.2R1, 22.2*", nil},
	} {
		got, ok := Junos.Branches(tc.start, tc.list)
		if ok != (tc.want != nil) || !slices.Equal(got, tc.want) {
			t.Errorf("%s: Branches(%q, %q) = %v, %v; want %v", tc.name, tc.start, tc.list, got, ok, tc.want)
		}
	}
	// only the Junos scheme states fixes per R branch: ESXi's "6.7, 6.5, 6.0" are affected lines, the kernel's list is numeric trains
	for _, s := range []*Scheme{VMwareESXi, LinuxKernel, Java, SynologyDSM, NetScaler} {
		if _, ok := s.Branches("6.7", "6.7R1, 6.7R3"); ok {
			t.Errorf("%s reads a Junos fix list", s.Name)
		}
	}
}

// The fix list read per branch decides as the vendor's rows do (CVE-2020-1631, 18.4): the R3 branch before its fix is affected (the lowest
// fix, R1-S7, would call 18.4R3-S1 fixed), the R1 branch past its fix is not (the highest, R3-S2, would call 18.4R1-S9 affected).
func TestJunosBranches_Judge(t *testing.T) {
	t.Parallel()
	var sp []Span
	br, ok := Junos.Branches("18.4", "18.4R1-S7, 18.4R3-S2")
	if !ok {
		t.Fatal("the list does not read")
	}
	for _, b := range br {
		s, ok := Junos.Span(b.Start, b.End, "")
		if !ok {
			t.Fatalf("branch %v does not read", b)
		}
		sp = append(sp, s)
	}
	for _, tc := range []struct {
		version string
		want    State
		fix     string
	}{
		{"18.4R1-S6", Affected, "18.4R1-S7"},
		{"18.4R1-S9", NotAffected, ""}, // fixed on the R1 branch
		{"18.4R2", Affected, "18.4R3-S2"},
		{"18.4R3-S1", Affected, "18.4R3-S2"}, // the lowest fix would call it fixed
		{"18.4R3-S2", NotAffected, ""},
		{"18.4R4", NotAffected, ""},
		{"19.1R1", NotAffected, ""}, // another line
	} {
		in, ok := Junos.Installed(tc.version, "")
		if !ok {
			t.Fatalf("%s does not read", tc.version)
		}
		v := Judge(in, sp)
		if v.State != tc.want || (tc.fix == "") != (v.Fix == nil) || v.Fix != nil && v.Fix.Label != tc.fix {
			t.Errorf("%s: %+v (fix %v), want %v fix %q", tc.version, v.State, v.Fix, tc.want, tc.fix)
		}
	}
}

// Words and wildcards the vendor uses where it has no release to state read only in a closed shape, as affected-only spans (Span.Words).
// "22.2*" is the line's span, never an empty one (the line's start to the line's start would be); a bare line is the line; and the prose
// "N.N prior to N.NRx" is the line up to that release. Everything else stays unread: a qualifier ("on EX4300 Series"), a second release,
// a wildcard on another operator or line, an X line, another scheme's wildcard.
func TestJunosWords(t *testing.T) {
	t.Parallel()
	type row struct{ start, endExcl, endIncl string }
	for _, tc := range []struct {
		name string
		row  row
		in   map[string]State
		ok   bool
	}{
		{"CVE-2025-59961 22.2*", row{"22.2", "22.2*", ""},
			map[string]State{"22.2R1": Affected, "22.2R3-S7.2": Affected, "22.1R5": NotAffected, "22.3R1": NotAffected, "22.2X1-D10": NotAffected}, true},
		{"CVE-2022-22159 from a release", row{"18.2R3-S6", "18.2*", ""},
			map[string]State{"18.2R3-S5": NotAffected, "18.2R3-S6": Affected, "18.2R4": Affected, "18.3R1": NotAffected}, true},
		{"CVE-2026-102065 a bare line", row{"23.4", "", "23.4"},
			map[string]State{"23.4R1": Affected, "23.4R2-S5": Affected, "23.2R1": NotAffected, "24.2R1": NotAffected}, true},
		{"CVE-2016-1261 prose", row{"12.3 prior to 12.3R11", "", "12.3 prior to 12.3R11"},
			map[string]State{"12.3R1": Affected, "12.3R10-S3": Affected, "12.3R11": NotAffected, "12.3R12": NotAffected, "12.2R1": NotAffected, "13.3R1": NotAffected}, true},
		{"CVE-2019-0049 prose with versions", row{"17.1 versions prior to 17.1R3", "", "17.1 versions prior to 17.1R3"},
			map[string]State{"17.1R2-S9": Affected, "17.1R3": NotAffected}, true},
		{"CVE-2016-4921 prose with a service release", row{"11.4 prior to 11.4R13-S3", "", "11.4 prior to 11.4R13-S3"},
			map[string]State{"11.4R13-S2": Affected, "11.4R13-S3": NotAffected}, true},

		{"a qualifier", row{"15.1 versions prior to 15.1R2 on EX4300 Series", "", "15.1 versions prior to 15.1R2 on EX4300 Series"}, nil, false},
		{"a qualifier, SRX", row{"18.2 versions prior to 18.2R2-S1 and to 18.2R3 on SRX Series", "", "18.2 versions prior to 18.2R2-S1 and to 18.2R3 on SRX Series"}, nil, false},
		{"the critique's counter-example", row{"13.3 prior to 13.3R10, 13.3R4-S11", "", "13.3 prior to 13.3R10, 13.3R4-S11"}, nil, false},
		{"two releases", row{"13.3 prior to 13.3R4-S11, 13.3R9", "", "13.3 prior to 13.3R4-S11, 13.3R9"}, nil, false},
		{"two releases with and", row{"18.3 versions prior to 18.3R1-S4 and 18.3R2", "", "18.3 versions prior to 18.3R1-S4 and 18.3R2"}, nil, false},
		{"a release of another line", row{"12.3 prior to 13.3R11", "", "12.3 prior to 13.3R11"}, nil, false},
		{"prose X-D", row{"12.1X44 prior to 12.1X44-D55", "", "12.1X44 prior to 12.1X44-D55"}, nil, false},
		{"all versions", row{"all versions prior to 15.1R2", "", "all versions prior to 15.1R2"}, nil, false},
		{"R from", row{"14.2R from 14.2R7 prior to 14.2R7-S4, 14.2R8", "", "14.2R from 14.2R7 prior to 14.2R7-S4, 14.2R8"}, nil, false},
		{"prose in a lessThan", row{"12.3", "12.3 prior to 12.3R11", ""}, nil, false},
		{"a wildcard of another line", row{"22.2", "22.3*", ""}, nil, false},
		{"a wildcard on lessThanOrEqual", row{"22.2", "", "22.2*"}, nil, false},
		{"a wildcard with no start", row{"", "22.2*", ""}, nil, false},
		{"a wildcard of an X line", row{"15.1X49", "15.1X49*", ""}, nil, false},
		{"a wildcard of three numbers", row{"22.2", "22.2.1*", ""}, nil, false},
		{"a bare X line", row{"12.3X48", "", "12.3X48"}, nil, false},
		{"a bare release", row{"22.2R1", "", "22.2R1"}, nil, true}, // one release: the exact reader's own span
		{"a point release of an X train", row{"15.1X8", "15.1X8.3", ""}, nil, false},
		{"an X-D list", row{"12.3X48", "12.3X48-D101, 12.3X48-D105", ""}, nil, false},
	} {
		sp, ok := Junos.Span(tc.row.start, tc.row.endExcl, tc.row.endIncl)
		if ok != tc.ok {
			t.Errorf("%s: Span%v ok = %v, want %v", tc.name, tc.row, ok, tc.ok)
			continue
		}
		if !ok || tc.in == nil {
			continue
		}
		if !sp.Words {
			t.Errorf("%s: the span is not marked as read from words", tc.name)
		}
		if sp.End != nil && !sp.EndIncl && !sp.Words {
			t.Errorf("%s: names a fix", tc.name)
		}
		for ver, want := range tc.in {
			in, okV := Junos.Installed(ver, "")
			if !okV {
				t.Fatalf("%s does not read", ver)
			}
			if got := Judge(in, []Span{sp}).State; got != want {
				t.Errorf("%s: %s is %v, want %v", tc.name, ver, got, want)
			}
		}
	}
	// a wildcard is Junos's line only: the kernel's "3.9*" is 3.9 through 3.99, ESXi's and DSM's lines read their own way
	for _, c := range []struct {
		s *Scheme
		r [3]string
	}{
		{LinuxKernel, [3]string{"3.9", "3.9*", ""}}, {LinuxKernel, [3]string{"4.1", "4.1*", ""}}, {VMwareESXi, [3]string{"7.0", "", "7.0"}},
		{VMwareESXi, [3]string{"6.7", "6.7, 6.5, 6.0", ""}}, {Java, [3]string{"8", "", "8"}}, {SynologyDSM, [3]string{"6.0.x before 6.0.3-8754-3", "", "6.0.x before 6.0.3-8754-3"}},
	} {
		if sp, ok := c.s.Span(c.r[0], c.r[1], c.r[2]); ok && sp.Words {
			t.Errorf("%s reads %v from words", c.s.Name, c.r)
		}
	}
}

// A span read from words names no fixed release and is no train's end: Judge on it alone names none, and the line's end is no release.
func TestJunosWords_NamesNoFix(t *testing.T) {
	t.Parallel()
	for _, r := range [][3]string{{"12.3 prior to 12.3R11", "", "12.3 prior to 12.3R11"}, {"22.2", "22.2*", ""}} {
		sp, ok := Junos.Span(r[0], r[1], r[2])
		if !ok {
			t.Fatalf("%v does not read", r)
		}
		in, _ := Junos.Installed("12.3R5", "")
		if v := Judge(in, []Span{sp}); v.Fix != nil {
			t.Errorf("%v names the fix %v", r, v.Fix.Label)
		}
	}
}
