package findings

import "testing"

// A CVE whose rows list the installed release itself, with no fix known on its train, is asked as listed_release_no_fix: the record
// says this very release is affected and names no update, whatever ranges of other trains the rows also hold. Before, the question
// said the list named "none of" the installed release, which was false. A release the list does not name, a fix known on the train,
// or a row pinned to an update keeps the old reasons.
func TestQuestion_AListedReleaseWithNoFixSaysSo(t *testing.T) {
	t.Parallel()
	upstream := func(ver string) Asset {
		return Asset{ID: "cam", Name: "camera-01", OS: "Linux", Software: []Software{{ID: "s-1", Display: "BusyBox", Vendor: "BusyBox",
			Product: "BusyBox", Version: ver, Source: "agent", KevKeys: []string{"busybox|busybox"}}}}
	}
	cve := func(id string, rows ...Affected) Vuln {
		return Vuln{CVE: id, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrgPartial, Published: uncNew, Affected: rows}
	}
	pinned := func(af *Affected) { af.CPE = "cpe:2.3:*:busybox:busybox:1.37.0:rc1:*:*:*:*:*:*" }
	for _, tc := range []struct {
		name string
		ver  string
		vuln Vuln
		want string // the question's reason; "" for anything but listed_release_no_fix
	}{
		{"a third party lists the release, no fix", "1.37.0", cve("CVE-2026-136442", busyRow("1.37.0", busyThirdParty)), UndecidedListedNoFix},
		{"the vendor lists the release among others, no fix", "1.30.0", cve("CVE-2026-76014", busyRow("1.30.0"), busyRow("1.30.1")), UndecidedListedNoFix},
		{"a fix is known on a later train only", "1.37.0", cve("CVE-2026-80101", busyRow("1.37.0", busyThirdParty, busyFix("1.38.0"))), UndecidedListedNoFix},
		{"a range's end on another train only", "1.37.0", cve("CVE-2026-80102", busyRow("1.37.0", busyThirdParty), busyRange("1.20.0", "1.21.0", busyThirdParty)), UndecidedListedNoFix},
		{"a release of the train listed above it, beside a range of another train", "1.37.0", cve("CVE-2026-80105", busyRow("1.37.0", busyThirdParty),
			busyRow("1.37.1", busyThirdParty), busyRange("1.20.0", "1.21.0", busyThirdParty)), UndecidedListedNoFix},
		{"the list names another release of the train", "1.37.1", cve("CVE-2026-80103", busyRow("1.37.0", busyThirdParty)), ""},
		{"the row is pinned to an update", "1.37.0", cve("CVE-2026-80104", busyRow("*", busyThirdParty, pinned)), ""},
	} {
		res := MatchAsset(upstream(tc.ver), []Vuln{tc.vuln}, nil, uncNow)
		for _, f := range res.New {
			if f.CVE == tc.vuln.CVE {
				t.Errorf("%s: a finding opened, want a question", tc.name)
			}
		}
		u, asked := uncByCVE(res.Unchecked)["s-1 "+tc.vuln.CVE]
		got := ""
		if asked && u.undecided != nil {
			got = u.undecided.Reason
		}
		switch {
		case tc.want != "" && got != tc.want:
			t.Errorf("%s: reason %q (asked %v), want %q", tc.name, got, asked, tc.want)
		case tc.want == "" && got == UndecidedListedNoFix:
			t.Errorf("%s: reason %q, want any other", tc.name, got)
		}
	}
}

// listedNoFix reads the rows as the question does: the installed release itself, its build included, and a fix of its own train only.
func TestListedNoFix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		own  []Affected
		ver  string
		want bool
	}{
		{"an exact CPE of the release", []Affected{busyRow("1.37.0")}, "1.37.0", true},
		{"a range from the release to itself", []Affected{{CPE: "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{StartIncl: "1.37.0", EndIncl: "1.37.0"}}}, "1.37.0", true},
		{"another release", []Affected{busyRow("1.37.0")}, "1.37.2", false},
		{"a fix above it on its train", []Affected{busyRow("1.37.0", busyFix("1.37.1"))}, "1.37.0", false},
		{"a fix on an older train", []Affected{busyRow("1.37.0", busyFix("1.36.9"))}, "1.37.0", true},
		{"a fix below it on its own train", []Affected{busyRow("1.37.2", busyFix("1.37.1"))}, "1.37.2", true},
		{"a lost row", []Affected{busyRow("1.37.0", func(af *Affected) { af.Lost = true })}, "1.37.0", false},
		{"no train", []Affected{busyRow("1.37.0")}, "", false},
	} {
		if got := listedNoFix(tc.own, tc.ver); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
