package findings

import "testing"

// A finding a CNA's exact release opens (cnaExactDecided) names the update its rule rests on: the lowest numbered fix the rows state
// above the version on its train (the record's fix above its rows or a range's end, NVD's included) that no row calls affected. Without it the finding would say
// the fix is unknown while the rule that opened it knew one.
func TestFixOf_ACNAsListedReleaseNamesItsFix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		vuln          Vuln
		listed, fixed string
	}{
		{"the record's fix above its rows", busyRecord("CVE-2026-91101", busyRow("1.37.0", busyFix("1.37.1"))), "1.37.0", "1.37.1"},
		{"a range of the train", busyRecord("CVE-2026-91103", busyRow("1.37.0"), busyRange("1.37.1", "1.37.3")), "1.37.0", "1.37.3"},
		{"NVD's fix of the train", busyNVD("CVE-2026-91104", busyRange("1.37.2", "1.37.4", busyNVDRow), busyRow("1.37.0", busyBesideNVD)), "1.37.0", "1.37.4"},
		{"a third party's CNA list with the record's fix", busyRecord("CVE-2026-91108", busyRow("1.37.0", busyThirdParty, busyFix("1.37.1"))), "1.37.0", "1.37.1"},
		// 1.37.2 lies inside the range [1.37.1, 1.37.4): the update is the range's end
		{"the higher of two fixes on the train", busyRecord("CVE-2026-91109", busyRow("1.37.0", busyFix("1.37.2")), busyRange("1.37.1", "1.37.4")), "1.37.0", "1.37.4"},
	} {
		a, s := busyLine(tc.listed)
		if !busyOpened(MatchAsset(a, []Vuln{tc.vuln}, nil, uncNow), tc.vuln.CVE) {
			t.Errorf("%s: %s did not open", tc.name, tc.listed)
			continue
		}
		if f := FixOf(a, s, tc.vuln); f != (Fix{Kind: FixUpdate, Version: tc.fixed}) {
			t.Errorf("%s: fix %+v, want an update to %s", tc.name, f, tc.fixed)
		}
	}
	// no update a row still calls affected, and a range that answers keeps its own answer (its end itself listed, an included end, no
	// end): the list's fix is named only where no range of the line names one
	incl := func(end string) func(*Affected) {
		return func(af *Affected) { af.Range.EndExcl, af.Range.EndIncl = "", end }
	}
	for _, tc := range []struct {
		name  string
		vuln  Vuln
		wrong string
	}{
		{"NVD's fix listed affected by the CNA", busyNVD("CVE-2026-91111", busyRange("1.36.0", "1.37.1", busyNVDRow), busyRow("1.37.0", busyBesideNVD),
			busyRow("1.37.1", busyBesideNVD)), "1.37.1"},
		{"NVD's range with an included end", busyNVD("CVE-2026-91112", busyRange("1.37.0", "", busyNVDRow, incl("1.37.5")),
			busyRow("1.37.0", busyBesideNVD, busyFix("1.37.1"))), "1.37.1"},
		{"NVD's range with no end", busyNVD("CVE-2026-91113", busyRange("1.30.0", "", busyNVDRow), busyRow("1.37.0", busyBesideNVD, busyFix("1.37.1"))), "1.37.1"},
		{"the record's only fix listed affected itself", busyRecord("CVE-2026-91114", busyRow("1.37.0"), busyRange("1.37.1", "1.37.2"), busyRow("1.37.2")), "1.37.2"},
	} {
		a, s := busyLine("1.37.0")
		if f := FixOf(a, s, tc.vuln); f.Kind == FixUpdate && f.Version == tc.wrong {
			t.Errorf("%s: fix %+v, a release a row still calls affected", tc.name, f)
		}
	}
	// a pair no exact CNA release opened keeps its fix as before: the version is not the listed release
	a, s := busyLine("1.36.0")
	if f := FixOf(a, s, busyRecord("CVE-2026-91110", busyRow("1.37.0", busyFix("1.37.1")))); f.Kind == FixUpdate {
		t.Errorf("a release the list does not name: %+v, want no update from the list", f)
	}
}
