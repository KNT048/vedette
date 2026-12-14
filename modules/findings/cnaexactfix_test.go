package findings

import "testing"

// A finding a CNA's exact release opens (cnaExactDecided) names the update its rule rests on: the highest numbered fix the rows state
// above the version on its train (the record's fix above its rows or a range's end, NVD's included), so no row calls it affected. Without it the finding would say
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
		// 1.37.2 ends no stretch the range calls affected: the update is the train's last fix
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
	// a pair no exact CNA release opened keeps its fix as before: the version is not the listed release
	a, s := busyLine("1.36.0")
	if f := FixOf(a, s, busyRecord("CVE-2026-91110", busyRow("1.37.0", busyFix("1.37.1")))); f.Kind == FixUpdate {
		t.Errorf("a release the list does not name: %+v, want no update from the list", f)
	}
}
