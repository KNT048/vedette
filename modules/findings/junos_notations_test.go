package findings

import (
	"testing"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Rows a scheme reads from words ("22.2" lessThan "22.2*", "12.3 prior to 12.3R11", a bare line: versionscheme Span.Words) only ever
// raise: a release inside one is affected, with no fixed release named, and nothing they say proves a release outside them is not
// affected. The rest of the product's rows decide as they did while the same row was an unread marker.

func notationsDevice(version string) (Asset, Software) {
	sw := Software{ID: "s-ex", Display: "Juniper Junos OS", Vendor: "Juniper", Product: "Junos OS", Version: version, Source: "manual"}
	return Asset{ID: "ex", Name: "ex-01", Software: []Software{sw}}, sw
}

// notationsRows are Juniper's own CVE record rows (complete: the record states what an unlisted release is).
func notationsRows(t *testing.T, spans ...[3]string) []SchemedRange {
	t.Helper()
	rows := schemedRows(t, "juniper-junos", productid.Key("Juniper", "Junos OS"), spans...)
	for i := range rows {
		rows[i].Complete, rows[i].VendorCNA = true, true
	}
	return rows
}

func notationsJudge(version string, rows []SchemedRange) (schemeRead, bool) {
	a, sw := notationsDevice(version)
	return schemeJudge(a, sw, swInfoOn(sw, a), Vuln{CVE: "CVE-2099-74001", NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrg, Schemed: rows})
}

func TestWordsRow_RaisesWithNoFix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		row    [3]string
		inside string
	}{
		{"prose", [3]string{"12.3 prior to 12.3R11", "", "12.3 prior to 12.3R11"}, "12.3R5"},
		{"prose with versions", [3]string{"17.1 versions prior to 17.1R3", "", "17.1 versions prior to 17.1R3"}, "17.1R2-S9"},
		{"line wildcard", [3]string{"22.2", "22.2*", ""}, "22.2R3-S5"},
		{"wildcard from a release", [3]string{"18.2R3-S6", "18.2*", ""}, "18.2R4"},
		{"a bare line", [3]string{"23.4", "", "23.4"}, "23.4R2"},
	} {
		r, ok := notationsJudge(tc.inside, notationsRows(t, tc.row))
		if !ok || r.verdict.State != versionscheme.Affected {
			t.Errorf("%s: %s is not raised (ok %v, %+v)", tc.name, tc.inside, ok, r.verdict)
			continue
		}
		if r.verdict.Fix != nil {
			t.Errorf("%s: names the fixed release %s", tc.name, r.verdict.Fix.Label)
		}
	}
}

func TestWordsRow_ProvesNothingOutsideIt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		row     [3]string
		outside []string
	}{
		{"prose", [3]string{"12.3 prior to 12.3R11", "", "12.3 prior to 12.3R11"}, []string{"12.3R11", "12.3R12-S2", "12.2R1", "13.3R1", "15.1R7.9"}},
		{"line wildcard", [3]string{"22.2", "22.2*", ""}, []string{"22.1R5", "22.3R1", "15.1R7.9", "22.2X1-D10"}},
		{"a bare line", [3]string{"23.4", "", "23.4"}, []string{"23.2R1", "24.2R1", "15.1R7.9"}},
	} {
		for _, v := range tc.outside {
			if r, ok := notationsJudge(v, notationsRows(t, tc.row)); ok && r.verdict.State == versionscheme.NotAffected {
				t.Errorf("%s: %s is proved not affected by a row read from words (%+v)", tc.name, v, r)
			}
		}
	}
}

// The product's other rows decide exactly as they did while the words row was an unread marker: the same set of verdicts, apart from
// the releases inside the words row, which are now affected. 22.4R3-S9 is still closed by the exact 22.4 row beside "22.2*".
func TestWordsRow_LeavesTheOtherRowsAsTheUnreadMarkerDid(t *testing.T) {
	t.Parallel()
	exact := [][3]string{{"21.4", "21.4R3-S12", ""}, {"22.4", "22.4R3-S8", ""}, {"25.2", "25.2R1-S1", ""}}
	words := [3]string{"22.2", "22.2*", ""}
	with := notationsRows(t, append([][3]string{words}, exact...)...)
	// what main did with the words row: an unread marker of the product
	unread := notationsRows(t, exact...)
	unread = append([]SchemedRange{{Product: productid.Key("Juniper", "Junos OS"), Scheme: versionscheme.Junos, Origin: RangeCNA, Unread: true}}, unread...)
	for _, v := range []string{"21.4R3-S12", "21.4R3-S5", "22.4R3-S8", "22.4R3-S9", "22.4R1", "25.2R1-S1", "25.2R1", "25.2R3", "23.2R1", "24.4R2", "15.1R7.9", "12.3R12-S16", "22.3R1", "22.1R2", "22.2R1"} {
		got, gotOK := notationsJudge(v, with)
		was, wasOK := notationsJudge(v, unread)
		inside := v == "22.2R1"
		if inside {
			if !gotOK || got.verdict.State != versionscheme.Affected || got.verdict.Fix != nil {
				t.Errorf("%s: inside the words row but %+v (ok %v)", v, got.verdict, gotOK)
			}
			continue
		}
		if gotOK != wasOK || gotOK && (got.verdict.State != was.verdict.State || (got.before != nil) != (was.before != nil) || got.stated != was.stated) {
			t.Errorf("%s: %+v ok %v with the words row, %+v ok %v as an unread marker", v, got.verdict, gotOK, was.verdict, wasOK)
		}
	}
	if r, ok := notationsJudge("22.4R3-S9", with); !ok || r.verdict.State != versionscheme.NotAffected {
		t.Errorf("22.4R3-S9 beside a words row: %+v (ok %v), want the exact row's 'not affected'", r.verdict, ok)
	}
}

// The vendor's release notation outranks words: where an exact row of the record speaks for the device's line, a words row raises
// nothing (the exact rows decide, the words row stays unread), and a release the vendor states unaffected is never raised.
func TestWordsRow_YieldsToTheExactAndUnaffectedRowsOfItsLine(t *testing.T) {
	t.Parallel()
	rows := notationsRows(t, [3]string{"12.3", "12.3R12-S16", ""}, [3]string{"12.3 prior to 12.3R20", "", "12.3 prior to 12.3R20"})
	if r, ok := notationsJudge("12.3R15", rows); ok && r.verdict.State == versionscheme.Affected {
		t.Errorf("12.3R15 is past the exact row's fix but raised by the prose row: %+v", r.verdict)
	}
	if r, ok := notationsJudge("12.3R5", rows); !ok || r.verdict.State != versionscheme.Affected || r.verdict.Fix == nil || r.verdict.Fix.Label != "12.3R12-S16" {
		t.Errorf("12.3R5 inside the exact row: %+v (ok %v), want its fix 12.3R12-S16", r.verdict, ok)
	}
	// a release the record states unaffected, beside "22.2*"
	star := notationsRows(t, [3]string{"22.2", "22.2*", ""})
	sp, _ := versionscheme.Junos.Span("22.2R3-S5", "", "22.2R3-S5")
	unaffected := append(star, SchemedRange{Product: star[0].Product, Scheme: versionscheme.Junos, Span: sp, Origin: RangeCNA, Unaffected: true, Complete: true, VendorCNA: true})
	if r, ok := notationsJudge("22.2R3-S5", unaffected); ok && r.verdict.State == versionscheme.Affected {
		t.Errorf("22.2R3-S5 is stated unaffected but raised by the wildcard: %+v", r.verdict)
	}
	if r, ok := notationsJudge("22.2R1", star); !ok || r.verdict.State != versionscheme.Affected {
		t.Errorf("the wildcard alone no longer raises 22.2R1: %+v (ok %v)", r.verdict, ok)
	}
}

// A words row of other hardware that is set aside for the device's trusted model (otherHardware) raises nothing on that device.
func TestWordsRow_OfOtherHardwareDoesNotRaise(t *testing.T) {
	t.Parallel()
	rows := notationsRows(t, [3]string{"15.1", "15.1*", ""})
	rows[0].Platforms = []string{"SRX Series"}
	a := snmpEX4200()
	a.Software = []Software{{ID: "s-ex", Display: "Juniper Junos OS", Vendor: "Juniper", Product: "Junos OS", Version: "15.1R7.9", Source: "snmp"}}
	v := Vuln{CVE: "CVE-2099-74002", NVDAnswered: true, Origin: RangeCNA, Schemed: rows}
	if r := MatchAsset(a, []Vuln{v}, nil, t0); len(r.New) != 0 {
		t.Errorf("an SRX-only words row raised an EX4200: %+v", r.New)
	}
	rows[0].Platforms = []string{"EX Series"} // may be the device's: still raises
	if r := MatchAsset(a, []Vuln{v}, nil, t0); len(r.New) == 0 {
		t.Error("a words row that may be the device's no longer raises")
	}
}

// A claim (a community or advisory range) is the vendor's fix or proof, which words never are: its readers take release notation only.
func TestClaimRange_NeverReadsWords(t *testing.T) {
	t.Parallel()
	x := CheckID{Product: productid.Key("Juniper", "Junos OS"), Version: "22.2R1"}
	if inClaimRange(x, "22.2", "22.2*", "") {
		t.Error("a claim range read from a wildcard")
	}
	if !inClaimRange(x, "22.2", "22.2R3", "") {
		t.Error("a claim range of releases no longer reads")
	}
	if _, ok := versionscheme.Junos.ReleaseSpan("22.2", "22.2*", ""); ok {
		t.Error("ReleaseSpan reads words")
	}
}

// The fix list per branch (CVE-2020-1631's 18.4) is exact: the vendor's own rows close what is past a fix of its branch.
func TestFixListPerBranch_DecidesBothWays(t *testing.T) {
	t.Parallel()
	rows := notationsRows(t, [3]string{"18.4", "18.4R1-S7", ""}, [3]string{"18.4R2", "18.4R3-S2", ""})
	for _, tc := range []struct {
		version string
		want    versionscheme.State
		fix     string
	}{
		{"18.4R1-S6", versionscheme.Affected, "18.4R1-S7"},
		{"18.4R1-S9", versionscheme.NotAffected, ""},
		{"18.4R2", versionscheme.Affected, "18.4R3-S2"},
		{"18.4R3-S1", versionscheme.Affected, "18.4R3-S2"},
		{"18.4R3-S2", versionscheme.NotAffected, ""},
	} {
		r, ok := notationsJudge(tc.version, rows)
		if !ok || r.verdict.State != tc.want || (tc.fix == "") != (r.verdict.Fix == nil) || r.verdict.Fix != nil && r.verdict.Fix.Label != tc.fix {
			t.Errorf("%s: %+v (ok %v), want %v fix %q", tc.version, r.verdict, ok, tc.want, tc.fix)
		}
	}
}

// By fix: a CVE only a words row raises has no fixed release, so the step never claims to clear it (it stays in the rest), and the
// matcher on the step's release still matches it. The CVE with a fix list per branch is cleared by the release past its last fix.
func TestWordsRow_TheStepNeverClaimsToClearWhatOnlyWordsRaise(t *testing.T) {
	t.Parallel()
	e := crossTrainWorld(t, map[string][][3]string{
		"CVE-2026-96001": {{"0", "15.1R9", ""}},
		"CVE-2026-96002": {{"15.1 prior to 15.1R20", "", "15.1 prior to 15.1R20"}},
		"CVE-2026-96003": {{"15.1", "15.1R3-S2", ""}, {"15.1R4", "15.1R8-S1", ""}},
		"CVE-2026-96004": {{"15.1", "15.1*", ""}},
	})
	fx, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if len(fx.Items) != 1 {
		t.Fatalf("%d steps, want one", len(fx.Items))
	}
	rest := 0
	for _, r := range fx.Items[0].Items[0].Rest {
		rest += r.Findings
	}
	t.Logf("step %s, %d findings, rest %d", ptrOr(fx.Items[0].Fix.Version), fx.Items[0].Findings, rest)
	if rest != 2 {
		t.Errorf("rest %d, want the two CVEs only words raise (96002, 96004)", rest)
	}
	stepAgrees(t, e)
}
