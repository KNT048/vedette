package feeds

import (
	"slices"
	"testing"
)

// Juniper fixes a flaw per maintenance branch: "18.4R1-S7, 18.4R3-S2" fixes the R1 branch at R1-S7 and the R3 branch at R3-S2, and the
// R2 branch between them has no fix listed, so it stays affected. The row of a later branch starts at the release after the branch
// the fix before it closes (R2), never at its own R release (R3), which would leave 18.4R2 outside every row and let it be closed.
func TestParseCVERecord_JuniperFixPerBranchKeepsTheBranchBetweenTwoFixes(t *testing.T) {
	t.Parallel()
	const u = DefaultUnaffected
	for _, tc := range []struct {
		name, lessThan string
		want           []span
	}{
		{"a gap of one branch (CVE-2020-1631 shape)", "18.4R1-S7, 18.4R3-S2",
			[]span{{si: "18.4", ee: "18.4R1-S7", fixed: "18.4R1-S7", def: u}, {si: "18.4R2", ee: "18.4R3-S2", fixed: "18.4R3-S2", def: u}}},
		{"no gap", "22.3R2-S2, 22.3R3-S1",
			[]span{{si: "22.3", ee: "22.3R2-S2", fixed: "22.3R2-S2", def: u}, {si: "22.3R3", ee: "22.3R3-S1", fixed: "22.3R3-S1", def: u}}},
		{"a plain release past a gap keeps the branches before it", "12.3R2-S1, 12.3R5",
			[]span{{si: "12.3", ee: "12.3R2-S1", fixed: "12.3R2-S1", def: u}, {si: "12.3R3", ee: "12.3R5", fixed: "12.3R5", def: u}}},
		{"a plain release that is the next branch has no row", "25.2R1-S2, 25.2R2",
			[]span{{si: "25.2", ee: "25.2R1-S2", fixed: "25.2R1-S2", def: u}}},
		{"18.4R1-S7, 18.4R3", "18.4R1-S7, 18.4R3",
			[]span{{si: "18.4", ee: "18.4R1-S7", fixed: "18.4R1-S7", def: u}, {si: "18.4R2", ee: "18.4R3", fixed: "18.4R3", def: u}}},
		{"three branches", "14.1R2-S8, 14.1R4-S12, 14.1R8",
			[]span{{si: "14.1", ee: "14.1R2-S8", fixed: "14.1R2-S8", def: u}, {si: "14.1R3", ee: "14.1R4-S12", fixed: "14.1R4-S12", def: u},
				{si: "14.1R5", ee: "14.1R8", fixed: "14.1R8", def: u}}},
		{"descending (not read)", "13.3R10, 13.3R4-S11", []span{{si: "13.3", ee: "13.3R10, 13.3R4-S11", fixed: "13.3R10, 13.3R4-S11", def: u}}},
		{"an X-D list (not read)", "12.3X48-D101, 12.3X48-D105", []span{{si: "12.3", ee: "12.3X48-D101, 12.3X48-D105", fixed: "12.3X48-D101, 12.3X48-D105", def: u}}},
	} {
		start := tc.want[0].si
		got, err := ParseCVERecord(record(`{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"unaffected","versions":[`+
			`{"version":"`+start+`","lessThan":"`+tc.lessThan+`","status":"affected","versionType":"semver"}]}`), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		var have []span
		for _, v := range vendorSpans(got.Ranges) {
			have = append(have, v.span)
		}
		if !slices.Equal(have, tc.want) {
			t.Errorf("%s: rows %+v, want %+v", tc.name, have, tc.want)
		}
	}
}
