package feeds

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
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

// Juniper's records limit an entry to the models it holds on ("platforms"). The reader keeps those models with the rows
// (ModelLimited: a row that only supports "not affected" outside its models, never "affected"). A list longer than a model name may be,
// or ended by ";", or joined with "and", was kept as no model and the whole entry was left out as one unread marker. Such a list is
// split into its model names; a list that says "all" or "non-" something, or "except", states a negation and stays left out (the veto),
// as does a name that holds a quote or a backslash. Real platform texts of CVE-2018-0034, CVE-2018-0060, CVE-2018-0049 and CVE-2021-0271.
func TestParseCVERecord_JunosModelListsAreKeptAsModelRows(t *testing.T) {
	t.Parallel()
	const long = "EX2200/VC, EX3200, EX3300/VC, EX4200, EX4300, EX4550/VC, EX4600, EX6200, EX8200/VC (XRE), QFX3500, QFX3600, QFX5100"
	for _, tc := range []struct {
		name, platforms string
		want            []string // nil: left out as an unread marker
	}{
		{"a long list (CVE-2018-0060)", long, []string{"EX2200/VC", "EX3300/VC", "EX4550/VC", "EX8200/VC (XRE)", "QFX5100"}},
		{"ended by a semicolon (CVE-2018-0034)", long + ";", []string{"EX2200/VC", "EX3300/VC", "EX4550/VC", "EX8200/VC (XRE)", "QFX5100"}},
		{"joined with and (CVE-2018-0049)", "SRX100, SRX110, SRX210, SRX220, SRX240m, SRX550m SRX650, SRX300, SRX320, SRX340, SRX345, SRX1500, SRX4100, SRX4200, SRX4600 and vSRX",
			[]string{"SRX100", "SRX550m SRX650", "SRX4600", "vSRX"}},
		{"a long list of series (CVE-2021-0271)", "EX2200-C Series, EX3200 Series, EX3300 Series, EX4200 Series, EX4500 Series, EX4550 Series, EX6210 Series, EX8208 Series, EX8216 Series",
			[]string{"EX2200-C Series", "EX8216 Series"}},
		{"an Oxford and (SRX300, SRX320, and SRX340)", "SRX300, SRX320, SRX340, SRX345, SRX380, SRX550, SRX1500, SRX1600, SRX2300, SRX4100, SRX4200, SRX4600, and SRX5400", []string{"SRX300", "SRX4600", "SRX5400"}},
		{"or between models", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y or QFX5200-32C", []string{"EX4300-24T", "QFX5120-48Y", "QFX5200-32C"}},
		{"an ampersand", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q & QFX5120-48Y, QFX5200-32C", []string{"EX4300-24T", "QFX5110-32Q", "QFX5120-48Y"}},
		{"a word that is no model (running)", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y, EX4400-24T, EX4400-48F, QFX5110-32Q running Junos OS Evolved", nil},
		{"a word that is no model (when)", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y, EX4400-24T, EX4400-48F, when configured as a Virtual Chassis", nil},
		{"besides", "All models besides EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y", nil},
		{"excl.", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y, EX4400-24T, EX4400-48F, excl. QFX5110-32Q", nil},
		{"apart from", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y, EX4400-24T, EX4400-48F, apart from QFX5110-32Q", nil},
		{"without", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y, EX4400-24T, EX4400-48F, without the VC license", nil},
		{"unlike", "EX4300-24T, EX4300-48T, EX4300-48MP, EX4600-40F, EX4650-48Y, QFX5100-48S, QFX5110-32Q, QFX5120-48Y, EX4400-24T, EX4400-48F, unlike QFX5110-32Q", nil},
		{"a short list is kept as it was", "EX4300", []string{"EX4300"}},
		{"a negation (CVE-2018-0049)", "All non-SRX Series and SRX100, SRX110, SRX210, SRX220, SRX240m, SRX550m SRX650, SRX300, SRX320, SRX340, SRX345, SRX1500, SRX4100, SRX4200, SRX4600 and vSRX", nil},
		{"except, long enough to be split", "All Series except EX4200, EX4300, EX4400, EX4500, EX4550, EX4600, EX4650, EX9200, EX9250, QFX5100, QFX5110, QFX5120", nil},
		{"a quote", `EX4300, "EX4600"`, nil},
	} {
		got, err := ParseCVERecord(record(`{"vendor":"Juniper Networks","product":"Junos OS","platforms":[`+jsonString(tc.platforms)+`],"versions":[`+
			`{"version":"14.1X53","lessThan":"14.1X53-D47","status":"affected","versionType":"custom"}]}`), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		var models []string
		unread := false
		for _, r := range got.Ranges {
			if r.Unread() {
				unread = true
			}
			if r.ModelLimited() {
				models = r.Platforms
			}
		}
		if tc.want == nil {
			if models != nil || !unread {
				t.Errorf("%s: kept models %v, unread marker %v; want left out", tc.name, models, unread)
			}
			continue
		}
		if unread || len(models) == 0 {
			t.Errorf("%s: unread marker %v, models %v; want kept as model rows", tc.name, unread, models)
			continue
		}
		for _, w := range tc.want {
			if !slices.Contains(models, w) {
				t.Errorf("%s: models %q lack %q", tc.name, models, w)
			}
		}
		for _, m := range models {
			if len(m) > recordMaxModel || strings.ContainsAny(m, ";,\"&") || strings.HasPrefix(m, "and ") || strings.HasPrefix(m, "or ") {
				t.Errorf("%s: model %q is not a clean name", tc.name, m)
			}
		}
	}
}

func jsonString(s string) string { b, _ := json.Marshal(s); return string(b) }

// Hostile platform lists keep nothing and cost nothing: a record is untrusted data, and the split runs on its text.
func TestSplitModels_HostileSizesKeepNothingFast(t *testing.T) {
	t.Parallel()
	many := make([]string, 200000)
	for i := range many {
		many[i] = "EX" + strconv.Itoa(1000+i%9000)
	}
	one := []string{strings.Join(many, ", ")}
	start := time.Now()
	for name, ps := range map[string][]string{"200k platforms": many, "one text of 200k names": one, "65 names": many[:65], "a text of 100k bytes": {strings.Repeat("EX4300, ", 12500)}} {
		if got := splitModels(ps); got != nil {
			t.Errorf("%s: kept %d names", name, len(got))
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("hostile lists took %v", d)
	}
	if got := splitModels(many[:64]); len(got) != 64 {
		t.Errorf("64 names (the most) kept %d", len(got))
	}
}
