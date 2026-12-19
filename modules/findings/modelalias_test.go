package findings

import (
	"slices"
	"testing"
)

// The device states its model as its maker's short name, "iLO 4"; NVD writes the firmware as integrated_lights-out_4 (and before 2020
// integrated_lights-out_4_firmware). The short name NVD's CPE dictionary title gives it (productid MatchModelOf) makes the iLO's own
// firmware line meet CVE-2023-28083 (before 2.82), and the scope keeps the row for the older CVEs. A model the dictionary gives no short
// name, or another maker's row, meets nothing.
func TestFirmware_TheModelsDictionaryAliasReachesTheRow(t *testing.T) {
	t.Parallel()
	a := fwDevice("HP", "hp", "iLO 4", "94:57:a5:68:6c:ab", "HP iLO 4 firmware 2.77", "2.77")
	v := fwVuln("CVE-2023-28083", Affected{CPE: iloCPE, Range: VersionRange{EndExcl: "2.82"}})
	if got, _ := fwCVEs(t, a, v); !slices.Equal(got, []string{"CVE-2023-28083"}) {
		t.Errorf("iLO 4 on 2.77: findings %v, want CVE-2023-28083", got)
	}
	if !NewMatchScope([]Asset{a}, nil).KeepOld("hp", "integrated_lights-out_4", false) {
		t.Error("the scope does not keep the row the alias names")
	}
	other := fwDevice("HP", "hp", "iLO 4", "94:57:a5:68:6c:ab", "HP iLO 4 firmware 2.77", "2.77")
	other.Model = "iLO 7"
	if got, _ := fwCVEs(t, other, v); len(got) != 0 {
		t.Errorf("a model the dictionary gives no short name: findings %v", got)
	}
	for _, cpe := range []string{"cpe:2.3:o:hpe:integrated_lights-out_4:*:*:*:*:*:*:*:*", "cpe:2.3:o:hpe:integrated_lights-out_4_firmware:*:*:*:*:*:*:*:*"} {
		hpe := fwVuln("CVE-2026-0441", Affected{CPE: cpe, Range: VersionRange{EndExcl: "2.82"}})
		if got, _ := fwCVEs(t, a, hpe); !slices.Equal(got, []string{"CVE-2026-0441"}) {
			t.Errorf("the same product under the maker's other spelling (%s): findings %v", cpe, got)
		}
	}
	ilo5 := fwVuln("CVE-2026-0440", Affected{CPE: "cpe:2.3:o:hp:integrated_lights-out_5:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.82"}})
	if got, _ := fwCVEs(t, a, ilo5); len(got) != 0 {
		t.Errorf("iLO 4 against iLO 5's row: findings %v", got)
	}
}
