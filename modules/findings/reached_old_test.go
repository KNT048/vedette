package findings

import (
	"slices"
	"testing"
	"time"
)

// A device whose product only older CVEs name, every one of them fixed below the device's version (an iLO 4 on 2.77 against the CVEs of
// 2016 to 2019), is read, not "can't match yet": the older CVEs are read for a sure finding only, so their proof that the version is
// outside the ranges closes nothing, but it says the data names the product (MatchResult.Reached, which the device's check state reads).
func TestMatch_AnOlderCVEThatNamesTheProductReachesTheLine(t *testing.T) {
	t.Parallel()
	old := []Vuln{{CVE: "CVE-2018-7101", Published: time.Date(2018, 9, 27, 0, 0, 0, 0, time.UTC), OutsideWindow: true, NVDAnswered: true,
		Affected: []Affected{{CPE: "cpe:2.3:o:hp:integrated_lights-out_4_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.60"}}}}}
	ParseCPEs(old)
	res := MatchAsset(iloDevice("2.77"), old, nil, t0)
	if got := newCVEs(res); len(got) != 0 {
		t.Fatalf("findings %v, want none: 2.77 is past the fix", got)
	}
	if !slices.Equal(res.Reached, []string{"s-ilo"}) {
		t.Errorf("reached %v: the line's product is named by the older CVE", res.Reached)
	}
	// a line of another product is reached by nothing
	other := Asset{ID: "a-2", Name: "box", Software: []Software{{ID: "s-x", Display: "Acme Widget", Vendor: "acme", Product: "widget", Version: "1.0", Source: "agent"}}}
	if res := MatchAsset(other, old, nil, t0); len(res.Reached) != 0 {
		t.Errorf("a product no CVE names was reached: %v", res.Reached)
	}
}
