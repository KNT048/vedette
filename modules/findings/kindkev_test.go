package findings

import (
	"strings"
	"testing"
	"time"
)

// A device's own firmware line is also matched with the exploited-list names the curated catalogue gives its maker's devices of the same
// kind, as a pick of that catalogue product would be: the exploited flaw NVD lists for other models of the maker opens an unconfirmed
// finding, and no other kind or maker without such a name gets one.
func TestFirmware_ExploitedNamesOfTheMakersKindReachTheOwnFirmware(t *testing.T) {
	t.Parallel()
	const hikMAC = "bc:ba:c2:0d:d3:40"
	cam := func(kind string) Asset {
		a := fwDevice("Hikvision", "hikvision", "DS-2CD2423G0-IW", hikMAC, "Hikvision firmware V5.5.83 build 190221", "V5.5.83 build 190221")
		a.Kind = kind
		return a
	}
	// NVD lists the flaw for other models only
	other := Affected{CPE: "cpe:2.3:o:hikvision:ds-2cd2021g1-i_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "5.5.90"}}
	kev := fwVuln("CVE-2021-36260", other)
	kev.Vendor, kev.Product = "Hikvision", "Security cameras web server"

	// the same result a person's pick of the catalogue's Hikvision product gives (a product match whose NVD rows name other models)
	pick := Asset{ID: "d-pick", Name: "cam", Software: []Software{{ID: "s-pick", Display: "Hikvision camera", Vendor: "Hikvision", Product: "IP Camera firmware",
		Version: "V5.5.83 build 190221", Source: "manual", KevKeys: []string{"hikvision|multiple products", "hikvision|security cameras web server"}}}}
	want := MatchAsset(pick, []Vuln{kev}, nil, fwTime)
	res := MatchAsset(cam("camera"), []Vuln{kev}, nil, fwTime)
	if len(want.NameOnly) != 1 || len(res.New)+len(res.NameOnly) != 1 || len(res.NameOnly) != len(want.NameOnly) || len(res.New) != len(want.New) {
		t.Fatalf("camera: new %d, name only %d; the pick gives new %d, name only %d", len(res.New), len(res.NameOnly), len(want.New), len(want.NameOnly))
	}
	if m := res.NameOnly[0]; m.CVE != "CVE-2021-36260" || m.others == "" ||
		!strings.Contains(m.said, "lists this flaw for") || !strings.Contains(m.said, "NVD lists") {
		t.Errorf("camera: %q does not say NVD lists other models", m.said)
	}
	for _, kind := range []string{"printer", ""} {
		if res := MatchAsset(cam(kind), []Vuln{kev}, nil, fwTime); len(res.New)+len(res.NameOnly) != 0 {
			t.Errorf("kind %q: %d findings, want none", kind, len(res.New)+len(res.NameOnly))
		}
	}

	// a maker with no exploited-list name in the catalogue for its kind adds nothing
	brother := fwDevice("Brother", "brother", "HL-L2350DW", "00:80:77:aa:bb:cc", "Brother firmware 1.2", "1.2")
	brother.Kind = "printer"
	bk := fwVuln("CVE-2021-36260", other)
	bk.Vendor, bk.Product = "Brother", "Printers"
	if res := MatchAsset(brother, []Vuln{bk}, nil, fwTime); len(res.New)+len(res.NameOnly) != 0 {
		t.Errorf("brother: findings, want none")
	}
}

var fwTime = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
