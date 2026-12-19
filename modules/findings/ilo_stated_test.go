package findings

import (
	"slices"
	"testing"
	"time"
)

// offListAdvisoryVuln is CVE-2022-0778 as the box holds it: on no exploited list (no Vendor/Product), published before the reporting
// window, NVD's rows naming OpenSSL only, and the maker's bulletin (HPESBHF04366, the device makers' advisories source) stating iLO 4
// below 2.81 affected.
func offListAdvisoryVuln() Vuln {
	vs := []Vuln{{CVE: iloCVE, Published: time.Date(2022, 3, 15, 0, 0, 0, 0, time.UTC), OutsideWindow: true, NVDAnswered: true,
		Affected:   []Affected{{CPE: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "1.0.2", EndExcl: "1.0.2zd"}}},
		LineCovers: []LineCover{advisoryCover("hp|integrated lights-out 4")},
		Lines: []LineRow{{Source: "vendor-advisories", Product: "hp|integrated lights-out 4", Line: "0", Status: "affected", Fixed: "2.81",
			Explicit: true}}}}
	ParseCPEs(vs)
	return vs[0]
}

// An iLO 4 on firmware 2.77 whose page stated the version to a scan (the nmap line with the stated mark, as the box stores it) gets both
// CVEs it has: CVE-2023-28083 through NVD's rows of the product under its other spelling, and CVE-2022-0778 through the maker's
// advisory alone. Neither is on an exploited list: the stated mark is what makes the network reading trusted for them. On 2.82 neither
// opens; the same line read from a banner (no stated mark) opens neither.
func TestMatch_AStatedILO4LineGetsTheNVDAndTheAdvisoryCVE(t *testing.T) {
	t.Parallel()
	vulns := func() []Vuln { return []Vuln{nvdRecordVuln(t), offListAdvisoryVuln()} }
	got := newCVEs(MatchAsset(iloDevice("2.77"), vulns(), nil, t0))
	if !slices.Equal(got, []string{"CVE-2022-0778", "CVE-2023-28083"}) {
		t.Fatalf("findings %v, want CVE-2022-0778 and CVE-2023-28083", got)
	}
	// the pass compares a device only with the entries its lines' makers reach: the advisory's maker reaches the OpenSSL CVE
	dev := iloDevice("2.77")
	if got := newCVEs(MatchAsset(dev, newMatchSet(vulns()).forDevice(dev), nil, t0)); !slices.Equal(got, []string{"CVE-2022-0778", "CVE-2023-28083"}) {
		t.Errorf("findings through the pass's index %v, want CVE-2022-0778 and CVE-2023-28083", got)
	}
	if got := newCVEs(MatchAsset(iloDevice("2.82"), vulns(), nil, t0)); len(got) != 0 {
		t.Errorf("findings on 2.82 %v, want none", got)
	}
	banner := iloDevice("2.77")
	banner.Software[0].SelfStated = false
	if got := newCVEs(MatchAsset(banner, vulns(), nil, t0)); len(got) != 0 {
		t.Errorf("a banner's version made findings %v", got)
	}
}
