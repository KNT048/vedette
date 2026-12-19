package findings

import (
	"testing"
	"time"
)

// What a device states about its own firmware is its word by the reading's stated mark (Software.SelfStated, set by inventory from the
// scan's mark), for every maker and whatever the stored name reads like: the iLO's stored name "HPE iLO 4 firmware" lost its version
// on the way to the store and was never trusted before. A name in a statement's shape without the mark is a banner, and a guess is
// never the device's word.
func TestTrust_SelfStatedIsTheDevicesWord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		s    Software
		want bool
	}{
		{"iLO with the mark", Software{Display: "HPE iLO 4 firmware", Source: "nmap", SelfStated: true}, true},
		{"ESXi with the mark", Software{Display: "VMware ESXi 8.0 Update 3 (build 24022510)", Source: "nmap", SelfStated: true}, true},
		{"ESXi shape without the mark", Software{Display: "VMware ESXi 8.0 Update 3 (build 24022510)", Source: "nmap"}, false},
		{"a banner", Software{Display: "Apache httpd", Source: "nmap"}, false},
		{"a guess", Software{Display: "VMware ESXi 8.0.3 (build 99999999)", Source: "nmap", SelfStated: true, Guess: true}, false},
	} {
		if got := trustedReading(tc.s); got != tc.want {
			t.Errorf("%s: trustedReading = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// An ESXi build the build table does not list is a guess: whatever reaches the matcher, no finding opens from it, on an exploited CVE
// or any other.
func TestMatch_AnESXiGuessNeverOpensAFinding(t *testing.T) {
	t.Parallel()
	row := Affected{CPE: "cpe:2.3:o:vmware:esxi:8.0:*:*:*:*:*:*:*"}
	listed := Vuln{CVE: "CVE-2025-22224", Vendor: "VMware", Product: "ESXi", DateAdded: winDay("2025-03-04"), Published: winDay("2025-03-04"),
		Affected: []Affected{row}}
	other := Vuln{CVE: "CVE-2026-0410", Published: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		Affected: []Affected{{CPE: "cpe:2.3:o:vmware:esxi:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "8.0.4"}}}}
	vs := []Vuln{listed, other}
	ParseCPEs(vs)
	a := Asset{ID: "a", Name: "host", OS: "VMware ESXi 8.0.3 (build 99999999)", Software: []Software{{ID: "s-esxi",
		Display: "VMware ESXi 8.0.3 (build 99999999)", Vendor: "vmware", Product: "esxi", Version: "8.0.3", Source: "nmap",
		KevKeys: []string{"vmware|esxi"}, Guess: true, SelfStated: true}}}
	if res := MatchAsset(a, vs, nil, t0); len(res.New)+len(res.Existing) != 0 {
		t.Errorf("a guessed build made findings %+v", res.New)
	}
}
