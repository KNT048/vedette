package findings

import (
	"testing"
	"time"

	"github.com/knt048/vedette/modules/feeds"
)

// An Alpine iperf3 package is the product the CVE records and NVD both name, though NVD writes its vendor "es" and a record "esnet":
// a range of either reaches the row, so a CVE that only NVD ranges (or only a record) is not missed.
func TestMatchAsset_AlpineIperf3ReadsNVDAndRecordRanges(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	a := Asset{ID: "a", Name: "gw-01", OS: "Alpine Linux 3.23.8", Software: []Software{{ID: "s-iperf3", Display: "iperf3", Vendor: "esnet", Product: "iperf3",
		Version: "3.19.1", Source: "agent", Packaged: true, PkgVersion: "3.19.1-r1", PkgSource: "iperf3"}}}
	recVendor, recProduct := feeds.MatchName("esnet", "iperf3", true) // a CVE record's own names for the product
	if recVendor != "es" || recProduct != "iperf3" {
		t.Fatalf("a record's esnet|iperf3 is read as %s:%s, want NVD's es:iperf3", recVendor, recProduct)
	}
	nvd := Vuln{CVE: "CVE-2026-60040", NVDAnswered: true, Origin: RangeNVD,
		Affected: []Affected{{CPE: "cpe:2.3:a:es:iperf3:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "3.22"}}}}
	record := Vuln{CVE: "CVE-2026-60041", Origin: RangeCNA, Vendor: "esnet", Product: "iperf3",
		Affected: []Affected{{CPE: "cpe:2.3:a:" + recVendor + ":" + recProduct + ":*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "3.14", EndExcl: "3.22"}, AffectedOnly: true}}}
	res := MatchAsset(a, []Vuln{nvd, record}, nil, now)
	got := map[string]bool{}
	for _, m := range append(append([]Match{}, res.New...), res.Existing...) {
		got[m.CVE] = true
	}
	if !got[nvd.CVE] || !got[record.CVE] {
		t.Fatalf("iperf3 3.19.1 findings: %v (want both the NVD range's and the record range's); %+v", got, res)
	}
}
