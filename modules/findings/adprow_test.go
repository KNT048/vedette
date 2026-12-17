package findings

import (
	"testing"
	"time"
)

// A row of another publisher's ADP container read beside NVD's opens a finding on a product only it names, and the finding names the
// ADP as the origin of the ranges; a CNA's row that calls the version affected too keeps the CNA as the origin; an ADP row of a
// version outside its range opens nothing.
func TestRecordDecidedBy_NamesTheADPWhenOnlyItsRowCallsTheLineAffected(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	a := Asset{ID: "a", Name: "plc", Software: []Software{{ID: "s1", Display: "Acme Box", Vendor: "acme", Product: "box", Version: "2.5", Source: "agent"}}}
	in := swInfoOn(a.Software[0], a)
	nvd := Affected{CPE: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.1.1"}}
	adp := Affected{CPE: "cpe:2.3:*:acme:box:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "2.0", EndExcl: "3.0"}, AffectedOnly: true, ADPRow: true}
	cna := Affected{CPE: "cpe:2.3:*:acme:box:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "2.4", EndExcl: "2.6"}, AffectedOnly: true, CNARow: true}
	farADP := adp
	farADP.Range = VersionRange{StartIncl: "4.0", EndExcl: "5.0"}
	for _, c := range []struct {
		name string
		rows []Affected
		want string
	}{
		{"only the ADP's row", []Affected{nvd, adp}, RangeADP},
		{"the CNA's row too", []Affected{nvd, adp, cna}, RangeCNA},
		{"the ADP's row of other versions", []Affected{nvd, farADP}, ""},
		{"NVD alone", []Affected{nvd}, ""},
	} {
		v := Vuln{CVE: "CVE-2026-8001", NVDAnswered: true, Origin: RangeNVD, Affected: c.rows}
		// recordDecidedBy is asked only of a line that is affected: it names who stated the rows beside NVD's that made it so
		if got := recordDecidedBy(in, v); c.want != "" && got != c.want {
			t.Errorf("%s: origin %q, want %q", c.name, got, c.want)
		}
		if got := MatchAsset(a, []Vuln{v}, nil, now); (len(got.New)+len(got.Existing) == 1) != (c.want != "") {
			t.Errorf("%s: matches %+v, want a finding: %v", c.name, got, c.want != "")
		}
	}
}
