package findings

import (
	"fmt"
	"testing"
)

// notAffectedHeavy is one device and 500 exploited CVEs of its product, each with eight branched rows the version is past the fix of
// its own line on: every pair is decided not affected by the ranges.
func notAffectedHeavy() (Asset, []Vuln) {
	var vulns []Vuln
	for i := range 500 {
		var rows []Affected
		for line := range 8 {
			rows = append(rows, Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: fmt.Sprintf("6.%d", line), EndExcl: fmt.Sprintf("6.%d.2", line)}})
		}
		v := qnapVuln(rows...)
		v.CVE = fmt.Sprintf("CVE-2026-%d", 10000+i)
		vulns = append(vulns, v)
	}
	return nas("6.3.9"), vulns
}

// go test ./modules/findings -run '^$' -bench 'BenchmarkMatchAsset_NotAffectedHeavy' -benchmem
func BenchmarkMatchAsset_NotAffectedHeavy(b *testing.B) {
	a, vulns := notAffectedHeavy()
	b.ReportAllocs()
	for b.Loop() {
		MatchAsset(a, vulns, nil, t0)
	}
}

// recordAcrossHeavy is one device and 200 exploited CVEs, each with 40 NVD rows, one per line, and 10 CVE record rows across lines that
// hold the version: every record row is set aside by the fix of the version's own line (asideReader reads that fix once per pair).
func recordAcrossHeavy() (Asset, []Vuln) {
	const p, r = "cpe:2.3:a:example:portal:*:*:*:*:*:*:*:*", "cpe:2.3:*:example:portal:*:*:*:*:*:*:*:*"
	var vulns []Vuln
	for i := range 200 {
		var rows []Affected
		for l := range 40 {
			rows = append(rows, Affected{CPE: p, Range: VersionRange{StartIncl: fmt.Sprintf("%d.%d", 1+l/10, l%10), EndExcl: fmt.Sprintf("%d.%d.20", 1+l/10, l%10)}})
		}
		for k := range 10 {
			rows = append(rows, Affected{CPE: r, Range: VersionRange{EndExcl: fmt.Sprintf("%d.0.%d", 90+k, k)}, AffectedOnly: true})
		}
		vulns = append(vulns, Vuln{CVE: fmt.Sprintf("CVE-2026-%d", 20000+i), Vendor: "Example", Product: "Portal", NVDAnswered: true,
			Published: uncNew, DateAdded: uncNew, Affected: rows})
	}
	s := Software{ID: "s-portal", Display: "Example Portal", Vendor: "example", Product: "portal", Version: "1.5.25",
		CPE: "cpe:2.3:a:example:portal:1.5.25:*:*:*:*:*:*:*", Source: "agent"}
	return Asset{ID: "dev", Name: "dev-01", Software: []Software{s}}, vulns
}

// go test ./modules/findings -run '^$' -bench 'BenchmarkMatchAsset_RecordRowsAcrossLines' -benchmem
func BenchmarkMatchAsset_RecordRowsAcrossLines(b *testing.B) {
	a, vulns := recordAcrossHeavy()
	b.ReportAllocs()
	for b.Loop() {
		dm := newDevMatch(a, vulns, t0)
		dm.shadowGate()
		dm.result(nil, nil)
	}
}
