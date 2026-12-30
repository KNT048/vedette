package main

import (
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// A web site a browser installed as an app, from a Windows computer's list to the match on the binary's wiring: findings knows a site only
// by what agent-intake and the inventory stored of it, and must not take a program that states no publisher for one.
func TestASiteInstalledAsAnAppIsNoProgramOfItsName(t *testing.T) {
	b := newReporterBox(t)
	b.s.setFindings(false) // matched here, not by the box's own pass
	vulns := []findings.Vuln{{CVE: "CVE-2026-0041", NVDAnswered: true, Affected: []findings.Affected{
		{CPE: "cpe:2.3:a:jenkins:jenkins:*:*:*:*:*:*:*:*", Range: findings.VersionRange{EndExcl: "2.500"}},
	}}}
	for i, c := range []struct {
		publisher, version string
		found              int
	}{
		{`Google\Chrome`, "1.0", 0}, {"Jenkins", "1.0", 0}, {"ci.corp.example", "1.0.0.0", 0}, {"jenkins", "1.0.0.0", 0},
		{"", "1.0", 1}, {"", "1.0.0.0", 1}, {"Jenkins Project", "2.401", 1},
	} {
		id := b.windowsPC(i, "Microsoft Windows 11 Pro", "10.0.26100.7462", map[string]string{"name": "Jenkins", "version": c.version, "publisher": c.publisher})
		a, ok, err := findingsInventory{b.s.d.Inventory}.MatchInput(t.Context(), id)
		if err != nil || !ok || len(a.Software) == 0 {
			t.Fatalf("%q at %s: the device has nothing to match (found %v): %v", c.publisher, c.version, ok, err)
		}
		if res := findings.MatchAsset(a, vulns, nil, time.Now()); len(res.New)+len(res.Unchecked) != c.found {
			t.Errorf("Jenkins by %q at %s: %d findings, %d questions; want %d", c.publisher, c.version, len(res.New), len(res.Unchecked), c.found)
		}
	}
}
