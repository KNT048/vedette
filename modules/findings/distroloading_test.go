package findings

import (
	"slices"
	"testing"
)

// A distribution's package whose security data has not arrived is visible while it waits, an exploited CVE included: no finding, the
// pair counted undecided under its own cause and the device naming the feeds it waits for. Once the wait ends with the feed never
// loaded (feeds' DistroFirstLoadWindow), the upstream range opens the finding.
func TestDistroLoading_AnExploitedCVEIsVisibleWhileItWaitsAndOpensAfter(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		distro, os, pkg string
		feeds           []string
	}{
		{"ubuntu", "Ubuntu 26.04 LTS", "1.4-1ubuntu1", []string{"ubuntu-osv", "ubuntu-vex"}},
		{"debian", "Debian GNU/Linux 13 (trixie)", "1.4-1+deb13u1", []string{"debian-tracker"}},
		{"alpine", "Alpine Linux v3.23", "1.4-r0", []string{"alpine-osv"}},
	} {
		t.Run(c.distro, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			row := Software{ID: "s-quill", Display: "Quillpad", Vendor: "Acme", Product: "Quillpad", Version: "1.4", Source: "agent", Packaged: true,
				PkgVersion: c.pkg, PkgSource: "quillpad", KevKeys: []string{"acme|quillpad"}}
			e.approvedDevice("a-1", Asset{ID: "a-1", Name: "desk", OS: c.os, AgentOS: c.os, Software: []Software{row}})
			v := Vuln{CVE: "CVE-2026-91100", Vendor: "Acme", Product: "Quillpad", Source: "cisa-kev", NVDAnswered: true,
				Affected: []Affected{{CPE: "cpe:2.3:a:acme:quillpad:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.0"}}}}
			waiting := v
			waiting.DistroFirstLoad = map[string]DistroLoad{c.distro: {Fixed: true, Statements: c.distro == "ubuntu"}}
			waiting.DistroLoading, waiting.DistroOn = map[string]bool{c.distro: true}, map[string]bool{c.distro: c.distro != "alpine"}
			e.feeds.vulns = []Vuln{waiting}
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
				t.Fatalf("%d findings while the data is missing", n)
			}
			if n := e.count(`SELECT count(*) FROM fnd_verdict WHERE cause = 'distro_loading' AND decided_by = '' AND exploited = 1`); n != 1 {
				t.Fatalf("%d waiting pairs, want the exploited one", n)
			}
			got, err := e.svc.deviceChecks(t.Context(), []string{"a-1"})
			if err != nil {
				t.Fatal(err)
			}
			check := got["a-1"]
			if check.State != CheckChecked || !slices.Equal(check.MissingData, c.feeds) {
				t.Fatalf("check %+v, want checked and waiting for %v", check, c.feeds)
			}
			if p := check.Pairs; p == nil || p.Undecided != 1 || !slices.Equal(p.Causes, []CauseCount{{Cause: CoverageDistroLoading, Count: 1}}) {
				t.Fatalf("pairs %+v", check.Pairs)
			}
			e.feeds.vulns = []Vuln{v} // the window passed: neither loading nor on
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2026-91100'`); n != 1 {
				t.Fatalf("%d findings after the wait", n)
			}
			if after := e.checks()["a-1"]; len(after.MissingData) != 0 {
				t.Fatalf("still waits for %v", after.MissingData)
			}
		})
	}
}
