package findings

import (
	"slices"
	"testing"
)

// A binary_only program (frr) and its siblings of one source and release reach findings as ONE software row (the mapper joins the
// siblings into the named package's row when the machine has it), so one flaw Alpine's secdb lists for the source gives one finding.
func TestBinaryOnlyProgramWithItsSiblingsGivesOneFindingForOneFlaw(t *testing.T) {
	t.Parallel()
	frr := Software{ID: "l-frr", Display: "frr", Vendor: "frrouting", Product: "frr", Version: "10.5.0", Source: "agent", Packaged: true,
		PkgVersion: "10.5.0-r0", PkgSource: "frr", KevKeys: []string{"frrouting|frr"}}
	hole := Vuln{CVE: "CVE-2026-90001", Vendor: "frrouting", Product: "frr", Affected: []Affected{
		{CPE: "cpe:2.3:a:frrouting:frr:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "10.5.1"}},
	}, Distro: []DistroFix{{Distro: DistroAlpine, Release: "3.23", Package: "frr", Status: "fixed", Fixed: "10.5.1-r0"}}}
	a := Asset{ID: "a-gw-alpine", Name: "gw-alpine", OS: "Alpine Linux 3.23.8", AgentOS: "Alpine Linux 3.23.8", Software: []Software{frr}}
	if got := matchedLines(MatchAsset(a, []Vuln{hole}, nil, t0)); !slices.Equal(got, []string{"l-frr"}) {
		t.Errorf("findings on %v, want one on l-frr", got)
	}
	e := newEnv(t)
	e.feeds.vulns = []Vuln{hole}
	e.inv.assets["a-gw-alpine"] = AssetView{ID: "a-gw-alpine", Hostname: ptr("gw-alpine"), IP: "192.0.2.1", Kind: "firewall"}
	e.matchRouter(a)
	if got := e.routerFindings(); len(got) != 1 {
		t.Errorf("%d findings stored for one flaw, want 1: %v", len(got), got)
	}
}

// Debian's and Ubuntu's loki package is a genetics program, not Grafana Loki: the catalogue does not name it there (a binary_only
// entry is an Alpine entry), so it keeps its own name and no range of Grafana Loki reads it.
func TestBinaryOnlyProgramOfAnotherDistributionKeepsItsOwnName(t *testing.T) {
	t.Parallel()
	row := Software{ID: "l-loki", Display: "loki", Vendor: "loki", Product: "loki", Version: "2.4.7.4", Source: "agent", Packaged: true,
		PkgVersion: "2.4.7.4-12", PkgSource: "loki", PkgOrigin: PkgOriginDistribution, KevKeys: []string{"loki|loki"}}
	a := Asset{ID: "d-1", Name: "lab", OS: "Debian GNU/Linux 13 (trixie)", AgentOS: "Debian GNU/Linux 13 (trixie)", Software: []Software{row}}
	v := Vuln{CVE: "CVE-2026-21726", Vendor: "grafana", Product: "loki", Affected: []Affected{
		{CPE: "cpe:2.3:a:grafana:loki:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "2.3.0", EndExcl: "3.5.9"}},
	}, DistroOn: map[string]bool{"debian": true}}
	res := MatchAsset(a, []Vuln{v}, nil, t0)
	if n := len(res.New) + len(res.Existing) + len(res.Asked); n != 0 {
		t.Errorf("Debian's loki gets %d findings or questions about Grafana Loki", n)
	}
}

// The rekor client (Alpine package rekor) is not the server the records are about: it has no identity, so the server's flaw does not
// reach it.
func TestBinaryOnlyClientPackageGetsNoFlawOfTheServer(t *testing.T) {
	t.Parallel()
	cli := Software{ID: "l-rekor", Display: "rekor", Vendor: "rekor", Product: "rekor", Version: "1.4.2", Source: "agent", Packaged: true,
		PkgVersion: "1.4.2-r6", PkgSource: "rekor", KevKeys: []string{"rekor|rekor"}}
	a := Asset{ID: "a-dev", Name: "dev", OS: "Alpine Linux 3.23.8", AgentOS: "Alpine Linux 3.23.8", Software: []Software{cli}}
	v := Vuln{CVE: "CVE-2026-24117", Vendor: "sigstore", Product: "rekor", Affected: []Affected{
		{CPE: "cpe:2.3:a:sigstore:rekor:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.5.0"}},
	}}
	if got := matchedLines(MatchAsset(a, []Vuln{v}, nil, t0)); len(got) != 0 {
		t.Errorf("the rekor client: findings on %v for a flaw of the server", got)
	}
}
