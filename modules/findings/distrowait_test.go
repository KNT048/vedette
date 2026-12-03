package findings

import (
	"testing"
)

// Alpine's data lists fixed releases only, so with no row for a package NVD's upstream range decides (upstreamJudges). When the rows the
// feed keeps of CVEs on no list were kept for other packages (a device enrolled after the last pull), the missing row is not silence:
// the next pull brings it. Nothing opens until then; an exploited CVE's rows are kept whatever the packages, so it is judged at once.
func TestDistroWaits_AlpineRowsKeptForOtherPackages(t *testing.T) {
	t.Parallel()
	row := sshRow("10.0", "", "agent")
	row.Packaged, row.PkgVersion, row.PkgSource = true, "10.0_p1-r2", "openssh"
	a := Asset{ID: "a-gw", Name: "gw", OS: "Alpine Linux v3.23", AgentOS: "Alpine Linux v3.23", Software: []Software{row}}
	v := Vuln{CVE: "CVE-2026-91010", NVDAnswered: true, Affected: // on no exploited list (no entry vendor or product)
	[]Affected{
		{CPE: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "10.2"}}}}

	if res := MatchAsset(a, []Vuln{v}, nil, t0); len(res.New) != 1 {
		t.Fatalf("no kept list: NVD's range decides, want a finding: %+v", res)
	}
	waiting := v
	waiting.DistroKept = map[string][]string{DistroAlpine: {"busybox", "musl"}}
	res := MatchAsset(a, []Vuln{waiting}, nil, t0)
	if len(res.New)+len(res.Existing)+len(res.NotAffected) != 0 {
		t.Fatalf("rows kept for other packages: want nothing decided, got %+v", res)
	}
	kept := v
	kept.DistroKept = map[string][]string{DistroAlpine: {"busybox", "openssh"}}
	if res := MatchAsset(a, []Vuln{kept}, nil, t0); len(res.New) != 1 {
		t.Fatalf("rows kept for it, none for the CVE: NVD's range decides, want a finding: %+v", res)
	}
	exploited := waiting
	exploited.Vendor, exploited.Product, exploited.Source = "OpenBSD", "OpenSSH", "cisa-kev"
	if res := MatchAsset(a, []Vuln{exploited}, nil, t0); len(res.New) != 1 {
		t.Fatalf("an exploited CVE does not wait for the next pull: %+v", res)
	}
	loading := v
	loading.Vendor, loading.Product, loading.Source, loading.DistroFirstLoad = "OpenBSD", "OpenSSH", "cisa-kev", map[string]DistroLoad{DistroAlpine: {Fixed: true}}
	res = MatchAsset(a, []Vuln{loading}, nil, t0)
	if len(res.New) != 0 {
		t.Fatalf("an exploited CVE waits for the first download: %+v", res)
	}
	// a CVE only VulnCheck lists (or another exploitation signal) is not a CISA list entry: its rows are kept only for the packages
	// known before, so it waits too
	vulncheck := waiting
	vulncheck.Vendor, vulncheck.Product, vulncheck.Source = "OpenBSD", "OpenSSH", "vulncheck-kev"
	if res := MatchAsset(a, []Vuln{vulncheck}, nil, t0); len(res.New) != 0 {
		t.Fatalf("a VulnCheck-only entry on a package not kept yet: want nothing decided, got %+v", res)
	}
	signalled := waiting
	signalled.Signalled = true
	if res := MatchAsset(a, []Vuln{signalled}, nil, t0); len(res.New) != 0 {
		t.Fatalf("a signalled CVE on a package not kept yet: want nothing decided, got %+v", res)
	}
	// a row whose version is not Alpine's package release (no -rN) is not one the data names: NVD decides as before
	norel := a
	norel.Software = []Software{row}
	norel.Software[0].PkgVersion = "10.0"
	if res := MatchAsset(norel, []Vuln{waiting}, nil, t0); len(res.New) != 1 {
		t.Fatalf("a row the data cannot name does not wait: %+v", res)
	}
	// a finding already open on the package is not proved gone while it waits
	have := map[string]bool{"CVE-2026-91010": true}
	if res := MatchAsset(a, []Vuln{waiting}, have, t0); len(res.NotAffected) != 0 {
		t.Fatalf("an open finding was proved gone during the wait: %+v", res.NotAffected)
	}
}
