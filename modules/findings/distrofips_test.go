package findings

import (
	"testing"
	"time"
)

// Ubuntu Pro's FIPS streams ship their own builds of a source package, with ".fips." in the revision
// ("1:7.2p2-4ubuntu2.fips.2.8.1"). Such a build is not the release's plain package: a fix stated for the plain package
// ("1:7.2p2-4ubuntu2.7") says nothing about it, although the FIPS revision compares higher. Ubuntu's data for
// CVE-2018-20685 on 16.04 states the plain fix at 4ubuntu2.7 and the FIPS stream's at 4ubuntu2.fips.2.8.1, so a FIPS build
// 4ubuntu2.fips.2.8 is not fixed.
func TestDistroFIPSBuildIsNotThePlainPackage(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	ssh := func(full string) Software {
		return Software{ID: "s-ssh", Display: "OpenSSH", Vendor: "OpenBSD", Product: "OpenSSH", Version: "7.2p2", KevKeys: []string{"openbsd|openssh"},
			Source: "agent", Packaged: true, PkgVersion: full, PkgSource: "openssh"}
	}
	v := Vuln{CVE: "CVE-2018-20685", Vendor: "OpenBSD", Product: "OpenSSH",
		Affected: []Affected{{CPE: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", Range: VersionRange{EndIncl: "7.9"}}},
		Distro: []DistroFix{
			{Distro: "ubuntu", Release: "16.04", Package: "openssh", Status: "fixed", Fixed: "1:7.2p2-4ubuntu2.7"},
		}}
	on := func(s Software, have bool) MatchResult {
		return MatchAsset(Asset{ID: "a", Name: "fips-01", OS: "Ubuntu 16.04.7 LTS", Software: []Software{s}}, []Vuln{v}, map[string]bool{v.CVE: have}, now)
	}

	// the plain package at the fix: closed, as before
	if r := on(ssh("1:7.2p2-4ubuntu2.7"), true); len(r.NotAffected) != 1 {
		t.Fatalf("the plain package at the fix: %+v", r)
	}
	// a FIPS build: the plain fix is not its fix, so it is not proved not affected, and an open finding stays
	r := on(ssh("1:7.2p2-4ubuntu2.fips.2.8"), true)
	if len(r.NotAffected) != 0 {
		t.Errorf("a FIPS build was closed by the plain package's fix: %+v", r.NotAffected)
	}
	if len(r.New)+len(r.Existing) == 0 && len(r.Unchecked) == 0 {
		t.Errorf("a FIPS build got neither a finding nor a question: %+v", r)
	}
	if ownBuild("ubuntu", "openssh", "1:7.2p2-4ubuntu2.fips.2.8", false) || ownBuild("ubuntu", "openssh", "1:7.2p2-4ubuntu2.fips.2.8", true) {
		t.Errorf("ownBuild reads a FIPS revision as the release's own build")
	}
}
