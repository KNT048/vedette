package findings

import (
	"strconv"
	"testing"
)

// winBuildOnly is a device whose Windows line comes from a network read that gives the build and no update revision (NTLM's version
// field): version "10.0.<build>", the release's CPE when the build names one release, "Windows (build N)" without a CPE when it names a
// client and a server release.
func winBuildOnly(build int, product, cpeProduct string) Asset {
	v := "10.0." + strconv.Itoa(build)
	s := Software{ID: "s-win", Display: product, Vendor: "microsoft", Product: product, Version: v, Source: "nmap",
		KevKeys: []string{"microsoft|windows"}}
	if cpeProduct != "" {
		s.CPE = "cpe:2.3:o:microsoft:" + cpeProduct + ":" + v + ":*:*:*:*:*:*:*"
	}
	return Asset{ID: "a-pc", Name: "pc-01", OS: "Microsoft Windows", Software: []Software{s}}
}

// A build without its update revision is never inside a range whose bound is a revision of that build: "10.0.26100" is not below
// "10.0.26100.7092" (it may be any monthly update of 26100), so the line opens no finding from it, for a release the build names and
// for a build that names a client and a server release alike.
func TestWindowsBuildOnlyLineNeverYesFromARevisionBound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		a    Asset
	}{
		{"one release", winBuildOnly(26100, "Windows 11 24H2", "windows_11_24h2")},
		{"client or server", winBuildOnly(26100, "Windows (build 26100)", "")},
	} {
		for _, v := range []Vuln{cve62215, cve29824, cve33073} {
			if where, m := oneMatch(t, tc.a, v, false); where == "new" || where == "existing" {
				t.Errorf("%s: %s is a finding (%s, %q) from a bound the build cannot be compared with", tc.name, v.CVE, m.Basis, m.Evidence.Summary)
			}
		}
	}
}
