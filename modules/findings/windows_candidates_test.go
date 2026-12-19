package findings

import (
	"strings"
	"testing"
)

// A Windows line whose build a network read named without its release (NTLM: "Windows (build 26100)", no CPE) gets its full build
// from a person, as Needs review asks. The line is then read as every release of the build: an exploited CVE fixed after the
// typed revision is a finding (as on the same version with the 24H2 CPE), its evidence saying which release it was read as; a CVE only
// the server release of the build lists is a finding too (the machine may be that server); a revision at or past every fix is none,
// and the fix step is the release's fixed build.
func TestWindowsSharedBuild_TypedFullBuildIsReadAsEveryRelease(t *testing.T) {
	t.Parallel()
	typed := func(version, source string) Asset {
		a := winBuildOnly(26100, "Windows (build 26100)", "")
		a.Software[0].Version, a.Software[0].Source = version, source
		return a
	}
	control := winBuildOnly(26100, "Windows 11 24H2", "windows_11_24h2")
	control.Software[0].Version = "10.0.26100.1000"
	control.Software[0].CPE = "cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100.1000:*:*:*:*:*:*:*"
	if where, m := oneMatch(t, control, cve62215, false); where != "new" {
		t.Fatalf("control with the 24H2 CPE: %s %q", where, m.Evidence.Summary)
	}
	serverOnly := nvdWindows("CVE-2026-50001", "2026-10-14", nvdRow{"windows_server_2025", "*", "*", "10.0.26100.7092"})
	for _, source := range []string{"nmap", "manual"} {
		a := typed("10.0.26100.1000", source)
		where, m := oneMatch(t, a, cve62215, false)
		if where != "new" || m.SoftwareID != "s-win" {
			t.Errorf("%s: %s on %q %q, want a finding of the line", source, where, m.SoftwareID, m.Evidence.Summary)
			continue
		}
		if !strings.Contains(m.Evidence.Summary, "Windows 11 24H2 or Windows Server 2025") {
			t.Errorf("%s: the evidence does not say the release is assumed: %q", source, m.Evidence.Summary)
		}
		if where, m := oneMatch(t, a, serverOnly, false); where != "new" || !strings.Contains(m.Evidence.Summary, "affects it as Windows Server 2025") {
			t.Errorf("%s: a CVE of the server release only: %s %q, want a finding read as Windows Server 2025", source, where, m.Evidence.Summary)
		}
		if f := FixOf(a, a.Software[0], cve62215); f.Kind != FixOSUpdate || f.Version != "10.0.26100.7092" {
			t.Errorf("%s: fix %+v, want the update to 10.0.26100.7092", source, f)
		}
		patched := typed("10.0.26100.9000", source)
		if where, m := oneMatch(t, patched, cve62215, false); where == "new" || where == "existing" {
			t.Errorf("%s: a revision past every release's fix is a finding (%s %q)", source, where, m.Evidence.Summary)
		}
	}
	// one finding per line, whatever the number of releases read
	res := MatchAsset(typed("10.0.26100.1000", "nmap"), []Vuln{cve62215}, nil, winNow)
	n := 0
	for _, m := range res.New {
		if m.CVE == cve62215.CVE {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d findings of %s, want one for the line", n, cve62215.CVE)
	}
}
