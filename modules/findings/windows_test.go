package findings

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/winrel"
)

// NVD's Windows rows of four CISA KEV entries, as NVD gives them (2026-11-14; vulnerable rows only, product, target_hw and
// versionEndExcluding). They are data in the test: no test reads NVD.
type nvdRow struct{ product, version, target, end string }

func nvdWindows(cve, added string, rows ...nvdRow) Vuln {
	v := Vuln{CVE: cve, Vendor: "Microsoft", Product: "Windows", DateAdded: winDay(added)}
	for _, r := range rows {
		v.Affected = append(v.Affected, Affected{CPE: "cpe:2.3:o:microsoft:" + r.product + ":" + r.version + ":*:*:*:*:*:" + r.target + ":*", Range: VersionRange{EndExcl: r.end}})
	}
	return v
}

func winDay(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

var (
	// CVE-2025-62215, kernel race condition (November 2025): names 25H2 and Server 2022 23H2, not Windows 11 22H2 (out of service).
	cve62215 = nvdWindows("CVE-2025-62215", "2025-11-12",
		nvdRow{"windows_10_1809", "*", "x64", "10.0.17763.8027"}, nvdRow{"windows_10_1809", "*", "x86", "10.0.17763.8027"},
		nvdRow{"windows_10_21h2", "*", "*", "10.0.19044.6575"}, nvdRow{"windows_10_22h2", "*", "*", "10.0.19045.6575"},
		nvdRow{"windows_11_23h2", "*", "*", "10.0.22631.6199"}, nvdRow{"windows_11_24h2", "*", "*", "10.0.26100.7092"},
		nvdRow{"windows_11_25h2", "*", "*", "10.0.26200.7092"}, nvdRow{"windows_server_2019", "*", "*", "10.0.17763.8027"},
		nvdRow{"windows_server_2022", "*", "*", "10.0.20348.4346"}, nvdRow{"windows_server_2022_23h2", "*", "*", "10.0.25398.1965"},
		nvdRow{"windows_server_2025", "*", "*", "10.0.26100.7092"})
	// CVE-2025-29824, CLFS (April 2025): per target rows.
	cve29824 = nvdWindows("CVE-2025-29824", "2025-04-08",
		nvdRow{"windows_10_1809", "*", "x64", "10.0.17763.7136"}, nvdRow{"windows_10_22h2", "*", "x64", "10.0.19045.5737"},
		nvdRow{"windows_11_22h2", "*", "arm64", "10.0.22621.5189"}, nvdRow{"windows_11_22h2", "*", "x64", "10.0.22621.5189"},
		nvdRow{"windows_11_23h2", "*", "arm64", "10.0.22631.5189"}, nvdRow{"windows_11_23h2", "*", "x64", "10.0.22631.5189"},
		nvdRow{"windows_11_24h2", "*", "arm64", "10.0.26100.3775"}, nvdRow{"windows_11_24h2", "*", "x64", "10.0.26100.3775"},
		nvdRow{"windows_server_2008", "-", "x86", ""}, nvdRow{"windows_server_2012", "r2", "*", ""},
		nvdRow{"windows_server_2022", "*", "*", "10.0.20348.3453"}, nvdRow{"windows_server_2022_23h2", "*", "*", "10.0.25398.1551"},
		nvdRow{"windows_server_2025", "*", "x64", "10.0.26100.3775"})
	// CVE-2025-33073, SMB client (June 2025, listed October 2025): names 24H2, not 25H2, which shipped after the fix.
	cve33073 = nvdWindows("CVE-2025-33073", "2025-10-20",
		nvdRow{"windows_10_1809", "*", "x64", "10.0.17763.7434"}, nvdRow{"windows_10_22h2", "*", "*", "10.0.19045.5965"},
		nvdRow{"windows_11_23h2", "*", "*", "10.0.22631.5472"}, nvdRow{"windows_11_24h2", "*", "*", "10.0.26100.4270"},
		nvdRow{"windows_server_2008", "-", "x64", ""}, nvdRow{"windows_server_2022", "*", "*", "10.0.20348.3745"},
		nvdRow{"windows_server_2025", "*", "*", "10.0.26100.4270"})
	// CVE-2023-36884, Windows Search (July 2023): NVD's windows_10_22h2 row ends at a 19044 build; nothing after Windows 11 22H2.
	cve36884 = nvdWindows("CVE-2023-36884", "2023-07-17",
		nvdRow{"windows_10_1809", "*", "x64", "10.0.17763.4737"}, nvdRow{"windows_10_21h2", "*", "*", "10.0.19044.3324"},
		nvdRow{"windows_10_22h2", "*", "*", "10.0.19044.3324"}, nvdRow{"windows_11_21h2", "*", "*", "10.0.22000.2295"},
		nvdRow{"windows_11_22h2", "*", "*", "10.0.22621.2134"}, nvdRow{"windows_server_2008", "-", "*", ""},
		nvdRow{"windows_server_2019", "*", "*", "10.0.17763.4737"}, nvdRow{"windows_server_2022", "*", "*", "10.0.20348.1903"})
)

// winPC is a device with the operating-system row agent-intake gives.
func winPC(build int, server bool, ubr, target string) Asset {
	r, ok := winrel.ByBuild(build, server)
	if !ok {
		panic("no release")
	}
	v := "10.0." + strconv.Itoa(build) + "." + ubr
	return Asset{ID: "a-pc", Name: "pc-01", OS: "Microsoft " + r.Display + " " + v, Software: []Software{{
		ID: "s-win", Display: r.Display, Vendor: "microsoft", Product: r.Display, Version: v, Source: "agent",
		CPE: "cpe:2.3:o:microsoft:" + r.Product + ":" + v + ":*:*:*:*:*:" + target + ":*", KevKeys: []string{"microsoft|windows"},
	}}}
}

var winNow = winDay("2026-11-14")

// oneMatch runs the matcher for one entry (all of list as the feed, for review H2's "named" guard) and returns where it landed.
func oneMatch(t *testing.T, a Asset, v Vuln, have bool, list ...Vuln) (where string, m Match) {
	t.Helper()
	res := MatchAsset(a, append([]Vuln{v}, list...), map[string]bool{v.CVE: have}, winNow)
	for _, x := range []struct {
		name string
		ms   []Match
	}{{"new", res.New}, {"existing", res.Existing}, {"notaffected", res.NotAffected}, {"unlisted", res.Unlisted}, {"nameonly", res.NameOnly}, {"nameonly", res.Aged}} {
		for _, m := range x.ms {
			if m.CVE == v.CVE {
				if x.name == "nameonly" { // No finding (name only, or aged); the rules' own sentence is what the tests read
					m.Evidence.Summary = m.said
				}
				return x.name, m
			}
		}
	}
	return "none", Match{}
}

func wantMatch(t *testing.T, name string, where string, m Match, wantWhere string, basis Basis, sev Severity, says ...string) {
	t.Helper()
	if where != wantWhere || basis != "" && (m.Basis != basis || m.Severity != sev) {
		t.Errorf("%s: %s %s/%s %q", name, where, m.Basis, m.Severity, m.Evidence.Summary)
		return
	}
	for _, s := range says {
		if !strings.Contains(m.Evidence.Summary, s) {
			t.Errorf("%s: %q does not say %q", name, m.Evidence.Summary, s)
		}
	}
}

// The device's own release decides by its update revision, per target; a patched PC closes by proof.
func TestMatchAsset_OwnReleaseByUpdateRevision(t *testing.T) {
	w, m := oneMatch(t, winPC(22631, false, "4460", "x64"), cve29824, false)
	wantMatch(t, "23H2 x64 unpatched", w, m, "new", BasisVersion, SeverityHigh, "before 10.0.22631.5189")
	w, m = oneMatch(t, winPC(22631, false, "5189", "x64"), cve29824, true)
	wantMatch(t, "23H2 x64 patched", w, m, "notaffected", "", "", "Not affected: version 10.0.22631.5189")
	// review M1: target not known (a Wazuh agent without arch): inside every target's range is affected, outside every one closes
	w, m = oneMatch(t, winPC(22631, false, "4460", "*"), cve29824, false)
	wantMatch(t, "23H2 any target unpatched", w, m, "new", BasisVersion, SeverityHigh)
	w, m = oneMatch(t, winPC(22631, false, "5189", "*"), cve29824, true)
	wantMatch(t, "23H2 any target patched", w, m, "notaffected", "", "")
	// the same build on a server: its own rows
	w, m = oneMatch(t, winPC(25398, true, "1500", "x64"), cve29824, false)
	wantMatch(t, "Server 2022 23H2", w, m, "new", BasisVersion, SeverityHigh, "before 10.0.25398.1551")
	if f := FixedInFor(winPC(22631, false, "4460", "x64"), cve29824); f == nil || f.Kind != "fixed" || f.Fixed != "10.0.22631.5189" {
		t.Errorf("fixed_in: %+v", f)
	}
}

// Review H1: a release Microsoft no longer services is missing from new entries. Its sibling's rows decide (22H2 is 23H2's code
// base); a release with no sibling listed and an older build than one the entry lists stays "not checked", with the reason.
func TestMatchAsset_OutOfServiceRelease(t *testing.T) {
	w, m := oneMatch(t, winPC(22621, false, "6060", "x64"), cve62215, false) // 22H2's last update, October 2025
	wantMatch(t, "22H2 after its end", w, m, "new", BasisVersion, SeverityHigh, "before 10.0.22621.6199", "Windows 11 23H2")
	// review r1 M2: no update for 22H2 brings it to .6199: "What to do" says a feature update, naming where the fix is
	if f := FixedInFor(winPC(22621, false, "6060", "x64"), cve62215); f == nil || f.Kind != "feature_update" || f.Fixed != "10.0.22631.6199" ||
		len(f.Branches) != 1 || f.Branches[0].Branch != "Windows 11 23H2" {
		t.Errorf("fixed_in of a sibling: %+v", f)
	}
	w, m = oneMatch(t, winPC(22000, false, "3260", "x64"), cve62215, true)
	// review r2 H2 of #939: 21H2 is out of service and NVD lists the releases before (Windows 10) and after (22H2 on): it has the flaw
	wantMatch(t, "11 21H2", w, m, "existing", BasisProduct, SeverityMedium, "Microsoft no longer updates Windows 11 21H2", "move to a serviced release")
	if !m.backed {
		t.Error("11 21H2: no version evidence")
	}
}

// Review H2: siblings on one build line are read with the device's revision; NVD names 25H2 and Server 2022 23H2 as the table does.
func TestMatchAsset_SiblingRelease(t *testing.T) {
	w, m := oneMatch(t, winPC(26200, false, "6899", "x64"), cve33073, true)
	wantMatch(t, "25H2 on a 24H2-only entry", w, m, "notaffected", "", "", "Windows 11 24H2", "same monthly update")
	only25 := nvdWindows("CVE-2099-0001", "2026-10-01", nvdRow{"windows_11_25h2", "*", "*", "10.0.26200.7092"})
	w, m = oneMatch(t, winPC(26100, false, "6899", "x64"), only25, false)
	wantMatch(t, "24H2 on a 25H2-only entry", w, m, "new", BasisVersion, SeverityHigh, "before 10.0.26100.7092", "Windows 11 25H2")
	// a server is never a client's sibling, even on the same build
	only24 := nvdWindows("CVE-2099-0002", "2026-10-01", nvdRow{"windows_11_24h2", "*", "*", "10.0.26100.7092"})
	w, m = oneMatch(t, winPC(26100, true, "6899", "x64"), only24, false)
	wantMatch(t, "Server 2025 on a client-only entry", w, m, "nameonly", BasisProduct, SeverityMedium, "cannot compare version")
	// NVD's row ends at a build of another release of the line (windows_10_22h2 < 10.0.19044.3324): read at that build
	w, m = oneMatch(t, winPC(19045, false, "3200", "x64"), cve36884, false)
	wantMatch(t, "10 22H2 unpatched", w, m, "new", BasisVersion, SeverityHigh, "before 10.0.19045.3324")
	w, m = oneMatch(t, winPC(19045, false, "3324", "x64"), cve36884, true)
	wantMatch(t, "10 22H2 patched", w, m, "notaffected", "", "")
}

// NVD's names in the real rows above are the table's: a wrong name would leave the device's own rows unread.
func TestWinrel_NamesAreNVDs(t *testing.T) {
	for _, v := range []Vuln{cve62215, cve29824, cve33073, cve36884} {
		for _, af := range v.Affected {
			c, err := ParseCPE(af.CPE)
			if err != nil {
				t.Fatal(err)
			}
			p, _ := windowsProduct(c)
			if l, ok := winListedOf(c); !ok || l.build == 0 && !l.old {
				t.Errorf("%s: %s is not known", v.CVE, p)
			}
		}
	}
	for _, b := range []struct {
		build  int
		server bool
		cve    Vuln
	}{{26200, false, cve62215}, {25398, true, cve62215}, {25398, true, cve29824}} {
		r, _ := winrel.ByBuild(b.build, b.server)
		if !winNamed([]Vuln{b.cve}, r.Product) {
			t.Errorf("%s does not name %s", b.cve.CVE, r.Product)
		}
	}
}

// learnAugust2023 gives core/winrel the monthly updates of 8 August 2023 that carry CVE-2023-36884's fix builds, as Microsoft's
// release information lists them.
func learnAugust2023(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { winrel.LearnUpdates(nil) })
	day := winDay("2023-08-08")
	winrel.LearnUpdates([]winrel.Update{
		{Build: 17763, Rev: 4737, KB: "KB5029247", Day: day}, {Build: 17763, Server: true, Rev: 4737, KB: "KB5029247", Day: day},
		{Build: 19044, Rev: 3324, KB: "KB5029244", Day: day}, {Build: 22000, Rev: 2295, KB: "KB5029253", Day: day},
		{Build: 22621, Rev: 2134, KB: "KB5029263", Day: day}, {Build: 20348, Server: true, Rev: 1903, KB: "KB5029250", Day: day},
		ga24h2,
	})
}

// ga24h2 is Windows 11 24H2's first public build as Microsoft's release information dates it: the update of 10 September 2024.
var ga24h2 = winrel.Update{Build: 26100, Rev: 1742, KB: "KB5043080", Day: winDay("2024-09-10")}

// Every release the entry lists is older than the device's: no finding, and a close only with a stated fix date (NVD states each
// listed release's fix build, Microsoft's release information dates it, and the device's release first shipped in a later month) and
// when NVD names the release at all (review H2); otherwise "not checked" with the reason. A finding left open by a feature update
// closes the same way (review M2). The listing date and the age of NVD's list prove nothing.
func TestMatchAsset_NewerThanEveryListedRelease(t *testing.T) {
	pc := winPC(26100, false, "7092", "x64") // upgraded from 23H2; NVD names 24H2 in cve62215
	w, m := oneMatch(t, pc, cve36884, true, cve62215)
	wantMatch(t, "no date for the fix builds", w, m, "nameonly", BasisProduct, SeverityMedium, "gives no date for the build that fixes Windows 10 1809 (10.0.17763.4737)", "compare with Microsoft's advisory")
	learnAugust2023(t)
	w, m = oneMatch(t, pc, cve36884, true, cve62215)
	wantMatch(t, "first shipped after the fix", w, m, "notaffected", "", "", "older than this device's Windows 11 24H2",
		"released the last of those builds on 8 Aug 2023 (10.0.17763.4737, KB5029247)", "first shipped on 1 Oct 2024 with build 10.0.26100.1742, Microsoft's update of 10 Sep 2024")
	if w, _ := oneMatch(t, pc, cve36884, false, cve62215); w != "none" {
		t.Errorf("a fresh device: %s", w)
	}
	w, m = oneMatch(t, pc, cve36884, true)
	wantMatch(t, "release NVD never named", w, m, "nameonly", BasisProduct, SeverityMedium, "has not named Windows 11 24H2")
	// the listing source and date do not matter: the fix date is Microsoft's
	vc := cve36884
	vc.CVE, vc.Source, vc.DateAdded = "CVE-2025-36884", SourceVulnCheck, winDay("2026-11-01")
	if w, _ := oneMatch(t, pc, vc, true, cve62215); w != "notaffected" {
		t.Errorf("VulnCheck, listed this month: %s", w)
	}
	// a release NVD lists with no fix build (every version of 1507, "-"), beside dated ones: no fix date
	noFix := cve36884
	noFix.CVE = "CVE-2099-0002"
	noFix.Affected = append(slices.Clone(noFix.Affected), Affected{CPE: "cpe:2.3:o:microsoft:windows_10_1507:-:*:*:*:*:*:*:*"})
	w, m = oneMatch(t, pc, noFix, true, cve62215)
	wantMatch(t, "a listed release without a fix", w, m, "nameonly", BasisProduct, SeverityMedium, "states no fix build for Windows 10 1507")
	// one row the table does not know: as before, not checked
	other := cve36884
	other.CVE = "CVE-2099-0003"
	other.Affected = append(slices.Clone(other.Affected), Affected{CPE: "cpe:2.3:a:microsoft:server_message_block:1.0:*:*:*:*:*:*:*"})
	w, m = oneMatch(t, pc, other, true, cve62215)
	wantMatch(t, "a non-Windows row", w, m, "nameonly", BasisProduct, SeverityMedium, "cannot compare version")
}

// NVD's list leaving a release out is no proof, however long it has stood: an entry CISA listed more than a year ago whose only listed
// releases are older than the device's, fixed after the device's release first shipped (or in its month), stays not checked.
func TestMatchAsset_ASettledListProvesNothing(t *testing.T) {
	t.Cleanup(func() { winrel.LearnUpdates(nil) })
	winrel.LearnUpdates([]winrel.Update{
		{Build: 19045, Rev: 5737, KB: "KB5055518", Day: winDay("2025-04-08")}, {Build: 20348, Server: true, Rev: 3453, KB: "KB5055526", Day: winDay("2025-04-08")},
		{Build: 19045, Rev: 5011, KB: "KB5044273", Day: winDay("2024-10-08")}, ga24h2,
	})
	pc := winPC(26100, false, "7092", "x64")
	settled := nvdWindows("CVE-2025-29999", "2025-04-08", nvdRow{"windows_10_22h2", "*", "*", "10.0.19045.5737"}, nvdRow{"windows_server_2022", "*", "*", "10.0.20348.3453"})
	w, m := oneMatch(t, pc, settled, true, cve62215)
	wantMatch(t, "listed 19 months ago, fixed after 24H2 shipped", w, m, "nameonly", BasisProduct, SeverityMedium,
		"released the last of their fix builds on 8 Apr 2025 (10.0.19045.5737), not in a month before the update Windows 11 24H2's first public build carries (10.0.26100.1742, 10 Sep 2024)", "does not close this")
	month := nvdWindows("CVE-2024-29998", "2024-10-08", nvdRow{"windows_10_22h2", "*", "*", "10.0.19045.5011"})
	w, m = oneMatch(t, pc, month, true, cve62215)
	wantMatch(t, "fixed in the month 24H2 shipped", w, m, "nameonly", BasisProduct, SeverityMedium, "not in a month before the update Windows 11 24H2's first public build carries")
}

// The release's first public build carries the update of its own day, which may be a month or more before the release's general
// availability (Windows 11 24H2 and Server 2025 both first shipped as 10.0.26100.1742, the update of 10 September 2024, on 1 October and
// 1 November 2024): a fix released after that update is not in it, and a first public build Microsoft's release information does not
// date proves nothing.
func TestMatchAsset_ShippedComparesWithTheFirstPublicBuildsUpdate(t *testing.T) {
	t.Cleanup(func() { winrel.LearnUpdates(nil) })
	oct := winDay("2024-10-08")
	fixes := []winrel.Update{
		{Build: 20348, Server: true, Rev: 2762, KB: "KB5044281", Day: oct}, {Build: 19045, Rev: 5011, KB: "KB5044273", Day: oct},
		{Build: 22631, Rev: 4249, KB: "KB5043145", Day: winDay("2024-09-26")},
	}
	srvGA := winrel.Update{Build: 26100, Server: true, Rev: 1742, KB: "KB5043080", Day: winDay("2024-09-10")}
	server := nvdWindows("CVE-2024-38999", "2024-10-08", nvdRow{"windows_server_2022", "*", "*", "10.0.20348.2762"}, nvdRow{"windows_10_22h2", "*", "*", "10.0.19045.5011"})
	client := nvdWindows("CVE-2024-38998", "2024-10-01", nvdRow{"windows_11_23h2", "*", "*", "10.0.22631.4249"})
	for _, c := range []struct {
		name string
		a    Asset
		v    Vuln
		ga   []winrel.Update
		says string
	}{
		{"Server 2025 at its GA build, October fix, GA build undated", winPC(26100, true, "1742", "x64"), server, nil, "gives no date for Windows Server 2025's first public build (10.0.26100.1742)"},
		{"Server 2025 at its GA build, October fix", winPC(26100, true, "1742", "x64"), server, []winrel.Update{srvGA}, "not in a month before the update Windows Server 2025's first public build carries (10.0.26100.1742, 10 Sep 2024)"},
		{"24H2 at its GA build, late-September fix, GA build undated", winPC(26100, false, "1742", "x64"), client, nil, "gives no date for Windows 11 24H2's first public build (10.0.26100.1742)"},
		{"24H2 at its GA build, late-September fix", winPC(26100, false, "1742", "x64"), client, []winrel.Update{ga24h2}, "not in a month before the update Windows 11 24H2's first public build carries"},
	} {
		winrel.LearnUpdates(append(slices.Clone(fixes), c.ga...))
		w, m := oneMatch(t, c.a, c.v, true, cve62215)
		wantMatch(t, c.name, w, m, "nameonly", BasisProduct, SeverityMedium, c.says)
	}
}

// Review L1: a target the release's rows do not list proves nothing; review L2: "-" rows stay not checked; family rows of every
// release are not checked.
func TestMatchAsset_WhatProvesNothing(t *testing.T) {
	x64only := nvdWindows("CVE-2099-0004", "2025-04-08", nvdRow{"windows_11_23h2", "*", "x64", "10.0.22631.5189"})
	w, m := oneMatch(t, winPC(22631, false, "5189", "arm64"), x64only, true)
	wantMatch(t, "arm64 PC, x64 rows only", w, m, "nameonly", BasisProduct, SeverityMedium, "on x64 only")
	dash := Vuln{CVE: "CVE-2099-0005", Vendor: "Microsoft", Product: "Windows", Affected: []Affected{{CPE: "cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*"}}}
	w, m = oneMatch(t, winPC(17763, true, "8027", "x64"), dash, true)
	wantMatch(t, "windows_server_2019:-", w, m, "nameonly", BasisProduct, SeverityMedium)
	family := Vuln{CVE: "CVE-2099-0006", Vendor: "Microsoft", Product: "Windows", Affected: []Affected{{CPE: "cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"}}}
	w, m = oneMatch(t, winPC(22631, false, "5189", "x64"), family, false)
	wantMatch(t, "o:microsoft:windows", w, m, "nameonly", BasisProduct, SeverityMedium)
	// a family row next to the release's own patched row: the own row's No is not a proof
	both := cve29824
	both.CVE = "CVE-2099-0007"
	both.Affected = append(slices.Clone(both.Affected), Affected{CPE: "cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*"})
	if w, _ := oneMatch(t, winPC(22631, false, "5189", "x64"), both, true); w == "notaffected" {
		t.Error("windows_11:* next to a patched row closed the finding")
	}
}

// Review M4: a person's "Windows 11" row next to the agent's release row does not keep the finding open.
func TestMatchAsset_ManualWindowsRowIsCovered(t *testing.T) {
	a := winPC(22631, false, "5189", "x64")
	a.Software = append(a.Software, Software{ID: "s-m", Display: "Windows 11", Vendor: "Microsoft", Product: "Windows 11", Version: "10.0.22631.5189", Source: "manual", KevKeys: []string{"microsoft|windows"}})
	w, _ := oneMatch(t, a, cve29824, true)
	if w != "notaffected" {
		t.Fatalf("agent row and a manual row: %s", w)
	}
	// without the agent's row the manual one is read as the release its full build is (23H2: build 22631 is no other release,
	// withWindowsCandidates), so its revision past the fix proves the finding gone, as the agent's row would
	alone := Asset{ID: "a-m", Name: "m", Software: a.Software[1:]}
	if w, _ := oneMatch(t, alone, cve29824, true); w != "notaffected" {
		t.Fatalf("manual row alone: %s", w)
	}
}

// Review r1 M2: a fix above the last revision Windows 10 22H2 gets without Extended Security Updates says so; one below it is a
// plain monthly update.
func TestFixedIn_ExtendedSecurityUpdates(t *testing.T) {
	pc := winPC(19045, false, "6456", "x64") // October 2025, the last free update
	if f := FixedInFor(pc, cve62215); f == nil || f.Kind != "esu" || f.Fixed != "10.0.19045.6575" {
		t.Errorf("fix after the end of free updates: %+v", f)
	}
	if f := FixedInFor(winPC(19045, false, "5000", "x64"), cve33073); f == nil || f.Kind != "fixed" || f.Fixed != "10.0.19045.5965" {
		t.Errorf("a free monthly update: %+v", f)
	}
}

// Review r1 M1: a preview or OEM build below the release's first public revision proves nothing by the release's date; the first
// public build does.
func TestMatchAsset_PreviewBuildProvesNothing(t *testing.T) {
	learnAugust2023(t)
	v := cve36884
	v.CVE, v.DateAdded = "CVE-2099-0010", winDay("2024-06-20")
	w, m := oneMatch(t, winPC(26100, false, "712", "arm64"), v, true, cve62215)
	wantMatch(t, "24H2 at 26100.712", w, m, "nameonly", BasisProduct, SeverityMedium, "before Windows 11 24H2's first public one (10.0.26100.1742)")
	w, m = oneMatch(t, winPC(26100, false, "1742", "arm64"), v, true, cve62215)
	wantMatch(t, "24H2 at its GA build", w, m, "notaffected", "", "", "first shipped on 1 Oct 2024 with build 10.0.26100.1742")
}

// Review r1 M3: a Windows build the release table does not list gets an OS row without a release CPE: every Windows entry is "not
// checked", not nothing.
func TestMatchAsset_BuildTheTableLacks(t *testing.T) {
	a := Asset{ID: "a-new", Name: "pc-02", Software: []Software{{ID: "s", Display: "Windows 11 Pro", Vendor: "microsoft", Product: "Windows (build 28000)",
		Version: "10.0.28000.1", Source: "agent", KevKeys: []string{"microsoft|windows"}}}}
	w, m := oneMatch(t, a, cve62215, false)
	wantMatch(t, "build 28000", w, m, "nameonly", BasisProduct, SeverityMedium, "cannot compare version")
}

// Review r1 LOW-1 and LOW-2: a release row of every version with no range, and a bound without the revision, prove nothing either
// way: "not checked", never high and never closed.
func TestMatchAsset_RowsWithoutARevision(t *testing.T) {
	every := Vuln{CVE: "CVE-2099-0011", Vendor: "Microsoft", Product: "Windows", Affected: []Affected{{CPE: "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*"}}}
	w, m := oneMatch(t, winPC(22631, false, "9999", "x64"), every, false)
	wantMatch(t, "every version of 23H2", w, m, "nameonly", BasisProduct, SeverityMedium)
	buildOnly := Vuln{CVE: "CVE-2099-0012", Vendor: "Microsoft", Product: "Windows", Affected: []Affected{{CPE: "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*",
		Range: VersionRange{EndIncl: "10.0.22631"}}}}
	for _, ubr := range []string{"1", "5000"} {
		w, m = oneMatch(t, winPC(22631, false, ubr, "x64"), buildOnly, true)
		wantMatch(t, "inclusive end 10.0.22631 at ."+ubr, w, m, "nameonly", BasisProduct, SeverityMedium)
	}
}

// Review r2 MEDIUM-2 and LOW-3: "feature update" only for a release Microsoft no longer services (core/winrel Ended). A serviced 24H2
// read through 25H2's rows takes the month's 26100 build; Windows 10 21H2 is serviced only as LTSC 2021, so a Pro PC on NVD's
// windows_10_21h2 rows needs a feature update while an LTSC PC takes the build.
func TestFixedIn_FeatureUpdateOnlyForEndedReleases(t *testing.T) {
	only25 := nvdWindows("CVE-2099-0013", "2026-10-01", nvdRow{"windows_11_25h2", "*", "*", "10.0.26200.7092"})
	if f := FixedInFor(winPC(26100, false, "6899", "x64"), only25); f == nil || f.Kind != "fixed" || f.Fixed != "10.0.26100.7092" {
		t.Errorf("serviced 24H2 through 25H2: %+v", f)
	}
	pro := winPC(19044, false, "6000", "x64")
	pro.OS = "Microsoft Windows 10 Pro 10.0.19044.6000"
	if f := FixedInFor(pro, cve62215); f == nil || f.Kind != "feature_update" || f.Fixed != "10.0.19044.6575" || len(f.Branches) != 1 || f.Branches[0].Branch != "Windows 10 21H2 LTSC" {
		t.Errorf("Windows 10 21H2 Pro: %+v", f)
	}
	ltsc := winPC(19044, false, "6000", "x64")
	ltsc.OS = "Microsoft Windows 10 Enterprise LTSC 2021 10.0.19044.6000"
	if f := FixedInFor(ltsc, cve62215); f == nil || f.Kind != "fixed" || f.Fixed != "10.0.19044.6575" {
		t.Errorf("Windows 10 LTSC 2021: %+v", f)
	}
}

// Review r2 LOW-1: a release whose first public revision the table does not know (Server 2022 23H2) is never closed by the
// "only older releases listed" proofs, whatever its revision and however old the entry.
func TestMatchAsset_UnknownFirstRevisionProvesNothing(t *testing.T) {
	old := nvdWindows("CVE-2099-0014", "2022-03-01", nvdRow{"windows_server_2019", "*", "*", "10.0.17763.2686"}, nvdRow{"windows_server_2022", "*", "*", "10.0.20348.587"})
	for _, ubr := range []string{"1", "1965"} {
		w, m := oneMatch(t, winPC(25398, true, ubr, "x64"), old, true, cve62215)
		wantMatch(t, "Server 2022 23H2 ."+ubr, w, m, "nameonly", BasisProduct, SeverityMedium, "does not know the first public build of Windows Server 2022 23H2")
	}
}

// Older CVEs of the devices' Windows release load into the match set (feeds old tier), marked outside the reporting window. They never
// widen what the in-window entries are judged by: a release NVD names only in an older entry is still "not named" for the entry
// that is compared (the guard of winNamed), and an older entry's fix builds give the device's build no month (winBuildMonth). Otherwise a
// release Microsoft no longer lists, which only older CVEs name, would be proved "not affected" by a list that leaves it out.
func TestMatchAsset_OlderEntriesDoNotChangeAnInWindowWindowsVerdict(t *testing.T) {
	learnAugust2023(t)
	pc := winPC(26100, false, "7092", "x64") // 24H2
	older := nvdWindows("CVE-2024-30001", "2024-03-12", nvdRow{"windows_11_24h2", "*", "*", "10.0.26100.1000"})
	older.OutsideWindow = true
	w, m := oneMatch(t, pc, cve36884, true, older)
	wantMatch(t, "named only by an older entry", w, m, "nameonly", BasisProduct, SeverityMedium, "has not named Windows 11 24H2")
	if winNamed([]Vuln{cve36884, older}, "windows_11_24h2") {
		t.Error("an older entry names the release for the guard")
	}
	d, ok := winDevice(rowInfo(pc.Software[0], pc))
	if !ok {
		t.Fatal("the device is no Windows release row")
	}
	winrel.LearnUpdates(nil) // the month from the list, as where Microsoft's release information names no update of the build (winUpdateMonth)
	withOld := winBuildMonth([]Vuln{older}, d)
	if withOld != (winBuild{}) {
		t.Errorf("an older entry gives the build the month %+v", withOld)
	}
}
