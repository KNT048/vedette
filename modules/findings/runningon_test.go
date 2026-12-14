package findings

import (
	"strings"
	"testing"
)

// roRow is an NVD row of the synthetic product for every platform (gpAny) up to 6.0.0, whose configuration's "running on" condition
// names systems: read by the reader that keeps the whole condition (PlatformsRead) unless old.
func roRow(old bool, systems ...string) Affected {
	r := gpRow(gpAny, "", "6.0.0")
	r.Platforms, r.PlatformsRead = systems, !old
	return r
}

// roRange is roRow (read whole) from from up to to.
func roRange(from, to string, systems ...string) Affected {
	r := roRow(false, systems...)
	r.Range = VersionRange{StartIncl: from, EndExcl: to}
	return r
}

// roNVD is NVD row r read by the reader that keeps the whole condition, as every NVD row of a CVE is once one is.
func roNVD(r Affected) Affected {
	r.PlatformsRead = true
	return r
}

// roExact is an NVD row of one release of the product, read whole, whose condition names systems.
func roExact(rel string, systems ...string) Affected {
	return Affected{CPE: "cpe:2.3:a:larkspur:pocketnote:" + rel + ":*:*:*:*:*:*:*", Platforms: systems, PlatformsRead: true}
}

// roVendor is a row of the product's own CNA's CVE record (beside NVD's: it may only say affected) for product cpe.
func roVendor(cpe string) Affected {
	return Affected{CPE: cpe, AffectedOnly: true, VendorCNA: true, Range: VersionRange{StartIncl: "5.0.0", EndExcl: "6.0.0"}}
}

// An NVD row whose configuration ANDs the product with the operating systems it runs on ("Pocketnote running on Android") is about
// builds for those systems, as a row whose CPE pins target_sw is: on a device whose own agent reports another family it does not
// apply (the matcher), and when every NVD row of the product is such a row, none lost, the gate proves the line not affected
// (another platform, NVD's format). Each guard keeps the pair as before: a row written before the reader kept the whole condition, a
// condition with more than systems ("*"), a system that is no sure family (Cisco IOS, Chrome OS), a family the device runs or whose
// builds run there (iOS on a Mac), a system only a person set, an exploited CVE, a line read from a package database off Linux, and
// the product's own CNA speaking for the product (or one near its name) beside NVD's condition, unless its row is for another system.
func TestGateShadow_NVDRunningOnOtherSystems(t *testing.T) {
	t.Parallel()
	win := gpDevice(gpWin, "Larkspur Pocketnote", false)
	person := gpDevice("", "Larkspur Pocketnote", false)
	person.OS, person.ManualOS = gpWin, gpWin
	packaged := gpDevice(gpWin, "Larkspur Pocketnote", false)
	packaged.Software[0].Packaged, packaged.Software[0].PkgVersion, packaged.Software[0].PkgSource = true, "5.2.0-1", "pocketnote"
	ownCPE := gpDevice(gpWin, "Larkspur Pocketnote", false)
	ownCPE.Software[0].CPE = "cpe:2.3:a:larkspur:pocketnote:5.2.0:*:*:*:*:windows:*:*"
	vendorAndroid := roVendor("cpe:2.3:*:larkspur:pocketnote_runtime:*:*:*:*:*:android:*:*")
	vendorLost := roVendor("cpe:2.3:*:larkspur:pocketnote_runtime:*:*:*:*:*:android:*:*")
	vendorLost.Lost = true
	for _, c := range []struct {
		name      string
		a         Asset
		exploited bool
		rows      []Affected
		matcherNA bool
		would     string
		cause     GateCause
	}{
		{"running on Android only, a Windows PC", win, false, []Affected{roRow(false, "google:android")}, true, "not_affected", ""},
		{"running on Android or iOS, a Windows PC", win, false, []Affected{roRow(false, "google:android", "apple:iphone_os")}, true, "not_affected", ""},
		{"running on macOS only, a Windows PC", win, false, []Affected{roRow(false, "apple:macos")}, true, "not_affected", ""},
		{"running on the Linux kernel, a Windows PC", win, false, []Affected{roRow(false, "linux:linux_kernel")}, true, "not_affected", ""},
		{"running on Windows only, a Mac", gpDevice(gpMac, "Larkspur Pocketnote", false), false, []Affected{roRow(false, "microsoft:windows_10_22h2")}, true, "not_affected", ""},
		{"a row and a target_sw row, both elsewhere", win, false, []Affected{roRow(false, "apple:macos"), roNVD(gpRow(gpAndroid, "", "6.0.0"))}, true, "not_affected", ""},
		{"written before the reader kept the whole condition", win, false, []Affected{roRow(true, "google:android")}, false, "", ""},
		{"the condition holds more than systems", win, false, []Affected{roRow(false, "google:android", "*")}, false, "", ""},
		{"Cisco's IOS is no iPhone OS", win, false, []Affected{roRow(false, "cisco:ios")}, false, "", ""},
		{"Chrome OS is no sure family", win, false, []Affected{roRow(false, "google:chrome_os")}, false, "", ""},
		{"a sure family beside one that is not", win, false, []Affected{roRow(false, "google:android", "apple:watchos")}, false, "", ""},
		{"running on Windows, a Windows PC", win, false, []Affected{roRow(false, "google:android", "microsoft:windows")}, false, "", ""},
		{"an iOS build on a Mac may run there", gpDevice(gpMac, "Larkspur Pocketnote", false), false, []Affected{roRow(false, "apple:iphone_os")}, false, "", ""},
		{"the system only a person set", person, false, []Affected{roRow(false, "google:android")}, false, "", ""},
		{"exploited", win, true, []Affected{roRow(false, "google:android")}, false, "", ""},
		{"a package database's line on Windows", packaged, false, []Affected{roRow(false, "google:android")}, false, "", ""},
		{"the line's own CPE states its system", ownCPE, false, []Affected{roRow(false, "google:android")}, false, "", ""},
		// a range of the Android builds above the version leaves no line of the Windows builds unlisted (unlistedLine): those rows say
		// nothing of the device's builds, as a target_sw row of another system
		{"an Android range above the version", win, false, []Affected{roRange("6.0.0", "6.3.0", "google:android")}, true, "not_affected", ""},
		// exact releases listed for Android only (Chrome's "148.0.7778.x" running on Android): no list of the Windows build's releases
		// that leaves this one undecided (exactListProves)
		{"exact Android releases only", win, false, []Affected{roExact("4.8.1", "google:android"), roExact("4.8.2", "google:android")}, true, "not_affected", ""},
		// a third party's record across lines holds the version: the Android builds' fix on the version's line does not set it aside
		// (the aside reader's lineFix), so it still calls the line affected
		{"a record across lines beside an Android fix on the version's line", win, false,
			[]Affected{roRange("5.0.0", "5.1.0", "google:android"), {CPE: "cpe:2.3:*:larkspur:pocketnote:*:*:*:*:*:*:*:*", AffectedOnly: true, Range: VersionRange{StartIncl: "4.0.0", EndExcl: "6.2.0"}}},
			false, "", ""},
		// a row of the product for every system, or for the device's: NVD's other rows read as before (they may name lines it lacks)
		{"beside a row for every system the version is past", win, false, []Affected{roRow(false, "google:android"), roNVD(gpLast(gpAny, "4.0.0"))}, false, "", ""},
		{"beside a row for Windows of other release lines", win, false, []Affected{roRow(false, "apple:macos", "linux:linux_kernel"), roRange("4.0.0", "4.1.0", "microsoft:windows")}, false, "", ""},
		{"beside a target_sw row for Windows", win, false, []Affected{roRow(false, "google:android"), roNVD(gpLast(cpeWinBuild, "4.9.0"))}, false, "", ""},
		{"the vendor's record names the product near its name", win, false,
			[]Affected{roRow(false, "google:android"), roVendor("cpe:2.3:*:larkspur:pocketnote_runtime:*:*:*:*:*:*:*:*")}, false, "", ""},
		{"the vendor's record names the product for Windows", win, false,
			[]Affected{roRow(false, "google:android"), roVendor("cpe:2.3:*:larkspur:pocketnote_runtime:*:*:*:*:*:windows:*:*")}, false, "", ""},
		{"the vendor's record names it for Android too", win, false, []Affected{roRow(false, "google:android"), vendorAndroid}, true, "not_affected", ""},
		{"the vendor's record row was lost", win, false, []Affected{roRow(false, "google:android"), vendorLost}, false, "", ""},
		{"the vendor's record names another product", win, false,
			[]Affected{roRow(false, "google:android"), roVendor("cpe:2.3:*:larkspur:inkwell:*:*:*:*:*:*:*:*")}, true, "not_affected", ""},
		// a third party's record outside the version decides nothing for the matcher, yet it names the line without a system: the gate
		// proves another platform only when every row naming the line is one
		{"a third party's record names the line itself", win, false,
			[]Affected{roRow(false, "google:android"), {CPE: "cpe:2.3:*:larkspur:pocketnote:*:*:*:*:*:*:*:*", AffectedOnly: true, Range: VersionRange{StartIncl: "6.1.0", EndExcl: "6.2.0"}}},
			true, "undecided", CauseNoProof},
	} {
		na, would, cause, platform := gateOfLine(t, c.a, "s-1", gpVuln(c.exploited, c.rows...))
		if na != c.matcherNA || would != c.would || cause != c.cause {
			t.Errorf("%s: matcher not affected %v, gate %q (%s); want %v, %q (%s)", c.name, na, would, cause, c.matcherNA, c.would, c.cause)
		}
		if want := would == "not_affected"; platform != want {
			t.Errorf("%s: another platform read %v, want %v", c.name, platform, want)
		}
	}
}

// Only names that are surely one family are read; Microsoft's Windows products by their prefix, any case.
func TestRunningOnFamily(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]string{
		"microsoft:windows": "windows", "microsoft:windows_10_22h2": "windows", "Microsoft:Windows_Server_2022": "windows",
		"apple:macos": "macos", "apple:mac_os_x": "macos", "apple:iphone_os": "ios", "apple:ipados": "ios", "google:android": "android",
		"linux:linux_kernel": "linux", "canonical:ubuntu_linux": "linux", "debian:debian_linux": "linux", "redhat:enterprise_linux": "linux",
		"cisco:ios": "", "cisco:ios_xe": "", "google:chrome_os": "", "google:fuchsia": "", "apple:watchos": "", "apple:tvos": "",
		"apple:macos_server": "", "juniper:junos": "", "fortinet:fortios": "", "microsoft:xbox_one_os": "", "acme:windows": "", "*": "",
	} {
		if got := runningOnFamily(p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

// A line read from a package database is ruled out by a running-on condition only on a Linux device (on Windows such a package runs
// in WSL or a container beside the system the agent reports), and only where NVD's rows judge the package: Alpine's data lists fixed
// releases only, so with no row of its own NVD's ranges decide (upstreamJudges); Ubuntu's build is judged by Ubuntu's data alone.
func TestRunsElsewhere_APackageOnlyOnLinux(t *testing.T) {
	t.Parallel()
	v := gpVuln(false, roRow(false, "google:android"))
	c, err := v.Affected[0].cpe()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name, os, pkg string
		want          bool
	}{{"Windows", gpWin, "5.2.0-1", false}, {"Ubuntu", "Ubuntu 24.04.1 LTS", "5.2.0-1ubuntu1", false}, {"Alpine", "Alpine Linux v3.23", "5.2.0-r1", true}} {
		a := gpDevice(x.os, "Larkspur Pocketnote", false)
		a.Software[0].Packaged, a.Software[0].PkgVersion, a.Software[0].PkgSource = true, x.pkg, "pocketnote"
		in := rowInfo(a.Software[0], a)
		if _, got := in.runsElsewhere(v.Affected[0], c, &v); got != x.want {
			t.Errorf("a package on %s ruled out %v, want %v", x.name, got, x.want)
		}
	}
}

// A distribution's build is judged by its distribution's data only: NVD's running-on condition never rules out a kernel that a
// distribution builds (the agent's reading of an Ubuntu machine's running kernel), as NVD's ranges never judge it. The kernel an Alpine
// machine runs is the upstream release (runningUpstream), which NVD's rows judge, so the condition reads there.
func TestRunsElsewhere_ADistributionKernelIsJudgedByItsData(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2026-990735", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{
		CPE: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "6.1", EndExcl: "6.12"},
		Platforms: []string{"google:android"}, PlatformsRead: true}}}
	for _, x := range []struct {
		name, os, origin string
		want             bool
	}{{"Ubuntu", "Ubuntu 24.04.1 LTS", "", false}, {"Alpine", "Alpine Linux v3.23", PkgOriginUpstream, true}} {
		a := Asset{ID: "a-1", Name: "srv01", OS: x.os, AgentOS: x.os, Software: []Software{
			{ID: "s-1", Display: "Kernel", Vendor: "Linux", Product: "Kernel", Version: "6.8.0", Source: "agent", PkgOrigin: x.origin}}}
		if na, _, _, _ := gateOfLine(t, a, "s-1", v); na != x.want {
			t.Errorf("the running kernel on %s ruled out %v, want %v", x.name, na, x.want)
		}
	}
}

// More of INV-14vr's guards and readings, each through the real matcher and gate: a CVE only signalled as exploited reads as before;
// the vendor's own rows the match does not compare (VendorRecord: a vendor findings reads with its own rules) or its complete lists
// (VendorLists) speak for the product as its compared rows do, and a vendor row whose name does not read keeps the row too; a record
// the product's vendor wrote with rows of other products only says nothing of it (NVD's condition decides), nor does one whose row
// naming it, compared or the reader's unread marker, is on Android only, while an unread marker of every system keeps it, and so
// does a record of the vendor's the box keeps no row of (the reader could tie none of its words to a product); a line
// with no version is asked for it first, as with a target_sw row; a Firefox ESR line is ruled out by a normal-release row
// of other systems even where the rows say nothing of its edition (the system comes first); the closing note says why.
func TestGateShadow_NVDRunningOnMore(t *testing.T) {
	t.Parallel()
	win := gpDevice(gpWin, "Larkspur Pocketnote", false)
	android := roRow(false, "google:android")
	near := Affected{CPE: "cpe:2.3:*:larkspur:pocketnote_runtime:*:*:*:*:*:*:*:*", AffectedOnly: true, VendorCNA: true}
	signalled := gpVuln(false, android)
	signalled.Signalled = true
	record := gpVuln(false, android)
	record.VendorRecord = []Affected{near}
	lists := gpVuln(false, android)
	lists.VendorLists = []Affected{{CPE: near.CPE, VendorList: true, VendorCNA: true, DefaultUnaffected: true, Range: VersionRange{StartIncl: "5.0.0", EndExcl: "6.0.0"}}}
	badName := gpVuln(false, android)
	badName.VendorRecord = []Affected{{CPE: "not a cpe", AffectedOnly: true, VendorCNA: true}}
	// the record's assigner is the product's vendor (NVD's row VendorCNA): a record of which no row names the product says nothing of
	// it (the reader keeps an unread row of a product whose statement it left out); a row of it naming the product on Android only, or
	// the reader's unread row on Android only, lets NVD's condition rule the line out; an unread row of every system does not
	ownAndroid := android
	ownAndroid.VendorCNA = true
	vendorWrote := gpVuln(false, ownAndroid)
	vendorSaid := gpVuln(false, ownAndroid)
	vendorSaid.VendorRecord = []Affected{{CPE: "cpe:2.3:*:larkspur:pocketnote:*:*:*:*:*:android:*:*", AffectedOnly: true, VendorCNA: true}}
	unreadEvery := gpVuln(false, ownAndroid)
	unreadEvery.VendorRecord = []Affected{{CPE: "cpe:2.3:*:larkspur:pocketnote:*:*:*:*:*:*:*:*", AffectedOnly: true, VendorCNA: true}}
	// the vendor's record with rows of another product only: it says nothing of this one
	otherProduct := gpVuln(false, ownAndroid)
	otherProduct.Affected = append(otherProduct.Affected, Affected{CPE: "cpe:2.3:a:larkspur:inkwell:*:*:*:*:*:*:*:*", CNARow: true, VendorCNA: true,
		AffectedOnly: true, Range: VersionRange{EndExcl: "2.0"}})
	noVersion := gpDevice(gpWin, "Larkspur Pocketnote", false)
	noVersion.Software[0].Version = ""
	esr := Asset{ID: "a-1", Name: "pc01", OS: gpWin, AgentOS: gpWin, Software: []Software{
		{ID: "s-1", Display: "Mozilla Firefox ESR", Vendor: "Mozilla", Product: "Firefox", Version: "140.9.0", Source: "agent"}}}
	plainAndroid := Affected{CPE: "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*", Range: VersionRange{EndExcl: "150.0"}, Platforms: []string{"google:android"}, PlatformsRead: true}
	for _, c := range []struct {
		name      string
		a         Asset
		v         Vuln
		matcherNA bool
		would     string
	}{
		{"signalled as exploited only", win, signalled, false, ""},
		{"the vendor's rows the match does not compare", win, record, false, ""},
		{"the vendor's complete list", win, lists, false, ""},
		{"a vendor row whose name does not read", win, badName, false, ""},
		{"the vendor wrote the record, the box keeps no row of it", win, vendorWrote, false, ""},
		{"the vendor wrote the record, its rows name another product only", win, otherProduct, true, "not_affected"},
		{"the vendor wrote the record, its row names the product on Android", win, vendorSaid, true, "not_affected"},
		{"the vendor wrote the record, an unread row of every system", win, unreadEvery, false, ""},
		// asked for its version first, as with a target_sw row of another system
		{"a line with no version", noVersion, gpVuln(false, android), false, ""},
		{"a line with no version, a target_sw row", noVersion, gpVuln(false, gpRow(gpAndroid, "", "6.0.0")), false, ""},
		{"a Firefox ESR line, a normal-release row on Android", esr, Vuln{CVE: "CVE-2026-990734", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{plainAndroid}}, true, "not_affected"},
	} {
		na, would, _, _ := gateOfLine(t, c.a, "s-1", c.v)
		if na != c.matcherNA || would != c.would {
			t.Errorf("%s: matcher not affected %v, gate %q; want %v, %q", c.name, na, would, c.matcherNA, c.would)
		}
	}
	m := MatchAsset(win, []Vuln{gpVuln(false, android)}, map[string]bool{"CVE-2026-990731": true}, t0)
	if len(m.NotAffected) != 1 || !strings.Contains(m.NotAffected[0].Evidence.Summary, "NVD lists the product only running on Android; the device runs") {
		t.Errorf("closing note: %+v", m.NotAffected)
	}
}

// The release-line proof reads the line's own rows only: rows of other systems by their running-on condition name no fix of the
// device's builds, so a line first released after their fix is no proof (lineAfterFix), as for target_sw rows.
func TestLineAfterFix_RowsOfOtherSystemsProveNothing(t *testing.T) {
	t.Parallel()
	a := widgetAsset("160.0.1")
	a.OS, a.AgentOS, a.Software[0].Source = gpWin, gpWin, "agent"
	v := widgetVuln()
	for i := range v.Affected {
		v.Affected[i].Platforms, v.Affected[i].PlatformsRead = []string{"google:android"}, true
	}
	in := rowInfo(a.Software[0], a)
	if proofs, _ := lineAfterFix(in, v, keyIDs(v)); len(proofs) != 0 {
		t.Errorf("proofs from the Android builds' rows: %+v", proofs)
	}
	v = widgetVuln()
	if proofs, _ := lineAfterFix(in, v, keyIDs(v)); len(proofs) == 0 {
		t.Error("the same rows for every system prove nothing")
	}
}
