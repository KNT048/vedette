package findings

import "testing"

// gateOfLine is the matcher's outcome for line id of device a and CVE v (notAffected: the matcher decides the pair not affected), and
// the closing gate's answer in shadow from the steps that proved it so ("" when none did). platform: a step read another platform.
func gateOfLine(t *testing.T, a Asset, id string, v Vuln) (notAffected bool, would string, cause GateCause, platform bool) {
	t.Helper()
	m := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, t0)
	for _, x := range m.NotAffected {
		notAffected = notAffected || storedLine(x.SoftwareID) == storedLine(id)
	}
	dm := newDevMatch(a, []Vuln{v}, t0)
	dm.shadowGate()
	var gs []*gateShadow
	for _, x := range dm.read(0).provedEach {
		if storedLine(x.SoftwareID) == storedLine(id) && x.gate != nil {
			gs = append(gs, x.gate)
			for _, p := range x.gate.proofs {
				platform = platform || p.Kind == ProofOtherPlatform
			}
		}
	}
	if len(gs) == 0 {
		return notAffected, "", "", platform
	}
	for i, s := range dm.sws {
		if s.ID == id {
			would, cause, _ = gateWould(a, s, dm.infos[i], v, gs)
			return notAffected, would, cause, platform
		}
	}
	t.Fatalf("line %s not read", id)
	return
}

const (
	gpWin = "Microsoft Windows 11 Pro 10.0.26100.4652"
	gpMac = "macOS 15.4"
	// a synthetic product in no catalogue: NVD rows pinned by target_sw (%s) or target_hw
	gpAndroid = "cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:android:*:*"
	gpIOS     = "cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:iphone_os:*:*"
	gpWindows = "cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:windows:*:*"
	gpNoOS    = "cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:-:*:*"
	gpAny     = "cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:*:*:*"
	gpX86     = "cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:*:x86:*"
	gpX64     = "cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:*:x64:*"
)

func gpRow(cpe, from, to string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: from, EndExcl: to}}
}

// gpLast is a row up to its last affected release, with no fix stated.
func gpLast(cpe, last string) Affected { return Affected{CPE: cpe, Range: VersionRange{EndIncl: last}} }

// gpVuln is a CVE with NVD's rows aff: on no exploited list, or on one (exploited).
func gpVuln(exploited bool, aff ...Affected) Vuln {
	v := Vuln{CVE: "CVE-2026-990731", NVDAnswered: true, Origin: RangeNVD, Affected: aff}
	if exploited {
		v.Vendor, v.Product, v.Source = "Larkspur", "Pocketnote", "cisa-kev"
	}
	return v
}

// gpDevice is a device whose agent reports system os (and, when arch32, a 32-bit Windows release row) with line display at version ver.
func gpDevice(os, display, ver string, arch32 bool) Asset {
	a := Asset{ID: "a-1", Name: "pc01", OS: os, AgentOS: os, Software: []Software{
		{ID: "s-1", Display: display, Vendor: "Larkspur", Product: "Pocketnote", Version: ver, Source: "agent"},
	}}
	if arch32 {
		a.Software = append(a.Software, Software{ID: "s-win", Display: "Windows 10 22H2", Vendor: "Microsoft", Product: "Windows 10 22H2",
			Version: "10.0.19045.5371", Source: "agent", CPE: "cpe:2.3:o:microsoft:windows_10_22h2:10.0.19045.5371:*:*:*:*:*:x86:*"})
	}
	return a
}

// NVD's rows pinned to other platforms prove a line not affected only when every row of the product pins one, none is the platform the
// device's own agent reports (its system, the architecture the line's name or a 32-bit system states), and the CVE is on no exploited
// list. A row with no platform ("*", "-"), a row for the device's platform, a system only a person set, an architecture only the
// product's release practice gives, or an exploited CVE leaves the pair undecided. The matcher's outcome is the same in every case.
func TestGateShadow_NVDRowsPinnedToOtherPlatforms(t *testing.T) {
	t.Parallel()
	person := gpDevice("", "Larkspur Pocketnote", "5.2.0", false)
	person.OS, person.ManualOS = gpWin, gpWin // the system a person set: the matcher reads it, the gate does not
	for _, c := range []struct {
		name      string
		a         Asset
		exploited bool
		rows      []Affected
		matcherNA bool
		would     string
		cause     GateCause
	}{
		{"Android and iOS builds only, a Windows PC", gpDevice(gpWin, "Larkspur Pocketnote", "5.2.0", false), false,
			[]Affected{gpRow(gpAndroid, "", "6.0.0"), gpRow(gpIOS, "", "6.0.0")}, true, "not_affected", ""},
		{"Android build only, a Mac", gpDevice(gpMac, "Larkspur Pocketnote", "5.2.0", false), false,
			[]Affected{gpRow(gpAndroid, "", "6.0.0")}, true, "not_affected", ""},
		{"Android and iOS builds only, exploited", gpDevice(gpWin, "Larkspur Pocketnote", "5.2.0", false), true,
			[]Affected{gpRow(gpAndroid, "", "6.0.0"), gpRow(gpIOS, "", "6.0.0")}, true, "undecided", CauseExploitedKind},
		{"beside a row for Windows the version is past", gpDevice(gpWin, "Larkspur Pocketnote", "5.2.0", false), false,
			[]Affected{gpRow(gpAndroid, "", "6.0.0"), gpLast(gpWindows, "4.0.0")}, true, "undecided", CauseKindNotAllowed},
		{"beside a row for no named platform (-), past it", gpDevice(gpWin, "Larkspur Pocketnote", "5.2.0", false), false,
			[]Affected{gpRow(gpAndroid, "", "6.0.0"), gpLast(gpNoOS, "4.0.0")}, true, "undecided", CauseKindNotAllowed},
		{"beside a row for every platform (*), past it", gpDevice(gpWin, "Larkspur Pocketnote", "5.2.0", false), false,
			[]Affected{gpRow(gpAndroid, "", "6.0.0"), gpLast(gpAny, "4.0.0")}, true, "undecided", CauseKindNotAllowed},
		{"the system only a person set", person, false,
			[]Affected{gpRow(gpAndroid, "", "6.0.0"), gpRow(gpIOS, "", "6.0.0")}, true, "undecided", CauseNoProof},
		{"an iOS build on a Mac may run there", gpDevice(gpMac, "Larkspur Pocketnote", "5.2.0", false), false,
			[]Affected{gpRow(gpIOS, "", "6.0.0")}, false, "", ""},
		{"x86 builds only, the line's name says 64-bit", gpDevice(gpWin, "Larkspur Pocketnote (64-bit)", "5.2.0", false), false,
			[]Affected{gpRow(gpX86, "", "6.0.0")}, true, "not_affected", ""},
		{"x86 builds only, 64-bit, exploited", gpDevice(gpWin, "Larkspur Pocketnote (64-bit)", "5.2.0", false), true,
			[]Affected{gpRow(gpX86, "", "6.0.0")}, true, "undecided", CauseExploitedKind},
		{"x64 builds only, a 32-bit system", gpDevice(gpWin, "Larkspur Pocketnote", "5.2.0", true), false,
			[]Affected{gpRow(gpX64, "", "6.0.0")}, true, "not_affected", ""},
		{"x86 builds only, no architecture stated", gpDevice(gpWin, "Larkspur Pocketnote", "5.2.0", false), false,
			[]Affected{gpRow(gpX86, "", "6.0.0")}, false, "", ""},
		{"an x86 row for Windows and an Android row, 64-bit", gpDevice(gpWin, "Larkspur Pocketnote (64-bit)", "5.2.0", false), false,
			[]Affected{gpRow("cpe:2.3:a:larkspur:pocketnote:*:*:*:*:*:windows:x86:*", "", "6.0.0"), gpRow(gpAndroid, "", "6.0.0")}, true, "not_affected", ""},
	} {
		na, would, cause, platform := gateOfLine(t, c.a, "s-1", gpVuln(c.exploited, c.rows...))
		if na != c.matcherNA || would != c.would || cause != c.cause {
			t.Errorf("%s: matcher not affected %v, gate %q (%s); want %v, %q (%s)", c.name, na, would, cause, c.matcherNA, c.would, c.cause)
		}
		if want := would == "not_affected" || cause == CauseExploitedKind; platform != want {
			t.Errorf("%s: another platform read %v, want %v", c.name, platform, want)
		}
	}
}

// An architecture only a product's release practice gives (SQL Server ships for x64 alone from 2016 on) is not the device's word: x86
// rows rule the line out for the matcher, but prove nothing to the gate.
func TestGateShadow_AnArchitectureOfReleasePracticeProvesNothing(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "a-1", Name: "db01", OS: gpWin, AgentOS: gpWin, Software: []Software{
		{ID: "s-sql", Display: "Microsoft SQL Server 2017", Vendor: "Microsoft", Product: "SQL Server", Version: "14.0.1000.169", Source: "agent"},
	}}
	v := Vuln{CVE: "CVE-2026-990732", NVDAnswered: true, Origin: RangeNVD,
		Affected: []Affected{gpRow("cpe:2.3:a:microsoft:sql_server_2017:*:*:*:*:*:*:x86:*", "14.0.1000.0", "14.0.3500.0")}}
	na, would, cause, _ := gateOfLine(t, a, "s-sql", v)
	if !na || would != "undecided" || cause != CauseNoProof {
		t.Errorf("matcher not affected %v, gate %q (%s); want true, undecided (no_proof)", na, would, cause)
	}
}

// A row of another release of the product states nothing about the line: NVD's "sql_server_2019 before 15.0.2190.7" (from the first
// release, pinned to x64) is about SQL Server 2019, not a SQL Server 2017 build 14.0.x, so the gate no longer reads it as affected; the
// matcher (sqlServerRelease) already says so. A build of the release the rows name is read as before: inside a row affected (the
// matcher too), past its fix proved.
func TestGateShadow_ARowSpeaksForTheReleaseItNames(t *testing.T) {
	t.Parallel()
	const s19, s22 = "cpe:2.3:a:microsoft:sql_server_2019:*:*:*:*:*:*:x64:*", "cpe:2.3:a:microsoft:sql_server_2022:*:*:*:*:*:*:x64:*"
	rows := []Affected{gpRow(s19, "", "15.0.2190.7"), gpRow(s19, "15.0.4003.23", "15.0.4490.9"), gpRow(s22, "", "16.0.1200.5"),
		gpRow(s22, "16.0.4003.1", "16.0.4275.2")}
	sql := func(display, ver string) Asset {
		return Asset{ID: "a-1", Name: "db01", OS: gpWin, AgentOS: gpWin, Software: []Software{
			{ID: "s-sql", Display: display, Vendor: "Microsoft", Product: "SQL Server", Version: ver, Source: "agent"},
		}}
	}
	for _, c := range []struct {
		name      string
		a         Asset
		exploited bool
		matcherNA bool
		would     string
		cause     GateCause
	}{
		{"SQL Server 2017 beside rows of 2019 and 2022", sql("Microsoft SQL Server 2017 (64-bit)", "14.0.1000.169"), false, true, "undecided", CauseNoProof},
		{"the same, exploited", sql("Microsoft SQL Server 2017 (64-bit)", "14.0.1000.169"), true, true, "undecided", CauseNoProof},
		{"SQL Server 2019 inside its row", sql("Microsoft SQL Server 2019 (64-bit)", "15.0.2000.5"), false, false, "", ""},
		{"SQL Server 2019 past its row's fix", sql("Microsoft SQL Server 2019 (64-bit)", "15.0.2195.0"), false, true, "not_affected", ""},
	} {
		v := Vuln{CVE: "CVE-2026-990733", NVDAnswered: true, Origin: RangeNVD, Affected: rows}
		if c.exploited {
			v.Vendor, v.Product, v.Source = "Microsoft", "SQL Server", "cisa-kev"
		}
		na, would, cause, _ := gateOfLine(t, c.a, "s-sql", v)
		if na != c.matcherNA || would != c.would || cause != c.cause {
			t.Errorf("%s: matcher not affected %v, gate %q (%s); want %v, %q (%s)", c.name, na, would, cause, c.matcherNA, c.would, c.cause)
		}
	}
}

// The release rules the gate scopes rows by are the matcher's own (releaseRule): an Office edition or a SQL Server release names
// another release than the version's; a row of the version's own release, or a product no rule reads, is never set aside.
func TestRowOfAnotherRelease(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		cpe  string
		r    VersionRange
		ver  string
		want bool
	}{
		{"cpe:2.3:a:microsoft:sql_server_2019:*:*:*:*:*:*:x64:*", VersionRange{EndExcl: "15.0.2190.7"}, "14.0.1000.169", true},
		{"cpe:2.3:a:microsoft:sql_server_2019:*:*:*:*:*:*:x64:*", VersionRange{EndExcl: "15.0.2190.7"}, "15.0.2000.5", false},
		{"cpe:2.3:a:microsoft:sql_server:2014:sp3:*:*:*:*:*:*", VersionRange{}, "16.0.1000.6", true},
		{"cpe:2.3:a:microsoft:sql_server:2014:sp3:*:*:*:*:*:*", VersionRange{}, "12.0.6024.0", false},
		{"cpe:2.3:a:microsoft:office:2010:*:*:*:*:*:*:*", VersionRange{}, "16.0.5589.1000", true},
		{"cpe:2.3:a:microsoft:office:2016:*:*:*:*:*:*:*", VersionRange{}, "16.0.5589.1000", false},
		{gpAndroid, VersionRange{EndExcl: "6.0.0"}, "5.2.0", false},
	} {
		cp, err := ParseCPE(c.cpe)
		if err != nil {
			t.Fatal(err)
		}
		if got := rowOfAnotherRelease(cp, c.r, c.ver); got != c.want {
			t.Errorf("%s %+v vs %s: %v, want %v", c.cpe, c.r, c.ver, got, c.want)
		}
	}
}

// NVD's configurations state another platform only as "every platform but the ones the rows pin", and never for an exploited CVE; a
// CVE record's platforms neither.
func TestGate_NVDStatesAnotherPlatformOnlyByExclusion(t *testing.T) {
	t.Parallel()
	in := Installation{Product: []ProductRef{{Vendor: "larkspur", Product: "pocketnote"}}, Origin: Origin{Kind: OriginUpstream},
		Version: VersionValue{Scheme: SchemeGeneric, Raw: "5.2.0"}, Platform: Platform{OS: "windows", Arch: "x64"}}
	proof := func(f Format, pl PlatformSet) Proof {
		return Proof{Kind: ProofOtherPlatform, Says: SaysNotAffected, Src: ProofSource{Format: f},
			Scope: Scope{Product: in.Product[0], Origin: OriginSet{Upstream: true}, Versions: VersionSet{Every: true}, Platform: pl}}
	}
	except := PlatformSet{OS: []string{"android", "ios", "macos"}, Except: true}
	for _, c := range []struct {
		name      string
		p         Proof
		exploited bool
		want      GateState
		cause     GateCause
	}{
		{"every platform but the pinned ones", proof(FormatNVDCPE, except), false, GateNotAffected, ""},
		{"the same, exploited", proof(FormatNVDCPE, except), true, GateUndecided, CauseExploitedKind},
		{"a list of platforms", proof(FormatNVDCPE, PlatformSet{OS: []string{"windows"}}), false, GateUndecided, CauseKindNotAllowed},
		{"the device's own platform pinned", proof(FormatNVDCPE, PlatformSet{OS: []string{"windows"}, Except: true}), false, GateUndecided, CausePlatformUnknown},
		{"a CVE record's platforms", proof(FormatCVE5, except), false, GateNotAffected, ""},
		{"a CVE record's platforms, exploited", proof(FormatCVE5, except), true, GateUndecided, CauseExploitedKind},
	} {
		d := Gate("", in, []Proof{c.p}, nil, c.exploited)
		if d.State != c.want || d.Cause != c.cause {
			t.Errorf("%s: %s (%s), want %s (%s)", c.name, d.State, d.Cause, c.want, c.cause)
		}
	}
}
