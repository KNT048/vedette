package findings

import "testing"

const (
	// a synthetic product in no catalogue and no audit, as a CVE record's rows name it (the matcher's name of a record product)
	qsRecord  = "cpe:2.3:*:larkspur:quillstack:*:*:*:*:*:*:*:*"
	qsAndroid = "cpe:2.3:*:larkspur:quillstack:*:*:*:*:*:android:*:*"
	qsIOS     = "cpe:2.3:*:larkspur:quillstack:*:*:*:*:*:iphone_os:*:*"
	qsWindows = "cpe:2.3:*:larkspur:quillstack:*:*:*:*:*:windows:*:*"
)

// qsRow is a row of the vendor's own complete record (CVE JSON 5 defaultStatus "unaffected" from the product's own CNA: feeds reads
// such a list as VendorList).
func qsRow(cpe, from, to string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: from, EndExcl: to}, VendorList: true, VendorCNA: true, DefaultUnaffected: true}
}

// qsPartial is a row of the vendor's own record whose entry states no defaultStatus: what it does not list is unknown.
func qsPartial(cpe, from, to string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: from, EndExcl: to}, VendorCNA: true}
}

// qsEvery is the row of an entry of the vendor's own record with defaultStatus "affected" and no version: every version is affected.
// The list is complete (VendorList), but it states nothing about another system.
func qsEvery(cpe string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: "0"}, VendorList: true, VendorCNA: true}
}

// qsThird is the same row in a third party's record: its "unaffected" for the rest is read as unknown, so the list is not complete.
func qsThird(cpe, from, to string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: from, EndExcl: to}}
}

// qsLost is a row of a product an entry of which the record reader could not keep: it only ever says "affected".
func qsLost(cpe, from, to string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: from, EndExcl: to}, AffectedOnly: true, Lost: true, VendorCNA: true}
}

// qsVuln is a CVE whose only rows are the CVE record's (no NVD rows): complete when every row states what an unlisted version is.
func qsVuln(exploited bool, rows ...Affected) Vuln {
	v := Vuln{CVE: "CVE-2026-990811", NVDAnswered: true, Published: uncNew, Origin: RangeCNA, RangesFrom: RangesCVEOrg, Affected: rows}
	for _, r := range rows {
		if !r.VendorList {
			v.RangesFrom = RangesCVEOrgPartial
		}
	}
	if exploited {
		v.Vendor, v.Product, v.Source = "Larkspur", "Quillstack", "cisa-kev"
	}
	return v
}

func qsDevice(os, display, ver string) Asset {
	return Asset{ID: "a-1", Name: "pc01", OS: os, AgentOS: os, Software: []Software{
		{ID: "s-1", Display: display, Vendor: "Larkspur", Product: "Quillstack", Version: ver, Source: "agent"},
	}}
}

// The vendor's own complete record (every entry of the product from the product's own CNA, defaultStatus "unaffected") states every
// version outside its affected ranges not affected: below the first range, between two, or past the last. For an exploited CVE, a
// version below the first affected release is not affected only because the flaw had not come in yet: an inference only a person
// closes, so the pair stays undecided. A third party's record, a row the reader lost and a pre-release channel's build prove nothing.
func TestGateShadow_TheVendorsCompleteRecordProvesVersionsOutsideItsRanges(t *testing.T) {
	t.Parallel()
	whole := []Affected{qsRow(qsRecord, "3.0.0", "3.4.2"), qsRow(qsRecord, "4.0.0", "4.1.5")}
	for _, c := range []struct {
		name      string
		a         Asset
		exploited bool
		rows      []Affected
		matcherNA bool
		would     string
		cause     GateCause
	}{
		{"below the first range", qsDevice(gpWin, "Larkspur Quillstack", "2.9.1"), false, whole, true, "not_affected", ""},
		{"between two ranges", qsDevice(gpWin, "Larkspur Quillstack", "3.9.0"), false, whole, true, "not_affected", ""},
		{"past the last range", qsDevice(gpWin, "Larkspur Quillstack", "5.0.2"), false, whole, true, "not_affected", ""},
		{"below the first range, exploited", qsDevice(gpWin, "Larkspur Quillstack", "2.9.1"), true, whole, true, "undecided", CauseLineNotStated},
		{"between two ranges, exploited", qsDevice(gpWin, "Larkspur Quillstack", "3.9.0"), true, whole, true, "not_affected", ""},
		// a list that is not complete: the version outside it stays a question for the matcher too, and nothing reaches the gate
		{"a third party's record, below its first range", qsDevice(gpWin, "Larkspur Quillstack", "2.9.1"), false,
			[]Affected{qsThird(qsRecord, "3.0.0", "3.4.2"), qsThird(qsRecord, "4.0.0", "4.1.5")}, false, "", ""},
		{"a row the reader lost beside the list", qsDevice(gpWin, "Larkspur Quillstack", "2.9.1"), false,
			[]Affected{qsRow(qsRecord, "3.0.0", "3.4.2"), qsLost(qsRecord, "4.0.0", "4.1.5")}, false, "", ""},
		{"a pre-release channel's build below the first range", qsDevice(gpWin, "Larkspur Quillstack Beta", "2.9.1"), false, whole, true,
			"undecided", CausePreReleaseChannel},
	} {
		na, would, cause, _ := gateOfLine(t, c.a, "s-1", qsVuln(c.exploited, c.rows...))
		if na != c.matcherNA || would != c.would || c.cause != "" && cause != c.cause {
			t.Errorf("%s: matcher not affected %v, gate %q (%s); want %v, %q (%s)", c.name, na, would, cause, c.matcherNA, c.would, c.cause)
		}
	}
}

// The vendor's own complete record whose every entry of the product is limited to operating systems (CVE JSON 5 platforms, kept as
// target_sw) names the flaw on those systems: when none is the system the device's own agent reports, the line is not affected
// (another platform, the CVE record's format). It is a reading of what the record leaves out, so an exploited CVE stays undecided. A
// third party's record (the system it tested on), a row the reader lost, a row for every system or for the device's own system, an iOS
// build on a Mac (where it runs), and a system only a person set prove nothing.
func TestGateShadow_TheVendorsRecordLimitedToOtherSystems(t *testing.T) {
	t.Parallel()
	person := qsDevice("", "Larkspur Quillstack", "5.2.0")
	person.OS, person.ManualOS = gpWin, gpWin
	mobile := []Affected{qsRow(qsAndroid, "", "6.0.0"), qsRow(qsIOS, "", "6.0.1")}
	const (
		qsForWindows     = "cpe:2.3:*:larkspur:quillstackforwindows:*:*:*:*:*:windows:*:*"
		qsForIOS         = "cpe:2.3:*:larkspur:quillstackforios:*:*:*:*:*:iphone_os:*:*"
		qsDesktop        = "cpe:2.3:*:larkspur:quillstackdesktop:*:*:*:*:*:*:*:*"
		qsDesktopAndroid = "cpe:2.3:*:larkspur:quillstackdesktop:*:*:*:*:*:android:*:*"
	)
	qsDesktopDevice := qsDevice(gpWin, "Larkspur Quillstack Desktop", "5.2.0")
	qsDesktopDevice.Software[0].Product = "Quillstack Desktop"
	for _, c := range []struct {
		name      string
		a         Asset
		exploited bool
		rows      []Affected
		would     string // "" for no closing: undecided, or nothing the matcher closed
		platform  bool   // the gate reads another platform
	}{
		{"Android and iOS only, a Windows PC", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false, mobile, "not_affected", true},
		{"Android only, a Mac", qsDevice(gpMac, "Larkspur Quillstack", "5.2.0"), false, mobile[:1], "not_affected", true},
		{"Android and iOS only, exploited", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), true, mobile, "", true},
		{"a third party's record", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsThird(qsAndroid, "", "6.0.0"), qsThird(qsIOS, "", "6.0.1")}, "", false},
		{"a row the reader lost", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsRow(qsAndroid, "", "6.0.0"), qsLost(qsIOS, "", "6.0.1")}, "", false},
		// the vendor's complete list states every version but its rows unaffected: the version past the row for every system (or for
		// Windows) is proved by the list, not by the systems
		{"beside a row for every system, past it", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsRow(qsAndroid, "", "6.0.0"), qsRow(qsRecord, "", "4.0.0")}, "not_affected", false},
		{"beside a row for Windows, past it", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsRow(qsAndroid, "", "6.0.0"), qsRow(qsWindows, "", "4.0.0")}, "not_affected", false},
		{"beside a row for every system, inside it", qsDevice(gpWin, "Larkspur Quillstack", "3.2.0"), false,
			[]Affected{qsRow(qsAndroid, "", "6.0.0"), qsRow(qsRecord, "", "4.0.0")}, "", false},
		{"an iOS build on a Mac", qsDevice(gpMac, "Larkspur Quillstack", "5.2.0"), false, mobile[1:], "", false},
		// another entry of the vendor's record names the product with the system in its name: it speaks for the line too
		{"beside an entry for \"Quillstack for Windows\"", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsRow(qsAndroid, "", "6.0.0"), qsRow(qsForWindows, "", "6.0.0")}, "", false},
		{"beside an entry for \"Quillstack Desktop\" on every system", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsRow(qsAndroid, "", "6.0.0"), qsRow(qsDesktop, "", "6.0.0")}, "", false},
		{"beside an entry for \"Quillstack for iOS\" limited to iOS", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsRow(qsAndroid, "", "6.0.0"), qsRow(qsForIOS, "", "6.0.0")}, "not_affected", true},
		{"the line's longer name, beside an entry for the shorter one", qsDesktopDevice, false,
			[]Affected{qsRow(qsDesktopAndroid, "", "6.0.0"), qsRow(qsRecord, "", "6.0.0")}, "", false},
		// the record must state every unlisted version unaffected: no defaultStatus, or defaultStatus "affected", says nothing of
		// another system
		{"an entry with no defaultStatus", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsPartial(qsAndroid, "", "6.0.0")}, "", false},
		{"an entry with defaultStatus affected", qsDevice(gpWin, "Larkspur Quillstack", "5.2.0"), false,
			[]Affected{qsEvery(qsAndroid)}, "", false},
		{"the system only a person set", person, false, mobile, "", false},
	} {
		_, would, cause, platform := gateOfLine(t, c.a, "s-1", qsVuln(c.exploited, c.rows...))
		if (would == "not_affected") != (c.would == "not_affected") {
			t.Errorf("%s: gate %q (%s); want %q", c.name, would, cause, c.would)
		}
		if c.exploited && cause != CauseExploitedKind {
			t.Errorf("%s: gate %q (%s); want undecided (%s)", c.name, would, cause, CauseExploitedKind)
		}
		if platform != c.platform {
			t.Errorf("%s: another platform read %v, want %v", c.name, platform, c.platform)
		}
	}
}
