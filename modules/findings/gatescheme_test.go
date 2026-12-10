package findings

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// schemeGate is the closing gate's answer on the vendor's rows read in the product's scheme for line s of device a: the matcher's
// outcome, and the gate's state, cause and producer when the matcher rules it out (ok false otherwise).
func schemeGate(t *testing.T, a Asset, v Vuln) (would string, cause GateCause, producer string, ok bool) {
	t.Helper()
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
	if out != outNotAffected || m.gate == nil {
		return "", "", "", false
	}
	would, cause, producer = gateWould(a, s, in, v, []*gateShadow{m.gate})
	return would, cause, producer, true
}

func junosDevice(ver string) Asset {
	return Asset{ID: "fw", Name: "fw-01", Software: []Software{{ID: "s-fw", Display: "Juniper Junos OS", Vendor: "Juniper", Product: "Junos OS",
		Version: ver, Source: "manual"}}}
}

// withRows sets origin, the vendor's own record and its word on unlisted versions on every row.
func withRows(rows []SchemedRange, origin string, vendorCNA, complete bool) []SchemedRange {
	for i := range rows {
		rows[i].Origin, rows[i].VendorCNA, rows[i].Complete = origin, vendorCNA, complete
	}
	return rows
}

// A vendor's fixed release of the version's own train is a fix of that train in the vendor's notation: past it on the train the gate
// proves the version fixed, from NVD's rows or the vendor's own record; a third party's record states no fix.
func TestGateScheme_TrainFixIsAFixOfTheTrain(t *testing.T) {
	t.Parallel()
	junosKey := productid.Key("Juniper", "Junos OS")
	rows := func(origin string, vendorCNA bool) []SchemedRange {
		return withRows(schemedRows(t, "juniper-junos", junosKey, [3]string{"21.4", "21.4R3-S5", ""}, [3]string{"22.2", "22.2R3-S3", ""}),
			origin, vendorCNA, false)
	}
	for _, c := range []struct {
		name, ver string
		rows      []SchemedRange
		would     string
		cause     GateCause
	}{
		{"the vendor's record, past the train's fix", "21.4R3-S6", rows(RangeCNA, true), "not_affected", ""},
		{"NVD's rows, past the train's fix", "22.2R3-S4", rows(RangeNVD, false), "not_affected", ""},
		{"a third party's record states no fix", "21.4R3-S6", rows(RangeADP, false), "undecided", CauseNoProof},
		{"another CNA's record states no fix", "21.4R3-S6", rows(RangeCNA, false), "undecided", CauseNoProof},
	} {
		v := Vuln{CVE: "CVE-2099-74001", NVDAnswered: true, Origin: RangeCNA, Schemed: c.rows}
		would, cause, producer, ok := schemeGate(t, junosDevice(c.ver), v)
		if !ok {
			t.Fatalf("%s: the vendor's rows no longer rule %s out", c.name, c.ver)
		}
		if would != c.would || cause != c.cause || producer != prodSchemeFixed {
			t.Errorf("%s: gate %s (%s) by %s, want %s (%s)", c.name, would, cause, producer, c.would, c.cause)
		}
	}
}

// ESXi 8.0 has two trains, Update 2 and Update 3, each with its own fix. A patched U2 host (U2e) is past its train's fix and below the
// U3 fix's build: the U3 row does not speak for the U2 train, so it is no affected statement about it, and the U2 fix proves it.
func TestGateScheme_ARowOfAnotherTrainDoesNotSpeakForThisOne(t *testing.T) {
	t.Parallel()
	esxiKey := productid.Key("VMware", "ESXi")
	v := Vuln{CVE: "CVE-2099-22225", NVDAnswered: true, Origin: RangeCNA,
		Schemed: withRows(schemedRows(t, "vmware-esxi", esxiKey, [3]string{"8.0", "ESXi80U3d-24585383", ""}, [3]string{"8.0", "ESXi80U2d-24585300", ""}),
			RangeCNA, true, false)}
	would, cause, _, ok := schemeGate(t, esxiStated("u2e", "8.0", "update_2e", "24789317"), v)
	if !ok {
		t.Fatal("8.0 U2e: the vendor's rows no longer rule it out")
	}
	if would != "not_affected" || cause != "" {
		t.Errorf("8.0 U2e: gate %s (%s), want not_affected", would, cause)
	}
}

// Older than where every range of Junos OS starts (olderThanEveryStart): not a fix, an inference from where the flaw came in. The gate
// takes it only where the vendor's own record states every version it does not list unaffected (CVE JSON 5 defaultStatus), and never
// for an exploited CVE.
func TestGateScheme_OlderThanEveryStartOnlyWhereTheRecordSaysTheRestIsUnaffected(t *testing.T) {
	t.Parallel()
	junosKey := productid.Key("Juniper", "Junos OS")
	rows := func(origin string, vendorCNA, complete bool) []SchemedRange {
		return withRows(schemedRows(t, "juniper-junos", junosKey, [3]string{"23.2R2-S1", "23.2R2-S5", ""}), origin, vendorCNA, complete)
	}
	for _, c := range []struct {
		name      string
		rows      []SchemedRange
		exploited bool
		would     string
		cause     GateCause
	}{
		{"the vendor's record, rest unaffected", rows(RangeCNA, true, true), false, "not_affected", ""},
		{"the vendor's record, rest unknown", rows(RangeCNA, true, false), false, "undecided", CauseKindNotAllowed},
		{"NVD's rows", rows(RangeNVD, false, false), false, "undecided", CauseKindNotAllowed},
		{"exploited, rest unaffected", rows(RangeCNA, true, true), true, "undecided", CauseExploitedKind},
	} {
		v := Vuln{CVE: "CVE-2099-73002", NVDAnswered: true, Origin: RangeCNA, Schemed: c.rows}
		if c.exploited {
			v.Vendor, v.Product, v.DateAdded = "Juniper", "Junos OS", winDay("2026-01-10")
		}
		would, cause, producer, ok := schemeGate(t, junosDevice("15.1R7.9"), v)
		if !ok {
			t.Fatalf("%s: older than every start no longer ruled out", c.name)
		}
		if would != c.would || cause != c.cause || producer != prodSchemeBefore {
			t.Errorf("%s: gate %s (%s) by %s, want %s (%s)", c.name, would, cause, producer, c.would, c.cause)
		}
	}
}

// A range the vendor's own record states unaffected states those releases; a third party's word does not.
func TestGateScheme_StatedUnaffectedOnlyFromTheVendorsRecord(t *testing.T) {
	t.Parallel()
	junosKey := productid.Key("Juniper", "Junos OS")
	unaffected := func(origin string, vendorCNA bool) []SchemedRange {
		rows := schemedRows(t, "juniper-junos", junosKey, [3]string{"0", "24.4R1", ""})
		for i := range rows {
			rows[i].Unaffected, rows[i].Origin, rows[i].VendorCNA = true, origin, vendorCNA
		}
		return rows
	}
	for _, c := range []struct {
		name  string
		rows  []SchemedRange
		would string
		cause GateCause
	}{
		{"the vendor's record", unaffected(RangeCNA, true), "not_affected", ""},
		{"a third party's record", unaffected(RangeADP, false), "undecided", CauseNoProof},
	} {
		v := Vuln{CVE: "CVE-2099-74002", NVDAnswered: true, Origin: RangeCNA, Schemed: c.rows}
		would, cause, producer, ok := schemeGate(t, junosDevice("23.4R2"), v)
		if !ok {
			t.Fatalf("%s: the stated range no longer rules 23.4R2 out", c.name)
		}
		if would != c.would || cause != c.cause || producer != prodSchemeStated {
			t.Errorf("%s: gate %s (%s) by %s, want %s (%s)", c.name, would, cause, producer, c.would, c.cause)
		}
	}
}

// The vendor's own record lists the product affected only on hardware other than the device's model, as the model's name reads: the
// device's hardware is read from the shape of a name the device's own SNMP answer does not state, so the gate proves nothing and
// says so (hardware_unproved).
func TestGateScheme_OtherHardwareByAModelNameProvesNothing(t *testing.T) {
	t.Parallel()
	junosKey := productid.Key("Juniper", "Junos OS")
	rows := withRows(schemedRows(t, "juniper-junos", junosKey, [3]string{"21.4", "21.4R3-S5", ""}), RangeCNA, true, true)
	for i := range rows {
		rows[i].ModelOnly, rows[i].Platforms = true, []string{"QFX Series"}
	}
	v := Vuln{CVE: "CVE-2099-74003", NVDAnswered: true, Origin: RangeCNA, Schemed: rows}
	a := junosDevice("21.4R1")
	a.Model = "SRX345"
	would, cause, producer, ok := schemeGate(t, a, v)
	if !ok {
		t.Fatal("other hardware no longer ruled out by the matcher")
	}
	if would != "undecided" || cause != CauseHardwareUnproved || producer != prodSchemeElsewhere {
		t.Errorf("gate %s (%s) by %s, want undecided (hardware_unproved) by %s", would, cause, producer, prodSchemeElsewhere)
	}
}

// Every bound and version the gate states in a vendor's notation reads back as the same release in it.
func TestVendorText_RoundTrip(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ scheme, text string }{
		{"juniper-junos", "21.4R3-S5"}, {"juniper-junos", "21.4"}, {"juniper-junos", "23.2R2-S1"}, {"juniper-junos", "15.1R7.9"},
		{"vmware-esxi", "ESXi80U3d-24585383"}, {"vmware-esxi", "8.0"}, {"citrix-netscaler", "14.1-43.56"}, {"citrix-netscaler", "13.1-37.235 FIPS"},
		{"linux-kernel", "6.1.149"}, {"java", "1.8.0_491"}, {"java", "21.0.7"},
	} {
		sc, ok := versionscheme.Lookup(c.scheme)
		if !ok {
			t.Fatalf("no scheme %s", c.scheme)
		}
		v, ok := sc.Parse(c.text)
		if !ok {
			t.Fatalf("%s: %q does not read", c.scheme, c.text)
		}
		got, ok := vendorText(sc, v)
		if !ok {
			t.Errorf("%s: %q is not written back", c.scheme, c.text)
			continue
		}
		back, ok := vendorRelease(sc, got)
		if d, okC := versionscheme.Compare(back, v); !ok || !okC || d != 0 || back.LineStart != v.LineStart {
			t.Errorf("%s: %q written back as %q is not the same place", sc.Name, v.Label, got)
		}
	}
}

// A scope in a vendor's notation contains a version only by that notation's order, on the train it names: never a version of another
// scheme, another variant (NetScaler FIPS beside the plain line) or text the notation does not read.
func TestScope_VendorNotation(t *testing.T) {
	t.Parallel()
	junos := "juniper-junos"
	ns := "citrix-netscaler"
	fix := VersionSet{Scheme: junos, Lines: []string{"21.4R3"}, Ranges: []Span{{From: "21.4R3-S5"}}}
	for _, c := range []struct {
		name  string
		vs    VersionSet
		ver   VersionValue
		line  string
		want  Tri
		cause GateCause
	}{
		{"past the fix on the train", fix, VersionValue{junos, "21.4R3-S6"}, "21.4R3", Yes, ""},
		{"at the fix", fix, VersionValue{junos, "21.4R3-S5"}, "21.4R3", Yes, ""},
		{"below the fix", fix, VersionValue{junos, "21.4R3-S4"}, "21.4R3", No, CauseLineNotStated},
		{"another train", fix, VersionValue{junos, "22.2R1"}, "22.2R1", No, CauseLineNotStated},
		{"the generic scheme", fix, VersionValue{SchemeGeneric, "21.4R3-S6"}, "21.4R3", Unknown, CauseSchemeMismatch},
		{"text the notation does not read", fix, VersionValue{junos, "banana"}, "21.4R3", Unknown, CauseVersionUnreadable},
		{"another variant", VersionSet{Scheme: ns, Ranges: []Span{{From: "14.1-43.56"}}}, VersionValue{ns, "14.1-43.60 FIPS"}, "", Unknown, CauseVersionUnreadable},
		{"an unknown notation", VersionSet{Scheme: "nope", Ranges: []Span{{From: "1"}}}, VersionValue{"nope", "2"}, "", Unknown, CauseVersionUnreadable},
	} {
		if got, cause := c.vs.contains(c.ver, c.line); got != c.want || cause != c.cause {
			t.Errorf("%s: %v (%s), want %v (%s)", c.name, got, cause, c.want, c.cause)
		}
	}
}

// A row of the vendor's that the reader could not keep (SchemedRange.Unread: an affected entry or version feeds left out, or a bound
// the scheme does not read) means the rows read are not the vendor's whole word: the left-out row may cover the version, so the gate
// holds the pair with row_unread, past a train's fix too.
func TestGateScheme_ARowLeftOutHoldsThePair(t *testing.T) {
	t.Parallel()
	junosKey := productid.Key("Juniper", "Junos OS")
	rows := withRows(schemedRows(t, "juniper-junos", junosKey, [3]string{"21.4", "21.4R3-S5", ""}), RangeCNA, true, true)
	line := func(text string) *versionscheme.Version {
		v, ok := versionscheme.Junos.Parse(text)
		if !ok {
			t.Fatalf("%s does not read", text)
		}
		return &v
	}
	for _, c := range []struct {
		name   string
		unread bool
		line   *versionscheme.Version
		would  string
		cause  GateCause
	}{
		{"every row read", false, nil, "not_affected", ""},
		{"a row left out, its line not known", true, nil, "undecided", CauseRowUnread},
		{"an unread row of the version's own line", true, line("21.4"), "undecided", CauseRowUnread},
		{"an unread row of another line", true, line("22.2"), "not_affected", ""},
	} {
		schemed := slices.Clone(rows)
		if c.unread {
			schemed = append(schemed, SchemedRange{Product: junosKey, Scheme: schemed[0].Scheme, Origin: RangeCNA, VendorCNA: true, Unread: true, UnreadLine: c.line})
		}
		v := Vuln{CVE: "CVE-2099-74004", NVDAnswered: true, Origin: RangeCNA, Schemed: schemed}
		would, cause, _, ok := schemeGate(t, junosDevice("21.4R3-S6"), v)
		if !ok {
			t.Fatalf("%s: the train's fix no longer rules 21.4R3-S6 out", c.name)
		}
		if would != c.would || cause != c.cause {
			t.Errorf("%s: gate %s (%s), want %s (%s)", c.name, would, cause, c.would, c.cause)
		}
	}
}
