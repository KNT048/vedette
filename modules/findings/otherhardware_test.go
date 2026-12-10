package findings

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// snmpEX4200 is the lab switch as Vedette's own SNMP read states it: its OS and its model in one answer.
func snmpEX4200() Asset {
	a := labEX4200()
	at := t0.Add(-time.Hour)
	a.SNMPOS, a.SNMPOSAt, a.SNMPModel, a.SNMPModelAt = "JUNOS 15.1R7.9", at, "EX4200-48T", at.Add(time.Second)
	return a
}

// Only the model the device states in Vedette's own SNMP answer, read with the OS that states the line's version, is one a vendor's
// record of other hardware may decide on: never a passive statement, another answer, a person's OS, or a Virtual Chassis or stack.
func TestTrustedModel_OnlyTheDevicesOwnSNMPAnswer(t *testing.T) {
	t.Parallel()
	line := Software{ID: "s", Display: "Juniper Junos OS", Version: "15.1R7.9"}
	for _, tc := range []struct {
		name string
		edit func(*Asset)
		want string
	}{
		{"the SNMP answer states both", func(*Asset) {}, "EX4200-48T"},
		{"a passive statement only", func(a *Asset) { a.SNMPModel, a.SNMPModelAt = "", time.Time{} }, ""},
		{"another answer", func(a *Asset) { a.SNMPModelAt = a.SNMPOSAt.Add(-time.Hour) }, ""},
		{"no SNMP OS", func(a *Asset) { a.SNMPOS = "" }, ""},
		{"the answer states another release", func(a *Asset) { a.SNMPOS = "JUNOS 21.4R3" }, ""},
		{"a person's OS stands", func(a *Asset) { a.ManualOS = "FreeBSD" }, ""},
		{"a Virtual Chassis", func(a *Asset) { a.SNMPModel = "EX4200-VC" }, ""},
		{"Virtual Chassis in words", func(a *Asset) { a.SNMPModel = "Virtual Chassis EX4200" }, ""},
		{"two members", func(a *Asset) { a.SNMPModel = "EX4200-48T, EX4300-48P" }, ""},
		{"a family only", func(a *Asset) { a.SNMPModel = "EX Series" }, ""},
		{"a series in thousands", func(a *Asset) { a.SNMPModel = "EX4K" }, ""},
	} {
		a := snmpEX4200()
		tc.edit(&a)
		if got := trustedModel(a, line); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The hardware NVD names for a row keeps its affected answer only when one of it may be the device's model; a name of other letters
// (another family, a line card) does not, a name that does not read keeps it when its letters may be the device's.
func TestHardwareMayBe_NVDsNamesAgainstTheModel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		hw   []string
		want bool
	}{
		{[]string{"juniper:srx300", "juniper:srx5400", "juniper:vsrx"}, false},
		{[]string{"juniper:mx10004", "juniper:lc480", "juniper:mpc1_q", "juniper:mx-spc3"}, false},
		{[]string{"juniper:qfx10008", "juniper:qfx10016"}, false},
		{[]string{"juniper:ex2300", "juniper:ex3400", "juniper:ex4000", "juniper:ex4100", "juniper:ex4400"}, false}, // EX4000 is one model of the list
		{[]string{"juniper:srx300", "juniper:ex4200"}, true},                                                        // NVD names the device (CVE-2023-36851)
		{[]string{"juniper:ex4200-vc"}, true},
		{[]string{"juniper:ex4000"}, true}, // alone, a series the EX4200 may be of
		{[]string{"juniper:ex-um-4x4sfp"}, true},
		{[]string{"*"}, true},
		{[]string{"juniper:"}, true},
	} {
		if got := hardwareMayBe("EX4200-48T", tc.hw); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.hw, got, tc.want)
		}
	}
	for _, tc := range []struct {
		platforms []string
		want      bool
	}{
		{[]string{"SRX Series"}, true},
		{[]string{"MX Series with SPC3", "SRX5k Series with SPC3", "QFX10000 Series"}, true},
		{[]string{"EX4100 Series", "EX4400 Series"}, false},
		{[]string{"SRX Series", "EX Series"}, false},
		{[]string{"vEX Series"}, false},
		{[]string{"Linux"}, false},
	} {
		if got := otherFamily("EX4200-48T", tc.platforms); got != tc.want {
			t.Errorf("otherFamily %q: %v, want %v", tc.platforms, got, tc.want)
		}
	}
}

// The closing gate places the device's model against hardware a vendor names by its shape, never by its spelling: a model of a series,
// another variant of a listed model or a listed model with a remark is not "other hardware".
func TestPlatformSet_HardwareIsReadByItsShape(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		model string
		list  []string
		want  Tri
	}{
		{"EX4100-48P", []string{"EX4100 Series"}, No},
		{"EX4000-24T", []string{"EX4000-48T"}, No},
		{"EX4300-48T", []string{"EX4300-MP (Multigigabit)"}, No},
		{"EX4200-48T", []string{"SRX Series", "MX Series"}, Yes},
		{"", []string{"SRX Series"}, Unknown},
	} {
		got, _ := PlatformSet{Hardware: tc.list, Except: true}.contains(Platform{Hardware: tc.model})
		if got != tc.want {
			t.Errorf("%s against all but %q: %v, want %v", tc.model, tc.list, got, tc.want)
		}
	}
}

// junosRows are Juniper's own record rows of Junos OS limited to some hardware (complete: every other version unaffected).
func junosRows(t *testing.T, platforms ...string) []SchemedRange {
	t.Helper()
	out := schemedRows(t, "juniper-junos", productid.Key("Juniper", "Junos OS"), [3]string{"21.2", "21.2R3-S10", ""}, [3]string{"22.2", "22.2R3-S8", ""})
	for i := range out {
		out[i].ModelOnly, out[i].Platforms, out[i].Complete = true, platforms, true
	}
	return out
}

// nvdJunos is NVD's row of Junos OS (every release before 21.2), with the hardware of its AND configuration when read.
func nvdJunos(read bool, hw ...string) Affected {
	return Affected{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "21.2"}, Hardware: hw, HardwareRead: read}
}

func otherHardwareVuln(cve string, exploited bool, schemed []SchemedRange, nvd ...Affected) Vuln {
	v := Vuln{CVE: cve, NVDAnswered: true, Origin: RangeCNA, Published: uncNew, Schemed: schemed, Affected: nvd}
	if exploited {
		v.Vendor, v.Product, v.Source, v.DateAdded = "Juniper", "Junos OS", "cisa-kev", uncNew
	}
	return v
}

// Juniper's own record lists a CVE for SRX Series only, and NVD writes it as Junos AND SRX hardware: on an EX4200 whose model its own
// SNMP answer states, the record of other hardware decides over NVD's row of Junos for a CVE on no exploited list. Not when NVD's
// row was read before its hardware was kept, names hardware that may be the device's, the CVE is exploited (a finding, a person
// decides), the model is passive or a Virtual Chassis, or the record lists the device's own family (EX9200 and EX4600 are named so).
func TestMatchAsset_JunosOtherHardwareOverNVDsRow(t *testing.T) {
	t.Parallel()
	srx := []string{"juniper:srx300", "juniper:srx320", "juniper:srx5400"}
	for _, tc := range []struct {
		name string
		dev  func() Asset
		v    Vuln
		want string // "finding" (NVD's row decides) or "none"
	}{
		{"NVD names SRX hardware only", snmpEX4200, otherHardwareVuln("CVE-2099-0601", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), "none"},
		{"line cards and service cards of MX", snmpEX4200,
			otherHardwareVuln("CVE-2099-0602", false, junosRows(t, "MX10k Series"), nvdJunos(true, "juniper:mx10004", "juniper:lc480", "juniper:mx-spc3")), "none"},
		{"NVD's row read before its hardware was kept", snmpEX4200, otherHardwareVuln("CVE-2099-0603", false, junosRows(t, "SRX Series"), nvdJunos(false)), "finding"},
		{"NVD names the device's model (CVE-2023-36851's shape)", snmpEX4200,
			otherHardwareVuln("CVE-2099-0604", false, junosRows(t, "SRX Series"), nvdJunos(true, append(srx, "juniper:ex4200")...)), "finding"},
		{"exploited", snmpEX4200, otherHardwareVuln("CVE-2099-0605", true, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), "finding"},
		{"a passive model only", labEX4200, otherHardwareVuln("CVE-2099-0606", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), "finding"},
		{"a Virtual Chassis", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX4200-VC", "EX4200-VC"; return a },
			otherHardwareVuln("CVE-2099-0607", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), "finding"},
		{"an EX9200 the record names beside MX", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX9204", "EX9204"; return a },
			otherHardwareVuln("CVE-2099-0608", false, junosRows(t, "MX Series", "EX9200 Series"), nvdJunos(true, "juniper:mx240", "juniper:ex9204")), "finding"},
		{"an EX4600 the record names beside QFX5100", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX4600-40F", "EX4600-40F"; return a },
			otherHardwareVuln("CVE-2099-0609", false, junosRows(t, "QFX5100 Series", "EX4600"), nvdJunos(true, "juniper:qfx5100", "juniper:ex4600")), "finding"},
	} {
		r := MatchAsset(tc.dev(), []Vuln{tc.v}, nil, t0)
		got := "none"
		if len(r.New) > 0 {
			got = "finding"
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s (new %+v)", tc.name, got, tc.want, r.New)
		}
	}

	// a row of other hardware the reader could not keep (Juniper's "21.3" lessThan "21.3*" for SRX Series, CVE-2026-33790) does not
	// hold the record's word back on that device
	unread := append(junosRows(t, "SRX Series"), SchemedRange{Product: productid.Key("Juniper", "Junos OS"), Scheme: versionscheme.Junos, Origin: RangeCNA,
		Unread: true, Platforms: []string{"SRX Series"}})
	if r := MatchAsset(snmpEX4200(), []Vuln{otherHardwareVuln("CVE-2099-0610", false, unread, nvdJunos(true, srx...))}, nil, t0); len(r.New) != 0 {
		t.Errorf("an unread row of other hardware: %+v", r.New)
	}
	unread[len(unread)-1].Platforms = []string{"EX Series"}
	if r := MatchAsset(snmpEX4200(), []Vuln{otherHardwareVuln("CVE-2099-0611", false, unread, nvdJunos(true, srx...))}, nil, t0); len(r.New) == 0 {
		t.Error("an unread row that may be the device's held nothing back")
	}

	// only Junos OS: another scheme's model-limited rows never beat NVD's row
	st := statements{scheme: versionscheme.NetScaler, elsewhereRows: []SchemedRange{{Platforms: []string{"SRX Series"}}}}
	if hw := elsewhereModel(snmpEX4200(), Software{Version: "15.1R7.9"}, st); hw != "" {
		t.Errorf("another scheme: %q", hw)
	}
}

// End to end through the closing gate: an open finding NVD's row of Junos made closes as the vendor's own record of other hardware
// (other_hardware) once NVD's row names its hardware and the device's SNMP answer states its model, with a note that names both. A
// record of the device's own letters (EX4100 Series), or an exploited CVE, is held or kept for a person.
func TestGate_OtherHardwareClosesOnTheDevicesSNMPModel(t *testing.T) {
	t.Parallel()
	srx := []string{"juniper:srx300", "juniper:srx320"}
	for _, tc := range []struct {
		name      string
		exploited bool
		platforms []string
		want      string // the finding's state after NVD's hardware is read: "handled", "held" (open, the gate's cause kept) or "open"
	}{
		{"other family", false, []string{"SRX Series"}, "handled"},
		{"the device's own letters", false, []string{"EX4100 Series", "EX4400 Series"}, "held"},
		{"exploited", true, []string{"SRX Series"}, "open"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			a := snmpEX4200()
			a.ID = "a-1" // the device env.only reads
			e.inv.assets[a.ID] = AssetView{ID: a.ID, Name: a.Name, Kind: "switch", Approved: true}
			pass := func(v Vuln) Finding {
				t.Helper()
				v.Published = time.Time{} // the env's clock is not the matcher tests' t0
				e.advance(time.Hour)
				if _, err := e.svc.UpsertFromMatch(t.Context(), a, []Vuln{v}); err != nil {
					t.Fatal(err)
				}
				return e.only(t)
			}
			cve := "CVE-2099-0620"
			if f := pass(otherHardwareVuln(cve, tc.exploited, junosRows(t, tc.platforms...), nvdJunos(false))); f.State != StateOpen || !f.Detected {
				t.Fatalf("setup: %s detected %v, want an open finding while NVD's hardware is not known", f.State, f.Detected)
			}
			f := pass(otherHardwareVuln(cve, tc.exploited, junosRows(t, tc.platforms...), nvdJunos(true, srx...)))
			got := "open"
			switch {
			case f.State == StateHandled:
				got = "handled"
			case f.held() != "":
				got = "held"
			}
			if got != tc.want {
				t.Fatalf("%s (held %q, %s %s), want %s", got, f.held(), f.Resolution, f.Via, tc.want)
			}
			if got == "held" && f.held() != CausePlatformUnknown {
				t.Errorf("held by %q", f.held())
			}
			if got == "handled" && (f.Resolution != ResolutionNotRelevant || !strings.Contains(f.Note, "SRX Series") || !strings.Contains(f.Note, "EX4200-48T")) {
				t.Errorf("closed as %s with note %q", f.Resolution, f.Note)
			}
		})
	}
}
