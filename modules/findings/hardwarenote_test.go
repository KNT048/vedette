package findings

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// A Junos finding whose CVE the vendor's own record lists only on other hardware than the model the device states carries that record's
// hardware, the model and why Vedette keeps it open (Evidence.Hardware), the first that holds: exploited, a model not read in
// Vedette's own SNMP answer with the version, hardware of the model's letters, NVD's row. None on a device that states no model, a
// record with a row for every device or one about the model, a row the reader could not keep that may be about the model, or another
// vendor's numbering.
func TestHardwareNote_WhatTheVendorListsAndWhyTheFindingStaysOpen(t *testing.T) {
	t.Parallel()
	srx := []string{"juniper:srx300", "juniper:srx320"}
	noModel := func() Asset { a := labEX4200(); a.Model = ""; return a }
	everyDevice := junosRows(t, "SRX Series")
	everyDevice[0].ModelOnly, everyDevice[0].Platforms = false, nil
	unreadEX := append(junosRows(t, "SRX Series"), SchemedRange{Product: productid.Key("Juniper", "Junos OS"), Scheme: versionscheme.Junos, Origin: RangeCNA,
		Unread: true, Platforms: []string{"EX Series"}})
	unreadSRX := append(junosRows(t, "SRX Series"), SchemedRange{Product: productid.Key("Juniper", "Junos OS"), Scheme: versionscheme.Junos, Origin: RangeCNA,
		Unread: true, Platforms: []string{"SRX Series"}})
	for _, tc := range []struct {
		name   string
		dev    func() Asset
		v      Vuln
		kept   string // "" for no note
		listed []string
	}{
		{"exploited, the model in Vedette's SNMP answer", snmpEX4200, otherHardwareVuln("CVE-2099-0701", true, junosRows(t, "SRX Series"), nvdJunos(true, srx...)),
			KeptExploited, []string{"SRX Series"}},
		{"exploited, a passive model", labEX4200, otherHardwareVuln("CVE-2099-0702", true, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), KeptExploited, nil},
		{"a passive model", labEX4200, otherHardwareVuln("CVE-2099-0703", false, junosRows(t, "SRX Series", "MX Series"), nvdJunos(true, srx...)),
			KeptUnverified, []string{"SRX Series", "MX Series"}},
		{"an unread row of other hardware, a passive model", labEX4200, otherHardwareVuln("CVE-2099-0704", false, unreadSRX, nvdJunos(true, srx...)), KeptUnverified, nil},
		{"an SNMP model of another answer", func() Asset { a := snmpEX4200(); a.SNMPModelAt = a.SNMPOSAt.Add(time.Hour); return a },
			otherHardwareVuln("CVE-2099-0705", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), KeptUnverified, nil},
		{"an EX9208 (MX line cards) and a record of MX", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX9208", "EX9208"; return a },
			otherHardwareVuln("CVE-2099-0716", false, junosRows(t, "MX Series"), nvdJunos(true, "juniper:mx240")), KeptShared, []string{"MX Series"}},
		{"a QFX5100 and a record of EX4600 (its hardware)", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "QFX5100-48S", "QFX5100-48S"; return a },
			otherHardwareVuln("CVE-2099-0717", false, junosRows(t, "EX4600 Series"), nvdJunos(true, "juniper:ex4600")), KeptShared, nil},
		{"hardware of the model's letters", snmpEX4200, otherHardwareVuln("CVE-2099-0706", false, junosRows(t, "EX4100 Series", "EX4400 Series"), nvdJunos(false)),
			KeptSameSeries, []string{"EX4100 Series", "EX4400 Series"}},
		{"NVD's row read before its hardware was kept", snmpEX4200, otherHardwareVuln("CVE-2099-0707", false, junosRows(t, "SRX Series"), nvdJunos(false)), KeptNVDLists, nil},
		{"NVD names the model", snmpEX4200, otherHardwareVuln("CVE-2099-0708", false, junosRows(t, "SRX Series"), nvdJunos(true, append(srx, "juniper:ex4200")...)),
			KeptNVDLists, nil},
		{"no model stated", noModel, otherHardwareVuln("CVE-2099-0709", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), "", nil},
		{"a row for every device", labEX4200, otherHardwareVuln("CVE-2099-0710", false, everyDevice, nvdJunos(true, srx...)), "", nil},
		{"a row about the model", labEX4200, otherHardwareVuln("CVE-2099-0711", false, junosRows(t, "SRX Series", "EX4200"), nvdJunos(true, srx...)), "", nil},
		{"an unread row that may be the model", labEX4200, otherHardwareVuln("CVE-2099-0712", false, unreadEX, nvdJunos(true, srx...)), "", nil},
		{"no record of the vendor's", labEX4200, otherHardwareVuln("CVE-2099-0713", false, nil, nvdJunos(true, srx...)), "", nil},
	} {
		r := MatchAsset(tc.dev(), []Vuln{tc.v}, nil, t0)
		if len(r.New) != 1 {
			t.Errorf("%s: %d findings, want the one NVD's row opens", tc.name, len(r.New))
			continue
		}
		n := r.New[0].Evidence.Hardware
		switch {
		case tc.kept == "" && n != nil:
			t.Errorf("%s: a note %+v", tc.name, *n)
		case tc.kept == "":
		case n == nil:
			t.Errorf("%s: no note, want %s", tc.name, tc.kept)
		case n.Kept != tc.kept || n.Model != tc.dev().Model || n.Vendor != "Juniper" || tc.listed != nil && !slices.Equal(n.Listed, tc.listed):
			t.Errorf("%s: %+v, want %s listing %q", tc.name, *n, tc.kept, tc.listed)
		}
	}

	// only Junos OS's numbering: another vendor's model-limited rows of the device's OS give no note
	netscaler := junosRows(t, "SRX Series")
	for i := range netscaler {
		netscaler[i].Scheme = versionscheme.NetScaler
	}
	if n := hardwareNoteOf(labEX4200(), Software{Display: "Juniper Junos OS", Version: "15.1R7.9"}, swInfo{}, otherHardwareVuln("CVE-2099-0714", false, netscaler)); n != nil {
		t.Errorf("another scheme: %+v", *n)
	}

	// what the record names is kept bounded: at most maxNoteHardware names
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("MX%d Series", 100+i))
	}
	r := MatchAsset(labEX4200(), []Vuln{otherHardwareVuln("CVE-2099-0715", false, junosRows(t, many...), nvdJunos(true, srx...))}, nil, t0)
	if len(r.New) != 1 || r.New[0].Evidence.Hardware == nil {
		t.Fatalf("many names: %+v", r.New)
	}
	n := r.New[0].Evidence.Hardware
	if len(n.Listed) != maxNoteHardware || n.Listed[0] != "MX100 Series" {
		t.Errorf("listed %d names, first %q", len(n.Listed), n.Listed[0])
	}
}

// End to end: the open finding's page and its row in the lists carry the note (View.other_hardware, CveRow.other_hardware); a hold of
// cause hardware_unproved keeps it and says it in the held event; a person's "Not relevant" ends it (handled: none).
func TestHardwareNote_TheFindingPageAndTheListsSayIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := snmpEX4200()
	a.ID = "a-1"
	e.inv.assets[a.ID] = AssetView{ID: a.ID, Name: a.Name, Kind: "switch", Approved: true}
	pass := func(v Vuln) Finding {
		t.Helper()
		v.Published = time.Time{}
		e.advance(time.Hour)
		if _, err := e.svc.UpsertFromMatch(t.Context(), a, []Vuln{v}); err != nil {
			t.Fatal(err)
		}
		return e.only(t)
	}
	view := func(id string) ViewJS {
		t.Helper()
		v, err := e.svc.View(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return v.JSON()
	}
	f := pass(otherHardwareVuln("CVE-2099-0720", false, junosRows(t, "EX4100 Series"), nvdJunos(false)))
	j := view(f.ID)
	if h := j.OtherHardware; h == nil || h.Kept != KeptSameSeries || h.Model != "EX4200-48T" || !slices.Equal(h.Listed, []string{"EX4100 Series"}) {
		t.Fatalf("the detected finding's page: %+v", h)
	}
	if v, _ := e.svc.View(t.Context(), f.ID); cveRow(v).OtherHardware == nil {
		t.Error("the finding's row in the lists has no note")
	}
	if j.Held != nil {
		t.Fatalf("held while detected: %+v", j.Held)
	}

	// NVD's row now covers later releases only and the record names EX4400 too: the match no longer detects it, the gate holds it
	// (the record names the model's letters) with the record's hardware as it is now
	later := Affected{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "21.2", EndExcl: "22.2"}, HardwareRead: true, Hardware: []string{}}
	f = pass(otherHardwareVuln("CVE-2099-0720", false, junosRows(t, "EX4100 Series", "EX4400 Series"), later))
	if f.State != StateOpen || f.held() != CauseHardwareUnproved || f.Evidence.Hardware == nil || f.Evidence.Hardware.Kept != KeptSameSeries ||
		len(f.Evidence.Hardware.Listed) != 2 {
		t.Fatalf("held: %s by %q, note %+v", f.State, f.held(), f.Evidence.Hardware)
	}
	j = view(f.ID)
	if j.Held == nil || j.Held.Cause != string(CauseHardwareUnproved) || j.OtherHardware == nil {
		t.Fatalf("the held finding's page: held %+v, note %+v", j.Held, j.OtherHardware)
	}
	if i := slices.IndexFunc(j.Events, func(ev eventJS) bool { return ev.Kind == string(EvHeld) }); i < 0 || j.Events[i].Note == nil ||
		!strings.Contains(*j.Events[i].Note, "EX4100 Series or EX4400 Series") || !strings.Contains(*j.Events[i].Note, "EX4200-48T") {
		t.Errorf("held event %+v", j.Events)
	}

	if _, _, err := e.svc.Handle(t.Context(), []string{f.ID}, ResolutionNotRelevant, "Juniper lists it only on EX4100 and EX4400; the device is an EX4200-48T.", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	if j := view(f.ID); j.OtherHardware != nil {
		t.Errorf("a handled finding offers the note: %+v", j.OtherHardware)
	}
}
