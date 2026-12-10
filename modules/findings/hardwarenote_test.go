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
		{"a public exploit only", labEX4200, func() Vuln {
			v := otherHardwareVuln("CVE-2099-0718", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...))
			v.Signalled = true
			return v
		}(), KeptExploitSignal, nil},
		{"NVD names the model, a passive model", labEX4200, otherHardwareVuln("CVE-2099-0719", false, junosRows(t, "SRX Series"), nvdJunos(true, append(srx, "juniper:ex4200")...)),
			KeptNVDMayCover, nil},
		{"NVD names no hardware", snmpEX4200, otherHardwareVuln("CVE-2099-0721", false, junosRows(t, "SRX Series"), nvdJunos(true)), KeptNVDMayCover, nil},
		{"an EX4600 and a record of SRX (not its hardware)", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX4600-40F", "EX4600-40F"; return a },
			otherHardwareVuln("CVE-2099-0722", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), KeptHybrid, nil},
		{"an EX4600 and a record of QFX5100 (its hardware)", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX4600-40F", "EX4600-40F"; return a },
			otherHardwareVuln("CVE-2099-0723", false, junosRows(t, "QFX5100 Series"), nvdJunos(true, "juniper:qfx5100")), KeptShared, nil},
		{"a Virtual Chassis in a recent SNMP answer", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX4200-VC", "EX4200-VC"; return a },
			otherHardwareVuln("CVE-2099-0724", false, junosRows(t, "SRX Series"), nvdJunos(true, srx...)), KeptUnverified, nil},
		{"an EX9208 (MX line cards) and a record of MX", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "EX9208", "EX9208"; return a },
			otherHardwareVuln("CVE-2099-0716", false, junosRows(t, "MX Series"), nvdJunos(true, "juniper:mx240")), KeptShared, []string{"MX Series"}},
		{"a QFX5100 and a record of EX4600 (its hardware)", func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "QFX5100-48S", "QFX5100-48S"; return a },
			otherHardwareVuln("CVE-2099-0717", false, junosRows(t, "EX4600 Series"), nvdJunos(true, "juniper:ex4600")), KeptShared, nil},
		{"hardware of the model's letters", snmpEX4200, otherHardwareVuln("CVE-2099-0706", false, junosRows(t, "EX4100 Series", "EX4400 Series"), nvdJunos(false)),
			KeptSameSeries, []string{"EX4100 Series", "EX4400 Series"}},
		{"NVD's row read before its hardware was kept", snmpEX4200, otherHardwareVuln("CVE-2099-0707", false, junosRows(t, "SRX Series"), nvdJunos(false)), KeptNVDUnread, nil},
		{"NVD names the model", snmpEX4200, otherHardwareVuln("CVE-2099-0708", false, junosRows(t, "SRX Series"), nvdJunos(true, append(srx, "juniper:ex4200")...)),
			KeptNVDMayCover, nil},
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

// A finding the urgency pass rates under attack here (an intrusion alert) after the match wrote its note says exploited to the lists:
// they offer it in bulk never, whatever reason the last match gave.
func TestHardwareNote_AFindingUnderAttackIsNeverOfferedInBulk(t *testing.T) {
	t.Parallel()
	e := newUrgencyEnv(t)
	a := snmpEX4200()
	a.ID = "a-1"
	e.inv.assets[a.ID] = AssetView{ID: a.ID, Name: a.Name, Kind: "switch", Approved: true}
	const cve = "CVE-2099-0790"
	v := otherHardwareVuln(cve, false, junosRows(t, "EX4100 Series"), nvdJunos(false))
	v.Published = time.Time{}
	e.advance(time.Hour)
	if _, err := e.svc.UpsertFromMatch(t.Context(), a, []Vuln{v}); err != nil {
		t.Fatal(err)
	}
	f := e.only(t)
	if n := f.Evidence.Hardware; n == nil || n.Kept != KeptSameSeries {
		t.Fatalf("setup: %+v", n)
	}
	at := *e.clock
	e.mu.Lock()
	e.attacks = []Attack{{CVE: cve, AssetID: "a-1", FirstSeen: at, LastSeen: at, AlertID: "al-1"}}
	e.mu.Unlock()
	e.rate()
	view, err := e.svc.View(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !view.Finding.Exploited() {
		t.Fatal("setup: the alert did not rate it under attack")
	}
	if row := cveRow(view); row.OtherHardware == nil || row.OtherHardware.Kept != KeptExploited {
		t.Errorf("an exploited finding's row: %+v", row.OtherHardware)
	}
	if j := view.JSON(); j.OtherHardware == nil || j.OtherHardware.Kept != KeptExploited {
		t.Errorf("an exploited finding's page: %+v", j.OtherHardware)
	}
}

// An exploited CVE the vendor lists for SRX only, on an EX4200 whose model its own SNMP answer states: once NVD's row stops covering
// the version the gate holds it (the record's other_hardware proof is refused for an exploited CVE: exploited_kind). The held finding
// keeps its note, and its held event says what the vendor lists.
func TestHardwareNote_AnExploitedFindingTheGateHoldsKeepsItsNote(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := snmpEX4200()
	a.ID = "a-1"
	at := (*e.clock).Add(-time.Hour)
	a.SNMPOSAt, a.SNMPModelAt = at, at.Add(time.Second)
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
	const cve = "CVE-2099-0793"
	f := pass(otherHardwareVuln(cve, true, junosRows(t, "SRX Series"), nvdJunos(true, "juniper:srx300")))
	if f.Evidence == nil || f.Evidence.Hardware == nil || f.Evidence.Hardware.Kept != KeptExploited {
		t.Fatalf("detected: %+v", f.Evidence)
	}
	later := Affected{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "21.2", EndExcl: "22.2"}, HardwareRead: true, Hardware: []string{}}
	f = pass(otherHardwareVuln(cve, true, junosRows(t, "SRX Series"), later))
	if f.State != StateOpen || f.held() == "" {
		t.Fatalf("an exploited CVE: %s held %q (%s %s)", f.State, f.held(), f.Resolution, f.Via)
	}
	v, err := e.svc.View(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	j := v.JSON()
	if j.OtherHardware == nil || j.OtherHardware.Kept != KeptExploited {
		t.Errorf("held %q: note %+v", f.held(), j.OtherHardware)
	}
	if i := slices.IndexFunc(j.Events, func(ev eventJS) bool { return ev.Kind == string(EvHeld) }); i < 0 || j.Events[i].Note == nil ||
		!strings.Contains(*j.Events[i].Note, "SRX Series") || !strings.Contains(*j.Events[i].Note, "never rules it out") {
		t.Errorf("held event %+v", j.Events)
	}
}

// A bulk "Not relevant" (exclude_exploited) leaves out, when it is written, a finding that is exploited now: it is counted in exploited
// and skipped and stays open; the others are handled. Without the flag both are.
func TestHandle_ABulkOfferLeavesOutWhatIsExploitedNow(t *testing.T) {
	t.Parallel()
	for _, exclude := range []bool{true, false} {
		e := newEnv(t)
		a := snmpEX4200()
		a.ID = "a-1"
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Name: a.Name, Kind: "switch", Approved: true}
		kev := otherHardwareVuln("CVE-2099-0794", true, junosRows(t, "SRX Series"), nvdJunos(false))
		plain := otherHardwareVuln("CVE-2099-0795", false, junosRows(t, "SRX Series"), nvdJunos(false))
		kev.Published, plain.Published = time.Time{}, time.Time{}
		e.advance(time.Hour)
		if _, err := e.svc.UpsertFromMatch(t.Context(), a, []Vuln{kev, plain}); err != nil {
			t.Fatal(err)
		}
		fs, err := e.svc.Findings(t.Context(), a.ID)
		if err != nil || len(fs) != 2 {
			t.Fatalf("setup: %d findings, %v", len(fs), err)
		}
		ids := []string{fs[0].ID, fs[1].ID}
		r, err := e.svc.handle(t.Context(), ids, ResolutionNotRelevant, "Juniper lists these only on SRX Series.", time.Time{},
			"anna@example.com", handleOpts{notExploited: exclude})
		handled, skipped, exploited := r.handled, r.skipped, r.exploited
		if err != nil {
			t.Fatal(err)
		}
		want := [3]int{2, 0, 0}
		if exclude {
			want = [3]int{1, 1, 1}
		}
		if got := [3]int{handled, skipped, exploited}; got != want {
			t.Errorf("exclude %v: handled, skipped, exploited %v, want %v", exclude, got, want)
		}
	}
}

// POST /findings/handle with exclude_exploited leaves out a finding that is exploited when it is written and says how many (exploited,
// counted in skipped); the same request without it handles the finding.
func TestContract_HandleExcludeExploited(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	id := e.seed()
	fs, err := e.svc.Findings(t.Context(), "a-1")
	if err != nil || len(fs) != 1 || !fs[0].Exploited() {
		t.Fatalf("setup: the seeded finding is not exploited: %+v %v", fs, err)
	}
	body := `{"ids":["` + id + `"],"resolution":"not_relevant","note":"Juniper lists it only on SRX Series.","exclude_exploited":true}`
	if code, b := e.call("POST", "/findings/handle", "operator", body); code != 200 || b["handled"] != 0.0 || b["skipped"] != 1.0 || b["exploited"] != 1.0 {
		t.Fatalf("exclude_exploited: %d %v", code, b)
	}
	if code, b := e.call("POST", "/findings/handle", "operator", strings.Replace(body, `,"exclude_exploited":true`, "", 1)); code != 200 || b["handled"] != 1.0 || b["exploited"] != 0.0 {
		t.Fatalf("without it: %d %v", code, b)
	}
}

// A reason that says the device may be affected (shared_hardware, nvd_may_cover) comes before the exploitation: an exploited or
// signalled CVE of such a record is never offered to close, and its held note never asks to mark it not relevant (the finding's status
// says it is exploited).
func TestHardwareNote_MayBeAffectedWinsOverExploitation(t *testing.T) {
	t.Parallel()
	qfx := func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "QFX5100-48S", "QFX5100-48S"; return a }
	mx := func() Asset { a := snmpEX4200(); a.SNMPModel, a.Model = "MX480", "MX480"; return a }
	signal := func(v Vuln) Vuln { v.Signalled = true; return v }
	for _, tc := range []struct {
		name string
		dev  func() Asset
		v    Vuln
		want string
	}{
		{"QFX5100, record EX4600 Series, exploited", qfx, otherHardwareVuln("CVE-2099-0801", true, junosRows(t, "EX4600 Series"), nvdJunos(true, "juniper:ex4600")), KeptShared},
		{"QFX5100, record EX4600 Series, public exploit", qfx, signal(otherHardwareVuln("CVE-2099-0802", false, junosRows(t, "EX4600 Series"), nvdJunos(true, "juniper:ex4600"))), KeptShared},
		{"MX480, record EX and SRX Series, exploited", mx, otherHardwareVuln("CVE-2099-0803", true, junosRows(t, "EX Series", "SRX Series"), nvdJunos(true, "juniper:ex4300", "juniper:srx300")), KeptShared},
		{"EX4200, NVD names no hardware, exploited", snmpEX4200, otherHardwareVuln("CVE-2099-0804", true, junosRows(t, "SRX Series"), nvdJunos(true)), KeptNVDMayCover},
	} {
		r := MatchAsset(tc.dev(), []Vuln{tc.v}, nil, t0)
		if len(r.New) != 1 || r.New[0].Evidence.Hardware == nil {
			t.Errorf("%s: %+v", tc.name, r.New)
			continue
		}
		n := r.New[0].Evidence.Hardware
		if n.Kept != tc.want {
			t.Errorf("%s: kept %s, want %s", tc.name, n.Kept, tc.want)
		}
		if why := hardwareWhy(n, tc.v, "Juniper Junos OS"); strings.Contains(why, "not relevant") {
			t.Errorf("%s: the held note asks to close it: %q", tc.name, why)
		}
	}
}

// The urgency pass rates findings after the match wrote their note: one that may be affected keeps saying so when it comes under
// attack here (it is never offered to close); one only the model keeps open says exploit_signal once a public exploit names its CVE
// (one at a time, never in bulk).
func TestHardwareNote_TheUrgencyPassNeverTurnsANoteIntoAnOffer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, model, listed, nvd string
		attack                   bool
		stored, want             string
	}{
		{"shared hardware, under attack", "QFX5100-48S", "EX4600 Series", "juniper:ex4600", true, KeptShared, KeptShared},
		{"same letters, a public exploit", "EX4200-48T", "EX4100 Series", "", false, KeptSameSeries, KeptExploitSignal},
	} {
		e := newUrgencyEnv(t)
		a := snmpEX4200()
		a.SNMPModel, a.Model = tc.model, tc.model
		a.ID = "a-1"
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Name: a.Name, Kind: "switch", Approved: true}
		const cve = "CVE-2099-0805"
		nvd := nvdJunos(false)
		if tc.nvd != "" {
			nvd = nvdJunos(true, tc.nvd)
		}
		v := otherHardwareVuln(cve, false, junosRows(t, tc.listed), nvd)
		v.Published = time.Time{}
		e.advance(time.Hour)
		if _, err := e.svc.UpsertFromMatch(t.Context(), a, []Vuln{v}); err != nil {
			t.Fatal(err)
		}
		f := e.only(t)
		if n := f.Evidence.Hardware; n == nil || n.Kept != tc.stored {
			t.Fatalf("%s, setup: %+v", tc.name, n)
		}
		at := *e.clock
		if tc.attack {
			e.mu.Lock()
			e.attacks = []Attack{{CVE: cve, AssetID: "a-1", FirstSeen: at, LastSeen: at, AlertID: "al-1"}}
			e.mu.Unlock()
		} else {
			e.setSignals(cve, Signal{Kind: SignalPublicExploit, Source: "nuclei-templates", FirstSeen: at, Qualifies: true})
		}
		e.rate()
		view, err := e.svc.View(t.Context(), f.ID)
		if err != nil {
			t.Fatal(err)
		}
		if tc.attack != view.Finding.Exploited() || !tc.attack && view.Finding.Urgency != UrgencyPublicExploit {
			t.Fatalf("%s, setup: urgency %d", tc.name, view.Finding.Urgency)
		}
		if j := view.JSON(); j.OtherHardware == nil || j.OtherHardware.Kept != tc.want {
			t.Errorf("%s: %+v, want kept %s", tc.name, j.OtherHardware, tc.want)
		}
	}
}
