package inventory_test

import (
	"fmt"
	"io/fs"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	recogdata "github.com/knt048/vedette/content/recog"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/recog"
	"github.com/knt048/vedette/modules/inventory"
)

const (
	ciscoText = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)"
	ciscoOS   = "Cisco IOS 15.0(2)SE11"
	nxosText  = "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8), RELEASE SOFTWARE Copyright (c) 2002-2021 by Cisco Systems, Inc."
)

// snmpSays is the texts of one SNMP answer of device id.
func (e *env) snmpSays(id, descr string) []observe.Says {
	return []observe.Says{{Role: observe.SaysFromSNMP, Kind: observe.SaysSysDescr, Device: id, Text: descr, HeardAt: e.now}}
}

// suggestionsOnly switches off what Recog applies (the applier's own switch), so a test of the suggestion card sees every field
// its texts read: with the gate table on, a field Recog applies is on the identity line and the card does not offer it again.
func (e *env) suggestionsOnly() {
	e.t.Helper()
	if err := e.svc.SetSourceOn(e.ctx(), "op@example.test", inventory.SourceRecog, false); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) say(says ...observe.Says) {
	e.t.Helper()
	if err := e.svc.RecordSays(e.ctx(), says); err != nil {
		e.t.Fatalf("RecordSays: %v", err)
	}
}

func (e *env) suggestions(id string) []inventory.Suggestion {
	e.t.Helper()
	d, err := e.svc.Detail(e.ctx(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return d.Suggestions
}

// device makes a found device with a MAC and an address, not yet approved, and returns its id.
func (e *env) foundDevice(mac, ip string) string {
	e.t.Helper()
	e.record(vmCard(mac, ip, "")...)
	return e.idOf(ip)
}

func TestSuggestion_FromAnSNMPAnswer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	got := e.suggestions(id)
	if len(got) != 1 {
		t.Fatalf("suggestions = %+v", got)
	}
	g := got[0]
	// the card's vendor (QEMU) is a source's value: only the OS (and the type) is offered
	if g.OS != ciscoOS || g.Vendor != "" || g.Type != "" || g.SourceKind != "sysdescr" || g.ID != "sysdescr" || g.Certainty <= 0 || g.Certainty >= 1 {
		t.Errorf("suggestion %+v", g)
	}
	if g.HeardAt == "" {
		t.Error("no heard_at")
	}
	// nothing about the device changed: no observation, no OS, no kind, no software line
	d, err := e.svc.Detail(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Asset.OS != nil || d.Asset.Kind != "unknown" || d.Asset.OSCorrection != nil {
		t.Errorf("a suggestion changed the device: os %+v kind %s", d.Asset.OS, d.Asset.Kind)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE field = 'os'`); n != 0 {
		t.Errorf("%d os observations", n)
	}
}

func TestSuggestionHiddenWhenAnySourceHasTheField(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	if len(e.suggestions(id)) != 1 {
		t.Fatal("no suggestion to start with")
	}
	e.tick(time.Minute)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: mustAddr("192.0.2.10")}, Field: observe.OS, Value: "Cisco IOS XE 17.6.4", Source: observe.SNMP, Confidence: 0.9})
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("a stated OS hides the OS suggestion; nothing else was offered: %+v", g)
	}
	// a card that reads a maker, a model and a type: each field is held by a source one at a time
	nk := e.nakedDevice("52:54:00:76:6d:20", "192.0.2.20")
	e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysMDNS, MAC: "52:54:00:76:6d:20", Text: "model=MacBookPro18,3", HeardAt: e.now})
	if g := e.suggestions(nk); len(g) != 1 || g[0].Vendor != "Apple" || g[0].Model == "" || g[0].Type != "laptop" {
		t.Fatalf("%+v", g)
	}
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: mustAddr("192.0.2.20")}, Field: observe.Model, Value: "MacBookPro18,3", Source: observe.Passive, Confidence: 0.5})
	if g := e.suggestions(nk); len(g) != 1 || g[0].Model != "" || g[0].Vendor != "Apple" || g[0].Type != "laptop" {
		t.Errorf("a model held by a source is not offered, the rest is: %+v", g)
	}
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: mustAddr("192.0.2.20")}, Field: observe.Kind, Value: "pc", Source: observe.SNMP, Confidence: 0.9})
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: mustAddr("192.0.2.20")}, Field: observe.Vendor, Value: "Apple Inc.", Source: observe.Passive, Confidence: 0.5})
	if g := e.suggestions(nk); len(g) != 1 || g[0].Vendor != "" || g[0].Model != "" || g[0].Type != "" || g[0].OS != "Apple Mac OS X" || g[0].OSConfirmable {
		t.Errorf("every field held but the system's family, which is shown as information: %+v", g)
	}
}

// nmap's OS guess and a passive hint are not statements: the suggestion improves on them.
func TestSuggestionImprovesOnAGuess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: mustAddr("192.0.2.10")}, Field: observe.OS, Value: "Linux 3.2 - 4.9", Source: observe.Nmap, Confidence: 0.5})
	e.say(e.snmpSays(id, ciscoText)...)
	if g := e.suggestions(id); len(g) != 1 || g[0].OS != ciscoOS {
		t.Errorf("an nmap guess must not hide the suggestion: %+v", g)
	}
}

func TestManualOSBeatsSuggestion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", id, inventory.Patch{OS: ptr("Cisco IOS 12.2")}); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 0 && g[0].OS != "" {
		t.Errorf("a person's OS must hide the OS suggestion: %+v", g)
	}
}

// nakedDevice is a found device that nothing states a maker, model, system or type of.
func (e *env) nakedDevice(mac, ip string) string {
	e.t.Helper()
	e.record(observe.Observation{AssetHint: observe.AssetHint{MAC: mac, IP: mustAddr(ip)}, Field: observe.MAC, Value: mac, Source: observe.Passive, Confidence: 0.5})
	return e.idOf(ip)
}

// Confirm is the identity editor: the same request to the same route; the server cannot tell it from typing. Every field a suggestion
// offers (maker, model, system with a version, type) is confirmed as the person would type it.
func TestConfirmEqualsTyping(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
	a := e.nakedDevice("52:54:00:76:6d:30", "192.0.2.30")
	e.tick(time.Minute)
	b := e.nakedDevice("52:54:00:76:6d:31", "192.0.2.31")
	for _, m := range []string{"52:54:00:76:6d:30"} {
		e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysMDNS, MAC: m, Text: "model=MacBookPro18,3", HeardAt: e.now},
			observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysMDNS, MAC: m, Text: "osxvers=22", HeardAt: e.now})
	}
	sg := e.suggestions(a)
	if len(sg) != 1 || sg[0].Vendor != "Apple" || sg[0].Model == "" || sg[0].Type != "laptop" || sg[0].OS != "Apple Mac OS X 13.0" || !sg[0].OSConfirmable {
		t.Fatalf("%+v", sg)
	}
	e.e1(a, sg[0])
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", b, inventory.Patch{Vendor: ptr(sg[0].Vendor), Model: ptr(sg[0].Model), OS: ptr(sg[0].OS), Kind: ptr("laptop")}); err != nil {
		t.Fatal(err)
	}
	read := func(id string) string {
		d, err := e.svc.Detail(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := e.svc.MatchInput(e.ctx(), id)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		c := d.Asset.OSCorrection
		return fmt.Sprintf("vendor=%s/%s model=%s/%s os=%s/%s kind=%s/%s matchModel=%q manualOS=%q osc=%v by=%v sugg=%d", d.Asset.Vendor.Value, d.Asset.Vendor.Source, d.Asset.Model.Value, d.Asset.Model.Source,
			d.Asset.OS.Value, d.Asset.OS.Source, d.Asset.Kind, *d.Asset.KindSource, m.Model, m.ManualOS, c != nil, strings.Contains(m.OSCorrection, "op@example.com set the OS to "+sg[0].OS), len(d.Suggestions))
	}
	if x, y := read(a), read(b); x != y {
		t.Errorf("Confirm and typing differ:\n confirm %s\n typing  %s", x, y)
	}
	for _, act := range []string{"inventory.set_kind", "inventory.set_vendor", "inventory.set_model", "inventory.correct_os"} {
		if n := countOf(e.auditActions(), act); n != 2 {
			t.Errorf("%s audit rows = %d, want 2 (one each)", act, n)
		}
	}
	// and what was confirmed is gone from the page: a person's value is held
	if g := e.suggestions(a); len(g) != 0 {
		t.Errorf("a confirmed suggestion stays: %+v", g)
	}
}

// e1 confirms suggestion sg of device id the way the page does: PATCH with the fields the suggestion offers that can be confirmed.
func (e *env) e1(id string, sg inventory.Suggestion) {
	e.t.Helper()
	p := inventory.Patch{}
	if sg.OS != "" && sg.OSConfirmable {
		p.OS = &sg.OS
	}
	if sg.Type != "" {
		p.Kind = &sg.Type
	}
	if sg.Vendor != "" {
		p.Vendor = &sg.Vendor
	}
	if sg.Model != "" {
		p.Model = &sg.Model
	}
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", id, p); err != nil {
		e.t.Fatal(err)
	}
}

// A person's maker and model: validated at the boundary, one statement per field that outranks the sources, "" clears, one audit row
// each, and the model is what matching reads.
func TestPatchVendorAndModel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.40") // its maker is a source's (a card), its model nobody's
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: mustAddr("192.0.2.40")}, Field: observe.Model, Value: "EX2200", Source: observe.SNMP, Confidence: 0.9})
	for _, bad := range []string{"<b>x</b>", strings.Repeat("m", 101), "a\x00b", "a\u202eb"} {
		wantAPIError(t, e.svc.PatchDevice(e.ctx(), "op@example.com", id, inventory.Patch{Model: ptr(bad)}), 400, "bad_model")
		wantAPIError(t, e.svc.PatchDevice(e.ctx(), "op@example.com", id, inventory.Patch{Vendor: ptr(bad)}), 400, "bad_vendor")
	}
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", id, inventory.Patch{Vendor: ptr("  Juniper Networks "), Model: ptr("EX4300-48T")}); err != nil {
		t.Fatal(err)
	}
	d, err := e.svc.Detail(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Asset.Vendor.Value != "Juniper Networks" || d.Asset.Vendor.Source != "manual" || d.Asset.Model.Value != "EX4300-48T" || d.Asset.Model.Source != "manual" {
		t.Fatalf("%+v %+v", d.Asset.Vendor, d.Asset.Model)
	}
	// the device states EX2200 over SNMP: its own statement keeps deciding what matching reads, and the person is named
	if m, ok, err := e.svc.MatchInput(e.ctx(), id); err != nil || !ok || m.Model != "EX2200" || !strings.Contains(m.ModelCorrection, "set the model to EX4300-48T") || !strings.Contains(m.ModelCorrection, "the device states EX2200, which decides") {
		t.Errorf("matching reads %q (%q) %v %v", m.Model, m.ModelCorrection, ok, err)
	}
	// the SNMP answer that states another model is a difference to Use or Keep (INV-47), the person's value still stands
	if len(d.DetectedDiffers) != 1 || d.DetectedDiffers[0].Field != "model" || d.DetectedDiffers[0].Detected != "EX2200" || d.DetectedDiffers[0].Entered != "EX4300-48T" {
		t.Errorf("differences %+v", d.DetectedDiffers)
	}
	// the same value again writes nothing; "" clears back to what the sources read
	n := countOf(e.auditActions(), "inventory.set_model")
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", id, inventory.Patch{Model: ptr("EX4300-48T")}); err != nil || countOf(e.auditActions(), "inventory.set_model") != n {
		t.Errorf("the same model again: %v, audit %d -> %d", err, n, countOf(e.auditActions(), "inventory.set_model"))
	}
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", id, inventory.Patch{Model: ptr(""), Vendor: ptr("")}); err != nil {
		t.Fatal(err)
	}
	d, _ = e.svc.Detail(e.ctx(), id)
	if d.Asset.Model.Value != "EX2200" || d.Asset.Model.Source != "snmp" || d.Asset.Vendor.Source == "manual" || len(d.DetectedDiffers) != 0 {
		t.Errorf("cleared: %+v %+v %+v", d.Asset.Model, d.Asset.Vendor, d.DetectedDiffers)
	}
	if !has(e.auditActions(), "inventory.clear_model") || !has(e.auditActions(), "inventory.clear_vendor") || !has(e.auditActions(), "inventory.set_vendor") {
		t.Errorf("audit %v", e.auditActions())
	}
}

// The maker read from the enterprise number of a device's object id, for every SNMP device, offered with its own source.
func TestMakerFromTheObjectID(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
	id := e.nakedDevice("52:54:00:76:6d:50", "192.0.2.50")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: id, Text: "1.3.6.1.4.1.12356.101.1.1", HeardAt: e.now})
	g := e.suggestions(id)
	// the table names the maker and the product line of the FortiGate tree: "Likely", the line information only
	if len(g) != 1 || g[0].SourceKind != "sysobjid" || g[0].Vendor != "Fortinet" || g[0].Family != "FortiGate" || g[0].OS != "" || g[0].Certainty != 0.9 {
		t.Fatalf("%+v", g)
	}
	// a number the table has no row for gives the registrant's name, "Possibly"
	r := e.nakedDevice("52:54:00:76:6d:52", "192.0.2.52")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: r, Text: "1.3.6.1.4.1.171.10.113.1.1", HeardAt: e.now})
	if g := e.suggestions(r); len(g) != 1 || g[0].Vendor == "" || g[0].Family != "" || g[0].Certainty != 0.6 {
		t.Errorf("a number without a row: %+v", g)
	}
	// with a description too, the description's reading has its own card and the maker stays the object id's
	e.say(e.snmpSays(id, ciscoText)...)
	// (the description's own maker claims the field first: a field is shown once)
	// (and the object id's card keeps the product line, which is information and which no other card names)
	if g := e.suggestions(id); len(g) != 2 || g[0].SourceKind != "sysdescr" || g[0].OS != ciscoOS || g[0].Vendor != "Cisco" || g[1].SourceKind != "sysobjid" || g[1].Vendor != "" || g[1].Family != "FortiGate" {
		t.Errorf("%+v", g)
	}
	// an SNMP agent's number says nothing of the maker
	b := e.nakedDevice("52:54:00:76:6d:51", "192.0.2.51")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: b, Text: "1.3.6.1.4.1.8072.3.2.10", HeardAt: e.now})
	if g := e.suggestions(b); len(g) != 0 {
		t.Errorf("net-snmp's number gave a maker: %+v", g)
	}
}

// A family without a version is told apart: shown, not confirmable as an OS.
func TestOSFamilyIsInformation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice("52:54:00:76:6d:60", "192.0.2.60")
	e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysMDNS, MAC: "52:54:00:76:6d:60", Text: "model=MacBookPro18,3", HeardAt: e.now})
	g := e.suggestions(id)
	if len(g) != 1 || g[0].OS != "Apple Mac OS X" || g[0].OSConfirmable {
		t.Errorf("%+v", g)
	}
}

func TestSaysFromBeforeTheRetentionAreDropped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.70")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysDescr, Device: id, Text: ciscoText, HeardAt: e.now.Add(-inventory.SaysTTL - time.Hour)})
	if n := e.count(`SELECT count(*) FROM inv_says`); n != 0 || e.svc.SaysStats().Dropped != 1 {
		t.Errorf("a text older than the retention was kept: %d rows, %+v", n, e.svc.SaysStats())
	}
}

// When one text of a device expires and another stays, what was read together is read again from what is left.
func TestExpiryReadsTheRestAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
	id := e.nakedDevice("52:54:00:76:6d:70", "192.0.2.70")
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: id, Text: "1.3.6.1.4.1.12356.101.1.1", HeardAt: e.now})
	e.tick(inventory.SaysTTL - time.Hour)
	e.say(e.snmpSays(id, ciscoText)...)
	e.tick(2 * time.Hour) // the object id is now 30 days and an hour old, the description is not
	if err := e.svc.PruneSays(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 1 || g[0].SourceKind != "sysdescr" || g[0].Vendor != "Cisco" {
		t.Errorf("%+v", g)
	}
	if e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = 'sysobjid'`, id) != 0 {
		t.Error("the expired object id's reading stays")
	}
}

func TestDismissSurvivesRevision(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	if err := e.svc.DismissSuggestion(e.ctx(), "op@example.com", id, "sysdescr"); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 0 {
		t.Fatalf("dismissed: %+v", g)
	}
	// a new revision of the data reads the kept texts again: the decision holds
	if err := e.db.Write(e.ctx(), func(tx dbTx) error {
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('pass:says', 'old-revision', '2026-01-01T00:00:00.000Z', 'system')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RecogPass(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, id) == 0 {
		t.Fatal("the pass lost the reading")
	}
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("a dismissal must survive a new revision: %+v", g)
	}
	// Not this is of the system, not of one version of it (the shared rejection keys an OS by its name, INV-67): another version
	// stays dismissed, which a person corrects with the OS editor; another system is a new suggestion
	e.tick(time.Minute)
	e.say(e.snmpSays(id, strings.Replace(ciscoText, "15.0(2)SE11", "15.2(7)E3", 1))...)
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("another version of a dismissed system is suggested: %+v", g)
	}
	e.tick(time.Minute)
	e.say(e.snmpSays(id, nxosText)...)
	if g := e.suggestions(id); len(g) != 1 || !strings.Contains(g[0].OS, "NX-OS") {
		t.Errorf("a different value is a new suggestion: %+v", g)
	}
	wantAPIError(t, e.svc.DismissSuggestion(e.ctx(), "op@example.com", id, "mdns"), 404, "not_found")
	wantAPIError(t, e.svc.DismissSuggestion(e.ctx(), "op@example.com", "no-such-device", "sysdescr"), 404, "not_found")
}

// A person who only meant "wrong version" uses the OS editor: Not this hid every version of the system, but what the person types is
// the device's OS whatever was dismissed, and it is the person's (manual), which outranks every source.
func TestWrongVersionIsAPersonEditAfterNotThis(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	if err := e.svc.DismissSuggestion(e.ctx(), "op@example.com", id, "sysdescr"); err != nil {
		t.Fatal(err)
	}
	const right = "Cisco IOS 15.2(7)E3"
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", id, inventory.Patch{OS: ptr(right)}); err != nil {
		t.Fatal(err)
	}
	d, err := e.svc.Detail(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Asset.OS == nil || d.Asset.OS.Value != right || d.Asset.OS.Source != "manual" {
		t.Fatalf("the person's version must be the device's OS: %+v", d.Asset.OS)
	}
	m, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok || m.ManualOS != right {
		t.Fatalf("matching must read the person's version: ok=%v err=%v manual=%q", ok, err, m.ManualOS)
	}
}

func TestRecogOffIsInert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	if err := e.svc.SetRecogEnabled(e.ctx(), "adm@example.com", false); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("off: suggestions still shown: %+v", g)
	}
	before := e.count(`SELECT count(*) FROM inv_says`)
	e.tick(time.Minute)
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: id, Text: "1.3.6.1.4.1.9.1.1208", HeardAt: e.now})
	if n := e.count(`SELECT count(*) FROM inv_says`); n != before {
		t.Errorf("off: a text was kept (%d -> %d)", before, n)
	}
	if need, err := e.svc.RecogPassNeeded(e.ctx(), "snmp"); err != nil || need {
		t.Errorf("off: a pass is asked for: %v %v", need, err)
	}
	if err := e.svc.SetRecogEnabled(e.ctx(), "adm@example.com", true); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(id); len(g) != 1 {
		t.Errorf("on again: the kept reading shows: %+v", g)
	}
	if n := countOf(e.auditActions(), "inventory.suggestions_switch"); n != 2 {
		t.Errorf("audit rows %d", n)
	}
}

func TestDenyListIsHonoured(t *testing.T) {
	t.Parallel()
	base, err := recog.Load()
	if err != nil {
		t.Fatal(err)
	}
	m := fstest.MapFS{}
	if err := fs.WalkDir(recogdata.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(recogdata.Files, p)
		m[p] = &fstest.MapFile{Data: b}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fp, _ := base.Read(recog.SNMPSysDescr, ciscoText)
	m["deny.txt"] = &fstest.MapFile{Data: []byte(fp.ID + "\n")}
	denied, err := recog.LoadFS(m)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(c *inventory.Config) { c.Recog = denied })
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("a denied fingerprint is read: %+v", g)
	}
	// the same reading is shown under data that does not deny it: the deny list is a read-time check
	e2 := newEnv(t)
	id2 := e2.foundDevice(vmCard1, "192.0.2.10")
	e2.say(e2.snmpSays(id2, ciscoText)...)
	if len(e2.suggestions(id2)) != 1 {
		t.Error("control: no suggestion")
	}
}

func TestSaysKindRoleBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	for _, k := range observe.SaysKinds() {
		for _, role := range []observe.SaysRole{observe.SaysFromSNMP, observe.SaysFromPassive, observe.SaysFromScan} {
			e.tick(time.Second)
			x := observe.Says{Role: role, Kind: k, Device: id, MAC: vmCard1, Text: "model=MacBookPro18,3", HeardAt: e.now}
			if k == observe.SaysSysObjID {
				x.Text = "1.3.6.1.4.1.9.1.1208"
			}
			if k == observe.SaysWebUA {
				x.Text = "Linux" // the only texts of the kind are the family tokens
			}
			before := e.svc.SaysStats().Dropped
			e.say(x)
			dropped := e.svc.SaysStats().Dropped - before
			if allowed := observe.SaysAllowed(k, role); allowed == (dropped != 0) {
				t.Errorf("kind %s from %s: allowed %v but dropped %d", k, role, allowed, dropped)
			}
			if wrong := e.wrongRoleRows(); wrong != "" {
				t.Errorf("kept from a role that may not send the kind: %s", wrong)
			}
		}
	}
	// a passive text names the card, never a device: an unknown card makes no device
	before := e.count(`SELECT count(*) FROM inv_asset`)
	e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysMDNS, MAC: "02:00:00:aa:bb:cc", Text: "model=MacBookPro18,3", HeardAt: e.now})
	if n := e.count(`SELECT count(*) FROM inv_asset`); n != before {
		t.Errorf("a text made a device")
	}
}

func TestLongSysDescrNotTruncatedIntoAVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	long := ciscoText + strings.Repeat(" padding", 30)
	e.say(e.snmpSays(id, long)...)
	if n := e.count(`SELECT count(*) FROM inv_says`); n != 0 {
		t.Errorf("a text at the cap was kept")
	}
	if e.svc.SaysStats().TooLong != 1 {
		t.Errorf("stats %+v", e.svc.SaysStats())
	}
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("a possibly cut text was read: %+v", g)
	}
	// a sender that cut a text to its limit says so, whatever length is left: a text of 199 bytes after the cut is no more whole
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysDescr, Device: id, Text: ciscoText, HeardAt: e.now, Cut: true})
	if n := e.count(`SELECT count(*) FROM inv_says`); n != 0 || e.svc.SaysStats().TooLong != 2 {
		t.Errorf("a text marked cut was kept (%d rows, stats %+v)", n, e.svc.SaysStats())
	}
}

func TestSaysTTLAndDeviceDelete(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(a, ciscoText)...)
	e.tick(inventory.SaysTTL / 2)
	b := e.foundDevice(vmCard2, "192.0.2.11")
	e.say(e.snmpSays(b, ciscoText)...)
	e.tick(inventory.SaysTTL/2 + time.Hour) // a's text is 30 days and an hour old, b's 15
	if err := e.svc.PruneSays(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, a) != 0 || e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, a) != 0 {
		t.Error("the expired text and reading stay")
	}
	if e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, b) != 1 {
		t.Error("the fresh text went")
	}
	if !has(e.auditActions(), "inventory.says_pruned") {
		t.Error("no audit row for the deletion")
	}
	if err := e.svc.DeleteDevice(e.ctx(), admin, b, ""); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"inv_says", "inv_recog", "inv_recog_dismissed"} {
		if n := e.count(`SELECT count(*) FROM ` + tbl); n != 0 {
			t.Errorf("%s keeps %d rows of a deleted device", tbl, n)
		}
	}
}

// An old suggestion does not exist: a reading older than 30 days is not shown even before the job removes it.
func TestSuggestionOlderThanTheTTLIsNotShown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(e.snmpSays(id, ciscoText)...)
	e.tick(inventory.SaysTTL + time.Hour)
	if g := e.suggestions(id); len(g) != 0 {
		t.Errorf("a stale suggestion is shown: %+v", g)
	}
}

func TestSaysCapPerKind(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	for i := 0; i < 5; i++ {
		e.tick(time.Minute)
		e.say(e.snmpSays(id, fmt.Sprintf("%s build %d", ciscoText, i))...)
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'sysdescr'`, id); n != 2 {
		t.Errorf("%d sysdescr rows, want the cap of 2", n)
	}
	// a text of one kind never evicts another kind's
	e.say(observe.Says{Role: observe.SaysFromSNMP, Kind: observe.SaysSysObjID, Device: id, Text: "1.3.6.1.4.1.9.1.1208", HeardAt: e.now})
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, id); n != 3 {
		t.Errorf("%d rows", n)
	}
}

// The path of a merge, a split and a delete: a reading never outlives its text, and follows the card that said it.
func TestSuggestionFollowsMergeAndSplit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	kept := e.foundDevice(vmCard1, "192.0.2.10")
	e.tick(time.Minute)
	gone := e.foundDevice(vmCard2, "192.0.2.11")
	// the card of `gone` said its text (passive role, by MAC); the kept device has none
	e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysMDNS, MAC: vmCard2, Text: "model=MacBookPro18,3", HeardAt: e.now})
	if g := e.suggestions(gone); len(g) != 1 || !strings.Contains(g[0].Model, "MacBook Pro") {
		t.Fatalf("passive text by MAC: %+v", g)
	}
	if err := e.svc.Merge(e.ctx(), admin, kept, gone); err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(kept); len(g) != 1 || !strings.Contains(g[0].Model, "MacBook Pro") {
		t.Errorf("a merge must give the kept device the texts and readings: %+v", g)
	}
	if e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, gone) != 0 {
		t.Error("the merged-away device keeps readings")
	}
	nw, err := e.svc.Split(e.ctx(), admin, kept, vmCard2)
	if err != nil {
		t.Fatal(err)
	}
	if g := e.suggestions(nw); len(g) != 1 {
		t.Errorf("a split gives the card's text to its device: %+v", g)
	}
	if g := e.suggestions(kept); len(g) != 0 {
		t.Errorf("a split takes the card's reading from the kept device: %+v", g)
	}
	if e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, kept) != 0 {
		t.Error("the kept device keeps the card's text")
	}
}

// A DHCP vendor class is read and never kept: no row of inv_says, the reading carries the card.
func TestDHCPVendorClassIsReadNeverKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	e.say(observe.Says{Role: observe.SaysFromPassive, Kind: observe.SaysDHCPVendor, MAC: vmCard1, Text: "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456;Loc=Print Room", HeardAt: e.now})
	if n := e.count(`SELECT count(*) FROM inv_says`); n != 0 {
		t.Errorf("the vendor class was kept (%d rows)", n)
	}
	for _, tbl := range []string{"inv_says", "inv_recog"} {
		rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT * FROM `+tbl)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			_ = rows.Scan(ptrs...)
			if s := fmt.Sprint(vals...); strings.Contains(s, "ABC123456") || strings.Contains(s, "Print Room") {
				t.Errorf("%s holds the serial or the location: %v", tbl, vals)
			}
		}
		_ = rows.Close()
	}
	g := e.suggestions(id)
	if len(g) != 1 || g[0].Model != "C405" || g[0].Type != "printer" {
		t.Errorf("suggestion %+v", g)
	}
}

func TestRecogPassIsResumableAndIdempotent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := 0; i < 3; i++ {
		e.tick(time.Minute)
		id := e.foundDevice(fmt.Sprintf("52:54:00:76:6d:%02x", 0x10+i), fmt.Sprintf("192.0.2.%d", 20+i))
		e.say(e.snmpSays(id, ciscoText)...)
	}
	snapshot := func() string {
		rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT asset_id, kind, field, value, fp, certainty, text_at FROM inv_recog ORDER BY 1, 2, 3`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var b strings.Builder
		for rows.Next() {
			var a, k, f, v, fp, at string
			var c float64
			_ = rows.Scan(&a, &k, &f, &v, &fp, &c, &at)
			fmt.Fprintln(&b, a, k, f, v, fp, c, at)
		}
		return b.String()
	}
	before := snapshot()
	need, err := e.svc.RecogPassNeeded(e.ctx(), "says")
	if err != nil || !need {
		t.Fatalf("a first run needs a pass: %v %v", need, err)
	}
	for i := 0; i < 2; i++ { // an interrupted pass starts over: the readings are replaced, never added to
		if err := e.svc.RecogPass(e.ctx()); err != nil {
			t.Fatal(err)
		}
		if got := snapshot(); got != before {
			t.Fatalf("pass %d changed the readings:\n%s\nwas\n%s", i, got, before)
		}
	}
	if need, _ := e.svc.RecogPassNeeded(e.ctx(), "says"); need {
		t.Error("the pass is still needed after it ran")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// Whatever text reaches the intake, the box neither panics nor keeps a row that breaks the table's rules.
func FuzzSaysIntake(f *testing.F) {
	for _, s := range []string{ciscoText, "", "model=MacBookPro18,3", "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456", "\x00", strings.Repeat("Z", 199), strings.Repeat("Z", 200), "osxvers=22"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		e := newEnv(t)
		id := e.foundDevice(vmCard1, "192.0.2.10")
		for _, k := range observe.SaysKinds() {
			role := observe.SaysRoleOf(k)
			if err := e.svc.RecordSays(e.ctx(), []observe.Says{{Role: role, Kind: k, Device: id, MAC: vmCard1, Text: text, HeardAt: e.now}}); err != nil {
				t.Fatalf("kind %s: %v", k, err)
			}
		}
		if n := e.count(`SELECT count(*) FROM inv_says WHERE length(text) >= 200 OR text LIKE '%Ser=%'`); n != 0 {
			t.Fatalf("a kept text is over the cap or holds a serial key")
		}
		_ = e.suggestions(id)
	})
}
