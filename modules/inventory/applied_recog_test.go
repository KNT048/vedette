package inventory

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

// recogEnv is an applier env that runs the box's own gate table and reads real texts through the product's path (RecordSays).
func newRecogEnv(t *testing.T) *applierEnv {
	t.Helper()
	e := newApplierEnv(t)
	e.svc.gates = appliedGates
	return e
}

func (e *applierEnv) snmp(id, descr string) {
	e.t.Helper()
	if err := e.svc.RecordSays(e.t.Context(), []observe.Says{{Role: observe.SaysFromSNMP, Kind: observe.SaysSysDescr, Device: id, Text: descr, HeardAt: e.now}}); err != nil {
		e.t.Fatal(err)
	}
}

// readingRow keeps one Recog reading with its value (field: vendor, model, os, hint).
func (e *applierEnv) readingRow(id, kind, field, value, fp string) {
	e.t.Helper()
	e.exec(`INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, ?, ?, ?, '', ?, 0.9, ?6, ?6)`, id, kind, field, value, fp, e.ts())
}

func (e *applierEnv) applyRecog(id string) {
	e.t.Helper()
	if err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error { return e.svc.applyRecog(e.t.Context(), tx, id) }); err != nil {
		e.t.Fatal(err)
	}
}

const aristaText = "Arista Networks EOS version 4.15.3F running on an Arista Networks DCS-7050TX-128"

// The box's own SNMP read gives the maker and the model; its type stays a suggestion (no real device yet). The page reads them as the
// device's identity, not confirmed, while its folded columns (what matching reads) stay empty.
func TestRecogSysdescrApplies(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"vendor=Arista", "model=DCS-7050TX-128"}) {
		t.Fatalf("applied = %v", got)
	}
	id, err := e.svc.EffectiveIdentity(t.Context(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	if id.Vendor == nil || !id.Vendor.Applied || id.Vendor.Source != "recog" || id.Model == nil || id.Model.Value != "DCS-7050TX-128" || id.Kind != nil {
		t.Errorf("effective = %+v %+v %+v", id.Vendor, id.Model, id.Kind)
	}
	if e.count(`SELECT count(*) FROM inv_asset WHERE id = 'a1' AND vendor IS NULL AND model IS NULL AND kind = 'unknown'`) != 1 {
		t.Error("the folded identity changed")
	}
	if e.audits("inventory.identity_applied") != 1 {
		t.Errorf("audits = %d", e.audits("inventory.identity_applied"))
	}
	e.snmp("a1", aristaText) // heard again: no new audit row
	if e.audits("inventory.identity_applied") != 1 {
		t.Errorf("a text heard again wrote an audit row")
	}
	// a model that fails the model gate stays a suggestion (no digit: a product family, not a model)
	e.device("a2", "", "", "")
	e.snmp("a2", "USW-Flex 5.76.7.13442")
	if e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = 'a2' AND field = 'model' AND value = 'USW-Flex'`) != 1 {
		t.Fatal("Recog read no model, the check proves nothing")
	}
	if got := e.applied("a2", SourceRecog); slices.ContainsFunc(got, func(v string) bool { return strings.HasPrefix(v, "model=") }) {
		t.Errorf("a model that fails the gate applied: %v", got)
	}
}

// The kinds the gate table keeps as suggestions apply nothing, whatever they read.
func TestSuggestOnlyKindsNeverApply(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	for _, k := range []string{"cdp", "upnpdesc", "httpserver", "ssdpserver", "rtspserver", "httprealm", "dhcp60"} {
		id := "d-" + k
		e.device(id, "", "", "")
		e.readingRow(id, k, "vendor", "Acme", k+"-fp")
		e.readingRow(id, k, "model", "AX-100", k+"-fp")
		e.readingRow(id, k, "hint", "printer", k+"-fp")
		e.applyRecog(id)
		if got := e.applied(id, SourceRecog); len(got) != 0 {
			t.Errorf("%s applied %v", k, got)
		}
	}
	e.device("w", "", "", "")
	e.readingRow("w", "webua", "os", "Linux", "webua:family")
	e.readingRow("w", "sysdescr", "os", "Juniper Junos OS 15.1R7.9", "fp1")
	e.applyRecog("w")
	if got := e.applied("w", SourceRecog); len(got) != 0 {
		t.Errorf("an OS applied: %v", got)
	}
}

// The model gate: the strings it was measured on (MEASURE: 2,207 real SNMP answers).
func TestModelGateV2(t *testing.T) {
	t.Parallel()
	for _, m := range []string{"DCS-7050TX-128", "DGS-1210-28P", "DCP-T720DW", "GXP1610", "ex4200-48t", "SuperStack 3", "B3460dn", "RB760iGS"} {
		if !recogModelOK(m, nil) {
			t.Errorf("%q refused", m)
		}
	}
	for _, m := range []string{"RB760iGS 7.25.2", "WC", "JL658A 6300M 24SFP+ 4SFP56 Swc", "8Gb SAN Switch", "10Base-T/100Base-TX/1000Base-T Print Server",
		"SRX240B gsm-fw", "ABCD", "1234", "AX1", "HL-L2350DW series", "SuperStack 3 Switch", "DES-3526 2.6"} {
		if recogModelOK(m, nil) {
			t.Errorf("%q passed", m)
		}
	}
	if recogModelOK("S5720", []string{"Huawei Versatile Routing Platform Software ... Quidway S5720 Series"}) {
		t.Error("a range the text calls a series passed")
	}
}

// A system vendor's name on generic PC hardware is not the maker (Solaris on i86pc, TrueNAS on an Intel board); a maker the text
// names as the hardware's is.
func TestGenericHardwareGivesNoMaker(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	for id, text := range map[string]string{
		"solaris": "SunOS hostname 5.11 11.3 i86pc",
		"truenas": "TrueNAS-11.2-U7 (b088e78e8d). Hardware: amd64 Intel(R) Xeon(R) CPU E5-2620 v2 @ 2.10GHz running at 2100. Software: FreeBSD 11.2-STABLE (revision 199506)",
	} {
		e.device(id, "", "", "")
		e.snmp(id, text)
		if n := e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ? AND field = 'vendor'`, id); n == 0 {
			t.Fatalf("%s: Recog read no maker, the test proves nothing", id)
		}
		for _, v := range e.applied(id, SourceRecog) {
			if v[:7] == "vendor=" {
				t.Errorf("%s: %s", id, v)
			}
		}
	}
	// the enterprise number of such a box names who wrote its system, not who built it
	e.device("sol2", "", "", "")
	e.readingRow("sol2", "sysobjid", "vendor", "Oracle", "pen:42")
	e.text("sol2", "SunOS - 5.11 11.3 i86pc")
	e.applyRecog("sol2")
	if got := e.applied("sol2", SourceRecog); len(got) != 0 {
		t.Errorf("an enterprise number on generic hardware applied %v", got)
	}
}

// The field form of the deny list: a JetDirect card's firmware code is never applied as the printer's model; its maker is, and the
// model stays a suggestion.
func TestFieldDenyList(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("p1", "", "", "")
	e.snmp("p1", "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD149,EEPROM JOL25090080,CIDATE 06/17/2025")
	if got := e.applied("p1", SourceRecog); !slices.Equal(got, []string{"vendor=HP"}) {
		t.Errorf("applied = %v", got)
	}
	if e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = 'p1' AND field = 'model' AND value = 'JD149'`) != 1 {
		t.Error("the model is no longer read (it stays a suggestion)")
	}
}

// Two kinds of text that name another maker, model or type apply none of that field; the same value in two spellings applies.
func TestKindsDisagreeApplyNothing(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.readingRow("a1", "sysdescr", "vendor", "Juniper", "fp1")
	e.readingRow("a1", "sysdescr", "model", "EX4200-48T", "fp1")
	e.readingRow("a1", "lldp", "vendor", "Juniper Networks", "fp2")
	e.readingRow("a1", "lldp", "model", "EX4300-48T", "fp2")
	e.readingRow("a1", "lldp", "hint", "switch", "fp2")
	e.readingRow("a1", "mdns", "hint", "printer", "fp3")
	e.applyRecog("a1")
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"vendor=Juniper"}) {
		t.Errorf("applied = %v", got)
	}
}

// A model or type heard on the network applies only with the maker, which the card check reads: a text another machine sent under the
// device's card applies nothing; a Wi-Fi module's card does not block the printer's own maker.
func TestHeardTextAppliesOnlyWithItsMaker(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("m1", "", "", "")
	e.readingRow("m1", "mdns", "model", "DCP-T720DW", "fp1")
	e.readingRow("m1", "mdns", "hint", "printer", "fp1")
	e.applyRecog("m1")
	if got := e.applied("m1", SourceRecog); len(got) != 0 {
		t.Errorf("a heard model without its maker applied %v", got)
	}
	for card, want := range map[string]int{fuguiCard: 3, juniperCard: 0} {
		id := "p-" + card
		e.device(id, card, "", "")
		e.readingRow(id, "mdns", "vendor", "Brother", "fp1")
		e.readingRow(id, "mdns", "model", "DCP-T720DW", "fp1")
		e.readingRow(id, "mdns", "hint", "printer", "fp1")
		e.applyRecog(id)
		if got := e.applied(id, SourceRecog); len(got) != want {
			t.Errorf("card %s: applied %v", card, got)
		}
	}
}

// The Recog switch: off withdraws every value Recog applied, on every device (one audit row with the count); on applies them again
// at once from the kept readings and has the texts read again.
func TestRecogOffWithdrawsAndOnAppliesAgain(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	for _, id := range []string{"a1", "a2"} {
		e.device(id, "", "", "")
		e.snmp(id, aristaText)
	}
	if err := e.svc.SetRecogEnabled(t.Context(), "op@example.test", false); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_applied`); n != 0 {
		t.Fatalf("%d values left after the switch went off", n)
	}
	if e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.identity_withdrawn' AND detail LIKE '%from 2 devices%'`) != 1 {
		t.Error("no audit row with the count")
	}
	e.applyRecog("a1") // a pass while off applies nothing
	if n := e.count(`SELECT count(*) FROM inv_identity_applied`); n != 0 {
		t.Error("Recog applied while off")
	}
	e.exec(`INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('pass:says', 'r1', ?1, 'system') ON CONFLICT (key) DO NOTHING`, e.ts())
	if err := e.svc.SetRecogEnabled(t.Context(), "op@example.test", true); err != nil {
		t.Fatal(err)
	}
	e.svc.WaitRecogPasses()
	for _, id := range []string{"a1", "a2"} {
		if got := e.applied(id, SourceRecog); len(got) != 2 {
			t.Errorf("%s after on: %v", id, got)
		}
	}
	if e.count(`SELECT count(*) FROM inv_recog_state WHERE key = 'pass:says'`) != 0 {
		t.Error("on did not ask for a pass of the texts")
	}
}

// matchAsks records the events that ask findings to read a device again (a match or a software change).
type matchAsks struct {
	db   *store.DB
	mu   sync.Mutex
	asks []string
}

func (m *matchAsks) AddTx(_ context.Context, tx *sql.Tx, e Event) error {
	a, _ := e.Data.(AssetEvent)
	if e.Name == EventSoftwareChanged || e.Name == EventMatchChanged || a.Match {
		m.db.AfterCommit(tx, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.asks = append(m.asks, e.Name+" "+a.AssetID)
		})
	}
	return nil
}

// The identification switch changes nothing findings matches on (the census of outcomes leaves its route out on this): applying
// Recog's values, switching it off (every value withdrawn) and on again (every value applied again) ask no device to be matched.
func TestRecogSwitchAsksNoMatch(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	asks := &matchAsks{db: e.db}
	e.svc.events = asks
	for _, id := range []string{"a1", "a2"} {
		e.device(id, "", "", "")
		e.snmp(id, aristaText)
	}
	e.readingRow("a2", "lldp", "hint", "switch", "fp-kind")
	e.applyRecog("a2")
	if n := e.count(`SELECT count(*) FROM inv_identity_applied WHERE source = 'recog'`); n != 5 {
		t.Fatalf("%d values applied, want the maker and model of both and a2's type", n)
	}
	for _, on := range []bool{false, true} {
		if err := e.svc.SetRecogEnabled(t.Context(), "op@example.test", on); err != nil {
			t.Fatal(err)
		}
		e.svc.WaitRecogPasses()
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_applied WHERE source = 'recog'`); n != 5 {
		t.Errorf("%d values after off and on, want 5", n)
	}
	asks.mu.Lock()
	defer asks.mu.Unlock()
	if len(asks.asks) != 0 {
		t.Errorf("the switch asked findings to match: %v", asks.asks)
	}
}

// A person's Not this withdraws the value at once; Undo applies it again at once (the readings are still there).
func TestNotThisAndUndoApplyAtOnce(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "model", "DCS-7050TX-128", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"vendor=Arista"}) {
		t.Errorf("after Not this: %v", got)
	}
	e.snmp("a1", aristaText) // heard again: still not applied
	if got := e.applied("a1", SourceRecog); len(got) != 1 {
		t.Errorf("a rejected value came back: %v", got)
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "a1", "model", "DCS-7050TX-128", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); len(got) != 2 {
		t.Errorf("after Undo: %v", got)
	}
}

// An upgrade that changes the gate table reads the texts again once (the pass's revision holds the table), and the pass applies.
func TestRecogPassFollowsTheGateTable(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	if err := e.svc.RecogPassDone(t.Context(), "says"); err != nil {
		t.Fatal(err)
	}
	if need, err := e.svc.RecogPassNeeded(t.Context(), "says"); err != nil || need {
		t.Fatalf("needed %v %v", need, err)
	}
	e.svc.gates = gateTable{SourceRecog: {"sysdescr": suggestOnly}}
	if need, _ := e.svc.RecogPassNeeded(t.Context(), "says"); !need {
		t.Fatal("a new gate table asks for no pass")
	}
	if err := e.svc.RecogPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); len(got) != 0 {
		t.Errorf("a pass under a table that applies nothing left %v", got)
	}
	e.svc.gates = appliedGates
	if err := e.svc.RecogPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); len(got) != 2 {
		t.Errorf("the pass did not apply: %v", got)
	}
}

// A text that expires takes what Recog applied from it (the prune reads the device again).
func TestExpiredTextWithdrawsItsValues(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	e.now = e.now.Add(SaysTTL + time.Hour)
	if err := e.svc.PruneSays(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); len(got) != 0 {
		t.Errorf("values outlived their text: %v", got)
	}
}

// An applied type is display only: the device's scan policy (careful or regular) reads the folded kind, so applying "printer" to a
// device of unknown kind changes nothing of it.
func TestAppliedKindNeitherCarefulNorRegular(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	before, err := e.svc.ScanPolicy(t.Context(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	e.readingRow("a1", "mdns", "vendor", "Brother", "fp1")
	e.readingRow("a1", "mdns", "hint", "printer", "fp1")
	e.applyRecog("a1")
	if got := e.applied("a1", SourceRecog); !slices.Contains(got, "kind=printer") {
		t.Fatalf("applied = %v", got)
	}
	after, err := e.svc.ScanPolicy(t.Context(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Errorf("scan policy %+v became %+v", before, after)
	}
}

// One read of the identity for every page: the list row, its search (source:recog and the text), the device page and the export show
// what Recog applied, through the one rank (a value a source states hides it); the readers of other modules (Devices, Device,
// Detail) never see it.
func TestAppliedIdentityOnEveryPage(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	e.device("a2", "", "snmp", "Juniper Networks") // its own SNMP states the maker: Recog's maker would contradict it, nothing applies
	e.snmp("a2", aristaText)
	ctx := t.Context()
	page, err := e.svc.DevicesPage(ctx, DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range page.Items {
		switch d.ID {
		case "a1":
			if d.ShownApplied == nil || d.ShownApplied.Vendor == nil || d.ShownApplied.Vendor.Value != "Arista" || d.ShownApplied.Vendor.TextKind != "sysdescr" || !slices.Contains(d.Sources, "recog") {
				t.Errorf("a1 row: %+v sources %v", d.ShownApplied, d.Sources)
			}
		case "a2":
			if d.ShownApplied != nil || slices.Contains(d.Sources, "recog") {
				t.Errorf("a2 row: %+v sources %v", d.ShownApplied, d.Sources)
			}
		}
	}
	for _, f := range []DeviceFilter{{Sources: []string{"recog"}}, {Q: "arista"}, {Q: "DCS-7050"}} {
		got, err := e.svc.DevicesPage(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Items) != 1 || got.Items[0].ID != "a1" {
			t.Errorf("search %+v: %d rows", f, len(got.Items))
		}
	}
	d, err := e.svc.DetailPage(ctx, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if d.ShownApplied == nil || d.ShownApplied.Model == nil || d.ShownApplied.Model.Value != "DCS-7050TX-128" || d.ShownApplied.Model.ValueKey == "" {
		t.Errorf("detail applied %+v", d.ShownApplied)
	}
	r, err := e.svc.ExportCSV(ctx, "op@example.test", DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(r)
	if !strings.Contains(string(raw), ",Arista,DCS-7050TX-128,") || !strings.Contains(string(raw), "vendor: Arista; model: DCS-7050TX-128") {
		t.Errorf("export:\n%s", raw)
	}
	other, err := e.svc.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	one, _ := e.svc.Device(ctx, "a1")
	plain, _ := e.svc.Detail(ctx, "a1")
	if slices.ContainsFunc(other.Items, func(d Device) bool { return d.ShownApplied != nil }) || one.ShownApplied != nil || plain.ShownApplied != nil {
		t.Error("a reader of another module sees an applied value")
	}
}

// Each fact once per page: a field Recog applies is on the identity line, so the suggestion card does not offer it again; a field it
// only suggests (the SNMP description's type) is still offered.
func TestSuggestionLeavesOutWhatRecogApplies(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	d, err := e.svc.Detail(t.Context(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Suggestions) != 1 || d.Suggestions[0].Vendor != "" || d.Suggestions[0].Model != "" || d.Suggestions[0].Type != "switch" {
		t.Errorf("suggestions = %+v", d.Suggestions)
	}
}

// OnReapply: a source's hook is called after the write committed (it reads the undone rejection as gone), with the device of an
// undone Not this and "" for an admin's reset and the source switched on; a write that changed nothing calls nothing.
func TestOnReapplyFiresAfterCommit(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	var calls []string
	e.svc.OnReapply(SourceAI, func(_ context.Context, assetID string) {
		left := e.count(`SELECT count(*) FROM inv_identity_rejected WHERE asset_id = 'a1' AND source = 'ai'`) //nolint:contextcheck // the test's own context reads the committed state
		calls = append(calls, fmt.Sprintf("%s/%d", assetID, left))
	})
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "model", "AX100", SourceAI); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("a rejection called the hook: %v", calls)
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "a1", "model", "AX100", SourceAI); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "a1", "model", "AX100", SourceAI); err != nil { // nothing left to undo
		t.Fatal(err)
	}
	if _, err := e.svc.ResetIdentityGate(t.Context(), "op@example.test", SourceAI, "model"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetSourceOn(t.Context(), "op@example.test", SourceAI, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetSourceOn(t.Context(), "op@example.test", SourceAI, false); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a1/0", "/0", "/0"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
}

// The 5 % share is of every value the source holds now, not only the ones it first applied in the last 30 days: a box past its first
// month, its values applied on day 0 and heard again since, is weighed by all it holds (100 held: 3 Not this do not demote; 500
// held: 3 do not, 25 do).
func TestDemotionCountsWhatTheSourceHolds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		held, rejected int
		demoted        bool
	}{{100, 3, false}, {500, 3, false}, {500, 25, true}} {
		t.Run(fmt.Sprintf("%d of %d", tc.rejected, tc.held), func(t *testing.T) {
			t.Parallel()
			e := newApplierEnv(t)
			for i := range tc.held {
				id := fmt.Sprintf("d%03d", i)
				e.device(id, "", "", "")
				e.set(id, SourceRecog, val("model", fmt.Sprintf("AX%d", i), e.reading(id, "sysdescr", "fp1"), e.ts()))
			}
			e.now = e.now.Add(31 * 24 * time.Hour)
			e.exec(`UPDATE inv_recog SET text_at = ?1, derived_at = ?1`, e.ts())
			for i := range tc.held { // heard again: the same value, a fresh time
				e.set(fmt.Sprintf("d%03d", i), SourceRecog, val("model", fmt.Sprintf("AX%d", i), "sysdescr:fp1", e.ts()))
			}
			for i := range tc.rejected {
				if err := e.svc.RejectApplied(t.Context(), "op@example.test", fmt.Sprintf("d%03d", i), "model", fmt.Sprintf("AX%d", i), SourceRecog); err != nil {
					t.Fatal(err)
				}
			}
			g := e.gate(SourceRecog, "model")
			left := e.count(`SELECT count(*) FROM inv_identity_applied WHERE field = 'model'`)
			if g.Demoted != tc.demoted || g.Applied != tc.held || (!tc.demoted && left != tc.held-tc.rejected) {
				t.Errorf("gate %+v, %d models left", g, left)
			}
		})
	}
}

// A second Not this of a value already rejected changes nothing and writes no second audit row.
func TestRejectTwiceAuditsOnce(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	for range 2 {
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "model", "DCS-7050TX-128", SourceRecog); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.audits("inventory.identity_rejected"); n != 1 {
		t.Errorf("%d audit rows", n)
	}
}

// Recog's pass over every device runs one at a time: requests made while one runs make it run exactly once more.
func TestRecogPassesOneAtATime(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	// the writer is held while the requests come: the first pass waits for it, so every other request finds it running
	if err := e.db.Write(t.Context(), func(*sql.Tx) error {
		for range 5 {
			e.svc.recogReapply(t.Context(), "")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.svc.WaitRecogPasses()
	e.svc.recogBg.mu.Lock()
	runs := e.svc.recogBg.runs
	e.svc.recogBg.mu.Unlock()
	if runs != 2 {
		t.Errorf("%d passes for 5 requests during one", runs)
	}
}

// The background pass ends with the service: once its life is over, a pass applies nothing.
func TestRecogPassEndsWithTheService(t *testing.T) {
	t.Parallel()
	e := newRecogEnv(t)
	e.device("a1", "", "", "")
	e.snmp("a1", aristaText)
	e.exec(`DELETE FROM inv_identity_applied`)
	life, stop := context.WithCancel(t.Context())
	e.svc.EndWith(life)
	stop()
	e.svc.recogReapply(t.Context(), "")
	e.svc.WaitRecogPasses()
	if got := e.applied("a1", SourceRecog); len(got) != 0 {
		t.Errorf("a pass after the service ended applied %v", got)
	}
}
