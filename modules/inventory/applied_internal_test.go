package inventory

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// applierEnv is a migrated database, a service on a clock the test moves, and a gate table that applies what the tests need
// (the box's own table is TestOnlyMeasuredFieldsApply).
type applierEnv struct {
	t   *testing.T
	db  *store.DB
	svc *Service
	now time.Time
}

const (
	brotherCard = "00:1b:a9:00:00:01" // Brother industries, LTD.: a whole-device maker
	juniperCard = "00:05:85:00:00:01" // Juniper Networks
	fuguiCard   = "18:47:3d:00:00:01" // Chongqing Fugui: a Wi-Fi module
)

func newApplierEnv(t *testing.T) *applierEnv {
	t.Helper()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "inventory", FS: Migrations})
	e := &applierEnv{t: t, db: db, now: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	svc, err := New(Config{DB: db, Audit: audit.New(nil), Clock: func() time.Time { return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.WaitRecogPasses) // before the database closes
	all := map[string]gate{"vendor": gateApply, "model": gateApply, "os": gateLine, "kind": gateApply}
	svc.gates = gateTable{
		SourceRecog: {"sysdescr": all, "lldp": suggestOnly},
		SourceAI:    {"sysdescr": all, "*": {"vendor": gateApply, "model": gateApply, "os": gateNever, "kind": gateNever}},
	}
	e.svc = svc
	return e
}

func (e *applierEnv) ts() string { return store.FormatTS(e.now) }

func (e *applierEnv) exec(q string, args ...any) {
	e.t.Helper()
	if err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(e.t.Context(), q, args...); return err }); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

func (e *applierEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.db.Reader().QueryRowContext(e.t.Context(), q, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
	return n
}

// device makes a device with an optional card confirmed at its address and an optional maker of a source.
func (e *applierEnv) device(id, card, vendorSource, vendor string) {
	e.t.Helper()
	e.exec(`INSERT INTO inv_asset (id, kind, origin, first_seen, last_seen) VALUES (?1, 'unknown', 'discovered', ?2, ?2)`, id, e.ts())
	if card != "" {
		e.exec(`UPDATE inv_asset SET ip_mac = ? WHERE id = ?`, card, id)
	}
	if vendor != "" {
		e.observe(id, "vendor", vendorSource, vendor)
	}
}

// observe adds an observation of a source and folds the device.
func (e *applierEnv) observe(id, field, source, value string) {
	e.t.Helper()
	if err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(e.t.Context(), `INSERT INTO inv_observation (id, asset_id, field, value, source, confidence, seen_at) VALUES (?, ?, ?, ?, ?, 0.9, ?)`,
			store.NewID("o"), id, field, value, source, e.ts()); err != nil {
			return err
		}
		_, err := e.svc.RecomputeAsset(e.t.Context(), tx, id)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// reading keeps a Recog reading of a kind of text by a fingerprint and returns the evidence of a value read from it.
func (e *applierEnv) reading(id, kind, fp string) string {
	e.t.Helper()
	// a reading is one row per field: each fingerprint of a kind takes the next field, so up to five fingerprints per kind
	n := e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = ?`, id, kind)
	field := []string{"vendor", "model", "os", "hint", "family"}[n]
	e.exec(`INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, ?, ?, 'x', '', ?, 0.9, ?5, ?5)`, id, kind, field, fp, e.ts())
	return kind + ":" + fp
}

// text keeps an SNMP description the device said and returns its hash (the AI layer's evidence).
func (e *applierEnv) text(id, text string) string {
	e.t.Helper()
	h := saysHash(text)
	e.exec(`INSERT INTO inv_says (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen) VALUES (?, 'sysdescr', ?, 'snmp', '', ?, ?4, ?4)`, id, h, text, e.ts())
	return h
}

func (e *applierEnv) set(id string, src AppliedSource, vals ...AppliedValue) bool {
	e.t.Helper()
	var changed bool
	if err := e.svc.write(e.t.Context(), func(tx *sql.Tx, o *outbox) error {
		var err error
		changed, err = e.svc.SetApplied(e.t.Context(), tx, o, id, src, vals)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return changed
}

// applied is the device's applied values of src as "field=value".
func (e *applierEnv) applied(id string, src AppliedSource) []string {
	e.t.Helper()
	rows, err := appliedRowsOf(e.t.Context(), e.db.Reader(), id, src)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, f := range appliedFields {
		if r, ok := rows[f]; ok {
			out = append(out, f+"="+r.value)
		}
	}
	return out
}

func (e *applierEnv) audits(action string) int {
	return e.count(`SELECT count(*) FROM core_audit WHERE action = ?`, action)
}

func val(field, value, evidence, heard string) AppliedValue {
	return AppliedValue{Field: field, Value: value, Evidence: evidence, Certainty: 0.9, HeardAt: heard}
}

// An applied value is a row of its own table: no observation, and the device's folded columns (what matching, scan policy and
// response read) are exactly what they were.
func TestApplierTablesAndNoObservationRows(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	before := e.count(`SELECT count(*) FROM inv_observation`)
	cols := func() string {
		var s string
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT kind||'|'||ifnull(vendor,'')||'|'||ifnull(model,'')||'|'||ifnull(os,'') FROM inv_asset WHERE id = 'a1'`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	was := cols()
	ev := e.reading("a1", "sysdescr", "d-link.dgs")
	if !e.set("a1", SourceRecog, val("vendor", "D-Link", ev, e.ts()), val("model", "DGS-1210-28P", ev, e.ts()), val("kind", "switch", ev, e.ts())) {
		t.Fatal("nothing applied")
	}
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"vendor=D-Link", "model=DGS-1210-28P", "kind=switch"}) {
		t.Errorf("applied = %v", got)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation`); n != before {
		t.Errorf("observations %d -> %d", before, n)
	}
	if now := cols(); now != was {
		t.Errorf("inv_asset %q -> %q", was, now)
	}
	if e.audits("inventory.identity_applied") != 1 {
		t.Error("no audit row")
	}
}

// SetApplied replaces the source's set: a value left out is withdrawn, nil withdraws all, and the other source's values stay.
func TestSetAppliedIsASetPerSource(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	h := e.text("a1", "Acme switch")
	e.set("a1", SourceRecog, val("vendor", "Acme", ev, e.ts()), val("model", "AX100", ev, e.ts()))
	e.set("a1", SourceAI, val("model", "AX100", h, e.ts()))
	e.set("a1", SourceRecog, val("vendor", "Acme", ev, e.ts()))
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"vendor=Acme"}) {
		t.Errorf("after a smaller set: %v", got)
	}
	if !e.set("a1", SourceRecog) {
		t.Error("nil changed nothing")
	}
	if got := e.applied("a1", SourceRecog); len(got) != 0 {
		t.Errorf("nil left %v", got)
	}
	if got := e.applied("a1", SourceAI); !slices.Equal(got, []string{"model=AX100"}) {
		t.Errorf("the other source: %v", got)
	}
	if e.audits("inventory.identity_withdrawn") != 2 {
		t.Errorf("withdrawn audits = %d", e.audits("inventory.identity_withdrawn"))
	}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := e.svc.SetApplied(t.Context(), tx, nil, "a1", "manual", []AppliedValue{val("vendor", "Acme", ev, e.ts())})
		return err
	}); err == nil {
		t.Error("a source that is none was taken")
	}
}

// A text heard again (a newer time, another certainty, another fingerprint, another spelling of the same value) writes the row
// silently: no audit row, no announcement. Another value, product or version is a change.
func TestDiffKeyWritesOnlyOnChange(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev1, ev2 := e.reading("a1", "sysdescr", "fp1"), e.reading("a1", "sysdescr", "fp2")
	osv := AppliedValue{Field: "os", Value: "Junos 15.1R7.9", Evidence: ev1, Product: "juniper|junos os", Version: "15.1R7.9", Certainty: 0.9, HeardAt: e.ts()}
	var events []Event
	setO := func(vals ...AppliedValue) bool {
		var changed bool
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			var o outbox
			var err error
			changed, err = e.svc.SetApplied(t.Context(), tx, &o, "a1", SourceRecog, vals)
			events = o.events
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return changed
	}
	if !setO(val("vendor", "Juniper Networks", ev1, e.ts()), osv) || len(events) != 1 || events[0].Name != EventAssetUpdated {
		t.Fatalf("first apply: events %+v", events)
	}
	audits := e.audits("inventory.identity_applied")
	e.now = e.now.Add(time.Hour)
	osv2 := osv
	osv2.Evidence, osv2.Certainty, osv2.HeardAt = ev2, 0.8, e.ts()
	if setO(val("vendor", "JUNIPER NETWORKS", ev2, e.ts()), osv2) {
		t.Error("a re-heard text was a change")
	}
	if len(events) != 0 || e.audits("inventory.identity_applied") != audits {
		t.Errorf("re-heard: events %+v, audits %d -> %d", events, audits, e.audits("inventory.identity_applied"))
	}
	var heard string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT heard_at FROM inv_identity_applied WHERE asset_id = 'a1' AND field = 'os'`).Scan(&heard); err != nil || heard != e.ts() {
		t.Errorf("heard_at not refreshed: %q %v", heard, err)
	}
	osv3 := osv2
	osv3.Version, osv3.Value = "15.1R7.10", "Junos 15.1R7.10"
	if !setO(val("vendor", "Juniper Networks", ev2, e.ts()), osv3) || len(events) != 1 {
		t.Errorf("another version: events %+v", events)
	}
	if !setO(val("vendor", "Juniper Networks", ev2, e.ts())) || len(events) != 1 {
		t.Errorf("the line withdrawn: events %+v", events)
	}
	if setO(val("vendor", "Juniper Networks", ev2, e.ts()), val("model", "EX4200", ev2, e.ts())); len(events) != 0 {
		t.Errorf("a model is announced: %+v", events)
	}
}

// The rank of the pages, field by field: an applied value shows only where no source states the field; Recog above the AI layer.
func TestEffectiveRankTable(t *testing.T) {
	t.Parallel()
	recog := map[string]appliedRow{"vendor": {value: "R-maker", key: "rmaker"}, "model": {value: "R-model", key: "rmodel"}, "os": {value: "R-os", key: "ros"}, "kind": {value: "switch", key: "switch"}}
	ai := map[string]appliedRow{"vendor": {value: "A-maker", key: "amaker"}, "model": {value: "A-model", key: "amodel"}, "os": {value: "A-os", key: "aos"}, "kind": {value: "printer", key: "printer"}}
	both := map[AppliedSource]map[string]appliedRow{SourceRecog: recog, SourceAI: ai}
	onlyAI := map[AppliedSource]map[string]appliedRow{SourceAI: ai}
	obs := func(source, basis string) *Observed {
		return &Observed{Value: "held-" + source + basis, Source: source, Basis: basis}
	}
	for _, tc := range []struct {
		name    string
		a       AssetCore
		osc     *OSCorrection
		applied map[AppliedSource]map[string]appliedRow
		field   string
		want    string
	}{
		{"vendor: a person", AssetCore{Vendor: obs("manual", "")}, nil, both, "vendor", "held-manual"},
		{"vendor: agent", AssetCore{Vendor: obs("agent", "")}, nil, both, "vendor", "held-agent"},
		{"vendor: snmp", AssetCore{Vendor: obs("snmp", "")}, nil, both, "vendor", "held-snmp"},
		{"vendor: nmap's card maker is below", AssetCore{Vendor: obs("nmap", "")}, nil, both, "vendor", "R-maker"},
		{"vendor: the passive card maker is below", AssetCore{Vendor: obs("passive", "")}, nil, both, "vendor", "R-maker"},
		{"vendor: a card maker the device's announcement states", AssetCore{Vendor: obs("nmap", basisStated)}, nil, both, "vendor", "held-nmapstated"},
		{"vendor: none", AssetCore{}, nil, both, "vendor", "R-maker"},
		{"vendor: the AI below Recog", AssetCore{}, nil, onlyAI, "vendor", "A-maker"},
		{"vendor: no applied value keeps the card maker", AssetCore{Vendor: obs("nmap", "")}, nil, nil, "vendor", "held-nmap"},
		{"model: a person", AssetCore{Model: obs("manual", "")}, nil, both, "model", "held-manual"},
		{"model: snmp", AssetCore{Model: obs("snmp", "")}, nil, both, "model", "held-snmp"},
		{"model: nmap", AssetCore{Model: obs("nmap", "")}, nil, both, "model", "held-nmap"},
		{"model: scan", AssetCore{Model: obs("scan", "")}, nil, both, "model", "held-scan"},
		{"model: passive", AssetCore{Model: obs("passive", "")}, nil, both, "model", "held-passive"},
		{"model: none", AssetCore{}, nil, both, "model", "R-model"},
		{"os: a person's OS", AssetCore{OS: obs("nmap", basisGuess)}, &OSCorrection{Value: "Ubuntu 22.04"}, both, "os", "Ubuntu 22.04"},
		{"os: agent", AssetCore{OS: obs("agent", "")}, nil, both, "os", "held-agent"},
		{"os: snmp", AssetCore{OS: obs("snmp", "")}, nil, both, "os", "held-snmp"},
		{"os: passive stated", AssetCore{OS: obs("passive", basisStated)}, nil, both, "os", "held-passivestated"},
		{"os: nmap stated", AssetCore{OS: obs("nmap", "")}, nil, both, "os", "held-nmap"},
		{"os: nmap's guess is below", AssetCore{OS: obs("nmap", basisGuess)}, nil, both, "os", "R-os"},
		{"os: a passive hint is below", AssetCore{OS: obs("passive", "")}, nil, both, "os", "R-os"},
		{"os: none", AssetCore{}, nil, onlyAI, "os", "A-os"},
		{"kind: a person", AssetCore{Kind: "router", KindSource: ptrTo("manual")}, nil, both, "kind", "router"},
		{"kind: agent", AssetCore{Kind: "server", KindSource: ptrTo("agent")}, nil, both, "kind", "server"},
		{"kind: snmp", AssetCore{Kind: "router", KindSource: ptrTo("snmp")}, nil, both, "kind", "router"},
		{"kind: passive", AssetCore{Kind: "phone", KindSource: ptrTo("passive")}, nil, both, "kind", "phone"},
		{"kind: nmap's guess is below", AssetCore{Kind: "router", KindSource: ptrTo("nmap")}, nil, both, "kind", "switch"},
		{"kind: the port rule is below", AssetCore{Kind: "server", KindSource: ptrTo("scan")}, nil, onlyAI, "kind", "printer"},
		{"kind: nmap's guess with no applied value", AssetCore{Kind: "router", KindSource: ptrTo("nmap")}, nil, nil, "kind", "router"},
		{"kind: unknown", AssetCore{Kind: "unknown"}, nil, both, "kind", "switch"},
		{"kind: unknown, AI only", AssetCore{Kind: "unknown"}, nil, onlyAI, "kind", "printer"},
	} {
		got := effectiveIdentity(tc.a, tc.osc, tc.applied)
		v := map[string]*IdentityValue{"vendor": got.Vendor, "model": got.Model, "os": got.OS, "kind": got.Kind}[tc.field]
		if v == nil || v.Value != tc.want {
			t.Errorf("%s: %+v, want %q", tc.name, v, tc.want)
			continue
		}
		if wantApplied := strings.HasPrefix(tc.want, "R-") || strings.HasPrefix(tc.want, "A-") || tc.want == "switch" || tc.want == "printer"; v.Applied != wantApplied || (v.Applied && v.ValueKey == "") {
			t.Errorf("%s: applied %v key %q", tc.name, v.Applied, v.ValueKey)
		}
	}
}

// Through the stored rows: a device whose maker is only its card's IEEE maker and whose OS is nmap's guess shows the applied maker
// and OS; the device's folded columns keep the card maker and the guess.
func TestCardMakerAndGuessBelowApplied(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", fuguiCard, "passive", "Chongqing Fugui Electronics Co.,Ltd.")
	e.observe("a1", "os", "nmap", "OpenWrt 22.03") // nmap's fingerprint guess
	ev := e.reading("a1", "sysdescr", "fp1")
	osv := AppliedValue{Field: "os", Value: "EOS 4.28.3M", Evidence: ev, Product: "arista|eos", Version: "4.28.3M", Certainty: 0.9, HeardAt: e.ts()}
	e.set("a1", SourceRecog, val("vendor", "Brother", ev, e.ts()), osv)
	id, err := e.svc.EffectiveIdentity(t.Context(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	if id.Vendor == nil || id.Vendor.Value != "Brother" || !id.Vendor.Applied || id.Vendor.Source != "recog" {
		t.Errorf("vendor = %+v", id.Vendor)
	}
	if id.OS == nil || id.OS.Value != "EOS 4.28.3M" || !id.OS.Applied {
		t.Errorf("os = %+v", id.OS)
	}
	var vendor string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT vendor FROM inv_asset WHERE id = 'a1'`).Scan(&vendor); err != nil || !strings.Contains(vendor, "Fugui") {
		t.Errorf("the folded maker moved: %q %v", vendor, err)
	}
	if _, err := e.svc.EffectiveIdentity(t.Context(), "nope"); err == nil {
		t.Error("no device gave no error")
	}
}

// A card that names a whole device (Juniper's) and a maker that is not that card's: nothing of the reading applies.
func TestCardCheckBlocksWholeDeviceMaker(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", juniperCard, "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	if e.set("a1", SourceRecog, val("vendor", "Brother", ev, e.ts()), val("model", "DCP-T720DW", ev, e.ts()), val("kind", "printer", ev, e.ts())) {
		t.Errorf("applied on another maker's card: %v", e.applied("a1", SourceRecog))
	}
	if !e.set("a1", SourceRecog, val("vendor", "Juniper", ev, e.ts()), val("model", "EX4200", ev, e.ts())) {
		t.Error("the card's own maker did not apply")
	}
}

// A card of a Wi-Fi module, a virtual card or no card says nothing about the device's maker: the reading applies.
func TestModuleCardDoesNotBlock(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	for id, card := range map[string]string{"a1": fuguiCard, "a2": "00:0c:29:00:00:01", "a3": "", "a4": "52:54:00:76:6d:02"} {
		e.device(id, card, "", "")
		ev := e.reading(id, "sysdescr", "fp1")
		if !e.set(id, SourceRecog, val("vendor", "Brother", ev, e.ts()), val("model", "DCP-T720DW", ev, e.ts())) {
			t.Errorf("%s (card %q): nothing applied", id, card)
		}
	}
	e.device("a5", brotherCard, "", "")
	if ev := e.reading("a5", "sysdescr", "fp1"); !e.set("a5", SourceRecog, val("vendor", "Brother", ev, e.ts())) {
		t.Error("the maker's own card blocked")
	}
}

// A maker the device's own sources state (a person, its agent, its SNMP answer) and a reading of another maker: nothing applies.
// A card maker (nmap, passive) is no such maker.
func TestMakerContradictionAppliesNothing(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	for _, src := range []string{"manual", "agent", "snmp"} {
		id := "held-" + src
		e.device(id, "", src, "Hewlett Packard Enterprise")
		ev := e.reading(id, "sysdescr", "fp1")
		if e.set(id, SourceRecog, val("vendor", "Dell", ev, e.ts()), val("model", "R740", ev, e.ts())) {
			t.Errorf("%s: applied against the device's maker: %v", src, e.applied(id, SourceRecog))
		}
		if !e.set(id, SourceRecog, val("vendor", "HPE", ev, e.ts()), val("model", "DL360", ev, e.ts())) {
			t.Errorf("%s: the same maker spelled otherwise did not apply", src)
		}
	}
	e.device("card", "", "nmap", "Intel Corporate")
	if ev := e.reading("card", "sysdescr", "fp1"); !e.set("card", SourceRecog, val("vendor", "Dell", ev, e.ts())) {
		t.Error("a card maker blocked")
	}
}

// A person's "Not this" of Recog's value holds for Recog and the AI layer (ranked below), never for a source ranked above the one
// the person saw; the value is withdrawn at once and never applied again from those sources, whatever its spelling.
func TestRejectStopsSourceAndBelow(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	h := e.text("a1", "Brother NC-8300w")
	e.set("a1", SourceRecog, val("vendor", "Brother Industries, Ltd.", ev, e.ts()))
	e.set("a1", SourceAI, val("vendor", "Brother", h, e.ts()))
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "vendor", "brother", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if got := append(e.applied("a1", SourceRecog), e.applied("a1", SourceAI)...); len(got) != 0 {
		t.Errorf("after Not this: %v", got)
	}
	if e.set("a1", SourceAI, val("vendor", "BROTHER", h, e.ts())) || e.set("a1", SourceRecog, val("vendor", "Brother Industries", ev, e.ts())) {
		t.Error("a rejected value came back in another spelling")
	}
	// the AI's value rejected: Recog, ranked above, still applies it
	e.device("a2", "", "", "")
	ev2 := e.reading("a2", "sysdescr", "fp1")
	h2 := e.text("a2", "Acme")
	e.set("a2", SourceAI, val("model", "AX100", h2, e.ts()))
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a2", "model", "AX100", SourceAI); err != nil {
		t.Fatal(err)
	}
	if !e.set("a2", SourceRecog, val("model", "AX100", ev2, e.ts())) || e.set("a2", SourceAI, val("model", "ax-100", h2, e.ts())) {
		t.Errorf("recog %v, ai %v", e.applied("a2", SourceRecog), e.applied("a2", SourceAI))
	}
	got, err := e.svc.RejectedApplied(t.Context(), []string{"a1", "a2", "a3"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got["a1"]) != 2 || len(got["a2"]) != 1 || got["a2"][0] != (RejectedKey{Field: "model", ValueKey: "ax100", Source: SourceAI}) {
		t.Errorf("RejectedApplied = %+v", got)
	}
}

// The rejection is of the value the person saw: a source that changed its value since the page was drawn keeps the new one.
func TestRejectUsesTheSeenValue(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	e.set("a1", SourceRecog, val("model", "AX200", ev, e.ts())) // the page showed AX100; the source now says AX200
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "model", "ax100", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"model=AX200"}) {
		t.Errorf("applied = %v", got)
	}
	e.set("a1", SourceRecog, val("model", "AX-100", ev, e.ts()))
	if got := e.applied("a1", SourceRecog); len(got) != 0 {
		t.Errorf("the value the person saw applied: %v", got)
	}
	for _, bad := range []struct{ field, key string }{{"serial", "x"}, {"model", ""}, {"model", "---"}} {
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", bad.field, bad.key, SourceRecog); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "nope", "model", "x", SourceRecog); err == nil {
		t.Error("no device accepted")
	}
}

// Not this and its undo are each one audit row with the person; after the undo the value applies again when the source says it.
func TestRejectAuditedAndUndoable(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	e.set("a1", SourceRecog, val("kind", "printer", ev, e.ts()))
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "kind", "printer", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.identity_rejected' AND user = 'op@example.test' AND detail LIKE 'type printer%'`); n != 1 {
		t.Errorf("rejection audits = %d", n)
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "a1", "kind", "printer", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if e.audits("inventory.identity_reject_undone") != 1 || e.count(`SELECT count(*) FROM inv_identity_rejected`) != 0 {
		t.Error("undo not audited or rows left")
	}
	if !e.set("a1", SourceRecog, val("kind", "printer", ev, e.ts())) {
		t.Error("the value did not apply again")
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "a1", "kind", "printer", SourceRecog); err != nil || e.audits("inventory.identity_reject_undone") != 1 {
		t.Errorf("an undo of nothing: %v, audits %d", err, e.audits("inventory.identity_reject_undone"))
	}
}

// The suggestions' own "Not this" rows (before the shared rejections) are copied with the applier's keys: a dismissed "Brother
// Industries, Ltd." stops "Brother" from Recog and the AI layer, a "hint" is a type, a family stays a family; the copy is idempotent
// and an undone rejection is not brought back by it.
func TestDismissalsCopiedWithKeys(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	for _, fv := range [][2]string{{"vendor", "Brother Industries, Ltd."}, {"hint", "printer"}, {"family", "FortiGate"}, {"os", "Juniper Junos OS 15.1R7.9"}, {"model", "DCP-T720DW"}} {
		e.exec(`INSERT INTO inv_recog_dismissed (asset_id, field, value, dismissed_at, dismissed_by) VALUES ('a1', ?, ?, '2026-12-01T09:00:00.000Z', 'op@example.test')`, fv[0], fv[1])
	}
	n, err := e.svc.copyDismissed(t.Context())
	if err != nil || n != 5 {
		t.Fatalf("copied %d, %v", n, err)
	}
	rows, err := e.db.Reader().QueryContext(t.Context(), `SELECT field||'|'||source||'|'||value_key||'|'||rejected_at||'|'||rejected_by FROM inv_identity_rejected ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	_ = rows.Close()
	want := []string{
		"family|recog|fortigate|2026-12-01T09:00:00.000Z|op@example.test",
		"kind|recog|printer|2026-12-01T09:00:00.000Z|op@example.test",
		"model|recog|dcpt720dw|2026-12-01T09:00:00.000Z|op@example.test",
		"os|recog|juniperjunosos|2026-12-01T09:00:00.000Z|op@example.test",
		"vendor|recog|brother|2026-12-01T09:00:00.000Z|op@example.test",
	}
	if !slices.Equal(got, want) {
		t.Errorf("copied:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n, err := e.svc.copyDismissed(t.Context()); err != nil || n != 0 {
		t.Errorf("a second copy wrote %d, %v", n, err)
	}
	ev := e.reading("a1", "sysdescr", "fp1")
	h := e.text("a1", "Brother")
	if e.set("a1", SourceRecog, val("vendor", "Brother", ev, e.ts())) {
		t.Error("a dismissed maker applied")
	}
	_ = h
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "a1", "kind", "printer", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.copyDismissed(t.Context()); err != nil || n != 0 || e.count(`SELECT count(*) FROM inv_recog_dismissed WHERE field = 'hint'`) != 0 {
		t.Errorf("the undone rejection came back: %d, %v", n, err)
	}
}

// A merge moves the applied values, the rejections and the counted values of the device that joins; values whose text did not come
// along are withdrawn ("merged"). The rows of the kept device stay.
func TestJoinMovesAppliedAndRejected(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("into", "", "", "")
	e.device("from", "", "", "")
	evFrom := e.reading("from", "dhcp60", "fp9") // a reading a join moves (its text is not kept)
	e.exec(`UPDATE inv_recog SET value = 'Acme' WHERE asset_id = 'from' AND fp = 'fp9'`)
	e.svc.gates[SourceRecog]["dhcp60"] = map[string]gate{"vendor": gateApply, "model": gateApply, "kind": gateApply}
	hFrom := e.text("from", "Acme AX100")
	e.set("from", SourceRecog, val("vendor", "Acme", evFrom, e.ts()))
	e.set("from", SourceAI, val("model", "AX100", hFrom, e.ts()))
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "from", "kind", "camera", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { return e.svc.joinSays(t.Context(), tx, nil, "from", "into") }); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("into", SourceRecog); !slices.Equal(got, []string{"vendor=Acme"}) {
		t.Errorf("recog on into: %v", got)
	}
	if got := e.applied("into", SourceAI); !slices.Equal(got, []string{"model=AX100"}) {
		t.Errorf("ai on into: %v", got)
	}
	if e.count(`SELECT count(*) FROM inv_identity_rejected WHERE asset_id = 'into'`) != 2 || e.count(`SELECT count(*) FROM inv_identity_tally WHERE asset_id = 'into'`) != 2 {
		t.Error("rejections or counts not moved")
	}
	if e.count(`SELECT count(*) FROM inv_identity_applied WHERE asset_id = 'from'`)+e.count(`SELECT count(*) FROM inv_identity_tally WHERE asset_id = 'from'`) != 0 {
		t.Error("rows left on the device that joined")
	}
}

// The lapse job withdraws, for every source, what was not heard for SaysTTL, and what the gate table no longer applies; values that
// still pass stay, with no audit row.
func TestLapseJobWithdrawsEverySource(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	e.device("a2", "", "", "")
	ev1, ev2 := e.reading("a1", "sysdescr", "fp1"), e.reading("a2", "sysdescr", "fp1")
	ev1b := e.reading("a1", "sysdescr", "fp2")
	h1 := e.text("a1", "Acme old")
	old := store.FormatTS(e.now.Add(-SaysTTL + time.Hour))
	e.exec(`UPDATE inv_recog SET text_at = ? WHERE asset_id = 'a1' AND fp = 'fp1'`, old)
	e.exec(`UPDATE inv_says SET last_seen = ? WHERE asset_id = 'a1'`, old)
	e.set("a1", SourceRecog, val("vendor", "Acme", ev1, old), val("model", "AX100", ev1b, e.ts()))
	e.set("a1", SourceAI, val("model", "AX100", h1, old))
	e.set("a2", SourceRecog, val("kind", "switch", ev2, e.ts()))
	audits := e.audits("inventory.identity_withdrawn")
	if err := e.svc.IdentityLapse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.audits("inventory.identity_withdrawn") != audits {
		t.Error("a pass with nothing lapsed wrote an audit row")
	}
	e.now = e.now.Add(2 * time.Hour)
	if err := e.svc.IdentityLapse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"model=AX100"}) {
		t.Errorf("recog after the lapse: %v", got)
	}
	if got := e.applied("a1", SourceAI); len(got) != 0 {
		t.Errorf("ai after the lapse: %v", got)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.identity_withdrawn' AND detail LIKE '%no longer heard%'`); n != 2 {
		t.Errorf("lapse audits = %d", n)
	}
	e.svc.gates = gateTable{SourceRecog: {"sysdescr": suggestOnly}, SourceAI: {"*": suggestOnly}} // a revision that applies nothing any more
	if err := e.svc.IdentityLapse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM inv_identity_applied`) != 0 {
		t.Error("the revision left applied values")
	}
}

// ApplyIdentity leaves out a value whose text is not the device's (another device's text, an expired one) and names its evidence.
func TestApplyIdentityDropsForeignEvidence(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	e.device("a2", "", "", "")
	own := e.text("a1", "Acme AX100")
	other := e.text("a2", "Other OX1")
	gone := saysHash("a text no device keeps")
	res, err := e.svc.ApplyIdentity(t.Context(), "a1", SourceAI, []AppliedValue{val("vendor", "Acme", own, e.ts()), val("model", "OX1", other, e.ts()), val("model", "Z1", gone, e.ts())})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || !slices.Equal(res.Dropped, []string{other, gone}) {
		t.Errorf("result %+v", res)
	}
	if got := e.applied("a1", SourceAI); !slices.Equal(got, []string{"vendor=Acme"}) {
		t.Errorf("applied = %v", got)
	}
	// Recog's evidence is a reading of the device's by that fingerprint
	ev := e.reading("a1", "sysdescr", "fp1")
	res, err = e.svc.ApplyIdentity(t.Context(), "a1", SourceRecog, []AppliedValue{val("vendor", "Acme", ev, e.ts()), val("model", "AX1", "sysdescr:fp-other", e.ts()), val("kind", "switch", "no-colon", e.ts())})
	if err != nil || !slices.Equal(res.Dropped, []string{"sysdescr:fp-other", "no-colon"}) {
		t.Errorf("recog: %+v %v", res, err)
	}
}

// Neither sensors nor agents can write an applied source: they are no observation sources.
func TestSensorsCannotWriteAppliedSources(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	for _, src := range appliedSources {
		if observe.ValidSource(observe.Source(src)) {
			t.Errorf("%s is an observation source", src)
		}
		err := e.svc.Record(t.Context(), []observe.Observation{{AssetHint: observe.AssetHint{MAC: brotherCard}, Field: observe.Vendor, Value: "Brother", Source: observe.Source(src), Confidence: 0.9}})
		if err == nil {
			t.Errorf("Record took source %s", src)
		}
	}
	if e.count(`SELECT count(*) FROM inv_observation`) != 0 {
		t.Error("an observation was written")
	}
}

// The window of a source's field is its values of the last 30 days: three rejections that are at least 5 % of them make it a
// suggestion (its values withdrawn from every device, one audit row, the gate says so). A small box needs all three (3 of 3), a large
// one the share (3 of 500 does not, 25 of 500 does); rejections older than the window do not count. An admin's reset lifts it.
func TestDemotionByShareOfThirtyDays(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		values   int
		rejected int
		old      int // of the rejections, how many were given more than 30 days before the others
		demoted  bool
	}{
		{"3 of 3", 3, 3, 0, true},
		{"2 of 3", 3, 2, 0, false},
		{"3 of 500", 500, 3, 0, false},
		{"25 of 500", 500, 25, 0, true},
		{"24 of 500", 500, 24, 0, false},
		{"3 of 3, two of them before the window", 3, 3, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newApplierEnv(t)
			reject := func(i int) {
				t.Helper()
				if err := e.svc.RejectApplied(t.Context(), "op@example.test", fmt.Sprintf("d%03d", i), "model", fmt.Sprintf("AX%d", i), SourceRecog); err != nil {
					t.Fatal(err)
				}
			}
			apply := func(i int) {
				t.Helper()
				id := fmt.Sprintf("d%03d", i)
				e.device(id, "", "", "")
				ev := e.reading(id, "sysdescr", "fp1")
				e.set(id, SourceRecog, val("model", fmt.Sprintf("AX%d", i), ev, e.ts()), val("vendor", "Acme", ev, e.ts()))
			}
			first := 0
			if tc.old > 0 { // values applied and rejected long ago, then the others 31 days later
				for i := range tc.old {
					apply(i)
					reject(i)
				}
				e.now = e.now.Add(31 * 24 * time.Hour)
				first = tc.old
			}
			for i := first; i < tc.values; i++ {
				apply(i)
			}
			for i := first; i < first+tc.rejected-tc.old; i++ {
				reject(i)
			}
			g := e.gate(SourceRecog, "model")
			if g.Demoted != tc.demoted || g.Window != identityWindowDays || g.Limit != identityDemoteAt || g.Share != identitySharePct || !g.On {
				t.Fatalf("gate = %+v", g)
			}
			want := tc.values - tc.rejected // each rejected value is withdrawn from its device; a demotion withdraws them all
			if tc.demoted {
				want = 0
			}
			models := e.count(`SELECT count(*) FROM inv_identity_applied WHERE source = 'recog' AND field = 'model'`)
			if models != want || e.count(`SELECT count(*) FROM inv_identity_applied WHERE field = 'vendor'`) != tc.values {
				t.Errorf("models applied %d, demoted %v", models, tc.demoted)
			}
			if got := e.audits("inventory.identity_source_demoted"); (got == 1) != tc.demoted {
				t.Errorf("demotion audits = %d", got)
			}
			if !tc.demoted {
				return
			}
			e.now = e.now.Add(60 * 24 * time.Hour) // a demotion stays until a person lifts it, however old its answers grow
			e.device("new", "", "", "")
			ev := e.reading("new", "sysdescr", "fp1")
			if e.set("new", SourceRecog, val("model", "NEW1", ev, e.ts())) || !e.gate(SourceRecog, "model").Demoted {
				t.Error("a demoted field applied after its answers aged")
			}
			e.exec(`INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('pass:says', 'r1', ?1, 'system')`, e.ts())
			if _, err := e.svc.ResetIdentityGate(t.Context(), "op@example.test", SourceRecog, "model"); err != nil {
				t.Fatal(err)
			}
			e.svc.WaitRecogPasses()
			e.set("new", SourceRecog, val("model", "NEW1", ev, e.ts()))
			if !slices.Contains(e.applied("new", SourceRecog), "model=NEW1") || e.gate(SourceRecog, "model").Demoted || e.audits("inventory.identity_gate_reset") != 1 {
				t.Error("the reset did not lift it")
			}
			if e.count(`SELECT count(*) FROM inv_recog_state WHERE key = 'pass:says'`) != 0 {
				t.Error("the reset did not ask for a pass of the texts")
			}
		})
	}
}

// gate is the state of src's field as GET /inventory/identity/gates shows it.
func (e *applierEnv) gate(src AppliedSource, field string) IdentityGate { //nolint:unparam // one helper for every source's gate
	e.t.Helper()
	gates, err := e.svc.IdentityGates(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, g := range gates {
		if g.Source == string(src) && g.Field == field {
			return g
		}
	}
	e.t.Fatalf("no gate %s %s", src, field)
	return IdentityGate{}
}

// An undone rejection takes its count back: a field demoted by three rejections applies again after one undo, with an audit row.
func TestUndoLiftsADemotion(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	for i := range 3 {
		id := fmt.Sprintf("d%d", i)
		e.device(id, "", "", "")
		e.set(id, SourceRecog, val("model", fmt.Sprintf("AX%d", i), e.reading(id, "sysdescr", "fp1"), e.ts()))
	}
	for i := range 3 {
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", fmt.Sprintf("d%d", i), "model", fmt.Sprintf("AX%d", i), SourceRecog); err != nil {
			t.Fatal(err)
		}
	}
	if d, _ := fieldDemoted(t.Context(), e.db.Reader(), SourceRecog, "model"); !d {
		t.Fatal("not demoted")
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "d1", "model", "AX1", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if d, _ := fieldDemoted(t.Context(), e.db.Reader(), SourceRecog, "model"); d || e.audits("inventory.identity_source_restored") != 1 {
		t.Errorf("still demoted %v, audits %d", d, e.audits("inventory.identity_source_restored"))
	}
	if _, err := e.svc.ResetIdentityGate(t.Context(), "op@example.test", "cloud", "model"); err == nil {
		t.Error("a reset of no source")
	}
}

// One key for every spelling of a value, from every source; a key read back is the same key.
func TestValueKeyIsOneForEverySpelling(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ field, a, b string }{
		{"vendor", "Brother Industries, Ltd.", "brother"},
		{"vendor", "Hewlett Packard Enterprise", "HPE"},
		{"vendor", "D-Link Systems, Inc.", "dlink"},
		{"model", "DGS-1210-28P", "dgs 1210 28p"},
		{"os", "Junos 15.1R7.9", "JUNOS 18.4R1"},
		{"kind", "Printer", "printer"},
		{"hint", "printer", "printer"},
	} {
		if ka, kb := ValueKey(tc.field, tc.a), ValueKey(tc.field, tc.b); ka != kb || ka == "" {
			t.Errorf("%s: %q -> %q, %q -> %q", tc.field, tc.a, ka, tc.b, kb)
		}
	}
	for _, tc := range []struct{ field, v string }{{"vendor", "Brother Industries, Ltd."}, {"vendor", "Grandstream Networks, Inc."}, {"vendor", "Hangzhou Hikvision Digital Technology Co.,Ltd."},
		{"vendor", "Juniper Networks"}, {"model", "EX4200-48T"}, {"os", "Cisco IOS 15.0(2)SE11"}, {"os", "juniper|junos os"}, {"kind", "video_conferencing"}} {
		if k := ValueKey(tc.field, tc.v); ValueKey(tc.field, k) != k {
			t.Errorf("%s %q: key %q reads back as %q", tc.field, tc.v, k, ValueKey(tc.field, k))
		}
	}
	if ValueKey("model", "---") != "" {
		t.Error("a value with no letter or digit has a key")
	}
}

// The gate table the box runs with applies exactly the sources and fields that passed the bar (Recog's of CONTRACT INV-67, the AI
// layer's maker and model, and its type from the profile of a device of unknown type), and its shape holds what no revision may loosen: an OS only from the SNMP description (never from a text
// heard on the network or a banner, never yet at all), no type of the AI layer from anything a device says.
func TestOnlyMeasuredFieldsApply(t *testing.T) {
	t.Parallel()
	want := map[string]bool{
		"sysdescr vendor": true, "sysdescr model": true,
		"lldp vendor": true, "lldp model": true, "lldp kind": true,
		"mdns vendor": true, "mdns model": true, "mdns kind": true,
		"sipua vendor": true, "sipua model": true,
		"sysobjid vendor": true,
	}
	for src, rows := range appliedGates {
		for kind, r := range rows {
			for _, f := range appliedFields {
				g := r[f]
				applies := g == gateApply || g == gateLine
				measured := (src == SourceRecog && want[kind+" "+f]) || (src == SourceAI && kind != saysProfile && (f == "vendor" || f == "model")) || (src == SourceAI && kind == saysProfile && f == "kind")
				if applies != measured {
					t.Errorf("%s %s %s: gate %d", src, kind, f, g)
				}
				if f == "os" && kind != "sysdescr" && g != gateNever {
					t.Errorf("%s %s: an OS from a text that is not the SNMP description is %d", src, kind, g)
				}
				if src == SourceAI && f == "kind" && kind != saysProfile && g != gateNever {
					t.Errorf("ai %s gives a type", kind)
				}
			}
		}
	}
	for _, k := range observe.SaysKinds() {
		if _, ok := appliedGates[SourceRecog][string(k)]; !ok {
			t.Errorf("recog has no row for %s", k)
		}
	}
	e := newApplierEnv(t)
	e.svc.gates = appliedGates
	e.device("a1", "", "", "")
	ev := e.reading("a1", "upnpdesc", "fp1")
	if e.set("a1", SourceRecog, val("vendor", "Acme", ev, e.ts()), val("model", "AX100", ev, e.ts()), val("kind", "switch", ev, e.ts())) {
		t.Error("a suggestion-only kind applied a value")
	}
	gates, err := e.svc.IdentityGates(t.Context())
	if err != nil || len(gates) != len(appliedSources)*len(appliedFields) {
		t.Fatalf("gates = %+v, %v", gates, err)
	}
	for _, g := range gates {
		on := (g.Source == string(SourceRecog) && g.Field != "os") || (g.Source == string(SourceAI) && g.Field != "os")
		if g.On != on || g.Demoted {
			t.Errorf("gate %+v", g)
		}
	}
}

// A dismissed suggestion writes the shared rejection (Recog and below) besides its own row; values that disagree between two texts
// apply none; an OS without a catalogue line and an OS of a family apply none.
func TestDismissWritesTheSharedRejectionAndRulesOfTheSet(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	e.exec(`INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES ('a1', 'mdns', 'vendor', 'Brother Industries, Ltd.', '', 'mdns.brother', 0.9, ?1, ?1)`, e.ts())
	if err := e.svc.DismissSuggestion(t.Context(), "op@example.test", "a1", "mdns"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_rejected WHERE asset_id = 'a1' AND field = 'vendor' AND value_key = 'brother'`); n != 2 {
		t.Errorf("shared rejections = %d", n)
	}
	if e.count(`SELECT count(*) FROM inv_recog_dismissed`) != 1 {
		t.Error("the suggestions' own row was not kept")
	}
	ev1, ev2 := e.reading("a1", "sysdescr", "fp1"), e.reading("a1", "sysdescr", "fp2")
	if e.set("a1", SourceRecog, val("model", "AX100", ev1, e.ts()), val("model", "BX200", ev2, e.ts())) {
		t.Error("two disagreeing models applied")
	}
	if !e.set("a1", SourceRecog, val("model", "AX100", ev1, e.ts()), val("model", "ax-100", ev2, e.ts())) {
		t.Error("two spellings of one model applied none")
	}
	e.set("a1", SourceRecog, val("os", "Linux", ev1, e.ts()), val("os", "Junos 15.1R7.9", ev2, e.ts()))
	if got := e.applied("a1", SourceRecog); len(got) != 0 {
		t.Errorf("an OS without a catalogue line: %v", got)
	}
}

// The maker a device's own vouched announcement states (its OS statement's row) is stated like its model and OS: a card maker keeps
// its words and is stated, no maker takes the statement's, a maker of a stronger source or a statement nothing vouches for stays.
func TestVendorStated(t *testing.T) {
	t.Parallel()
	stated := &Observed{Value: "JUNOS 15.1R7.9", Source: "passive", Confidence: 0.5, Basis: basisStated}
	card := &Observed{Value: "Juniper Networks", Source: "nmap", Confidence: 0.6}
	if v := vendorStated(card, stated); v.Value != "Juniper Networks" || v.Basis != basisStated || card.Basis != "" {
		t.Errorf("card maker: %+v (input %+v)", v, card)
	}
	if v := vendorStated(nil, stated); v == nil || v.Value != "Juniper" || v.Source != "passive" || v.Basis != basisStated {
		t.Errorf("no maker: %+v", v)
	}
	snmp := &Observed{Value: "Juniper Networks, Inc.", Source: "snmp", Confidence: 0.9}
	if v := vendorStated(snmp, stated); v != snmp {
		t.Errorf("an SNMP maker: %+v", v)
	}
	other := &Observed{Value: "Hewlett Packard", Source: "passive"} // a card maker of another company, seen on an earlier card
	if v := vendorStated(other, stated); v != other || v.Basis != "" {
		t.Errorf("another company's card maker: %+v", v)
	}
	hint := &Observed{Value: "JUNOS 15.1R7.9", Source: "passive"} // the same text on a card that does not vouch for it: no basis
	if v := vendorStated(card, hint); v != card || vendorStated(nil, nil) != nil {
		t.Errorf("an unvouched statement: %+v", v)
	}
}
