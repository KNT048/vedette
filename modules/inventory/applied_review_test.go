package inventory

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// suggestions is the cards the device's page shows.
func (e *applierEnv) suggestions(id string) []Suggestion {
	e.t.Helper()
	ctx := e.t.Context()
	items, err := e.svc.loadDevices(ctx, e.db.Reader(), "WHERE a.id = ?", 0, id)
	if err != nil || len(items) != 1 {
		e.t.Fatalf("load device: %d, %v", len(items), err)
	}
	osc, err := osCorrection(ctx, e.db.Reader(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := e.svc.suggestionsOf(ctx, e.db.Reader(), items[0].AssetCore, osc)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *applierEnv) recogRow(kind, field, value, fp string) {
	const id = "a1"
	e.t.Helper()
	e.exec(`INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES (?, ?, ?, ?, '', ?, 0.9, ?6, ?6)`, id, kind, field, value, fp, e.ts())
}

func (e *applierEnv) rejectedKeys(id string, src AppliedSource) []string {
	e.t.Helper()
	m, err := rejectedOf(e.t.Context(), e.db.Reader(), id, src)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for k := range m {
		out = append(out, k[0]+"|"+k[1])
	}
	slices.Sort(out)
	return out
}

func (e *applierEnv) osLine(product, value, version, evidence string) AppliedValue {
	return AppliedValue{Field: "os", Value: value, Product: product, Version: version, Evidence: evidence, Certainty: 0.9, HeardAt: e.ts()}
}

// An OS is keyed by its name without a trailing version: a major number that is part of the name ("Windows 10") stays in it, so
// rejecting one product never hides another.
func TestOSKeyStripsOnlyAVersionShapedWord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ a, b string }{
		{"Junos 15.1R7.9", "Junos 18.4R1"},
		{"Cisco IOS 15.0(2)SE11", "Cisco IOS 12.2(55)SE"},
		{"PAN-OS 10.1.14-h6", "PAN-OS 9.0.1"},
		{"Ubuntu 20.04", "Ubuntu 22.04"},
	} {
		if ka, kb := ValueKey("os", tc.a), ValueKey("os", tc.b); ka != kb || ka == "" {
			t.Errorf("%q -> %q, %q -> %q: one key expected", tc.a, ka, tc.b, kb)
		}
	}
	for _, tc := range []struct{ a, b string }{
		{"Windows 10", "Windows 11"},
		{"Windows Server 2019", "Windows Server 2022"},
		{"Android 13", "Android 14"},
		{"Windows 10", "Windows"},
	} {
		if ka, kb := ValueKey("os", tc.a), ValueKey("os", tc.b); ka == kb {
			t.Errorf("%q and %q share the key %q", tc.a, tc.b, ka)
		}
	}
	for _, v := range []string{"Windows 10", "Windows Server 2019", "Junos 15.1R7.9", "Juniper|Junos OS"} {
		if k := ValueKey("os", v); ValueKey("os", k) != k {
			t.Errorf("%q: key %q reads back as %q", v, k, ValueKey("os", k))
		}
	}
}

// Not this on a card rejects the fields the card showed, nothing else: a maker another card shows, and a field a stronger source
// holds, stay as they were.
func TestNotThisRejectsOnlyTheFieldsTheCardShowed(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	e.recogRow("sysdescr", "vendor", "Brother", "sd.vendor")
	e.recogRow("sysdescr", "model", "DCP-T720DW", "sd.model")
	e.recogRow("mdns", "vendor", "Brother Industries, Ltd.", "md.vendor") // hidden: the sysdescr card shows the maker
	e.recogRow("mdns", "hint", "scanner", "md.hint")
	e.recogRow("mdns", "family", "BrotherFamily", "md.family")
	if got := e.suggestions("a1"); len(got) != 2 || got[0].Vendor != "Brother" || got[1].Vendor != "" || got[1].Type != "scanner" {
		t.Fatalf("cards = %+v", got)
	}
	if err := e.svc.DismissSuggestion(t.Context(), "op@example.test", "a1", "mdns"); err != nil {
		t.Fatal(err)
	}
	if got, want := e.rejectedKeys("a1", SourceRecog), []string{"family|brotherfamily", "kind|scanner"}; !slices.Equal(got, want) {
		t.Errorf("rejected = %v, want %v", got, want)
	}
	if got := e.rejectedKeys("a1", SourceAI); !slices.Equal(got, []string{"family|brotherfamily", "kind|scanner"}) {
		t.Errorf("rejected for the AI = %v", got)
	}
	if got := e.suggestions("a1"); len(got) != 1 || got[0].Vendor != "Brother" || got[0].Model != "DCP-T720DW" {
		t.Errorf("the sysdescr card lost its maker: %+v", got)
	}
	if n := e.count(`SELECT count(*) FROM inv_recog_dismissed WHERE field = 'vendor'`); n != 0 {
		t.Errorf("the suggestions' own record holds a maker the card did not show: %d", n)
	}
	// a card with nothing shown is no card to say Not this of
	var ae *apierr.Error
	if err := e.svc.DismissSuggestion(t.Context(), "op@example.test", "a1", "lldp"); !errors.As(err, &ae) || ae.Status != 404 {
		t.Errorf("Not this of a card that is not shown: %v", err)
	}
}

// The suggestions' older Not this answers cannot know what a card showed: they are copied for Recog only, not the AI layer.
func TestOldDismissalsAreCopiedForRecogOnly(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	e.exec(`INSERT INTO inv_recog_dismissed (asset_id, field, value, dismissed_at, dismissed_by) VALUES ('a1', 'vendor', 'Brother Industries, Ltd.', '2026-12-01T09:00:00.000Z', 'op@example.test')`)
	if n, err := e.svc.copyDismissed(t.Context()); err != nil || n != 1 {
		t.Fatalf("copied %d, %v", n, err)
	}
	if got := e.rejectedKeys("a1", SourceAI); len(got) != 0 {
		t.Errorf("copied for the AI: %v", got)
	}
	h := e.text("a1", "Brother")
	if !e.set("a1", SourceAI, val("vendor", "Brother", h, e.ts())) {
		t.Error("the AI layer was stopped by an answer given to Recog's card")
	}
}

// An applied OS line is keyed by its catalogue line, however the caller spells it; a line the catalogue does not know applies
// nothing; Not this by the line's key, in any case, or by its name stops it.
func TestAppliedOSLineKeyIsNormalised(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	for _, id := range []string{"a1", "a2", "a3"} {
		e.device(id, "", "", "")
	}
	ev1, ev2, ev3 := e.reading("a1", "sysdescr", "fp1"), e.reading("a2", "sysdescr", "fp1"), e.reading("a3", "sysdescr", "fp1")
	if !e.set("a1", SourceRecog, e.osLine("Juniper|Junos OS", "Juniper Junos OS 15.1R7.9", "15.1R7.9", ev1)) {
		t.Fatal("a catalogue line did not apply")
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_applied WHERE asset_id = 'a1' AND value_key = 'juniper|junos os'`); n != 1 {
		t.Errorf("the line is not keyed in lower case")
	}
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a1", "os", "Juniper|Junos OS", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); len(got) != 0 {
		t.Errorf("Not this of a mixed-case line left it: %v", got)
	}
	if e.set("a1", SourceRecog, e.osLine("Juniper|Junos OS", "Juniper Junos OS 15.1R7.9", "15.1R7.9", ev1)) {
		t.Error("a rejected line applied again")
	}
	if e.set("a2", SourceRecog, e.osLine("Acme|Nothing OS", "Acme Nothing OS 1.0", "1.0", ev2)) {
		t.Error("a product the catalogue does not know applied")
	}
	e.set("a3", SourceRecog, e.osLine("juniper|junos os", "Juniper Junos OS 15.1R7.9", "15.1R7.9", ev3))
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "a3", "os", "Juniper Junos OS 18.4R1", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a3", SourceRecog); len(got) != 0 {
		t.Errorf("Not this by name left the line: %v", got)
	}
}

// A source that was switched off stays off: a value it gives afterwards (a late answer, the next pass) applies nothing, until it is
// switched on again.
func TestWithdrawSourceLasts(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	h := e.text("a1", "Acme AX100")
	e.set("a1", SourceRecog, val("vendor", "Acme", ev, e.ts()))
	e.set("a1", SourceAI, val("model", "AX100", h, e.ts()))
	if n, err := e.svc.WithdrawSource(t.Context(), "op@example.test", SourceAI, "switched off"); err != nil || n != 1 {
		t.Fatalf("withdrawn from %d devices, %v", n, err)
	}
	if e.set("a1", SourceAI, val("model", "AX100", h, e.ts())) {
		t.Error("a switched-off source applied a value")
	}
	if res, err := e.svc.ApplyIdentity(t.Context(), "a1", SourceAI, []AppliedValue{val("model", "AX100", h, e.ts())}); err != nil || res.Changed {
		t.Errorf("ApplyIdentity after the switch-off: %+v, %v", res, err)
	}
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"vendor=Acme"}) {
		t.Errorf("another source was affected: %v", got)
	}
	if err := e.svc.SetSourceOn(t.Context(), "op@example.test", SourceAI, true); err != nil {
		t.Fatal(err)
	}
	if !e.set("a1", SourceAI, val("model", "AX100", h, e.ts())) {
		t.Error("a source switched on again did not apply")
	}
}

// A merge keeps the count of a rejected value: the device that joins held the rejection, the kept one the same value unrejected.
func TestMergeKeepsTheRejectedCount(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("into", "", "", "")
	e.device("from", "", "", "")
	e.set("into", SourceRecog, val("model", "AX100", e.reading("into", "sysdescr", "fp1"), e.ts()))
	e.set("from", SourceRecog, val("model", "AX100", e.reading("from", "sysdescr", "fp1"), e.ts()))
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "from", "model", "AX100", SourceRecog); err != nil {
		t.Fatal(err)
	}
	before := e.count(`SELECT count(*) FROM inv_identity_tally WHERE rejected_at <> ''`)
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { return e.svc.joinSays(t.Context(), tx, nil, "from", "into") }); err != nil {
		t.Fatal(err)
	}
	if after := e.count(`SELECT count(*) FROM inv_identity_tally WHERE rejected_at <> ''`); after != before || before == 0 {
		t.Errorf("rejected count %d before the merge, %d after", before, after)
	}
}

// A merge that folds two rejections of one value into one lifts a demotion of three, with an audit row.
func TestMergeThatFoldsTwoRejectionsIsAudited(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	for _, id := range []string{"a", "b", "c"} {
		e.device(id, "", "", "")
		e.set(id, SourceRecog, val("model", "AX1", e.reading(id, "sysdescr", "fp1"), e.ts()))
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", id, "model", "AX1", SourceRecog); err != nil {
			t.Fatal(err)
		}
	}
	if d, _ := fieldDemoted(t.Context(), e.db.Reader(), SourceRecog, "model"); !d {
		t.Fatal("not demoted")
	}
	if err := e.svc.write(t.Context(), func(tx *sql.Tx, o *outbox) error { return e.svc.joinSays(t.Context(), tx, o, "b", "a") }); err != nil {
		t.Fatal(err)
	}
	if d, _ := fieldDemoted(t.Context(), e.db.Reader(), SourceRecog, "model"); d || e.audits("inventory.identity_source_restored") != 1 {
		t.Errorf("demoted %v, restored audits %d", d, e.audits("inventory.identity_source_restored"))
	}
}

// A device that stays on after its text is heard again does not lapse because the stored heard-at is old: the lapse reads when the
// text was last heard.
func TestLapseReadsWhenTheTextWasLastHeard(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	h := e.text("a1", "Acme AX100")
	old := store.FormatTS(e.now.Add(-SaysTTL + time.Hour))
	e.set("a1", SourceRecog, val("vendor", "Acme", ev, old))
	e.set("a1", SourceAI, val("model", "AX100", h, old))
	e.now = e.now.Add(2 * time.Hour)
	fresh := e.ts()
	e.exec(`UPDATE inv_says SET last_seen = ? WHERE asset_id = 'a1'`, fresh)
	e.exec(`UPDATE inv_recog SET text_at = ? WHERE asset_id = 'a1'`, fresh)
	if err := e.svc.IdentityLapse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := append(e.applied("a1", SourceRecog), e.applied("a1", SourceAI)...); len(got) != 2 {
		t.Errorf("values whose text was heard again lapsed: %v", got)
	}
	e.exec(`UPDATE inv_says SET last_seen = ? WHERE asset_id = 'a1'`, old)
	e.exec(`UPDATE inv_recog SET text_at = ? WHERE asset_id = 'a1'`, old)
	if err := e.svc.IdentityLapse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := append(e.applied("a1", SourceRecog), e.applied("a1", SourceAI)...); len(got) != 0 {
		t.Errorf("values whose text was not heard stayed: %v", got)
	}
}

// One malformed value is refused on its own: the other values apply, and the field it named keeps what it had.
func TestMalformedValueDoesNotWithdrawTheRest(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("a1", "", "", "")
	ev := e.reading("a1", "sysdescr", "fp1")
	e.set("a1", SourceRecog, val("vendor", "Acme", ev, e.ts()), val("model", "AX100", ev, e.ts()))
	res, err := e.svc.ApplyIdentity(t.Context(), "a1", SourceRecog, []AppliedValue{
		val("vendor", "Acme", ev, e.ts()), {Field: "model", Value: "AX200", Evidence: ev, Certainty: 7, HeardAt: e.ts()}, val("kind", "switch", ev, e.ts())})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.applied("a1", SourceRecog); !slices.Equal(got, []string{"vendor=Acme", "model=AX100", "kind=switch"}) {
		t.Errorf("applied = %v", got)
	}
	if !res.Fields["kind"].Applied || res.Fields["model"].Applied || res.Fields["model"].Why == "" || !res.Fields["vendor"].Applied {
		t.Errorf("outcomes = %+v", res.Fields)
	}
}

// A rejection counts against the source's window also after the window was reset, and also when it names the OS by its name. (The
// AI layer: an admin's reset has Recog apply again from its readings at once, the AI layer only when it next answers.)
func TestRejectionsCountAfterAResetAndByName(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	for _, id := range []string{"d0", "d1", "d2"} {
		e.device(id, "", "", "")
		h := e.text(id, "Acme "+id)
		e.set(id, SourceAI, e.osLine("juniper|junos os", "Juniper Junos OS 15.1R7.9", "15.1R7.9", h), val("model", "AX"+id, h, e.ts()))
	}
	for _, f := range []string{"model", "os"} {
		if _, err := e.svc.ResetIdentityGate(t.Context(), "op@example.test", SourceAI, f); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"d0", "d1", "d2"} {
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", id, "model", "AX"+id, SourceAI); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", id, "os", "Juniper Junos OS 18.4R1", SourceAI); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"model", "os"} {
		if d, err := fieldDemoted(t.Context(), e.db.Reader(), SourceAI, f); err != nil || !d {
			t.Errorf("%s: three rejections did not demote it (%v)", f, err)
		}
	}
}

// Turning a rejection back reads the device again at once (its hook); only an undo that lifts a demotion also asks the next pass to
// read every kept text again, since the field applies again on every device.
func TestUndoAsksForAPassOnlyWhenItLifts(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	pass := func() {
		e.exec(`INSERT OR REPLACE INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('pass:says', 'r1', ?1, 'system')`, e.ts())
	}
	passKept := func() bool { return e.count(`SELECT count(*) FROM inv_recog_state WHERE key = 'pass:says'`) == 1 }
	for i := range 3 {
		id := fmt.Sprintf("d%d", i)
		e.device(id, "", "", "")
		e.set(id, SourceRecog, val("model", fmt.Sprintf("AX%d00", i), e.reading(id, "sysdescr", "fp1"), e.ts()))
	}
	pass()
	if err := e.svc.RejectApplied(t.Context(), "op@example.test", "d0", "model", "AX000", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "d0", "model", "AX000", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if !passKept() {
		t.Error("an undo that lifted nothing asked for a pass over every text")
	}
	for i := range 3 {
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", fmt.Sprintf("d%d", i), "model", fmt.Sprintf("AX%d00", i), SourceRecog); err != nil {
			t.Fatal(err)
		}
	}
	if !e.gate(SourceRecog, "model").Demoted {
		t.Fatal("3 of 3 did not demote")
	}
	pass()
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "d1", "model", "AX100", SourceRecog); err != nil {
		t.Fatal(err)
	}
	e.svc.WaitRecogPasses()
	if passKept() {
		t.Error("an undo that lifted a demotion did not ask for a pass")
	}
}

// Taking back a "Not this" given by the OS name lifts exactly the count that rejection added to the window, so three such
// answers that were all taken back leave the field applying.
func TestUndoByNameLiftsTheRejectionCount(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	const name = "Juniper Junos OS 15.1R7.9"
	for _, id := range []string{"d0", "d1", "d2"} {
		e.device(id, "", "", "")
		e.set(id, SourceRecog, e.osLine("juniper|junos os", name, "15.1R7.9", e.reading(id, "sysdescr", "fp1")))
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", id, "os", name, SourceRecog); err != nil {
			t.Fatal(err)
		}
	}
	if d, err := fieldDemoted(t.Context(), e.db.Reader(), SourceRecog, "os"); err != nil || !d {
		t.Fatalf("three rejections did not demote the field (%v)", err)
	}
	for _, id := range []string{"d0", "d1", "d2"} {
		if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", id, "os", name, SourceRecog); err != nil {
			t.Fatal(err)
		}
	}
	if _, rejected, err := window(t.Context(), e.db.Reader(), SourceRecog, "os", e.ts()); err != nil || rejected != 0 {
		t.Errorf("after the undos %d rejections are still counted (%v)", rejected, err)
	}
	if e.audits("inventory.identity_source_restored") == 0 {
		t.Error("lifting the demotion left no audit row")
	}
}

// An undo lifts only the rejection it takes back: another value's rejection stays counted.
func TestUndoLiftsOnlyItsOwnCount(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	e.device("d0", "", "", "")
	e.set("d0", SourceRecog, e.osLine("juniper|junos os", "Juniper Junos OS 15.1R7.9", "15.1R7.9", e.reading("d0", "sysdescr", "fp1")),
		val("model", "AX1", e.reading("d0", "sysdescr", "fp2"), e.ts()))
	for _, f := range [][2]string{{"os", "Juniper Junos OS 15.1R7.9"}, {"model", "AX1"}} {
		if err := e.svc.RejectApplied(t.Context(), "op@example.test", "d0", f[0], f[1], SourceRecog); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.UndoRejectApplied(t.Context(), "op@example.test", "d0", "os", "Juniper Junos OS 15.1R7.9", SourceRecog); err != nil {
		t.Fatal(err)
	}
	if _, rejected, _ := window(t.Context(), e.db.Reader(), SourceRecog, "os", e.ts()); rejected != 0 {
		t.Errorf("os: %d still counted", rejected)
	}
	if _, rejected, _ := window(t.Context(), e.db.Reader(), SourceRecog, "model", e.ts()); rejected != 1 {
		t.Errorf("model: %d counted, want 1", rejected)
	}
}
