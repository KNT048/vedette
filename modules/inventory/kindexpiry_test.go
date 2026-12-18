package inventory

import (
	"testing"
	"time"
)

// A type the device announced (source passive) counts while it was heard within PassiveKindTTL, the 30 days of the texts a device
// says about itself (SaysTTL). One not heard for longer is deleted by the job passive-kind-prune and no longer counts: the type
// falls back to the next source, or to unknown, and an unknown device is scanned as carefully as one never typed (INV-8). One heard
// within the 30 days stays; a device that announces it again keeps it.
func TestPassiveKindExpires(t *testing.T) {
	t.Parallel()
	e := newApplierEnv(t)
	now := e.now
	at := func(age time.Duration, id, field, source, value string) {
		e.now = now.Add(-age)
		e.observe(id, field, source, value)
		e.now = now
	}
	const day = 24 * time.Hour
	for _, id := range []string{"old", "recent", "scanned", "twin"} {
		e.device(id, "", "", "")
	}
	at(31*day, "old", "kind", "passive", "printer")
	at(29*day, "recent", "kind", "passive", "printer")
	at(31*day, "scanned", "kind", "passive", "printer")
	at(40*day, "scanned", "kind", "nmap", "router")  // a scan's older guess: the next source once the statement expires
	e.observe("twin", "hostname", "passive", "twin") // folded like the others, with no type ever observed
	kind := func(id string) string {
		var k string
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT kind FROM inv_asset WHERE id = ?`, id).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	for _, id := range []string{"old", "recent", "scanned"} {
		if got := kind(id); got != "printer" {
			t.Fatalf("%s before the job: kind %q, want printer", id, got)
		}
	}
	if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"old": "unknown", "recent": "printer", "scanned": "router"} {
		if got := kind(id); got != want {
			t.Errorf("%s: kind %q, want %q", id, got, want)
		}
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE source = 'passive' AND field = 'kind' AND asset_id IN ('old', 'scanned')`); n != 0 {
		t.Errorf("%d expired passive types kept", n)
	}
	// the expired device's scan facts are a device's that never had a type: unknown, and as fragile as unknown is
	old, _, err := e.svc.scanFacts(t.Context(), "old")
	if err != nil {
		t.Fatal(err)
	}
	twin, _, err := e.svc.scanFacts(t.Context(), "twin")
	if err != nil {
		t.Fatal(err)
	}
	if old.kind != twin.kind || old.orderKind != twin.orderKind || old.fragile != twin.fragile {
		t.Errorf("expired device's scan facts kind=%q order=%q fragile=%v, a never-typed device's kind=%q order=%q fragile=%v",
			old.kind, old.orderKind, old.fragile, twin.kind, twin.orderKind, twin.fragile)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.kind_expired'`); n != 2 {
		t.Errorf("%d audit rows, want one per device whose type changed (2)", n)
	}
	// heard again: the type is back at once
	e.observe("old", "kind", "passive", "printer")
	if got := kind("old"); got != "printer" {
		t.Errorf("announced again: kind %q, want printer", got)
	}
	// a second run with nothing expired changes nothing
	if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.kind_expired'`); n != 2 {
		t.Errorf("%d audit rows after a run with nothing expired, want 2", n)
	}
}
