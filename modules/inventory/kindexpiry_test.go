package inventory

import (
	"testing"
	"time"
)

// moduleSet is a ModuleGate with fixed answers.
type moduleSet map[string]bool

func (m moduleSet) Enabled(id string) bool { return m[id] }

const day = 24 * time.Hour

// kindEnv is an applier env whose passive sensor is on as the gate says, with helpers to observe at an age and read a device's type.
type kindEnv struct{ *applierEnv }

func newKindEnv(t *testing.T, sensorOn bool) kindEnv {
	t.Helper()
	e := kindEnv{newApplierEnv(t)}
	e.svc.modules = moduleSet{"sensor-passive": sensorOn}
	return e
}

func (e kindEnv) at(age time.Duration, id, field, source, value string) {
	e.t.Helper()
	now := e.now
	e.now = now.Add(-age)
	e.observe(id, field, source, value)
	e.now = now
}

func (e kindEnv) kind(id string) string {
	e.t.Helper()
	var k string
	if err := e.db.Reader().QueryRowContext(e.t.Context(), `SELECT kind FROM inv_asset WHERE id = ?`, id).Scan(&k); err != nil {
		e.t.Fatal(err)
	}
	return k
}

// A type the device announced (source passive) counts while it was heard within PassiveKindTTL, the 30 days of the texts a device
// says about itself (SaysTTL). The job passive-kind-prune deletes one not heard for longer, and the type falls back to the next
// source or to unknown, but only when that leaves the device's scanning as careful as before (INV-8: never less; fragile is more
// careful than unknown, which is more careful than neither): a statement of a fragile type stays, with its type, unless what takes
// over is fragile too. A device that announces again gets its type back at once.
func TestPassiveKindExpires(t *testing.T) {
	t.Parallel()
	e := newKindEnv(t, true)
	for _, id := range []string{"old", "plain", "recent", "camera", "server", "router", "twin"} {
		e.device(id, "", "", "")
	}
	e.at(31*day, "old", "kind", "passive", "printer")  // a fragile statement alone: unknown is scanned less gently than fragile, kept
	e.at(31*day, "plain", "kind", "passive", "server") // a statement that is not fragile, alone: unknown, scanned more carefully
	e.at(29*day, "recent", "kind", "passive", "printer")
	e.at(31*day, "camera", "kind", "passive", "camera") // a fragile statement over a scan's guess that is not fragile: kept
	e.at(40*day, "camera", "kind", "nmap", "router")
	e.at(31*day, "server", "kind", "passive", "server") // not fragile either way: the scan's guess takes over
	e.at(40*day, "server", "kind", "nmap", "router")
	e.at(31*day, "router", "kind", "passive", "router") // the scan's fragile guess already made it careful: it stays careful
	e.at(40*day, "router", "kind", "nmap", "camera")
	// fragile by a person's hand, and regular scans allowed for routers: the scan's guess would lift its carefulness after its gentle
	// scan (regularKind), so the statement stays
	e.device("held", "", "", "")
	e.exec(`UPDATE inv_asset SET fragile = 1, fragile_manual = 1 WHERE id = 'held'`)
	e.exec(`UPDATE inv_setting SET value = '["router"]' WHERE key = 'regular_scan_kinds'`)
	e.at(31*day, "held", "kind", "passive", "camera")
	e.at(40*day, "held", "kind", "nmap", "router")
	e.observe("twin", "hostname", "passive", "twin") // the sensor reported today; folded like the others, never typed
	before := map[string]bool{}
	for _, id := range []string{"old", "camera", "router"} {
		f, _, err := e.svc.scanFacts(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		before[id] = f.fragile
	}
	if !before["old"] || !before["camera"] || !before["router"] {
		t.Fatalf("fragile before the job: %v", before)
	}
	if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"old": "printer", "plain": "unknown", "recent": "printer", "camera": "camera", "server": "router", "router": "camera", "held": "camera"} {
		if got := e.kind(id); got != want {
			t.Errorf("%s: kind %q, want %q", id, got, want)
		}
	}
	for id, want := range map[string]int{"old": 1, "plain": 0, "camera": 1, "server": 0, "router": 0, "recent": 1, "held": 1} {
		if n := e.count(`SELECT count(*) FROM inv_observation WHERE source = 'passive' AND field = 'kind' AND asset_id = ?`, id); n != want {
			t.Errorf("%s: %d passive types kept, want %d", id, n, want)
		}
	}
	for _, id := range []string{"old", "camera", "router"} {
		if f, _, err := e.svc.scanFacts(t.Context(), id); err != nil || !f.fragile {
			t.Errorf("%s: fragile %v after the job (%v), want true", id, f.fragile, err)
		}
	}
	// the expired device's scan facts are a device's that never had a type: unknown, scanned carefully
	old, _, err := e.svc.scanFacts(t.Context(), "plain")
	if err != nil {
		t.Fatal(err)
	}
	twin, _, err := e.svc.scanFacts(t.Context(), "twin")
	if err != nil {
		t.Fatal(err)
	}
	if old.kind != twin.kind || old.orderKind != twin.orderKind || old.fragile != twin.fragile || !old.careful() {
		t.Errorf("expired device's scan facts kind=%q order=%q fragile=%v, a never-typed device's kind=%q order=%q fragile=%v",
			old.kind, old.orderKind, old.fragile, twin.kind, twin.orderKind, twin.fragile)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.kind_expired'`); n != 3 {
		t.Errorf("%d audit rows, want one per device whose type changed (3)", n)
	}
	// heard again: the type is back at once
	e.observe("plain", "kind", "passive", "server")
	if got := e.kind("plain"); got != "server" {
		t.Errorf("announced again: kind %q, want server", got)
	}
	// a second run with nothing it may delete changes nothing
	if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.kind_expired'`); n != 3 {
		t.Errorf("%d audit rows after a second run, want 3", n)
	}
}

// Silence counts only while the passive sensor listens: with the module off, or on but with no report for a day (no card, a card
// that hears nothing), no type expires.
func TestPassiveKindExpiryWaitsForTheSensor(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		on         bool
		reportedAt time.Duration // age of the sensor's newest report
	}{"module off": {false, 0}, "no report for a day": {true, 25 * time.Hour}} {
		e := newKindEnv(t, c.on)
		e.device("old", "", "", "")
		e.at(31*day, "old", "kind", "passive", "printer")
		e.device("other", "", "", "")
		e.at(c.reportedAt, "other", "hostname", "passive", "other")
		if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := e.kind("old"); got != "printer" {
			t.Errorf("%s: kind %q, want printer (nothing expires while the sensor does not listen)", name, got)
		}
	}
}
