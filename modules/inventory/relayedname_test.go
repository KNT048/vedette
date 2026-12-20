package inventory

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// obsAt stores one observation as the passive sensor's Record would (confidence, seen_at, first_seen) and folds the device.
func (e kindEnv) obsAt(id, field, source, value string, conf float64, seen, first time.Time) {
	e.t.Helper()
	if err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(e.t.Context(), `INSERT INTO inv_observation (id, asset_id, field, value, source, confidence, seen_at, first_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, store.NewID("o"), id, field, value, source, conf, store.FormatTS(seen), store.FormatTS(first)); err != nil {
			return err
		}
		_, err := e.svc.RecomputeAsset(e.t.Context(), tx, id)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e kindEnv) column(id, col string) string {
	e.t.Helper()
	var v sql.NullString
	if err := e.db.Reader().QueryRowContext(e.t.Context(), `SELECT `+col+` FROM inv_asset WHERE id = ?`, id).Scan(&v); err != nil {
		e.t.Fatal(err)
	}
	return v.String
}

// A switch that relayed a PC's Windows browse announcements under its own MAC (before the sensor refused such copies) carries the
// PC's name and "Microsoft Windows", written by the same frames. The job removes them from the switch: when the last relayed frame
// wrote both copies at the same instant and the PC had the name first (an update right after the relay stopped), or when the PC was
// heard announcing it an hour or more after the switch last was. The PC keeps its name and OS, the switch falls back to what it states
// itself (LLDP), a person's name is never touched, and two devices that both still announce a name (a computer's two cards) keep it.
func TestRelayedBrowseNameLeavesTheRelay(t *testing.T) {
	t.Parallel()
	e := newKindEnv(t, true)
	for _, id := range []string{"pc", "switch", "pc2", "relay2", "named", "wired", "wifi"} {
		e.device(id, "", "", "")
	}
	const browse = 0.4
	t0 := e.now.Add(-4 * day)
	last := e.now.Add(-30 * time.Minute) // the last relayed frame, to the millisecond on both
	last = last.Add(48 * time.Millisecond)
	// the update case: the same frame on both, the PC had the name 12 minutes before the switch
	e.obsAt("pc", "hostname", "passive", "BYN-HCMC-01", browse, last, t0)
	e.obsAt("pc", "os", "passive", "Microsoft Windows", browse, last, t0)
	e.obsAt("switch", "hostname", "passive", "BYN-HCMC-01", browse, last, t0.Add(12*time.Minute))
	e.obsAt("switch", "os", "passive", "Microsoft Windows", browse, last, t0.Add(12*time.Minute))
	e.obsAt("switch", "model", "passive", "EX4200-48T", 0.5, last.Add(8*time.Minute), t0)
	e.obsAt("switch", "os", "passive", "JUNOS 15.1R7.9", 0.5, last.Add(8*time.Minute), t0)
	// the stale case: the relay last carried the name 3 hours ago, the PC announced it 10 minutes ago
	e.obsAt("pc2", "hostname", "passive", "ACCT-PC", browse, e.now.Add(-10*time.Minute), t0)
	e.obsAt("relay2", "hostname", "passive", "ACCT-PC", browse, e.now.Add(-3*time.Hour), t0)
	e.obsAt("relay2", "kind", "passive", "pc", 0.2, e.now.Add(-3*time.Hour), t0)
	// a person named a device like the PC: never touched
	e.obsAt("named", "hostname", "manual", "BYN-HCMC-01", 1, t0, t0)
	// a computer's two cards, both announcing within minutes of each other: both keep the name
	e.obsAt("wired", "hostname", "passive", "LAB-PC", browse, e.now.Add(-5*time.Minute), t0)
	e.obsAt("wifi", "hostname", "passive", "LAB-PC", browse, e.now.Add(-17*time.Minute), t0.Add(time.Hour))
	if got := e.column("switch", "hostname"); got != "BYN-HCMC-01" {
		t.Fatalf("before the job the switch is named %q", got)
	}

	if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"pc": "BYN-HCMC-01", "switch": "", "pc2": "ACCT-PC", "relay2": "", "named": "BYN-HCMC-01", "wired": "LAB-PC", "wifi": "LAB-PC"} {
		if got := e.column(id, "hostname"); got != want {
			t.Errorf("%s: host name %q, want %q", id, got, want)
		}
	}
	if got := e.column("switch", "os"); got != "JUNOS 15.1R7.9" {
		t.Errorf("switch OS %q, want its own LLDP statement", got)
	}
	if got := e.column("pc", "os"); got != "Microsoft Windows" {
		t.Errorf("PC OS %q, want Microsoft Windows", got)
	}
	if got := e.kind("relay2"); got != "unknown" {
		t.Errorf("relay2 kind %q, want the relayed Windows type gone", got)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = 'switch' AND value IN ('BYN-HCMC-01', 'Microsoft Windows')`); n != 0 {
		t.Errorf("%d relayed rows left on the switch", n)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.relayed_name_dropped'`); n != 2 {
		t.Errorf("%d audit rows, want one per device whose name changed (2)", n)
	}
	// a second run changes nothing
	if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.relayed_name_dropped'`); n != 2 {
		t.Errorf("%d audit rows after a second run, want 2", n)
	}
}
