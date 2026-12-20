package inventory

import (
	"database/sql"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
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
// PC's name and "Microsoft Windows", written by the same frames. The job removes them from the switch, which states over LLDP that
// it is a switch running Junos: when the last relayed frame wrote both copies at the same instant and the PC had the name first (an
// update right after the relay stopped), or when the PC was heard announcing it an hour or more after the switch last was. The PC
// keeps its name and OS, the switch falls back to what it states itself, and a person's name is never touched. Timing alone never
// takes a name, nor a system other than Windows: two PCs cloned with one name (one off for hours), a laptop's dock and Wi-Fi cards
// used in turn, a PC replaced under its old name, a NAS replaced under its old name (it states Linux over SNMP), a NAS with one of
// its two ports unplugged and a Linux Samba server with an idle second card (it states Linux over LLDP) all keep what they announced.
func TestRelayedBrowseNameLeavesTheRelay(t *testing.T) {
	t.Parallel()
	e := newKindEnv(t, true)
	for _, id := range []string{"pc", "switch", "pc2", "router2", "named", "cloneOn", "cloneOff", "dock", "wifi", "oldPC", "newPC",
		"oldNAS", "newNAS", "nasA", "nasB", "sambaA", "sambaB"} {
		e.device(id, "", "", "")
	}
	const browse = 0.4
	t0 := e.now.Add(-4 * day)
	last := e.now.Add(-30 * time.Minute).Add(48 * time.Millisecond) // the last relayed frame, to the millisecond on both
	// the update case: the same frame on both, the PC had the name 12 minutes before the switch, which states its own identity
	e.obsAt("pc", "hostname", "passive", "OFFICE-PC-01", browse, last, t0)
	e.obsAt("pc", "os", "passive", "Microsoft Windows", browse, last, t0)
	e.obsAt("switch", "hostname", "passive", "OFFICE-PC-01", browse, last, t0.Add(12*time.Minute))
	e.obsAt("switch", "os", "passive", "Microsoft Windows", browse, last, t0.Add(12*time.Minute))
	e.obsAt("switch", "model", "passive", "EX4200-48T", 0.5, last.Add(8*time.Minute), t0)
	e.obsAt("switch", "os", "passive", "JUNOS 15.1R7.9", 0.5, last.Add(8*time.Minute), t0)
	e.obsAt("switch", "kind", "passive", "switch", 0.6, last.Add(8*time.Minute), t0)
	// the stale case: a router that states its type over LLDP last carried the name 3 hours ago, the PC announced it 10 minutes ago
	e.obsAt("pc2", "hostname", "passive", "ACCT-PC", browse, e.now.Add(-10*time.Minute), t0)
	e.obsAt("router2", "hostname", "passive", "ACCT-PC", browse, e.now.Add(-3*time.Hour), t0)
	e.obsAt("router2", "os", "passive", "Microsoft Windows", browse, e.now.Add(-3*time.Hour), t0)
	e.obsAt("router2", "kind", "passive", "router", 0.6, e.now.Add(-20*time.Minute), t0)
	// a person named a device like the PC: never touched
	e.obsAt("named", "hostname", "manual", "OFFICE-PC-01", 1, t0, t0)
	// two PCs cloned from one image without a new name: one announces, the other has been off for 2 hours
	for id, seen := range map[string]time.Time{"cloneOn": e.now.Add(-5 * time.Minute), "cloneOff": e.now.Add(-2 * time.Hour)} {
		e.obsAt(id, "hostname", "passive", "USER-PC", browse, seen, t0)
		e.obsAt(id, "os", "passive", "Microsoft Windows", browse, seen, t0)
		e.obsAt(id, "kind", "passive", "pc", 0.2, seen, t0)
	}
	// one laptop's dock and Wi-Fi cards, two devices, used in turn: the dock card has been idle since yesterday
	e.obsAt("dock", "hostname", "passive", "LAPTOP-7", browse, e.now.Add(-20*time.Hour), t0)
	e.obsAt("dock", "os", "passive", "Microsoft Windows", browse, e.now.Add(-20*time.Hour), t0)
	e.obsAt("wifi", "hostname", "passive", "LAPTOP-7", browse, e.now.Add(-3*time.Minute), t0.Add(time.Hour))
	// a PC replaced (or moved to a new card) under its old name: the old device has been silent for days, an nmap guess beside it
	e.obsAt("oldPC", "hostname", "passive", "RECEPTION", browse, e.now.Add(-3*day), t0)
	e.obsAt("oldPC", "os", "passive", "Microsoft Windows", browse, e.now.Add(-3*day), t0)
	e.obsAt("oldPC", "kind", "nmap", "router", 0.9, e.now.Add(-3*day), t0)
	e.obsAt("newPC", "hostname", "passive", "RECEPTION", browse, e.now.Add(-7*time.Minute), e.now.Add(-2*day))
	// a NAS replaced under its old name: both state Linux over SNMP, the old one has been silent for 2 hours
	e.obsAt("oldNAS", "hostname", "passive", "FILES", browse, e.now.Add(-2*time.Hour), t0)
	e.obsAt("oldNAS", "os", "snmp", "Linux 4.4.302+", 0.9, e.now.Add(-2*time.Hour), t0)
	e.obsAt("newNAS", "hostname", "passive", "FILES", browse, e.now.Add(-4*time.Minute), e.now.Add(-time.Hour))
	e.obsAt("newNAS", "os", "snmp", "Linux 4.4.302+", 0.9, e.now.Add(-4*time.Minute), e.now.Add(-time.Hour))
	// a NAS with two ports on the network, one unplugged since yesterday; it states its storage type over its own announcement
	e.obsAt("nasA", "hostname", "passive", "BACKUP", browse, e.now.Add(-6*time.Minute), t0)
	e.obsAt("nasB", "hostname", "passive", "BACKUP", browse, e.now.Add(-20*time.Hour), t0)
	e.obsAt("nasB", "os", "snmp", "Linux 5.10.55+", 0.9, e.now.Add(-20*time.Hour), t0)
	// a Linux Samba server with lldpd: its idle second card states Linux over LLDP
	e.obsAt("sambaA", "hostname", "passive", "FILESRV", browse, e.now.Add(-8*time.Minute), t0)
	e.obsAt("sambaB", "hostname", "passive", "FILESRV", browse, e.now.Add(-day), t0)
	e.obsAt("sambaB", "os", "passive", "Debian GNU/Linux 12", 0.5, e.now.Add(-day), t0)
	if got := e.column("switch", "hostname"); got != "OFFICE-PC-01" {
		t.Fatalf("before the job the switch is named %q", got)
	}

	if err := e.svc.PrunePassiveKinds(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"pc": "OFFICE-PC-01", "switch": "", "pc2": "ACCT-PC", "router2": "", "named": "OFFICE-PC-01",
		"cloneOn": "USER-PC", "cloneOff": "USER-PC", "dock": "LAPTOP-7", "wifi": "LAPTOP-7", "oldPC": "RECEPTION", "newPC": "RECEPTION",
		"oldNAS": "FILES", "newNAS": "FILES", "nasA": "BACKUP", "nasB": "BACKUP", "sambaA": "FILESRV", "sambaB": "FILESRV"} {
		if got := e.column(id, "hostname"); got != want {
			t.Errorf("%s: host name %q, want %q", id, got, want)
		}
	}
	for id, want := range map[string]string{"switch": "JUNOS 15.1R7.9", "pc": "Microsoft Windows", "router2": "", "cloneOff": "Microsoft Windows",
		"dock": "Microsoft Windows", "oldPC": "Microsoft Windows"} {
		if got := e.column(id, "os"); got != want {
			t.Errorf("%s: OS %q, want %q", id, got, want)
		}
	}
	if got := e.kind("cloneOff"); got != "pc" {
		t.Errorf("cloneOff kind %q, want pc", got)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = 'switch' AND value IN ('OFFICE-PC-01', 'Microsoft Windows')`); n != 0 {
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

// The switch loses a relayed name when the computer announces it, not at the job's next run: the sensor's write of the PC's browse
// name checks that name at once (at most once a minute per name).
func TestRelayedBrowseNameGoesWhenTheComputerAnnounces(t *testing.T) {
	t.Parallel()
	e := newKindEnv(t, true)
	ctx := t.Context()
	const pcMAC, swMAC = "00:1b:a9:00:00:49", "00:05:85:00:00:47" // a PC's card, a Juniper switch's
	rec := func(mac, ip string, field observe.Field, value string, conf float64, seen time.Time) {
		t.Helper()
		if err := e.svc.Record(ctx, []observe.Observation{{AssetHint: observe.AssetHint{MAC: mac, IP: netip.MustParseAddr(ip)}, Field: field, Value: value,
			Source: observe.Passive, Confidence: conf, SeenAt: seen}}); err != nil {
			t.Fatal(err)
		}
	}
	start := e.now
	rec(pcMAC, "192.0.2.49", observe.Hostname, "OFFICE-PC-02", 0.4, start.Add(-2*time.Hour))
	rec(swMAC, "192.0.2.47", observe.Kind, "switch", 0.6, start.Add(-time.Minute))
	rec(swMAC, "192.0.2.47", observe.OS, "JUNOS 15.1R7.9", 0.5, start.Add(-time.Minute))
	e.now = start.Add(2 * time.Minute)
	rec(swMAC, "192.0.2.47", observe.Hostname, "OFFICE-PC-02", 0.4, start.Add(-2*time.Hour).Add(time.Second)) // the last relayed copy
	var sw string
	if err := e.db.Reader().QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE mac = ?`, swMAC).Scan(&sw); err != nil {
		t.Fatal(err)
	}
	if got := e.column(sw, "hostname"); got != "OFFICE-PC-02" {
		t.Fatalf("before the PC announces again the switch is named %q", got)
	}
	e.now = start.Add(4 * time.Minute)
	rec(pcMAC, "192.0.2.49", observe.Hostname, "OFFICE-PC-02", 0.4, e.now) // the PC announces: two hours after the switch's copy
	if got := e.column(sw, "hostname"); got != "" {
		t.Errorf("after the PC's announcement the switch is named %q, want no name", got)
	}
	var pc string
	if err := e.db.Reader().QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE mac = ?`, pcMAC).Scan(&pc); err != nil {
		t.Fatal(err)
	}
	if got := e.column(pc, "hostname"); got != "OFFICE-PC-02" {
		t.Errorf("the PC is named %q", got)
	}
}
