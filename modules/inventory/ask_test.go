package inventory_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/inventory"
)

const (
	printerIP  = "10.0.18.200"
	printerMAC = "aa:bb:cc:12:34:56" // the printer's Wi-Fi module: another maker's card (no card check applies to an answer)
)

// scanningOff saves the box's settings with network scanning turned off (the switch on the Scans page).
func scanningOff(e *env) {
	e.t.Helper()
	if _, err := e.svc.SaveSettings(e.ctx(), "admin@acme.example", okSettings("10.0.18.0/24")); err != nil {
		e.t.Fatal(err)
	}
}

// printerSeen is a printer the passive sensor heard: its card and mDNS model and type.
func printerSeen(e *env) string {
	e.t.Helper()
	h := observe.AssetHint{IP: netip.MustParseAddr(printerIP), MAC: printerMAC}
	e.record(observe.Observation{AssetHint: h, Field: observe.Kind, Value: "printer", Source: observe.Passive, Confidence: 0.6},
		observe.Observation{AssetHint: h, Field: observe.Model, Value: "Brother DCP-T720DW", Source: observe.Passive, Confidence: 0.4},
		observe.Observation{AssetHint: h, Field: observe.Vendor, Value: "Chongqing Fugui Electronics", Source: observe.Nmap, Confidence: 0.6})
	return e.idOf(printerIP)
}

// answer records what a Brother DCP-T720DW stated in answer to the box's question (sensor-active's askObservations).
func answer(e *env, id, fw string) {
	e.t.Helper()
	h := observe.AssetHint{Device: id}
	e.record(observe.Observation{AssetHint: h, Field: observe.Vendor, Value: "Brother", Source: observe.Ask, Confidence: 0.9},
		observe.Observation{AssetHint: h, Field: observe.Model, Value: "DCP-T720DW", Source: observe.Ask, Confidence: 0.9},
		observe.Observation{AssetHint: h, Field: observe.OS, Value: "Brother DCP-T720DW firmware " + fw, Source: observe.Ask, Confidence: 0.9})
}

// askLines is the device's firmware lines of source ask in its matching input, as "product version".
func askLines(e *env, id string) []string {
	e.t.Helper()
	m, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		e.t.Fatalf("match input: %v %v", ok, err)
	}
	var out []string
	for _, s := range m.Software {
		if s.Source == "ask" {
			out = append(out, s.Product+" "+s.Version)
		}
	}
	return out
}

// A printer's answer names its maker and model and makes its firmware a line of its own (source ask), with no check of its card (the
// Wi-Fi module's maker): the box asked it at its own address. The maker and model of the answer outrank the card's maker and mDNS.
func TestAskOSLineWithoutCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	answer(e, id, "1.23")
	if got := askLines(e, id); !slices.Equal(got, []string{"brother firmware 1.23"}) {
		t.Fatalf("lines %v", got)
	}
	m, _, _ := e.svc.MatchInput(e.ctx(), id)
	if m.Model != "DCP-T720DW" || len(m.AskedOS) != 1 || m.AskedOS[0].OS != "Brother DCP-T720DW firmware 1.23" {
		t.Fatalf("model %q asked %+v", m.Model, m.AskedOS)
	}
	d, err := e.svc.Device(e.ctx(), id)
	if err != nil || d.Vendor == nil || d.Vendor.Value != "Brother" {
		t.Fatalf("%v vendor %+v", err, d.Vendor)
	}
}

// The Devices list names the firmware read among a device's sources, and source:ask finds it: a printer whose maker, model and OS
// all come from its answer reads "Network scan, Listening, Firmware read", never only the sensors that heard it.
func TestAskIsASourceOfTheDevicesList(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	answer(e, id, "1.23")
	l, err := e.svc.DevicesPage(e.ctx(), inventory.DeviceFilter{})
	if err != nil || len(l.Items) != 1 {
		t.Fatalf("list: %v %+v", err, l.Items)
	}
	if got := l.Items[0].Sources; !slices.Equal(got, []string{"passive", "scan", "ask"}) {
		t.Fatalf("sources = %v, want passive, scan, ask", got)
	}
	f, err := inventory.ParseDeviceFilter("", "", "", "", "", "ask", "")
	if err != nil {
		t.Fatal(err)
	}
	if l, err = e.svc.DevicesPage(e.ctx(), f); err != nil || len(l.Items) != 1 || l.Items[0].ID != id {
		t.Fatalf("source:ask = %v %+v", err, l.Items)
	}
}

// An answer is read as the device's own firmware only: a text a row of network-os.json reads (another product's OS) is no line.
func TestAskNeverReadsNetworkOSRows(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	e.record(observe.Observation{AssetHint: observe.AssetHint{Device: id}, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.Ask, Confidence: 0.9})
	if got := askLines(e, id); len(got) != 0 {
		t.Fatalf("lines %v", got)
	}
}

// The lowest version within 15 days of the newest answer counts: a forged or odd higher version closes nothing while the real one was
// stated; a real upgrade counts once the older version has not been stated for 15 days.
func TestAskLowestInWindow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	answer(e, id, "1.20")
	e.tick(7 * 24 * time.Hour)
	answer(e, id, "1.23")
	if got := askLines(e, id); !slices.Equal(got, []string{"brother firmware 1.20"}) {
		t.Fatalf("a week on: %v", got)
	}
	e.tick(9 * 24 * time.Hour)
	answer(e, id, "1.23")
	if got := askLines(e, id); !slices.Equal(got, []string{"brother firmware 1.23"}) {
		t.Fatalf("16 days on: %v", got)
	}
}

func TestAskForgedHigherClosesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	answer(e, id, "1.07")
	e.tick(time.Hour)
	answer(e, id, "9.99")
	if got := askLines(e, id); !slices.Equal(got, []string{"brother firmware 1.07"}) {
		t.Fatalf("lines %v", got)
	}
}

// The device's SNMP answer wins over its answer to the box's question; the answer wins over an announcement.
func TestOrderSNMPBeforeAsk(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	answer(e, id, "1.20")
	e.record(observe.Observation{AssetHint: observe.AssetHint{Device: id}, Field: observe.OS, Value: "Brother DCP-T720DW firmware 1.23", Source: observe.SNMP, Confidence: 0.9})
	if got := askLines(e, id); len(got) != 0 {
		t.Fatalf("an ask line beside the SNMP answer: %v", got)
	}
}

func TestOrderAskBeforeAnnounced(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	e.record(obsv(printerMAC, observe.OS, "Brother DCP-T720DW firmware 1.30", observe.Passive, 0.5))
	answer(e, id, "1.20")
	if got := askLines(e, id); !slices.Equal(got, []string{"brother firmware 1.20"}) {
		t.Fatalf("lines %v", got)
	}
}

// A device's answer names the device it is about and states its maker, model and OS only: never a kind, and never without a device.
func TestAskObservationsAreBounded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	for name, o := range map[string]observe.Observation{
		"a kind":       {AssetHint: observe.AssetHint{Device: id}, Field: observe.Kind, Value: "router", Source: observe.Ask, Confidence: 0.9},
		"a host name":  {AssetHint: observe.AssetHint{Device: id}, Field: observe.Hostname, Value: "x", Source: observe.Ask, Confidence: 0.9},
		"by address":   {AssetHint: observe.AssetHint{IP: netip.MustParseAddr(printerIP)}, Field: observe.OS, Value: "Brother firmware 1", Source: observe.Ask, Confidence: 0.9},
		"by card only": {AssetHint: observe.AssetHint{MAC: printerMAC}, Field: observe.Vendor, Value: "Brother", Source: observe.Ask, Confidence: 0.9},
	} {
		if err := e.svc.Record(e.ctx(), []observe.Observation{o}); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if err := e.svc.ReplaceServices(e.ctx(), observe.AssetHint{IP: netip.MustParseAddr(printerIP)}, observe.Ask, observe.ServiceScope{}, []observe.Service{{Port: 631, Proto: "tcp", Name: "ipp"}}); err == nil {
		t.Error("services from an answer were taken")
	}
	if n := e.count(`SELECT count(*) FROM inv_source WHERE source = 'ask'`); n != 0 {
		t.Fatalf("%d first contacts of ask", n)
	}
}

// The switch: an admin's, audited, on, off or back to the default (which reads, as on does).
func TestSourcesPutAskAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	r, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("on")})
	if err != nil || r.Ask != "on" {
		t.Fatalf("%v %+v", err, r)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.set_source' AND detail = 'asking the device: on'`); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
	if r, err = e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("default")}); err != nil || r.Ask != "on" {
		t.Fatalf("%v %+v", err, r)
	}
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND ask_source IS NULL`, id); n != 1 {
		t.Fatal("default did not clear the switch")
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("maybe")}); err == nil {
		t.Fatal("a bad value was taken")
	}
}

// Inventory hands sensor-active every printer whose firmware may be read, by default: never one an admin turned off, never another
// kind.
func TestAskCandidatesEveryPrinterByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := printerSeen(e)
	c, err := e.svc.AskCandidates(e.ctx(), inventory.ReaderIPP)
	if err != nil || len(c) != 1 || c[0].ID != id || c[0].MAC != printerMAC || c[0].IP.String() != printerIP {
		t.Fatalf("default: %v %+v", err, c)
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("off")}); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.svc.AskCandidates(e.ctx(), inventory.ReaderIPP); len(c) != 0 {
		t.Fatalf("off: %+v", c)
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("default")}); err != nil {
		t.Fatal(err)
	}
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: netip.MustParseAddr(printerIP), MAC: printerMAC}, Field: observe.Kind, Value: "router", Source: observe.SNMP, Confidence: 0.9})
	if c, _ := e.svc.AskCandidates(e.ctx(), inventory.ReaderIPP); len(c) != 0 {
		t.Fatalf("a router is a candidate: %+v", c)
	}
}

// A printer's firmware is read by default, fragile or not, with no admin's click, while network scanning is on; an admin's "off" for
// the device or network scanning turned off for the box stops it, for the UPnP description too. Reading it changes no scan policy.
func TestFirmwareReadDefaultAndOffWins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("10.0.18.0/24")
	id := printerSeen(e)
	fragile := true
	if err := e.svc.PatchDevice(e.ctx(), "op@acme.example", id, inventory.Patch{Fragile: &fragile}); err != nil {
		t.Fatal(err)
	}
	before, err := e.svc.ScanPolicy(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, reader := range []string{inventory.ReaderIPP, inventory.ReaderUPnP} {
		if d, err := e.svc.AskPolicy(e.ctx(), id, reader); err != nil || !d.Allowed || d.MAC != printerMAC || d.IP.String() != printerIP {
			t.Fatalf("%s, a fragile printer at the default: %v %+v", reader, err, d)
		}
	}
	after, _ := e.svc.ScanPolicy(e.ctx(), id)
	if after.Allowed != before.Allowed || after.Reason != before.Reason || after.Rate != before.Rate {
		t.Fatalf("the scan policy moved: %+v -> %+v", before, after)
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("off")}); err != nil {
		t.Fatal(err)
	}
	for _, reader := range []string{inventory.ReaderIPP, inventory.ReaderUPnP} {
		if d, err := e.svc.AskPolicy(e.ctx(), id, reader); err != nil || d.Allowed || d.Reason != inventory.AskReasonOff {
			t.Errorf("%s off: %v %+v", reader, err, d)
		}
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("default")}); err != nil {
		t.Fatal(err)
	}
	scanningOff(e)
	for _, reader := range []string{inventory.ReaderIPP, inventory.ReaderUPnP} {
		if d, err := e.svc.AskPolicy(e.ctx(), id, reader); err != nil || d.Allowed || d.Reason != inventory.AskReasonScanningOff {
			t.Errorf("%s, network scanning off: %v %+v", reader, err, d)
		}
	}
}

// TestMigration0018KeepsTheObservations: inv_observation is rebuilt for the ask source with every row, its indexes and its append-only
// trigger; inv_asset gains the ask switch.
func TestMigration0018KeepsTheObservations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	if err := store.MigrateTo(ctx, db, "inventory", inventory.Migrations, 17); err != nil {
		t.Fatal(err)
	}
	const at = "2026-12-01T09:00:00.000Z"
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_asset (id, kind, origin, first_seen, last_seen) VALUES ('a1', 'printer', 'discovered', ?1, ?1)`, at); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO inv_observation (id, asset_id, field, value, source, confidence, seen_at, first_seen) VALUES
			('o1', 'a1', 'mac', 'aa:bb:cc:00:00:01', 'passive', 0.9, ?1, ?1), ('o2', 'a1', 'os', 'Brother firmware 1.20', 'snmp', 0.9, ?1, NULL)`, at)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, db, "inventory", inventory.Migrations, 18); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM inv_observation WHERE (id = 'o1' AND first_seen = ?1) OR (id = 'o2' AND first_seen IS NULL AND value = 'Brother firmware 1.20')`, at).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows: %d %v", n, err)
	}
	for _, name := range []string{"inv_observation_uq", "inv_observation_field_ix", "inv_observation_mac_ix", "inv_observation_append_only"} {
		if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = ?`, name).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s: %d %v", name, n, err)
		}
	}
	err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE inv_observation SET value = 'x' WHERE id = 'o2'`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("an update of a value: %v", err)
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_observation (id, asset_id, field, value, source, confidence, seen_at) VALUES ('o3', 'a1', 'os', 'Brother DCP-T720DW firmware 1.23', 'ask', 0.9, ?1)`, at); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE inv_asset SET ask_source = 'on' WHERE id = 'a1'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// The ask row says what the round will do: a printer the policy refuses is never "waiting"; it names why (network discovery off
// included). A printer a person added by hand is read like any other (its card binds the address).
func TestAskRowSaysWhyItIsNotAsked(t *testing.T) {
	t.Parallel()
	row := func(e *env, id string) inventory.SourceRow {
		t.Helper()
		v, err := e.svc.DeviceSources(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(v.Rows, func(r inventory.SourceRow) bool { return r.Source == inventory.RowAsk })
		if i < 0 {
			t.Fatalf("no ask row: %+v", v.Rows)
		}
		return v.Rows[i]
	}
	why := func(r inventory.SourceRow) string {
		if r.Why == nil {
			return ""
		}
		return *r.Why
	}
	on := func(e *env, id string) {
		t.Helper()
		if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("on")}); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		set        func(e *env, id string)
		state, why string
	}{
		"allowed": {func(*env, string) {}, "waiting", ""},
		"never": {func(e *env, id string) {
			if err := e.svc.PatchDevice(e.ctx(), "op@acme.example", id, inventory.Patch{RegularScan: ptr("never")}); err != nil {
				t.Fatal(err)
			}
		}, "not_asked", "never"},
		"network scan turned off": {func(e *env, id string) {
			if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Scan: ptr("off")}); err != nil {
				t.Fatal(err)
			}
		}, "not_asked", inventory.ScopeTurnedOff},
		"no card": {func(e *env, id string) {
			exec(e, `UPDATE inv_asset SET mac = NULL WHERE id = ?`, id)
		}, "not_asked", inventory.AskReasonNoCard},
		"added by hand": {func(e *env, id string) {
			exec(e, `UPDATE inv_asset SET origin = 'manual' WHERE id = ?`, id)
		}, "waiting", ""},
		"network scanning off": {func(e *env, _ string) { scanningOff(e) }, "not_asked", inventory.AskReasonScanningOff},
	} {
		e := newEnv(t, func(c *inventory.Config) {
			c.AskOf = func(context.Context, string) (inventory.AskFact, error) {
				return inventory.AskFact{State: "waiting"}, nil
			}
		})
		e.confirmScope("10.0.18.0/24")
		id := printerSeen(e)
		on(e, id)
		c.set(e, id)
		if r := row(e, id); r.State != c.state || why(r) != c.why {
			t.Errorf("%s: %s %q, want %s %q", name, r.State, why(r), c.state, c.why)
		}
	}
	// the default reads: a printer the policy refuses says why
	e := newEnv(t, func(c *inventory.Config) {
		c.AskOf = func(context.Context, string) (inventory.AskFact, error) {
			return inventory.AskFact{State: "waiting"}, nil
		}
	})
	e.confirmScope("10.0.18.0/24")
	id := printerSeen(e)
	if r := row(e, id); r.State != "waiting" || r.Switch == nil || *r.Switch != "on" {
		t.Fatalf("default: %+v", r)
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("off")}); err != nil {
		t.Fatal(err)
	}
	if r := row(e, id); r.State != "off" || *r.Switch != "off" {
		t.Fatalf("off: %+v", r)
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", id, inventory.SourcesChange{Ask: ptr("default")}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.PatchDevice(e.ctx(), "op@acme.example", id, inventory.Patch{RegularScan: ptr("never")}); err != nil {
		t.Fatal(err)
	}
	if r := row(e, id); r.State != "not_asked" || why(r) != "never" {
		t.Fatalf("default, never: %+v", r)
	}
}

func exec(e *env, q string, args ...any) {
	e.t.Helper()
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), q, args...)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// Every device the box reads the firmware of by default has the admin's off switch on its Sources: a printer (its IPP question) and
// any other device (the UPnP description it announces). The row of a device that is not a printer says whether its description was
// read; its switch off stops the UPnP read too; the box itself has no such row.
func TestFirmwareReadRowForEveryDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.30.0/24")
	cam := e.nakedDevice("52:54:00:76:70:01", "192.168.30.40")
	exec(e, `UPDATE inv_asset SET kind = 'camera', fragile = 1 WHERE id = ?`, cam)
	row := func() inventory.SourceRow {
		t.Helper()
		v, err := e.svc.DeviceSources(e.ctx(), cam)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(v.Rows, func(r inventory.SourceRow) bool { return r.Source == inventory.RowAsk })
		if i < 0 {
			t.Fatalf("a camera has no firmware read row: %+v", v.Rows)
		}
		return v.Rows[i]
	}
	if r := row(); r.State != inventory.StateUPnPOnly || r.Switch == nil || *r.Switch != "on" || r.LastAt != nil {
		t.Fatalf("default: %+v", r)
	}
	e.say(upnpSay(cam, "manufacturer=Hikvision; modelName=DS-2CD2143G2-I; version=V5.7.3", e.now))
	if r := row(); r.State != inventory.StateUPnPRead || r.Dot != "green" || r.LastAt == nil {
		t.Fatalf("read: %+v", r)
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", cam, inventory.SourcesChange{Ask: ptr("off")}); err != nil {
		t.Fatal(err)
	}
	if r := row(); r.State != inventory.StateOff || *r.Switch != "off" {
		t.Fatalf("off: %+v", r)
	}
	if d, err := e.svc.UPnPPolicy(e.ctx(), cam); err != nil || d.Allowed || d.Reason != inventory.AskReasonOff {
		t.Fatalf("UPnP after off: %v %+v", err, d)
	}
	if _, err := e.svc.ChangeSources(e.ctx(), "admin@acme.example", cam, inventory.SourcesChange{Ask: ptr("default")}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetRecogEnabled(e.ctx(), admin, false); err != nil {
		t.Fatal(err)
	}
	if r := row(); r.State != inventory.StateNotAsked || r.Why == nil || *r.Why != "suggestions_off" {
		t.Fatalf("suggestions off: %+v", r)
	}
	if err := e.svc.SetRecogEnabled(e.ctx(), admin, true); err != nil {
		t.Fatal(err)
	}
	scanningOff(e)
	if r := row(); r.State != inventory.StateNotAsked || r.Why == nil || *r.Why != inventory.AskReasonScanningOff {
		t.Fatalf("network scanning off: %+v", r)
	}
	box, err := e.svc.EnsureBox(e.ctx(), inventory.BoxInfo{Hostname: "vedette", IP: "192.168.30.2", OS: "Ubuntu 26.04"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.DeviceSources(e.ctx(), box)
	if err != nil || slices.ContainsFunc(v.Rows, func(r inventory.SourceRow) bool { return r.Source == inventory.RowAsk }) {
		t.Fatalf("the box: %v %+v", err, v.Rows)
	}
}

// A printer a person added by hand has an address and no card: it is a candidate and the policy lets the box read it with no card in
// the decision (the read learns the card from the ARP table); the card its address answered from becomes its own, observed and
// audited, and from then on the decision carries it. Another card later, a moved device, or a card another device has: refused.
func TestHandAddedPrinterLearnsItsCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("10.0.18.0/24")
	ip := netip.MustParseAddr("10.0.18.150")
	id := e.addDevice(inventory.AddInput{Vendor: "Brother", Product: "DCP-T720DW", IP: ip.String()})
	if err := e.svc.PatchDevice(e.ctx(), "op@acme.example", id, inventory.Patch{Kind: ptr("printer")}); err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.AskCandidates(e.ctx(), inventory.ReaderIPP)
	if err != nil || !slices.ContainsFunc(c, func(c inventory.AskCandidate) bool { return c.ID == id && c.MAC == "" && c.IP == ip }) {
		t.Fatalf("candidates: %v %+v", err, c)
	}
	for _, reader := range []string{inventory.ReaderIPP, inventory.ReaderUPnP} {
		if d, err := e.svc.AskPolicy(e.ctx(), id, reader); err != nil || !d.Allowed || d.MAC != "" || d.IP != ip {
			t.Fatalf("%s before: %v %+v", reader, err, d)
		}
	}
	if h, err := e.svc.HandDeviceAt(e.ctx(), ip); err != nil || h != id {
		t.Fatalf("HandDeviceAt: %q %v", h, err)
	}
	if err := e.svc.LearnCard(e.ctx(), id, netip.MustParseAddr("10.0.18.151"), printerMAC); !errors.Is(err, inventory.ErrCardRefused) {
		t.Fatalf("another address: %v", err)
	}
	for _, bad := range []string{"01:00:5e:00:00:fb", "00:00:00:00:00:00", "nonsense"} {
		if err := e.svc.LearnCard(e.ctx(), id, ip, bad); !errors.Is(err, inventory.ErrCardRefused) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	// a card another device has as one of its interfaces (an address row, no address): refused, nothing kept, no audit row
	const wifi = "00:1b:a9:77:88:99"
	holder := e.addDevice(inventory.AddInput{Vendor: "Brother", Product: "MFC-L2710DW", IP: "10.0.18.160"})
	exec(e, `INSERT INTO inv_asset_address (id, asset_id, ip, mac, source, first_seen, last_seen) VALUES ('ad-wifi', ?1, NULL, ?2, 'passive', ?3, ?3)`, holder, wifi, "2026-12-01T09:00:00.000Z")
	if err := e.svc.LearnCard(e.ctx(), id, ip, wifi); !errors.Is(err, inventory.ErrCardRefused) {
		t.Fatalf("another device's interface: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = ? AND field = 'mac'`, id); n != 0 || slices.Contains(e.auditActions(), "inventory.bind_mac") {
		t.Fatalf("a refused card left %d observations, audit %v", n, e.auditActions())
	}
	if err := e.svc.LearnCard(e.ctx(), id, ip, strings.ToUpper(printerMAC)); err != nil {
		t.Fatal(err)
	}
	if d, err := e.svc.AskPolicy(e.ctx(), id, inventory.ReaderIPP); err != nil || !d.Allowed || d.MAC != printerMAC {
		t.Fatalf("after: %v %+v", err, d)
	}
	if got, _, err := e.svc.DeviceOfCard(e.ctx(), printerMAC); err != nil || got != id {
		t.Fatalf("DeviceOfCard: %q %v", got, err)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = ? AND field = 'mac' AND value = ? AND source = 'ask'`, id, printerMAC); n != 1 {
		t.Fatalf("%d card observations", n)
	}
	if !slices.Contains(e.auditActions(), "inventory.bind_mac") {
		t.Fatalf("no audit row: %v", e.auditActions())
	}
	if h, _ := e.svc.HandDeviceAt(e.ctx(), ip); h != "" {
		t.Fatalf("still without a card: %q", h)
	}
	// the card changes later: not learned again (the read then sends nothing, the ARP table giving the address another card)
	if err := e.svc.LearnCard(e.ctx(), id, ip, "00:1b:a9:00:00:01"); !errors.Is(err, inventory.ErrCardRefused) {
		t.Fatalf("a second card: %v", err)
	}
	// a card another device has: refused, the person merges the two
	other := e.addDevice(inventory.AddInput{Vendor: "Brother", Product: "HL-L2350DW", IP: "10.0.18.152"})
	if err := e.svc.LearnCard(e.ctx(), other, netip.MustParseAddr("10.0.18.152"), printerMAC); !errors.Is(err, inventory.ErrCardRefused) {
		t.Fatalf("a card another device has: %v", err)
	}
	// a device that was not added by hand and has no card stays no_card
	exec(e, `UPDATE inv_asset SET origin = 'discovered' WHERE id = ?`, other)
	if d, _ := e.svc.AskPolicy(e.ctx(), other, inventory.ReaderUPnP); d.Allowed || d.Reason != inventory.AskReasonNoCard {
		t.Fatalf("discovered with no card: %+v", d)
	}
}
