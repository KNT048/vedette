package inventory_test

import (
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// INV-5: a device added by hand is in the automatic scans by default, whoever adds it and with an address or not yet; scan=true (an
// administrator's: 403 from an operator, nothing added) stores the choice, scan=false keeps the device out; a non-local address is
// never scanned.
func TestContract_INV5_AddWithScanIsAnAdministratorsChoice(t *testing.T) {
	t.Parallel()
	a := newAPI(t)
	a.want("POST", "/inventory/devices", "operator", `{"catalog_id":"fortigate","ip":"192.168.30.1","scan":true}`, 403, "forbidden")
	if n := a.count(`SELECT count(*) FROM inv_asset WHERE ip = '192.168.30.1'`); n != 0 {
		t.Fatal("a refused add added the device")
	}
	op := a.want("POST", "/inventory/devices", "operator", `{"catalog_id":"fortigate","ip":"192.168.30.1"}`, 201, "")
	if got := a.str(`SELECT coalesce(scan_source, '') FROM inv_asset WHERE id = ?`, op["id"]); got != "" {
		t.Fatalf("an operator's add: network scan %q, want the default", got)
	}
	scope := func(id any) inventory.ScanScope {
		t.Helper()
		d, err := a.svc.DetailPage(a.ctx(), id.(string))
		if err != nil || d.Asset.ScanScope == nil {
			t.Fatalf("scan scope: %v", err)
		}
		return *d.Asset.ScanScope
	}
	if sc := scope(op["id"]); !sc.On {
		t.Fatalf("an operator's add is not in the automatic scans: %+v", sc)
	}
	no := a.want("POST", "/inventory/devices", "admin", `{"catalog_id":"fortigate","ip":"100.66.0.8","scan":false}`, 201, "")
	if sc := scope(no["id"]); sc.Reason != inventory.ScopeTurnedOff {
		t.Fatalf("unticked at the add: %+v", sc)
	}
	// added by its name alone: in the automatic scans as soon as it has an address
	named := a.want("POST", "/inventory/devices", "admin", `{"catalog_id":"fortigate","name":"fw-branch","scan":true}`, 201, "")
	if sc := scope(named["id"]); sc.Reason != inventory.ScopeNoIP {
		t.Fatalf("no address yet: %+v", sc)
	}
	a.exec(`UPDATE inv_asset SET ip = '100.66.0.9' WHERE id = ?`, named["id"])
	if sc := scope(named["id"]); !sc.On || sc.Reason != inventory.ScopeIncluded {
		t.Fatalf("once it has an address: %+v", sc)
	}
	in := a.want("POST", "/inventory/devices", "admin", `{"catalog_id":"fortigate","ip":"100.66.0.7","scan":true}`, 201, "")
	if got := a.str(`SELECT coalesce(scan_source, '') FROM inv_asset WHERE id = ?`, in["id"]); got != inventory.SourceOn {
		t.Fatalf("an administrator's add with scan: network scan %q, want on", got)
	}
	if n := a.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.set_source' AND detail = 'network scan: on'`); n != 1 {
		t.Fatalf("set_source audit rows = %d", n)
	}
	pub := a.want("POST", "/inventory/devices", "admin", `{"catalog_id":"fortigate","ip":"8.8.4.4","scan":true}`, 201, "")
	if got := a.str(`SELECT coalesce(scan_source, '') FROM inv_asset WHERE id = ?`, pub["id"]); got != "" {
		t.Fatalf("a public address with scan: network scan %q, want the default", got)
	}
	before := a.count(`SELECT count(*) FROM inv_asset WHERE scan_source IS NOT NULL`)
	d := inventory.ManualDevice{Kind: "firewall", Vendor: "Fortinet", Product: "FortiOS", Display: "FortiGate firewall (FortiOS)", Key: "fortinet|fortios"}
	if err := a.manual(d, false); err != nil {
		t.Fatal(err)
	}
	if n := a.count(`SELECT count(*) FROM inv_asset WHERE scan_source IS NOT NULL`); n != before {
		t.Fatalf("feeds' I have it turned a network scan on: %d, was %d", n, before)
	}
}

// INV-13: an import returns the devices it made in the order of the file; with scan every local one is included (and counted, outside
// the networks too); an operator's scan=true is 403. An export says the stored network scan and regular scan, and importing it keeps
// what holds the box back (off, never) but never takes a file's "on".
func TestContract_INV13_ImportWithScanAndTheExportRoundTrip(t *testing.T) {
	t.Parallel()
	a := newAPI(t)
	a.confirmScope("192.168.30.0/24")
	a.want("POST", "/inventory/import", "operator", `{"filename":"d.csv","size":10,"sha256":"x","text":"name,ip\nfw,192.168.30.5\n","scan":true}`, 403, "forbidden")
	yes, no := true, false
	r, err := a.svc.Import(a.ctx(), "admin@acme.example", "d.csv", "name,ip\nfirst,192.168.30.5\nsecond,100.66.0.5\npublic,8.8.4.4\nnone,\n", &yes)
	if err != nil {
		t.Fatal(err)
	}
	if r.Created != 4 || len(r.IDs) != 4 || r.Included != 2 || r.IncludedOutside != 1 {
		t.Fatalf("result = %+v", r)
	}
	if a.nameOf(r.IDs[0]) != "first" || a.nameOf(r.IDs[1]) != "second" {
		t.Fatalf("ids out of file order: %v", r.IDs)
	}
	stored := func(id string) string {
		return a.str(`SELECT coalesce(scan_source, '') || '/' || regular_scan FROM inv_asset WHERE id = ?`, id)
	}
	if stored(r.IDs[0]) != "on/follow" || stored(r.IDs[1]) != "on/follow" || stored(r.IDs[2]) != "/follow" || stored(r.IDs[3]) != "/follow" {
		t.Fatalf("stored after an import with scan: %s %s %s %s", stored(r.IDs[0]), stored(r.IDs[1]), stored(r.IDs[2]), stored(r.IDs[3]))
	}

	// the export carries the stored values
	off, never := inventory.SourceOff, "never"
	if _, err := a.svc.SetSources(a.ctx(), "admin@acme.example", r.IDs[0], &off, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.svc.PatchDevice(a.ctx(), "admin@acme.example", r.IDs[1], inventory.Patch{RegularScan: &never}); err != nil {
		t.Fatal(err)
	}
	rd, err := a.svc.ExportCSV(a.ctx(), "admin@acme.example", inventory.DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(rd)
	text := strings.TrimPrefix(string(raw), "\ufeff")
	lines := strings.Split(text, "\r\n")
	row := func(name string) string {
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, name+",") })
		if i < 0 {
			t.Fatalf("no row %s in %q", name, text)
		}
		return lines[i]
	}
	if !strings.HasSuffix(row("first"), ",off,follow,") || !strings.HasSuffix(row("second"), ",on,never,") || !strings.HasSuffix(row("public"), ",default,follow,") {
		t.Fatalf("export rows: %q %q %q", row("first"), row("second"), row("public"))
	}

	// imported on another box with scan unticked: every device is kept out of the automatic scans, never is kept
	b := newAPI(t)
	b.confirmScope("192.168.30.0/24")
	r2, err := b.svc.Import(b.ctx(), "admin@acme.example", "devices.csv", text, &no)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]string{}
	for _, id := range r2.IDs {
		byName[b.nameOf(id)] = b.str(`SELECT coalesce(scan_source, '') || '/' || regular_scan FROM inv_asset WHERE id = ?`, id)
	}
	if byName["first"] != "off/follow" || byName["second"] != "off/never" || r2.Included != 0 {
		t.Fatalf("re-imported: %v, %d included", byName, r2.Included)
	}
}

// str reads one text value behind the service, for fixtures.
func (e *env) str(query string, args ...any) string {
	e.t.Helper()
	var v string
	if err := e.db.Reader().QueryRowContext(e.ctx(), query, args...).Scan(&v); err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	return v
}

// INV-37: a person may put the network scan (and SNMP) back to its default, which clears the stored choice: the box scans the
// device by itself again: one a person added wherever it is, any other inside a network only. Audited like on and off; the box and an ignored
// device are refused as for on; the agent switch has no default.
func TestContract_INV37_ASourceGoesBackToItsDefault(t *testing.T) {
	t.Parallel()
	a := newAPI(t)
	a.confirmScope("192.168.30.0/24")
	inside := a.want("POST", "/inventory/devices", "admin", `{"catalog_id":"fortigate","ip":"192.168.30.7","scan":true}`, 201, "")["id"].(string)
	a.want("PUT", "/inventory/devices/"+inside+"/sources", "admin", `{"scan":"default","snmp":"default"}`, 200, "")
	if got := a.str(`SELECT coalesce(scan_source, '-') || coalesce(snmp_source, '-') FROM inv_asset WHERE id = ?`, inside); got != "--" {
		t.Fatalf("stored after default: %q", got)
	}
	if d, _ := a.svc.DetailPage(a.ctx(), inside); d.Asset.ScanScope == nil || d.Asset.ScanScope.Reason != inventory.ScopeIncludedInside {
		t.Fatalf("a hand-added device back at its default: %+v", d.Asset.ScanScope)
	}
	if n := a.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.set_source' AND detail = 'network scan: default'`); n != 1 {
		t.Fatalf("audit rows = %d", n)
	}
	a.want("PUT", "/inventory/devices/"+inside+"/sources", "admin", `{"agent":"default"}`, 400, "")
	box := a.str(`SELECT id FROM inv_asset WHERE is_box = 1`)
	a.want("PUT", "/inventory/devices/"+box+"/sources", "admin", `{"scan":"default"}`, 409, "box_device")
	if err := a.svc.SetIgnored(a.ctx(), "admin@acme.example", inside, true); err != nil {
		t.Fatal(err)
	}
	a.want("PUT", "/inventory/devices/"+inside+"/sources", "admin", `{"scan":"default"}`, 409, "device_ignored")
}

// INV-5: adding a device a sensor found outside the networks puts it in the automatic scans, and sensor-active is told to queue its
// first check (scan_on); one inside a network was in them already, one whose network scan a person turned off stays out.
func TestContract_INV5_AddingAFoundDeviceQueuesItsFirstCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.30.0/24")
	off := inventory.SourceOff
	for _, c := range []struct {
		name, ip string
		off      bool
		queued   bool
	}{
		{"outside", "100.66.0.20", false, true},
		{"inside", "192.168.30.20", false, false},
		{"outside, turned off", "100.66.0.21", true, false},
	} {
		e.record(obs(netip.MustParseAddr(c.ip), "aa:bb:cc:00:40:"+c.ip[len(c.ip)-2:], observe.Hostname, "h", observe.Passive, 0.9))
		var id string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT id FROM inv_asset WHERE ip = ?`, c.ip).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if c.off {
			if _, err := e.svc.SetSources(e.ctx(), "admin@acme.example", id, &off, nil); err != nil {
				t.Fatal(err)
			}
		}
		e.ev.reset()
		for range 2 { // approving again asks for nothing
			if err := e.svc.Approve(e.ctx(), "op@acme.example", id); err != nil {
				t.Fatal(err)
			}
		}
		n := 0
		for _, ev := range e.ev.named(inventory.EventAssetUpdated) {
			if ev.Data.(inventory.AssetEvent).ScanOn {
				n++
			}
		}
		if (n == 1) != c.queued || n > 1 {
			t.Errorf("%s: %d scan_on events, want queued %v", c.name, n, c.queued)
		}
	}
}
