package inventory_test

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/inventory"
)

// INV-5: a device added by hand is included in the automatic scans only when an administrator asks for it (scan): an operator's
// scan=true is 403 and nothing is added; a non-local address keeps the default; feeds' "I have it" never includes one.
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
	r, err := a.svc.Import(a.ctx(), "admin@acme.example", "d.csv", "name,ip\nfirst,192.168.30.5\nsecond,100.66.0.5\npublic,8.8.4.4\nnone,\n", true)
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
	if !strings.HasSuffix(row("first"), ",off,follow") || !strings.HasSuffix(row("second"), ",on,never") || !strings.HasSuffix(row("public"), ",default,follow") {
		t.Fatalf("export rows: %q %q %q", row("first"), row("second"), row("public"))
	}

	// imported on another box, without scan: off and never are kept, on is not taken
	b := newAPI(t)
	b.confirmScope("192.168.30.0/24")
	r2, err := b.svc.Import(b.ctx(), "admin@acme.example", "devices.csv", text, false)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]string{}
	for _, id := range r2.IDs {
		byName[b.nameOf(id)] = b.str(`SELECT coalesce(scan_source, '') || '/' || regular_scan FROM inv_asset WHERE id = ?`, id)
	}
	if byName["first"] != "off/follow" || byName["second"] != "/never" || r2.Included != 0 {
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
