package inventory_test

import (
	"io"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/inventory"
)

// A person who knows only who made a device (no product, no version) can still add it (S-INV-2): it gets the person's maker and no
// software line, and is matched at once so its check state says it cannot be checked rather than "checking". A maker and nothing that
// names the device (no address, no name) is still refused, and so is a version with no product it would be of. The other paths are
// unchanged: a catalogue pick and a typed maker and product add a line, and adding software to a device still needs its product.
func TestAddDeviceWithAMakerOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	r, err := e.svc.AddDevice(e.ctx(), "it@acme.example", inventory.AddInput{Vendor: " Synology ", Name: "nas-office", IP: "192.168.40.5"})
	if err != nil {
		t.Fatalf("a maker with a name and an address: %v", err)
	}
	if r.Display != "Synology" || r.KevCVEs != 0 {
		t.Fatalf("result = %+v, want the maker as its display and no exploited count", r)
	}
	d := e.detail(r.ID)
	if d.Asset.Vendor == nil || d.Asset.Vendor.Value != "Synology" || d.Asset.Vendor.Source != "manual" {
		t.Fatalf("vendor = %+v, want the person's maker", d.Asset.Vendor)
	}
	if len(d.Asset.Software) != 0 {
		t.Fatalf("software = %+v, want none: a maker names no product", d.Asset.Software)
	}
	if d.Asset.Origin != "manual" || d.Asset.Kind != "unknown" {
		t.Fatalf("origin %q kind %q", d.Asset.Origin, d.Asset.Kind)
	}
	matched := false
	for _, ev := range e.ev.named(inventory.EventAssetUpdated) {
		if a := ev.Data.(inventory.AssetEvent); a.AssetID == r.ID && a.Match {
			matched = true
		}
	}
	if !matched {
		t.Fatal("no match asked for the new device: it would read Checking until the next pass")
	}
	if n := len(e.ev.named(inventory.EventSoftwareChanged)); n != 0 {
		t.Fatalf("%d software events for a device with no software", n)
	}
	if acts := e.auditActions(); len(acts) == 0 || acts[len(acts)-1] != "inventory.add_manual" {
		t.Fatalf("audit = %v", acts)
	}

	// a name alone is enough to tell the device apart
	if _, err := e.svc.AddDevice(e.ctx(), "it@acme.example", inventory.AddInput{Vendor: "Hikvision", Name: "gate camera"}); err != nil {
		t.Fatalf("a maker with a name: %v", err)
	}

	bad := []struct {
		name string
		in   inventory.AddInput
		code string
	}{
		{"a maker and nothing that names the device", inventory.AddInput{Vendor: "Fortinet"}, "incomplete_product"},
		{"a version with no product", inventory.AddInput{Vendor: "Fortinet", Name: "fw", Version: "7.4.1"}, "incomplete_product"},
		{"a product with no maker", inventory.AddInput{Product: "FortiGate", Name: "fw"}, "incomplete_product"},
		{"a maker with <", inventory.AddInput{Vendor: "<b>", Name: "fw"}, "bad_product"},
		{"nothing at all", inventory.AddInput{Name: "fw"}, "unknown_product"},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			_, err := e.svc.AddDevice(e.ctx(), "it@acme.example", c.in)
			wantAPIError(t, err, 400, c.code)
		})
	}

	// unchanged: a maker and a product typed by hand still add a line; software on a device still needs its product
	custom := e.addDevice(inventory.AddInput{Vendor: "Contoso", Product: "Gizmo", Name: "gizmo"})
	if d := e.detail(custom); len(d.Asset.Software) != 1 || d.Asset.Software[0].Display != "Contoso Gizmo" {
		t.Fatalf("custom device = %+v", d.Asset.Software)
	}
	_, err = e.svc.AddSoftware(e.ctx(), "it@acme.example", custom, inventory.AddInput{Vendor: "only a maker"})
	wantAPIError(t, err, 400, "incomplete_product")
}

// INV-13 with INV-4: an export imports back whole, a device added by its maker alone too. The row has no product, so its maker is read
// from the vendor column of a device a person added (origin manual), never from a value no one confirmed nor from a discovered device.
func TestContract_INV13_AMakerOnlyDeviceImportsBackWithItsMaker(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withIP := e.addDevice(inventory.AddInput{Vendor: "Synology", Name: "nas-office", IP: "192.168.40.5"})
	noIP := e.addDevice(inventory.AddInput{Vendor: "Hikvision", Name: "gate camera"})
	rd, err := e.svc.ExportCSV(e.ctx(), "it@acme.example", inventory.DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(rd)
	text := strings.TrimPrefix(string(raw), "\ufeff")

	b := newEnv(t)
	r := b.importCSV(text)
	if len(r.Errors) != 0 {
		t.Fatalf("errors = %+v", r.Errors)
	}
	makers := map[string]string{}
	for _, id := range r.IDs {
		d := b.detail(id)
		if len(d.Asset.Software) != 0 {
			t.Fatalf("%s: software %+v, want none", id, d.Asset.Software)
		}
		if d.Asset.Vendor != nil && d.Asset.Hostname != nil {
			if d.Asset.Vendor.Source != "manual" {
				t.Fatalf("%s: vendor source %q, want the person's", *d.Asset.Hostname, d.Asset.Vendor.Source)
			}
			makers[*d.Asset.Hostname] = d.Asset.Vendor.Value
		}
	}
	if makers["nas-office"] != "Synology" || makers["gate camera"] != "Hikvision" {
		t.Fatalf("makers after the round trip = %v (exported %s, %s)", makers, withIP, noIP)
	}

	// a vendor no one confirmed, and a discovered device's vendor, are not made a person's maker by an import
	head := "name,ip,mac,kind,vendor,model,os,software,approved,fragile,origin,source,confidence,last_seen,name_in_vedette,risk,product,version,network_scan,regular_scan,not_confirmed\r\n"
	c := newEnv(t)
	r = c.importCSV(head +
		"guess,192.168.40.6,,unknown,Arista,,,,yes,no,manual,,,2026-12-01T00:00:00Z,,,,,default,follow,vendor: Arista\r\n" +
		"seen,192.168.40.7,,unknown,Ubiquiti,,,,yes,no,discovered,,,2026-12-01T00:00:00Z,,,,,default,follow,\r\n")
	if len(r.Errors) != 0 || len(r.IDs) != 2 {
		t.Fatalf("result = %+v", r)
	}
	for _, id := range r.IDs {
		if v := c.detail(id).Asset.Vendor; v != nil {
			t.Fatalf("%s: vendor %+v, want none", id, v)
		}
	}
}
