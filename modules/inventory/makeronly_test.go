package inventory_test

import (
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
