package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A person adds an ESXi host by hand without a version and a device check then reads the host's own statement of its release: the
// line the matcher gets keeps the person's name and carries the reading's own name, with the build, as ReadName.
func TestMatchInput_CarriesTheReadingsNameUnderThePersonsName(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const ip = "192.0.2.67"
	r, err := e.svc.AddDevice(e.ctx(), "it@acme.example", inventory.AddInput{Vendor: "VMware", Product: "ESXi", IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	const read = "VMware ESXi 8.0 Update 3 (build 24022510)"
	sw := []observe.Software{{Display: read, Vendor: "VMware", Product: "ESXi", Version: "8.0.3", CPE: "cpe:2.3:o:vmware:esxi:8.0:update_3:*:*:*:*:*:*",
		Confidence: 0.9, KevKeys: []string{"vmware|esxi"}}}
	e.tick(1)
	e.ok(e.svc.ReplaceSoftware(e.ctx(), observe.AssetHint{IP: netip.MustParseAddr(ip)}, observe.Nmap, nil, sw))
	d, ok, err := e.svc.MatchInput(e.ctx(), r.ID)
	if err != nil || !ok {
		t.Fatalf("MatchInput: %v %v", ok, err)
	}
	var found bool
	for _, s := range d.Software {
		if s.Product != "esxi" && s.Product != "ESXi" {
			continue
		}
		found = true
		if s.Version != "8.0.3" || s.ReadName != read || s.Display == read {
			t.Errorf("line %q at %q, ReadName %q: want the person's name at the read release, with the reading's own name", s.Display, s.Version, s.ReadName)
		}
	}
	if !found {
		t.Fatalf("no ESXi line in %+v", d.Software)
	}
}
