package productid

import "testing"

const routerOSKey = "mikrotik|routeros" //nolint:misspell // RouterOS is the product name

// RouterOS is a product of the catalogue files (so a line source can name it by id): no trains (one OS per device: an upgrade is the
// same line with a new version, never a new line), no scheme (its releases compare as dotted numbers), its NVD name and its own
// vendor|product name in a CVE record resolving to it, and the network OS row reading it by key.
func TestRouterOS_IsAFileProduct(t *testing.T) {
	t.Parallel()
	p, ok := ByID("mikrotik-routeros") //nolint:misspell // RouterOS is the product name
	if !ok || p.Key != routerOSKey || p.Trains != TrainsNone || p.Scheme != "" || p.Class != ClassRouter || p.Line("7.25.2") != "" {
		t.Fatalf("ByID: %v %+v", ok, p)
	}
	if k, ok := ByKey(routerOSKey); !ok || k.ID != p.ID {
		t.Errorf("ByKey: %v %q", ok, k.ID)
	}
	for _, n := range [][3]string{{"o", "mikrotik", "routeros"}, {"", "MikroTik", "RouterOS"}, {"", "mikrotik", "routeros"}} { //nolint:misspell // RouterOS is the product name
		if r, ok := ByRangeName(n[0], n[1], n[2]); !ok || r.ID != p.ID {
			t.Errorf("ByRangeName%v: %v %q", n, ok, r.ID)
		}
	}
	s, ok := ReadStatement("RouterOS 7.25.2")
	if !ok || s.Product.Key != p.Key || s.Version != "7.25.2" {
		t.Errorf("ReadStatement: %v %+v", ok, s)
	}
}
