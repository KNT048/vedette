package findings

import (
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// A line that writes the catalogue product's maker or name in another way has the same NVD names; a spelling two products share has none,
// nor has another product of the maker.
func TestAliasesOf_AnySpellingOfTheCataloguesNames(t *testing.T) {
	t.Parallel()
	products := []productid.Product{
		{Key: "acme|panel os", Vendor: "Acme", Product: "Panel OS", CPEs: []productid.CPEName{{Part: "o", Vendor: "acme_networks", Product: "pos"}}},
		{Key: "acme|gate", Vendor: "Acme", Product: "Gate", Also: []string{"Acme|Portal"}, CPEs: []productid.CPEName{{Part: "a", Vendor: "acme", Product: "gate"}}},
		{Key: "acme|door", Vendor: "Acme", Product: "Door", Also: []string{"Acme|Portal"}, CPEs: []productid.CPEName{{Part: "a", Vendor: "acme", Product: "door"}}},
	}
	exact, loose := loadAliases(products)
	if ids := exact[identity{vendor: "acme", product: "panelos"}]; len(ids) != 1 || ids[0].product != "pos" {
		t.Errorf("the catalogue's own name: %+v", ids)
	}
	for _, c := range []struct {
		vendor, product, want string
	}{
		{"Acme Networks, Inc.", "Panel OS", "pos"},
		{"Acme", "Acme Panel OS Software", "pos"},
		{"Acme", "Portal", ""}, // two products have it
		{"Acme", "Panel OS Manager", ""},
		{"Apex", "Panel OS", ""},
	} {
		got := ""
		if ids := loose[productid.LooseKey(c.vendor, c.product)]; len(ids) == 1 {
			got = ids[0].product
		}
		if got != c.want {
			t.Errorf("%s %s: %q, want %q", c.vendor, c.product, got, c.want)
		}
	}
	if ids := aliasesOf("Extreme Networks", "ExtremeXOS"); len(ids) == 0 {
		t.Error("Extreme Networks ExtremeXOS has none of the catalogue's NVD names")
	}
}
