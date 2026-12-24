package productid

import (
	"slices"
	"strings"
)

// ReleaseSiblings are the other NVD product names of one CPE vendor whose release lines the product named vendor and product by an
// NVD CPE ships on: the other names the catalogue gives the same product (.NET Core of .NET), then those of the product it says it
// ships on (release_lines_of). Never a name of another CPE vendor: another maker numbers and ends its own releases. nil for a name
// the catalogue does not know.
func ReleaseSiblings(vendor, product string) []string {
	vendor, product = strings.ToLower(vendor), strings.ToLower(product)
	var p Product
	ok := false
	for _, part := range []string{"a", "o"} {
		if p, ok = ByRangeName(part, vendor, product); ok {
			break
		}
	}
	if !ok {
		return nil
	}
	cpes := p.CPEs
	if base, found := ByID(p.LinesOf); found {
		cpes = slices.Concat(cpes, base.CPEs)
	}
	var out []string
	for _, c := range cpes {
		if !c.Prefix && (c.Part == "a" || c.Part == "o") && c.Vendor == vendor && c.Product != product && !slices.Contains(out, c.Product) {
			out = append(out, c.Product)
		}
	}
	return out
}
