package productid

import (
	"slices"
	"strings"
	"sync"
)

// releaseNames is the catalogue's product of each CPE vendor and product name of its software and systems, normalised (NormKey): NVD
// writes one product under more than one spelling ("asp.net_core", "aspnetcore").
var releaseNames = sync.OnceValue(func() map[string]Product {
	out := map[string]Product{}
	for _, e := range cat.entries {
		if strings.HasPrefix(e.p.ID, "curated-") {
			continue
		}
		for _, c := range e.p.CPEs {
			k := NormKey(c.Vendor, c.Product)
			if _, taken := out[k]; !taken && releaseName(c) {
				out[k] = e.p
			}
		}
	}
	return out
})

// releaseName says CPE name c is one release dates are kept under: a whole name of software or a system.
func releaseName(c CPEName) bool { return !c.Prefix && (c.Part == "a" || c.Part == "o") }

// ReleaseSiblings are the other NVD product names of one CPE vendor whose release lines the product named vendor and product by an
// NVD CPE, however it is spelled, ships on: the other names the catalogue gives the same product (.NET Core of .NET), then those of
// the product it says it ships on (release_lines_of). Never a name of another CPE vendor: another maker numbers and ends its own
// releases. nil for a name the catalogue does not know.
func ReleaseSiblings(vendor, product string) []string {
	key := NormKey(vendor, product)
	p, ok := releaseNames()[key]
	if !ok {
		return nil
	}
	cpes := p.CPEs
	if base, found := ByID(p.LinesOf); found {
		cpes = slices.Concat(cpes, base.CPEs)
	}
	var out []string
	for _, c := range cpes {
		if releaseName(c) && Norm(c.Vendor) == Norm(vendor) && NormKey(c.Vendor, c.Product) != key && !slices.Contains(out, c.Product) {
			out = append(out, c.Product)
		}
	}
	return out
}
