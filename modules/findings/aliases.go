package findings

import (
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// cpeAliases maps the identity of an inventory product (its vendor and product, or another name the catalogue gives it) to the
// NVD CPE products that name the same thing: "Apple iOS" is "apple:iphone_os" and "apple:ipados" in NVD, "GNU Bash" is "gnu:bash",
// Temurin and Oracle's JDK are one Java, so without this the version of an iPhone, of bash or of a JDK is never compared with the
// ranges. The data is the product catalogue of core/productid (content/catalog/products). A prefix name matches every product
// starting with it ("f5:big-ip_*").
// looseAliases are the same by the names' loose key, for a line that spells the maker or the product in another way.
var cpeAliases, looseAliases = loadAliases(productid.Products())

// aliasesOf are the NVD names of the catalogue product a line's vendor and product name: under the catalogue's own names, else under
// another spelling of them (productid.LooseKey: "Extreme Networks" for "Extreme"), which one maker's one product alone has: such a line
// goes by them as loose names (identity.fold), and as a CVE record's.
func aliasesOf(vendor, product string) []identity {
	if ids := cpeAliases[identity{vendor: productid.Norm(vendor), product: productid.Norm(product)}]; len(ids) > 0 {
		return ids
	}
	return looseAliases[productid.LooseKey(vendor, product)]
}

func loadAliases(products []productid.Product) (out map[identity][]identity, loose map[string][]identity) {
	out, loose = map[identity][]identity{}, map[string][]identity{}
	owner := map[string]string{}
	for _, p := range products {
		var ids []identity
		for _, c := range p.CPEs {
			if id := (identity{vendor: productid.Norm(c.Vendor), product: productid.Norm(c.Product), prefix: c.Prefix}); id.ok() {
				ids = append(ids, id)
			}
		}
		own := identity{vendor: productid.Norm(p.Vendor), product: productid.Norm(p.Product)}
		if len(ids) == 0 { // a product NVD has no name for: its other names are its own name (a CVE record names it so, MatchName)
			if !own.ok() || len(p.Also) == 0 {
				continue
			}
			ids = []identity{own}
		}
		names := [][2]string{{p.Vendor, p.Product}}
		for _, a := range p.Also {
			v, pr, _ := strings.Cut(a, "|")
			names = append(names, [2]string{v, pr})
		}
		for _, n := range names {
			if key := (identity{vendor: productid.Norm(n[0]), product: productid.Norm(n[1])}); key.ok() {
				if _, taken := out[key]; !taken {
					out[key] = ids
				}
			}
			k := productid.LooseKey(n[0], n[1])
			switch by, taken := owner[k]; {
			case k == "":
			case !taken:
				owner[k], loose[k] = p.Key, ids
			case by != p.Key: // the names of two products: which one a line means is not said
				delete(loose, k)
			}
		}
	}
	return out, loose
}

// productKey is a software row's identity across devices: "vendor|product" in lower case, "" for none.
func productKey(s Software) string {
	if s.Vendor == "" && s.Product == "" {
		return ""
	}
	return productid.Key(s.Vendor, s.Product)
}
