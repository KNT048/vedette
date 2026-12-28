// Package programs holds the reviewed names of installed programs: for a product, the names the vulnerability lists (NVD's products, the CVE
// records, the exploited lists) file it under, beside the publisher and name its installers register it with. A program and a list often
// write one product in ways no general rule joins (another owner, a former name, the project's name instead of the maker's); core/productid
// Names reads this table for those, and its rules for every program the table does not know.
//
// names.tsv has one product per line, tab separated. The first field is the product's list names, "vendor|product" in lower case letters
// and digits only, separated by spaces. A name after "!" is another product that the rules would take for this one, or one whose versions the
// lists count another way than the program does ("before 31" of an agent at 2.7.29), or that a release took for it: what a box found under it
// is taken back, so such a row stays. A name after "~" is one its maker files several products under: this product's only in an entry about it,
// which an exploited list files under the product itself or whose own words name the product by another of its list names first ("Acme
// Desktop App versions before 2.1 ..." under "acme|acme"), another product's everywhere else. The other fields are "publisher|name" as an installer registers them, without
// the version, or, with no "|", the name of a Linux package from a vendor's own repository. The names are facts gathered from public package
// manifests and the lists themselves (THIRD_PARTY_NOTICES.md), each product checked against the CVEs its list names carry.
package programs

import (
	"crypto/sha256"
	_ "embed" // names.tsv
	"encoding/hex"
	"strings"
)

//go:embed names.tsv
var table string

// Program is one product: the list names it goes by, those of other products the rules must not give it, those that are its own only in an
// entry about it, its installed names and the names of its Linux packages.
type Program struct {
	Listed, Other, InEntry []Listed
	Installed              []Installed
	Packages               []string
}

// Listed is a list's name of a product: vendor and product in letters and digits.
type Listed struct{ Vendor, Product string }

// Installed is a name an installer registers: the publisher ("" when it states none) and the program's name.
type Installed struct{ Publisher, Name string }

// Each calls f for every product of the table, in its order.
func Each(f func(Program)) {
	for line := range strings.Lines(table) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" || line[0] == '#' {
			continue
		}
		var p Program
		fields := strings.Split(line, "\t")
		for _, k := range strings.Fields(fields[0]) {
			v, n, _ := strings.Cut(strings.TrimLeft(k, "!~"), "|")
			switch k[0] {
			case '!':
				p.Other = append(p.Other, Listed{v, n})
			case '~':
				p.InEntry = append(p.InEntry, Listed{v, n})
			default:
				p.Listed = append(p.Listed, Listed{v, n})
			}
		}
		for _, x := range fields[1:] {
			if pub, n, ok := strings.Cut(x, "|"); ok {
				p.Installed = append(p.Installed, Installed{pub, n})
			} else {
				p.Packages = append(p.Packages, x)
			}
		}
		f(p)
	}
}

// Stamp identifies the table: it changes with its content.
func Stamp() string {
	sum := sha256.Sum256([]byte(table))
	return hex.EncodeToString(sum[:])[:12]
}
