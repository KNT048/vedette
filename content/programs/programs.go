// Package programs holds the reviewed names of installed programs: for a product, the names the vulnerability lists (NVD's products, the CVE
// records, the exploited lists) file it under, beside the publisher and name its installers register it with. A program and a list often
// write one product in ways no general rule joins (another owner, a former name, the project's name instead of the maker's); core/productid
// Names reads this table for those, and its rules for every program the table does not know.
//
// names.tsv has one product per line, tab separated. The first field is the product's list names, "vendor|product" in lower case
// letters and digits only, separated by spaces; a name after "!" is another product that the rules would take for this one. The other
// fields are "publisher|name" as an installer registers them, without the version. The names are facts gathered from public package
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

// Program is one product: the list names it goes by, those of other products the rules must not give it, and its installed names.
type Program struct {
	Listed, Other []Listed
	Installed     []Installed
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
			k, other := strings.CutPrefix(k, "!")
			v, n, _ := strings.Cut(k, "|")
			if other {
				p.Other = append(p.Other, Listed{v, n})
			} else {
				p.Listed = append(p.Listed, Listed{v, n})
			}
		}
		for _, x := range fields[1:] {
			pub, n, _ := strings.Cut(x, "|")
			p.Installed = append(p.Installed, Installed{pub, n})
		}
		f(p)
	}
}

// Stamp identifies the table: it changes with its content.
func Stamp() string {
	sum := sha256.Sum256([]byte(table))
	return hex.EncodeToString(sum[:])[:12]
}
