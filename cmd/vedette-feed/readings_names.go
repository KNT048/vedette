package main

// The other name of a read product: the record's own. A box knows a program by the names NVD and the record write; a reading may word the
// product as the text does ("Photoshop" where the affected list says "Adobe Photoshop"). Where the record lists exactly one product and the
// reading names exactly one, and the two are the same product by rule, the reading carries its versions under both names. The wrong joins
// are refused: a component, a plugin or a host under the record's broader name would read one product's releases as another's.

import (
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/cvereadings"
)

// The counters of the other name.
const (
	chkAlsoRecord = "also_under_the_records_name"
	chkOtherName  = "records_name_not_the_same_product"
)

var (
	// markRE is a trademark mark written into a name.
	markRE = regexp.MustCompile(`(?i)\((r|tm|c)\)|[®™©]`)
	// hostTailRE is what a record writes behind an add-on's name to say what it is added to ("EDocman extension for Joomla").
	hostTailRE = regexp.MustCompile(`(?i)\s+(plug-?in|extension|component|module|add-?on)\s+for\s+\S+$`)
	// versionTailRE is a release or model revision written behind a name ("VX800v v1.0", "VxWorks 7").
	versionTailRE = regexp.MustCompile(`(?i)\s+v?[0-9]+(\.[0-9]+)*$`)
)

// harmlessWords say what kind of thing a product is without making it another one. "server", "client" or "plugin" are not among them.
var harmlessWords = map[string]bool{"app": true, "application": true, "software": true, "firmware": true, "router": true, "mobile": true}

// noMakers are the "vendors" a record names that make no release of their own: distributions and package registries.
var noMakers = map[string]bool{"redhat": true, "canonical": true, "debian": true, "suse": true, "fedora": true, "ubuntu": true,
	"npm": true, "pypi": true, "maven": true, "rubygems": true, "packagist": true, "nuget": true, "cratesio": true, "go": true}

func naWord(s string) bool {
	switch squashName(s) {
	case "", "na", "unknown", "unspecified", "none":
		return true
	}
	return false
}

// recordName is the one product the record's affected list names, with its maker ("" for none that is one).
func recordName(rec cvereadings.Record) (vendor, product string, ok bool) {
	for _, a := range rec.Affected {
		p := strings.TrimSpace(a.Product)
		if naWord(p) {
			continue
		}
		if product != "" && !strings.EqualFold(p, product) {
			return "", "", false
		}
		if v := strings.TrimSpace(a.Vendor); product == "" && !naWord(v) && !noMakers[squashName(v)] && !strings.Contains(v, "://") && len(strings.Fields(v)) <= 6 {
			vendor = v
		}
		product = p
	}
	if len(product) < 2 || genericProducts[strings.ToLower(product)] || distroRE.MatchString(product) || linuxRE.MatchString(product) {
		return "", "", false
	}
	return vendor, product, true
}

// sameProduct says the record's product name names the product the reading does. Words of either maker and words of kind may be on one
// side only; the record's name may also carry a revision or what an add-on is added to. Anything else it adds or leaves out is another
// product, but for a misspelling of a long name.
func sameProduct(record, reading string, makers ...string) bool {
	maker := map[string]bool{}
	for _, m := range makers {
		for _, w := range nameWords(markRE.ReplaceAllString(m, " ")) {
			maker[w] = true
		}
	}
	bare := func(s string, dropMaker bool) []string {
		if m := repositoryRE.FindStringSubmatch(s); m != nil {
			s = m[2]
		}
		return slices.DeleteFunc(nameWords(s), func(w string) bool { return harmlessWords[w] || dropMaker && maker[w] })
	}
	clean := strings.TrimSpace(markRE.ReplaceAllString(record, " "))
	read := strings.TrimSpace(markRE.ReplaceAllString(reading, " "))
	forms := []string{clean, hostTailRE.ReplaceAllString(clean, "")}
	for _, f := range forms[:2] {
		forms = append(forms, versionTailRE.ReplaceAllString(f, ""))
	}
	for _, f := range forms {
		for _, dropMaker := range []bool{false, true} {
			a, b := strings.Join(bare(f, dropMaker), ""), strings.Join(bare(read, dropMaker), "")
			if a != "" && (a == b || misspelt(a, b)) {
				return true
			}
		}
	}
	return false
}

// misspelt says two long names are one letter apart, or two next to each other swapped, with the same digits.
func misspelt(a, b string) bool {
	x, y := []rune(a), []rune(b)
	if len(x) < len(y) {
		x, y = y, x
	}
	if len(y) < 8 || len(x)-len(y) > 1 || !slices.Equal(numberRE.FindAllString(a, -1), numberRE.FindAllString(b, -1)) {
		return false
	}
	i := 0
	for i < len(y) && x[i] == y[i] {
		i++
	}
	switch {
	case len(x) > len(y):
		return string(x[i+1:]) == string(y[i:])
	case i == len(x):
		return true
	case string(x[i+1:]) == string(y[i+1:]):
		return true
	}
	return i+1 < len(x) && x[i] == y[i+1] && x[i+1] == y[i] && string(x[i+2:]) == string(y[i+2:])
}

// underRecordName adds the entries of a reading of one product a second time under the record's name for it, where that name is another.
func (c *rdChecker) underRecordName(rec cvereadings.Record, affected []cvereadings.Affected) []cvereadings.Affected {
	if len(affected) == 0 || slices.ContainsFunc(affected, func(a cvereadings.Affected) bool {
		return a.Vendor != affected[0].Vendor || a.Product != affected[0].Product
	}) {
		return affected
	}
	vendor, product, ok := recordName(rec)
	if !ok {
		return affected
	}
	read := affected[0]
	if vendor == "" {
		vendor = read.Vendor
	}
	if squashName(vendor) == squashName(read.Vendor) && squashName(product) == squashName(read.Product) {
		return affected
	}
	if !sameProduct(product, read.Product, vendor, read.Vendor) {
		c.count[chkOtherName]++
		return affected
	}
	out := affected
	for _, a := range affected {
		a.Vendor, a.Product = vendor, product
		if len(out) >= cvereadings.MaxAffected || a.Check() != nil || !readsBack(rec, a) {
			c.count[chkReader]++
			return affected
		}
		out = append(out, a)
	}
	c.count[chkAlsoRecord]++
	return out
}
