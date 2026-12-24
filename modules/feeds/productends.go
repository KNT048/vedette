package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// ProductEnds is every upper bound the rows of one CVE state for one product, whatever source and notation they come in: fixed
// releases (Before, excluded) and last affected ones (UpTo, included). An exact version that names an update of a release ("1.7.0" with
// "update343") is given as that release: findings reads every bound here as the whole release it names, so only a later one is past it.
// Open: some row of the product has no end, is for every version or none, calls every version it does not list affected, or has an end
// that does not read as a release (words, an entry the record reader lost). The rows the match does not compare count: a later release
// is past a CVE only when it is past all of them.
type ProductEnds struct {
	Vendor, Product string
	Open            bool
	Before, UpTo    []string
}

// ProductEnds is the ProductEnds of each product of each CVE of cves; a product is named as FixBounds names it. CVEs with no row of a
// named product are absent.
func (s *Store) ProductEnds(ctx context.Context, cves []string) (map[string][]ProductEnds, error) {
	out := map[string][]ProductEnds{}
	for chunk := range slices.Chunk(cves, 400) {
		list, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: product ends: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?))`, string(list))
		if err != nil {
			return nil, fmt.Errorf("feeds: product ends: %w", err)
		}
		for _, per := range groupByCVE(rows) {
			if ends := productEndsOf(per); len(ends) > 0 {
				out[per[0].CVE] = ends
			}
		}
	}
	return out, nil
}

// productEndsOf is ProductEnds of one CVE's rows. As in fixBoundsOf, a record row that may spell another row's product its own way
// counts for that product too; one whose name starts with the name of a product of the same maker the entry gives by CPE is about that
// product (the longest such: "Widget Server 2014 for 32-bit" beside widget_server), and counts for no other product of the maker.
func productEndsOf(rows []Range) []ProductEnds {
	var out []*ProductEnds
	byKey := map[string]*ProductEnds{}
	type record struct {
		r     Range
		names [][2]string
	}
	var records []record
	var named [][2]string // the products the entry gives by CPE
	for _, r := range rows {
		if r.Unaffected() {
			continue
		}
		names := fixNames(r)
		for _, n := range names {
			k := productid.NormKey(n[0], n[1])
			e, ok := byKey[k]
			if !ok {
				e = &ProductEnds{Vendor: n[0], Product: n[1]}
				byKey[k] = e
				out = append(out, e)
			}
			e.add(r, "")
		}
		if r.CPE != "" && len(names) > 0 {
			named = append(named, names[0])
		}
		if r.Origin != OriginNVD && len(names) > 0 {
			records = append(records, record{r, append(names, [2]string{r.Vendor, r.Product})})
		}
	}
	for _, rec := range records {
		about, rest := aboutProduct(rec.r, named)
		for _, e := range out {
			key := productid.NormKey(e.Vendor, e.Product)
			if slices.ContainsFunc(rec.names, func(n [2]string) bool { return productid.NormKey(n[0], n[1]) == key }) {
				continue
			}
			if about != "" && productid.NormProduct(e.Product, e.Vendor) != about {
				continue
			}
			if slices.ContainsFunc(rec.names, func(n [2]string) bool { return fixAttributed(n[0], n[1], e.Vendor, e.Product) }) {
				e.add(rec.r, rest)
			}
		}
	}
	ends := make([]ProductEnds, len(out))
	for i, e := range out {
		ends[i] = *e
	}
	return ends
}

// aboutProduct is the product of named (the products an entry gives by CPE) a record row's own name starts with, normalised, the
// longest of the row's maker, and what the name says after it ("2014for32bit"). "" when none does: names shorter than four characters
// start too many others to tell.
func aboutProduct(r Range, named [][2]string) (product, rest string) {
	name := productid.NormProduct(r.Product, r.Vendor)
	for _, n := range named {
		p := productid.NormProduct(n[1], n[0])
		if len(p) > max(len(product), 3) && strings.HasPrefix(name, p) && (productid.NormVendor(n[0]) == productid.NormVendor(r.Vendor) || productid.SameMakerName(n[0], r.Vendor)) {
			product, rest = p, name[len(p):]
		}
	}
	return product, rest
}

// add reads the upper bound of row r into e. rest is what the row's own name of the product says after e's name (aboutProduct): a row
// that gives no release of its own but one there ("Widget Server 2014 for 32-bit", version unspecified) is about that release.
func (e *ProductEnds) add(r Range, rest string) {
	bound := func(list *[]string, v string) {
		if !r.Generic() { // as the vendor writes it: the release it starts with, when nothing after it says how far the row reaches
			rel := statedRelease(v)
			if rel != v {
				list = &e.UpTo // "7.1.4p3" as a fix: 7.1.4 itself is not at it
			}
			v = rel
		}
		switch {
		case v == "":
			e.Open = true
		case !slices.Contains(*list, v):
			*list = append(*list, v)
		}
	}
	inName := nameRelease(rest)
	switch {
	case r.DefaultStatus == DefaultAffected || r.Lost():
		e.Open = true
	case r.LineFix() != "":
		bound(&e.Before, r.LineFix())
	case r.EndExcl != "":
		bound(&e.Before, r.EndExcl)
	case r.EndIncl != "" && (inName == "" || statedRelease(r.EndIncl) != ""):
		bound(&e.UpTo, r.EndIncl)
	case r.StartIncl == "" && r.StartExcl == "" || r.EndIncl != "":
		// one release of a CPE with no range, or the release in the product's name; anything else (every version, none) is open
		if f := strings.Split(r.CPE, ":"); len(f) >= 7 && f[5] != "" && f[5] != "*" && f[5] != "-" {
			inName = strings.ReplaceAll(f[5], `\`, "")
		}
		if inName == "" {
			e.Open = true
		} else if !slices.Contains(e.UpTo, inName) {
			e.UpTo = append(e.UpTo, inName)
		}
	default: // a start with no end
		e.Open = true
	}
}

// nameRelease is the release number a product's name goes on with ("2014" of "2014servicepack3"), "" when it goes on otherwise. The
// name has lost its punctuation ("48" of ".NET Framework 4.8"), so it reads as this release or a higher one, never a lower one.
func nameRelease(rest string) string {
	return rest[:len(rest)-len(strings.TrimLeft(rest, "0123456789"))]
}

// statedReleaseRE is a bound in the vendor's notation: a release number, a mark written on to it ("11.0.0-M11", "3.4u5", "3.x",
// "7.1(2)SU3"; never "3.0+", "7.0/7.1" or "1.0-1.23", which reach further) and words after it.
var statedReleaseRE = regexp.MustCompile(`^[vV]?(\d{1,9}(?:\.\d{1,9}){0,7})((?:\.\*|[._]?[a-zA-Z0-9()]|-[a-zA-Z])*)((?:\s+[a-zA-Z0-9()-]+)*)$`)

// buildWords are the words a vendor writes after a release to say which build of it a row means ("2014 Service Pack 2 for 32-bit
// Systems (CU)"), never how far the row reaches ("and later", "through 5.2").
var buildWords = map[string]bool{"for": true, "based": true, "systems": true, "system": true, "bit": true, "edition": true, "editions": true,
	"service": true, "pack": true, "sp": true, "update": true, "patch": true, "hotfix": true, "build": true, "cu": true, "gdr": true, "qfe": true,
	"x86": true, "x64": true, "arm64": true, "itanium": true}

// numberedWords are the buildWords a number follows.
var numberedWords = map[string]bool{"pack": true, "sp": true, "update": true, "patch": true, "hotfix": true, "build": true, "cu": true}

// reachRE is a word in a release's mark that says how far a row reaches ("7.0_and_later", "7.0to7.5").
var reachRE = regexp.MustCompile(`(?i)(^|[^a-z])(and|or|to|thru|through|until|up|later|above|newer|higher|prior|before|below|earlier|all|plus)([^a-z]|$)`)

// statedRelease is the release number a bound in the vendor's notation names, "" when it does not start with one or says anything
// after it that is not a build of that release (buildWords): such a row may reach further.
func statedRelease(bound string) string {
	m := statedReleaseRE.FindStringSubmatch(strings.TrimSpace(bound))
	if m == nil || reachRE.MatchString(m[2]) {
		return ""
	}
	prev := ""
	for _, w := range strings.FieldsFunc(strings.ToLower(m[3]), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		if number := strings.Trim(w, "0123456789") == ""; number && w != "32" && w != "64" && !numberedWords[prev] || !number && !buildWords[w] {
			return ""
		}
		prev = w
	}
	return m[1]
}
