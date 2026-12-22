// Package cpenames says whether NVD's CPE dictionary has a product name (vendor:product). The list is every product name of the
// dictionary, any part, deprecated names left out: built by `make model-aliases` (scripts/modelaliases) from the dictionary's bulk file
// (NVD data, public domain), committed as products.tsv.gz and embedded: the product never downloads it. The list is read one pass at a
// time (Lookup, Len, Each) and this package keeps nothing of it in memory; a caller of Each may keep what it derives.
package cpenames

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed" // products.tsv.gz
	"encoding/hex"
	"strings"
	"unicode"
)

//go:embed products.tsv.gz
var data []byte

// Name is a product name as a CPE writes it: its vendor and product fields, lower case.
type Name struct{ Vendor, Product string }

// String is the name as vendor:product.
func (n Name) String() string { return n.Vendor + ":" + n.Product }

// Lookup is, for each name asked for, the dictionary's own spelling of it: the name itself when the dictionary has it, else the one
// name of the same vendor whose product is spelled the same once case, punctuation and spaces are dropped ("integrated lights-out 4"
// is integrated_lights-out_4), else none. A name whose loose spelling the dictionary gives two products of
// the vendor is found only when spelled exactly. Names not found are not in the answer.
func Lookup(names []Name) map[Name]Name {
	want := map[Name]bool{}
	loose := map[string][]Name{} // vendor and loose product -> the names asked for
	for _, n := range names {
		n = Name{strings.ToLower(strings.TrimSpace(n.Vendor)), strings.ToLower(strings.TrimSpace(n.Product))}
		if n.Vendor == "" || n.Product == "" {
			continue
		}
		want[n] = true
		k := n.Vendor + ":" + squash(n.Product)
		loose[k] = append(loose[k], n)
	}
	out := map[Name]Name{}
	if len(want) == 0 {
		return out
	}
	looseHits := map[Name][]Name{} // the name asked for -> the dictionary's names of its loose spelling
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		v, p, ok := strings.Cut(sc.Text(), ":")
		if !ok || v == "" || p == "" {
			continue
		}
		got := Name{v, p}
		if want[got] {
			out[got] = got
		}
		for _, asked := range loose[v+":"+squash(p)] {
			looseHits[asked] = append(looseHits[asked], got)
		}
	}
	for asked, hits := range looseHits {
		if _, exact := out[asked]; !exact && len(hits) == 1 {
			out[asked] = hits[0]
		}
	}
	return out
}

// Each calls f for every product name of the list, in one pass over it.
func Each(f func(vendor, product string)) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		if v, p, ok := strings.Cut(sc.Text(), ":"); ok && v != "" && p != "" {
			f(v, p)
		}
	}
}

// Stamp tells one build of the embedded list from another: whatever was decided with the list is decided again when it changes.
func Stamp() string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:6])
}

// Len is how many product names the list has (a check of the embedded file).
func Len() int {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0
	}
	n := 0
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		n++
	}
	return n
}

// squash is a product name's letters and digits, lower case ("integrated_lights-out_4" and "Integrated Lights-Out 4" are
// integratedlightsout4).
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}
