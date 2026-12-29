package findings

import (
	"slices"
	"strings"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
)

// NameCatalogue is the box's own naming of programs over a catalogue, for a reader outside a box: the feed run (cmd/vedette-feed
// names), which places the names of a public package index that no box's code ties to a product. It asks the very code a box runs:
// whether a program's own names reach a catalogue product (Reached, by MatchScope), which products an AI would be offered for it
// (Candidates, identityCandidates) and whether a choice passes the box's check (NameShares).
type NameCatalogue struct {
	names []OutsideName
	ix    *productIndex
	keys  catalogueKeys
	// the names by the keys a program reaches them by
	byKey, byStem, byFurther map[string][]int
	kevByKey, kevByLoose     map[string][]int
	kevByFurther             map[string][]int
}

// OutsideName is one product name of the catalogue (CatalogueName) with the names a box matches it by (feeds' MatchName: a CVE
// record's key may read as a CPE's names).
type OutsideName struct {
	CatalogueName
	MatchVendor, MatchProduct string
}

// NameCandidate is a product a program may be, as an AI is offered it, with the key it is published by.
type NameCandidate struct {
	Key             communityfeed.IdentityKey
	Title           string
	CVEs, Exploited int
}

// NewNameCatalogue indexes the catalogue's names.
func NewNameCatalogue(names []OutsideName) *NameCatalogue {
	plain := make([]CatalogueName, len(names))
	for i, n := range names {
		plain[i] = n.CatalogueName
	}
	c := &NameCatalogue{names: names, ix: newProductIndex(mergeCatalogue(plain)), keys: catalogueKeysOf(plain), byKey: map[string][]int{},
		byStem: map[string][]int{}, byFurther: map[string][]int{}, kevByKey: map[string][]int{}, kevByLoose: map[string][]int{},
		kevByFurther: map[string][]int{}}
	add := func(m map[string][]int, k string, i int) {
		if l := m[k]; len(l) == 0 || l[len(l)-1] != i {
			m[k] = append(l, i)
		}
	}
	for i, n := range names {
		if n.Kev {
			e := keyOf(Vuln{Vendor: n.Vendor, Product: n.Product})
			if e.none || e.multi { // a whole maker's entry names no product
				continue
			}
			add(c.kevByKey, e.key, i)
			if e.loose != "" {
				add(c.kevByLoose, e.loose, i)
			}
			for _, k := range e.list.Keys() {
				add(c.kevByFurther, k, i)
			}
			continue
		}
		v, p := productid.Norm(n.MatchVendor), productid.Norm(n.MatchProduct)
		add(c.byKey, productid.NormKey(v, p), i)
		add(c.byKey, productid.NormKey(v, productid.WithoutKind(p)), i)
		l := productid.ListedNameOf(n.MatchVendor, n.MatchProduct)
		add(c.byStem, productid.NormKey(l.Maker, l.Stem), i)
		for _, k := range l.Keys() {
			add(c.byFurther, k, i)
		}
	}
	return c
}

// Reached says the program's own names reach a product of the catalogue on a box: the matcher compares it with that product's CVEs, so
// nobody has to name it.
func (c *NameCatalogue) Reached(s Software) bool {
	if s.CPE != "" || len(aliasesOf(s.Vendor, s.Product)) > 0 {
		return true
	}
	a := Asset{Software: []Software{s}}
	sc := NewMatchScope([]Asset{a}, nil)
	keeps := func(i int) bool {
		n := c.names[i]
		return sc.Keep(n.MatchVendor, n.MatchProduct, n.Record)
	}
	for _, m := range []map[string]bool{sc.keys, sc.records} {
		for k := range m {
			if slices.ContainsFunc(c.byKey[k], keeps) {
				return true
			}
		}
	}
	for k := range sc.loose {
		if slices.ContainsFunc(c.byStem[k], keeps) {
			return true
		}
	}
	for k := range sc.further {
		if slices.ContainsFunc(c.byFurther[k], keeps) {
			return true
		}
	}
	if len(sc.prefix) > 0 {
		for i, n := range c.names {
			if !n.Kev && keeps(i) {
				return true
			}
		}
	}
	// the exploited lists' own names, which the matcher reaches by the line's keys
	in := rowInfo(s, a)
	keys := rowKeys(s, in)
	listed := func(i int) bool {
		return keyedBy(keys, keyOf(Vuln{Vendor: c.names[i].Vendor, Product: c.names[i].Product}))
	}
	for _, k := range keys.keys {
		l, loose := strings.CutPrefix(k, looseMark)
		if !loose && slices.ContainsFunc(c.kevByKey[k], listed) || loose && slices.ContainsFunc(c.kevByLoose[l], listed) {
			return true
		}
	}
	if keys.further != nil {
		for _, k := range keys.further.Keys() {
			if slices.ContainsFunc(c.kevByFurther[k], listed) {
				return true
			}
		}
	}
	return false
}

// Candidates are the products an AI is offered for a program of cleaned publisher and name (IdentityKey), best first, as a box offers
// them.
func (c *NameCatalogue) Candidates(publisher, name string) []NameCandidate {
	cands := c.ix.identityCandidates(strings.Fields(publisher), strings.Fields(name), nil)
	out := make([]NameCandidate, 0, len(cands))
	for _, x := range cands {
		p := x.Product
		k, ok := c.keys.of(identityRow{Vendor: p.Vendor, Product: p.Product, Kev: p.Kev})
		if !ok || !k.Valid() {
			continue
		}
		out = append(out, NameCandidate{Key: k, Title: x.Title, CVEs: p.CVEs, Exploited: p.Exploited})
	}
	return out
}

// NameShares is the box's check of a choice: the product's name shares a word that may tell the product with the program's cleaned
// name.
func NameShares(product, name string) bool { return sharesNameWord(product, strings.Fields(name)) }

// NameCovered says a product is really like the program: every word of its name that may tell a product stands in the program's
// cleaned name, and either its maker shows in the program too or those words are two or more (one common word, "gui" of
// "openvpn:gui", is shared by thousands of programs). Only such a product, new to the catalogue, is worth asking a name again for.
func NameCovered(vendor, product, publisher, name string) bool {
	have := wordSet(strings.Fields(name))
	words := nameWords(product)
	n := 0
	for w := range identifying(wordSet(words)) {
		if slices.Contains(words, w) {
			if !have[w] {
				n = 0
				break
			}
			n++
		}
	}
	whole := len(words) > 1 && have[strings.Join(words, "")]
	if n == 0 && !whole {
		return false
	}
	return n > 1 || whole || MakerLinked(vendor, publisher, name)
}

// MakerLinked says the product's maker shows in the program: its vendor starts a word of the program's publisher, or one of them
// starts it ("kakaocorp" and a publisher "Kakao"). The name may show the maker too ("apache" of "Apache Lounge httpd"), but only a
// name of two telling words or more: a name of one word ("Monica", "Wave", "Aide") is many programs' name, and a vendor that
// happens to go by it says nothing about who made this one.
func MakerLinked(vendor, publisher, name string) bool {
	v := productid.Norm(vendor)
	if len(v) < 3 {
		return false
	}
	words := nameWords(publisher)
	own := nameWords(name)
	telling := map[string]bool{}
	for _, w := range own {
		if !genericWord(w) {
			telling[strings.Trim(w, "+#")] = true
		}
	}
	if len(telling) > 1 {
		words = append(words, own...)
	}
	for w := range wordSet(words) {
		w = productid.Norm(w)
		if len(w) >= 3 && !genericWord(w) && (strings.HasPrefix(v, w) || strings.HasPrefix(w, v)) {
			return true
		}
	}
	return false
}

// partWords are the words that say which part of a product a program is: a program and a product that differ in them are different
// parts of it, with their own version numbers ("Neo4j Desktop" beside the database, "Tor Browser" beside the daemon).
var partWords = []string{"desktop", "client", "server", "cli", "agent", "browser", "plugin", "addin", "extension", "launcher", "sdk", "driver"}

// SamePart says a program and a product name the same part and are numbered alike: they agree on partWords, and the product is no
// operating system (a distribution's package is not numbered as its releases are). With the maker shown (MakerLinked), a name placed
// for every box may be the product itself and open findings; this is stricter than the box's check of its own AI's choice, since one
// wrong answer here reaches every box.
func SamePart(name, vendor, product string) bool {
	if linuxOSKeys[productid.NormKey(productid.Norm(vendor), productid.Norm(product))] {
		return false
	}
	have, of := wordSet(nameWords(name)), wordSet(nameWords(product))
	return !slices.ContainsFunc(partWords, func(w string) bool { return have[w] != of[w] })
}

// SaysAnother says the box's own reviewed names tell that vendor and product is another program than line s, whatever its words
// (otherProductsName): no name placed from outside ties them.
func SaysAnother(s Software, vendor, product string) bool {
	return otherProductsName(s, newSWInfo(s, ""), productid.Norm(vendor), productid.Norm(product))
}
