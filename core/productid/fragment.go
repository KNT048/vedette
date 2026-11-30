package productid

import (
	"regexp"
	"slices"
	"strings"
)

// A picker row (content/catalog/curated.json) names the exploited-list products it covers with fragments "vendor|product". A
// fragment matches whole words, never pieces of a word: "cisco|rv" does not reach "Identity Services Engine", and a list name that
// merely contains a product's name ("NetScaler SD-WAN Enterprise, CloudBridge Virtual WAN, and XenMobile Server" holds "NetScaler")
// is not that product's. The same rule is written in web/src/features/inventory/catalog.ts; content/catalog/search-golden.json
// proves they agree.
//
//   - The vendor part (empty = any vendor) is a run of whole words of the list's vendor.
//   - The product part (empty = every product of the vendor) is judged against the list's product name and against each part of it
//     when the name lists several products (split at a comma, "/", "&" or "and"): a list name lands on every product it names and on
//     no other. A part names the product when it is the fragment's words alone, or the fragment's words and then only qualifiers
//     ("software", "appliance", "devices" ...: words that do not name another product).
//   - A fragment ending in "*" names a family: the part starts with the fragment's words and may go on ("windows*" for every
//     Windows component). Its last word is the fragment's word, or that word and then a model number ("rv*" for RV160 and RV320, not
//     for RVS4000; "chrome*" not for ChromeOS; "java*" not for JavaFX).
//   - Text in brackets is left out on both sides ("Adaptive Security Appliance (ASA)").

var (
	bracketRE = regexp.MustCompile(`\([^)]*\)`)
	partSplit = regexp.MustCompile(`\s*(?:,|/|&|\band\b)\s*`)
	wordRE    = regexp.MustCompile(`[a-z0-9]+`)
)

// qualifiers are words a list name may add to a product's name without naming another product.
var qualifiers = map[string]bool{
	"software": true, "appliance": true, "appliances": true, "device": true, "devices": true, "server": true, "servers": true,
	"series": true, "router": true, "routers": true, "firmware": true, "edition": true, "editions": true, "community": true,
	"enterprise": true, "data": true, "center": true, "web": true, "ui": true, "ce": true, "ee": true,
}

// words are the lower-case words of s, bracketed text left out.
func words(s string) []string {
	s = strings.ToLower(bracketRE.ReplaceAllString(spaced(s), " "))
	return wordRE.FindAllString(s, -1)
}

// FragmentMatch says whether a kev_match fragment ("vendor|product", see above) names the exploited-list product (vendor, product).
// A caller that matches many fragments against many list names reads each once (ParseFragment, ReadListName) and calls Names.
func FragmentMatch(fragment, vendor, product string) bool {
	return ParseFragment(fragment).Names(ReadListName(vendor, product))
}

// A Fragment is a kev_match fragment read into words once.
type Fragment struct {
	vendor, product []string
	star            bool
}

// ParseFragment reads a kev_match fragment ("vendor|product", see above).
func ParseFragment(fragment string) Fragment {
	fv, fp, _ := strings.Cut(fragment, "|")
	v, _ := fragWords(fv)
	p, star := fragWords(fp)
	return Fragment{vendor: v, product: p, star: star}
}

// A ListName is an exploited-list product read into words once: the vendor's words, and the words of the whole product name
// followed by those of each product it lists.
type ListName struct {
	vendor []string
	parts  [][]string
}

// ReadListName reads an exploited-list product (vendor, product).
func ReadListName(vendor, product string) ListName {
	name := bracketRE.ReplaceAllString(strings.ToLower(spaced(product)), " ")
	parts := [][]string{wordRE.FindAllString(name, -1)}
	for _, part := range partSplit.Split(name, -1) {
		parts = append(parts, wordRE.FindAllString(part, -1))
	}
	return ListName{vendor: words(vendor), parts: parts}
}

// Names says whether the fragment names the list product (FragmentMatch).
func (f Fragment) Names(n ListName) bool {
	if len(f.vendor) > 0 && !hasRun(n.vendor, f.vendor) {
		return false
	}
	if len(f.product) == 0 {
		return true
	}
	for _, part := range n.parts {
		if namesPart(part, f.product, f.star) {
			return true
		}
	}
	return false
}

// fragWords are the words of a fragment part and whether it ends in "*".
func fragWords(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	return words(strings.TrimSuffix(s, "*")), strings.HasSuffix(s, "*")
}

// hasRun says whether the words of want are a run of whole words of have.
func hasRun(have, want []string) bool {
	for i := 0; i+len(want) <= len(have); i++ {
		ok := true
		for j, w := range want {
			if have[i+j] != w {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// namesPart says whether one part of a list name (its words) is the fragment's words, a family of them (star), or them and only
// qualifiers.
func namesPart(part, frag []string, star bool) bool {
	n := len(frag)
	if len(part) < n {
		return false
	}
	for i, w := range frag[:n-1] {
		if part[i] != w {
			return false
		}
	}
	if star {
		return familyWord(part[n-1], frag[n-1])
	}
	if part[n-1] != frag[n-1] {
		return false
	}
	for _, w := range part[n:] {
		if !qualifiers[w] {
			return false
		}
	}
	return true
}

// familyWord says whether word is the family's word, or that word followed by a model number (a digit and what follows it).
func familyWord(word, family string) bool {
	rest, ok := strings.CutPrefix(word, family)
	return ok && (rest == "" || rest[0] >= '0' && rest[0] <= '9')
}

// NearMiss says whether a list name looks like a fragment's product but the fragment does not name it: the vendor matches, and a
// part of the name starts with the fragment's words and goes on with words that are no qualifier ("FortiOS SSL-VPN" for
// "fortinet|fortios"). Such a name may be another product ("Cisco IOS XR" for IOS) or a component of the row's own product; a
// person has to decide which, so the catalogue's tests list every one.
func NearMiss(fragment, vendor, product string) bool {
	return ParseFragment(fragment).NearMiss(ReadListName(vendor, product))
}

// NearMiss is NearMiss for a fragment and a list name read once.
func (f Fragment) NearMiss(n ListName) bool {
	if f.Names(n) || len(f.product) == 0 || len(f.vendor) > 0 && !hasRun(n.vendor, f.vendor) {
		return false
	}
	for _, w := range n.parts {
		if len(w) > len(f.product) && slices.Equal(w[:len(f.product)], f.product) {
			return true
		}
	}
	return false
}
