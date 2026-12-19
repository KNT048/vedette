package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/productid"
)

// Catalog is the list of products a person can pick when declaring a device (INV-12): curated
// products by commercial name plus every vendor/product pair of KEV. It is a port of web/.../catalog.ts;
// content/catalog/search-golden.json keeps the two giving the same answers.
type Catalog struct {
	entries  []*catEntry
	byID     map[string]*catEntry
	kevCount map[string]int
	kev      []KEVProduct
	kevNames []productid.ListName // kev's names read once: keysFor matches every curated fragment against every one
	byCPE    map[string][]string  // "part:vendor:product" -> the KEV keys of the curated entry that names it (curatedRow.CPE)
}

type catEntry struct {
	id, display, category, hint, vendor, product, kind, versionHint string
	maker                                                           string // the maker as people write it; "" = vendor
	kev                                                             []string
	aliases                                                         []string
	kevCount                                                        int
	curated                                                         bool
	order                                                           int
	// folded search text
	hName, hVendor, hProduct, hCat, hAll, hVendorProduct string
	hAlias                                               []string
	// the same words split once, so a search does not split them again for every term of every entry
	nameWords, vendorWords, productWords []string
	aliasWords                           [][]string
}

// CatalogItem is one search hit (contract.ts CatalogItem).
type CatalogItem struct {
	ID          string `json:"id"`
	Display     string `json:"display"`
	Hint        string `json:"hint"`
	Category    string `json:"category"`
	Vendor      string `json:"vendor"`
	Maker       string `json:"maker"`
	Product     string `json:"product"`
	Kind        string `json:"kind"`
	VersionHint string `json:"version_hint"`
	KevCVEs     int    `json:"kev_cves"`
}

// CatalogResult is GET /inventory/catalog.
type CatalogResult struct {
	Items []CatalogItem `json:"items"`
	Total int           `json:"total"`
}

type curatedRow struct {
	Display     string   `json:"display"`
	Category    string   `json:"category"`
	Kind        string   `json:"kind"`
	Vendor      string   `json:"vendor"`
	Product     string   `json:"product"`
	Aliases     string   `json:"aliases"`
	VersionHint string   `json:"version_hint"`
	KevMatch    []string `json:"kev_match"`
	// Maker is the maker as people write it, when Vendor is a list's key and not that ("Ubiquiti" for NVD's ui: device-products.json);
	// "" when Vendor is already written so.
	Maker string `json:"maker"`
	// CPE names the product the way nmap's CPE output does, "part:vendor:product" (an OS CPE such as o:apple:iphone_os), so
	// software nmap identified gets this entry's KEV keys rather than a key no KEV row has.
	CPE []string `json:"cpe"`
}

const otherCategory = "Other"

func slug(s string) string { return strings.ReplaceAll(fold(s), " ", "-") }

// kindHints guess the type of a KEV product from its name; a wrong guess is fixed on the device page.
var kindHints = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`(?i)firewall|fortios|pan-os|asa|sonicos|firebox|utm`), "firewall"},
	{regexp.MustCompile(`(?i)router|routeros|vigor|archer|wan vpn`), "router"}, //nolint:misspell // product name
	{regexp.MustCompile(`(?i)switch`), "switch"},
	{regexp.MustCompile(`(?i)access point|\bwap\b|wireless|wifi`), "ap"},
	{regexp.MustCompile(`(?i)nas\b|storage|diskstation|qts`), "nas"},
	{regexp.MustCompile(`(?i)camera|ipc|dvr|surveillance`), "camera"},
	{regexp.MustCompile(`(?i)nvr`), "nvr"},
	{regexp.MustCompile(`(?i)printer|mfp|laserjet`), "printer"},
	{regexp.MustCompile(`(?i)wordpress|joomla|drupal|cms|plugin|wiki|webmail|\bphp\b|struts|laravel|magento`), "web"},
	{regexp.MustCompile(`(?i)windows|macos|ios|chrome|firefox|office|reader|acrobat|winrar|7-zip|desktop|client`), "pc"},
	{regexp.MustCompile(`(?i)phone|mobile|android|\biot\b`), "iot"},
}

// NewCatalog builds the catalog from the curated JSON and the KEV pairs.
func NewCatalog(curatedJSON []byte, kev []KEVProduct) (*Catalog, error) {
	var rows []curatedRow
	if err := json.Unmarshal(curatedJSON, &rows); err != nil {
		return nil, fmt.Errorf("inventory: curated catalog: %w", err)
	}
	c := &Catalog{byID: map[string]*catEntry{}, kevCount: map[string]int{}, kev: kev, byCPE: map[string][]string{}}
	c.kevNames = make([]productid.ListName, len(kev))
	for i, r := range kev {
		c.kevCount[productid.Key(r.Vendor, r.Product)] = r.Count
		c.kevNames[i] = productid.ReadListName(r.Vendor, r.Product)
	}
	for i, r := range rows {
		if !validKind(r.Kind) {
			return nil, fmt.Errorf("inventory: curated catalog: %q has kind %q", r.Display, r.Kind)
		}
		keys := c.keysFor(r.KevMatch, productid.Key(r.Vendor, r.Product))
		for _, p := range r.CPE {
			if _, dup := c.byCPE[p]; dup || strings.Count(p, ":") != 2 {
				return nil, fmt.Errorf("inventory: curated catalog: %q has a duplicate or malformed cpe %q", r.Display, p)
			}
			c.byCPE[p] = keys
		}
		var aliases []string
		for a := range strings.SplitSeq(r.Aliases, ",") {
			if a = strings.TrimSpace(a); a != "" {
				aliases = append(aliases, a)
			}
		}
		c.add(&catEntry{id: slug(r.Display), display: r.Display, category: r.Category, hint: r.Vendor + " " + r.Product, vendor: r.Vendor, product: r.Product,
			kind: r.Kind, kev: keys, aliases: aliases, versionHint: r.VersionHint, kevCount: c.sum(keys), curated: true, order: i})
	}
	// an exploited-list name a curated product already covers (its kev keys) is that product: one entry, not a second one a person
	// cannot tell apart ("Synology NAS (DSM)" and "Synology DiskStation Manager (DSM)"); the list's id still finds it (CSV, a saved form)
	covered := map[string]*catEntry{}
	for _, e := range c.entries {
		for _, k := range e.kev {
			if _, taken := covered[k]; !taken {
				covered[k] = e
			}
		}
	}
	auto := map[string]*catEntry{}
	for i, r := range kev {
		key := productid.Key(r.Vendor, r.Product)
		id := "kev:" + slug(r.Vendor) + ":" + slug(r.Product)
		if owner := covered[key]; owner != nil {
			if _, ok := c.byID[id]; !ok {
				c.byID[id] = owner
			}
			continue
		}
		if dup, ok := auto[id]; ok { // two KEV rows that differ only in odd spacing are one product
			dup.kev = append(dup.kev, key)
			dup.kevCount += r.Count
			continue
		}
		display := r.Vendor + " " + r.Product
		if strings.HasPrefix(strings.ToLower(r.Product), strings.ToLower(r.Vendor)) {
			display = r.Product
		}
		kind := "server"
		for _, h := range kindHints {
			if h.re.MatchString(r.Product + " " + r.Vendor) {
				kind = h.kind
				break
			}
		}
		e := &catEntry{id: id, display: display, category: otherCategory, hint: r.Vendor + ", " + r.Product, vendor: r.Vendor, product: r.Product, kind: kind,
			kev: []string{key}, versionHint: "The version shown in the product, its About page or its admin console.", kevCount: r.Count, order: 1000 + i}
		auto[id] = e
		c.add(e)
	}
	// the products the short model names of NVD's CPE dictionary stand for (device-products.json): found by the name a device states, whether or
	// not an exploited list names them. A name the curated list or an exploited list already gave is that product (one entry).
	var dp struct {
		Rows []curatedRow `json:"rows"`
	}
	if err := json.Unmarshal(catalogdata.DeviceProducts, &dp); err != nil {
		return nil, fmt.Errorf("inventory: device products: %w", err)
	}
	for i, r := range dp.Rows {
		if !validKind(r.Kind) {
			return nil, fmt.Errorf("inventory: device products: %q has kind %q", r.Display, r.Kind)
		}
		id := slug(r.Display)
		if _, taken := c.byID[id]; taken || covered[productid.Key(r.Vendor, r.Product)] != nil {
			continue
		}
		var aliases []string
		for a := range strings.SplitSeq(r.Aliases, ",") {
			if a = strings.TrimSpace(a); a != "" {
				aliases = append(aliases, a)
			}
		}
		key := productid.Key(r.Vendor, r.Product)
		c.add(&catEntry{id: id, display: r.Display, category: r.Category, hint: r.Vendor + " " + r.Product, vendor: r.Vendor, maker: r.Maker, product: r.Product,
			kind: r.Kind, kev: []string{key}, aliases: aliases, versionHint: r.VersionHint, kevCount: c.kevCount[key], order: 2000 + i})
	}
	return c, nil
}

func (c *Catalog) add(e *catEntry) {
	e.hName, e.hVendor, e.hProduct, e.hCat = fold(e.display), fold(e.vendor), fold(e.product), fold(e.category)
	e.hVendorProduct = fold(e.vendor + " " + e.product)
	e.nameWords, e.vendorWords, e.productWords = strings.Fields(e.hName), strings.Fields(e.hVendor), strings.Fields(e.hProduct)
	for _, a := range e.aliases {
		f := fold(a)
		e.hAlias = append(e.hAlias, f)
		e.aliasWords = append(e.aliasWords, strings.Fields(f))
	}
	e.hAll = fold(e.display + " " + e.vendor + " " + e.product + " " + e.category + " " + strings.Join(e.aliases, " "))
	c.entries = append(c.entries, e)
	if _, ok := c.byID[e.id]; !ok {
		c.byID[e.id] = e
	}
}

// keysFor turns the "vendor|product" fragments of a curated entry into real KEV keys: a pair matches when a fragment names it by
// whole words (productid.FragmentMatch; empty = any), never by a piece of a word or by a list name that names another product.
func (c *Catalog) keysFor(matches []string, fallback string) []string {
	if len(matches) == 0 {
		return []string{fallback}
	}
	var keys []string
	seen := map[string]bool{}
	for _, m := range matches {
		f := productid.ParseFragment(m)
		for i, r := range c.kev {
			if f.Names(c.kevNames[i]) {
				if k := productid.Key(r.Vendor, r.Product); !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
		}
	}
	if len(keys) == 0 {
		return []string{fallback}
	}
	return keys
}

// keysForCPE is the KEV keys of the curated entry that names the product of a CPE 2.2 URI or CPE 2.3 string ("cpe:/o:apple:iphone_os:17" ->
// the keys of iOS / iPadOS), nil when no entry names it. Only part, vendor and product are compared.
func (c *Catalog) keysForCPE(cpe string) []string {
	cpe = strings.ToLower(cpe)
	var f []string
	if rest, ok := strings.CutPrefix(cpe, "cpe:2.3:"); ok { // a CPE 2.3 string (a device's own statement of its firmware, sensor-active INV-25)
		f = strings.SplitN(rest, ":", 4)
	} else {
		f = strings.SplitN(strings.TrimPrefix(cpe, "cpe:/"), ":", 4)
	}
	if len(f) < 3 {
		return nil
	}
	return c.byCPE[f[0]+":"+f[1]+":"+f[2]]
}

// KevKeysByCPE reads the catalog once and returns the lookup from a CPE 2.2 URI as nmap prints it ("cpe:/a:apache:http_server:2.4.49")
// to the KEV keys of the curated entry that names its product (item 24; exposure compares public services with it). The keys may be
// ones no KEV entry carries today (an entry without kev_match has vendor|product): the caller keeps only those the list has. When the
// catalog cannot be read it logs once and the lookup answers nil.
func (s *Service) KevKeysByCPE(ctx context.Context) func(cpe string) []string {
	c, err := s.Catalog(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "inventory: the catalog could not be read; a service is compared by the CPE keys of the exploited list only", "error", err)
		return func(string) []string { return nil }
	}
	return c.keysForCPE
}

// Curated is the software row a person adds by picking each curated entry (manual.go: its vendor, product and KEV keys; no
// version), in the catalog's order. findings' KEV reachability audit reads it (#910, cmd/vedette reachRows).
func (c *Catalog) Curated() []SoftwareItem {
	var out []SoftwareItem
	for _, e := range c.entries {
		if e.curated {
			out = append(out, SoftwareItem{Display: e.display, Vendor: e.vendor, Product: e.product, KevKeys: slices.Clone(e.kev), Confidence: 1})
		}
	}
	return out
}

func (c *Catalog) sum(keys []string) int {
	n := 0
	for _, k := range keys {
		n += c.kevCount[k]
	}
	return n
}

// score ranks one entry for the search terms: exact name > start of name > first word of name > alias or
// vendor > category. Zero means no match. Curated entries and entries with many exploited CVEs rank higher.
func (e *catEntry) score(terms []string) float64 {
	nameWords := e.nameWords
	total := 0.0
	matched := 0
	q := strings.Join(terms, " ")
	if e.hName == q {
		total += 200
	} else if strings.HasPrefix(e.hName, q) {
		total += 120
	}
	hasWord := func(words []string, t string) bool { return indexOf(words, t) }
	hasPrefixWord := func(words []string, t string) bool {
		for _, w := range words {
			if strings.HasPrefix(w, t) {
				return true
			}
		}
		return false
	}
	for _, t := range terms {
		s := 0.0
		switch {
		case hasWord(nameWords, t):
			s = 40
		case hasPrefixWord(nameWords, t):
			s = 32
		case e.aliasEquals(t):
			s = 30
		case e.aliasPrefix(t):
			s = 24
		case hasPrefixWord(e.vendorWords, t):
			s = 22
		case hasPrefixWord(e.productWords, t):
			s = 20
		case strings.Contains(e.hCat, t):
			s = 8
		case len(t) >= 3 && strings.Contains(e.hAll, t):
			s = 5
		}
		if s > 0 {
			matched++
		}
		total += s
	}
	unmatched := len(terms) - matched
	onlyNumbers := true
	for _, t := range terms {
		if !strings.Contains(e.hAll, t) && !strings.ContainsAny(t, "0123456789") {
			onlyNumbers = false
		}
	}
	if unmatched > 0 && (matched == 0 || !onlyNumbers) {
		return 0
	}
	if matched == 0 {
		return 0
	}
	if e.curated {
		total += 15 - float64(min(e.order, 150))/10
	}
	return total + float64(min(e.kevCount, 50))/10
}

func indexOf(words []string, t string) bool {
	for _, w := range words {
		if w == t {
			return true
		}
	}
	return false
}

func (e *catEntry) aliasEquals(t string) bool {
	for i, a := range e.hAlias {
		if a == t || indexOf(e.aliasWords[i], t) {
			return true
		}
	}
	return false
}

func (e *catEntry) aliasPrefix(t string) bool {
	for i, a := range e.hAlias {
		if strings.HasPrefix(a, t) {
			return true
		}
		for _, w := range e.aliasWords[i] {
			if strings.HasPrefix(w, t) {
				return true
			}
		}
	}
	return false
}

func (e *catEntry) item() CatalogItem {
	return CatalogItem{ID: e.id, Display: e.display, Hint: e.hint, Category: e.category, Vendor: e.vendor, Maker: cmpOr(e.maker, e.vendor), Product: e.product, Kind: e.kind,
		VersionHint: e.versionHint, KevCVEs: e.kevCount}
}

// maxTerms caps the words of a search: more words never help and every word costs a pass over the whole catalog,
// so a pasted paragraph must not cost a pass per word (GET /inventory/catalog and the CSV import both reach it).
const maxTerms = 8

// searchTerms folds q into at most maxTerms words.
func searchTerms(q string) []string {
	terms := strings.Fields(fold(q))
	if len(terms) > maxTerms {
		terms = terms[:maxTerms]
	}
	return terms
}

func (c *Catalog) search(q string) ([]*catEntry, int) {
	terms := searchTerms(q)
	if len(terms) == 0 {
		var out []*catEntry
		for _, e := range c.entries {
			if e.curated && len(out) < MaxCatalogHits {
				out = append(out, e)
			}
		}
		return out, len(c.entries)
	}
	type hit struct {
		e *catEntry
		s float64
	}
	var hits []hit
	for _, e := range c.entries {
		if s := e.score(terms); s > 0 {
			hits = append(hits, hit{e, s})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].s != hits[j].s {
			return hits[i].s > hits[j].s
		}
		return hits[i].e.order < hits[j].e.order
	})
	out := make([]*catEntry, 0, min(MaxCatalogHits, len(hits)))
	for _, h := range hits[:min(MaxCatalogHits, len(hits))] {
		out = append(out, h.e)
	}
	return out, len(hits)
}

// Search returns at most MaxCatalogHits items and the number of matches (INV-12). An empty query lists the
// curated products in popularity order.
func (c *Catalog) Search(q string) CatalogResult {
	if utf8.RuneCountInString(q) > 80 {
		q = string([]rune(q)[:80])
	}
	list, total := c.search(q)
	res := CatalogResult{Items: make([]CatalogItem, 0, len(list)), Total: total}
	for _, e := range list {
		res.Items = append(res.Items, e.item())
	}
	return res
}

// find matches the text of a CSV cell exactly: an id, a display name, "vendor product" or an alias. There is no
// fuzzy fallback: a product the catalog does not know must stay unknown (the hand-entry box suggests, a person
// picks; a file cannot pick), or "Dns" would silently become D-Link. An alias shared by several products ("dns"
// is D-Link's NAS series and BIND) is not a match.
func (c *Catalog) find(text string) *catEntry {
	n := fold(text)
	if n == "" {
		return nil
	}
	id := strings.TrimSpace(text)
	var aliasHits, productHits, vendorHits []*catEntry
	for _, e := range c.entries {
		if e.id == id || e.hName == n || e.hVendorProduct == n {
			return e
		}
		if indexOf(e.hAlias, n) {
			aliasHits = append(aliasHits, e)
		}
		if e.hProduct == n {
			productHits = append(productHits, e)
		}
		if e.curated && e.hVendor == n {
			vendorHits = append(vendorHits, e)
		}
	}
	// Several products may share the text ("synology" is two Synology products, "dns" is D-Link and BIND, "php"
	// belongs to two vendors): the first (most popular) is taken only when they all have the same vendor, so the
	// make is never a guess. An alias several makers share is taken only when every product of it is the same exploited
	// product ("jdk", "jre": every Java build is matched as Java), so a file's common word still finds its product; it is
	// then read as a product name first ("openjdk" is the OpenJDK package). A word several makers use for different
	// products ("iOS" is Apple's and Cisco's, "NAS" many makers' devices) is refused even when one product has that
	// name, and so is a word for several makers' operating systems ("linux"). A bare vendor name is taken only when the vendor has one curated product.
	if e := oneVendor(aliasHits); e != nil {
		return e
	}
	if len(aliasHits) > 0 {
		if !sameKEV(aliasHits) || osOfSeveralMakers(aliasHits) != nil {
			return nil
		}
		if e := oneVendor(productHits); e != nil {
			return e
		}
		return aliasHits[0]
	}
	if e := oneVendor(productHits); e != nil {
		return e
	}
	if len(productHits) == 0 && len(vendorHits) == 1 {
		return vendorHits[0]
	}
	return nil
}

// oneVendor is the first of hits when they all have one vendor, else nil.
func oneVendor(hits []*catEntry) *catEntry {
	if len(hits) == 0 {
		return nil
	}
	for _, e := range hits {
		if e.hVendor != hits[0].hVendor {
			return nil
		}
	}
	return hits[0]
}

// osCategory is the catalogue's category of operating systems.
const osCategory = "Operating system"

// osOfSeveralMakers is hits when they are operating systems of more than one maker ("linux" is Ubuntu, Debian, Red Hat Enterprise
// Linux and the kernel itself), else nil. They may share one exploited-product key, but each distribution has its own fixes and its
// own version numbers ("12" is a Debian release, not a kernel), so a file's word for all of them is not one of them.
func osOfSeveralMakers(hits []*catEntry) []*catEntry {
	if len(hits) == 0 || oneVendor(hits) != nil {
		return nil
	}
	for _, e := range hits {
		if e.category != osCategory {
			return nil
		}
	}
	return hits
}

// operatingSystems is the operating systems of several makers a CSV cell names (see osOfSeveralMakers), for the message that asks
// which one it is.
func (c *Catalog) operatingSystems(text string) []string {
	n := fold(text)
	if n == "" {
		return nil
	}
	var hits []*catEntry
	for _, e := range c.entries {
		if indexOf(e.hAlias, n) {
			hits = append(hits, e)
		}
	}
	var names []string
	for _, e := range osOfSeveralMakers(hits) {
		names = append(names, e.display)
	}
	return names
}

// sameKEV reports hits that all name the same exploited products (one non-empty key set).
func sameKEV(hits []*catEntry) bool {
	first := slices.Sorted(slices.Values(hits[0].kev))
	if len(first) == 0 {
		return false
	}
	for _, e := range hits[1:] {
		if !slices.Equal(slices.Sorted(slices.Values(e.kev)), first) {
			return false
		}
	}
	return true
}

// custom is a product a person typed (vendor + product): matched to the exact KEV pair when there is one, else to the curated product
// of that name and vendor, else to the vendor's curated product known by that word when it names the same exploited products as the
// word alone ("Amazon" "OpenJDK" is Java), else to the product identity tables ("Red Hat" "OpenJDK" is Java), else to the plain key. Never to the vendor's other
// products: a product nobody listed is not "exploited", and its line keeps the name the person gave (findings compares its version with
// the ranges that name it).
func (c *Catalog) custom(vendor, product string) *catEntry {
	v, p := fold(vendor), fold(product)
	var keys []string
	for _, r := range c.kev {
		if fold(r.Vendor) == v && fold(r.Product) == p {
			keys = append(keys, productid.Key(r.Vendor, r.Product))
		}
	}
	if e := c.find(product); len(keys) == 0 && e != nil && e.curated {
		if e.hVendor == v { // "Fortinet" "FortiGate": the curated FortiGate
			keys = slices.Clone(e.kev)
		} else if c.vendorKnowsWordAs(v, p, e) { // "Amazon" "OpenJDK": Corretto, the same exploited product (Java) as the word alone
			keys = slices.Clone(e.kev)
		}
	}
	if len(keys) == 0 {
		if q, ok := productid.ResolveStored(vendor, product, strings.TrimSpace(vendor+" "+product), ""); ok && q.ID != "" {
			keys = slices.Clone(q.KEV)
		}
	}
	if len(keys) == 0 {
		keys = []string{productid.Key(vendor, product)}
	}
	return &catEntry{display: strings.TrimSpace(vendor + " " + product), category: otherCategory, hint: vendor + ", " + product, vendor: vendor, product: product,
		kind: "unknown", kev: keys, kevCount: c.sum(keys), order: 9999}
}

// vendorKnowsWordAs reports a curated product of the vendor known by the word (an alias) that names the same exploited products as
// the product the word alone is. A vendor's generic word ("Cisco" "switch", "Apache" "web") is no product of its own, and a word that
// is another product ("Automattic" "WordPress" is not WooCommerce) is not read as the vendor's product.
func (c *Catalog) vendorKnowsWordAs(vendor, word string, as *catEntry) bool {
	want := slices.Sorted(slices.Values(as.kev))
	for _, e := range c.entries {
		if e.curated && e.hVendor == vendor && indexOf(e.hAlias, word) && slices.Equal(slices.Sorted(slices.Values(e.kev)), want) {
			return true
		}
	}
	return false
}

// ---- the KEV data behind it ----

// EmbeddedKEV is the KEV stand-in until feeds implements KEV: the vendor/product pairs come from
// content/catalog/kev-products.json, and no CVE ids are known, so nothing is matched (deferred).
type EmbeddedKEV struct{}

// Products implements KEV.
func (EmbeddedKEV) Products(context.Context) (string, []KEVProduct, error) {
	var list []KEVProduct
	if err := json.Unmarshal(catalogdata.KEVProducts, &list); err != nil {
		return "", nil, fmt.Errorf("inventory: embedded KEV products: %w", err)
	}
	return "embedded", list, nil
}

// CVEIndex implements KEV: no CVE is known.
func (EmbeddedKEV) CVEIndex(context.Context) (KEVIndex, error) { return noKEVCVEs, nil }

// noKEVCVEs is the KEVIndex of a source that knows no CVE.
func noKEVCVEs([]string) []string { return nil }

type catalogCache struct {
	mu      sync.Mutex
	version string
	cat     *Catalog
}

// Catalog returns the catalog, rebuilt when the KEV list changes version.
func (s *Service) Catalog(ctx context.Context) (*Catalog, error) {
	src := s.kev
	if src == nil {
		src = EmbeddedKEV{}
	}
	version, list, err := src.Products(ctx)
	if err != nil {
		return nil, fmt.Errorf("inventory: KEV products: %w", err)
	}
	s.cat.mu.Lock()
	defer s.cat.mu.Unlock()
	if s.cat.cat != nil && s.cat.version == version {
		return s.cat.cat, nil
	}
	c, err := NewCatalog(catalogdata.Curated, list)
	if err != nil {
		return nil, err
	}
	s.cat.cat, s.cat.version = c, version
	return c, nil
}

// SearchCatalog is GET /inventory/catalog.
func (s *Service) SearchCatalog(ctx context.Context, q string) (CatalogResult, error) {
	c, err := s.Catalog(ctx)
	if err != nil {
		return CatalogResult{}, err
	}
	return c.Search(q), nil
}
