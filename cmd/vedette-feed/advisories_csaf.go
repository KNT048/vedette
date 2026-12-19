package main

// The CSAF 2.0 reader of the advisories step: one reader for every maker that publishes CSAF. A document's product tree names each
// product (its vendor, product name or family, and an exact version or a version range, or a CPE), its vulnerabilities state per
// product id what the maker knows (product_status) and what to do (remediations). A fact is read from:
//
//   - known_affected, first_affected, last_affected: the product's versions affected, never more than the document states (a fact
//     may only narrow it). A version range ("vers:intdot/>=2.0|<2.81", "<V3.1", "All versions < V3.1") gives its own bounds; a range
//     with no upper bound, or every version, ends at the release the document states fixed for the product (fixed, first_fixed of
//     the same product above it, or the one release a vendor_fix remediation of the product names: "Update to V2.5 or later
//     version"). An exact known_affected version is that version alone: the versions between it and a fix are not stated. A
//     first_affected version starts its versions up to the product's first fix above it (CSAF's first_affected/first_fixed pair),
//     itself alone without one; a last_affected version ends them, from the product's first_affected below it when one is stated.
//   - every version with no fix ("vers:all/*", "All versions") states no bound a fact holds: it is counted, never shipped.
//
// A product's maker is its vendor branch, else the source's vendor; its name the product_name branch, else the product_family; a CPE
// in its identification helper names both instead (NVD's names, the ones a box's devices carry). Relationships (a component installed
// on a product) are not read. A document whose TLP is not WHITE or CLEAR is not read.

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/advisoryfacts"
)

type csafJSON struct {
	Document struct {
		CSAFVersion  string `json:"csaf_version"`
		Distribution struct {
			TLP struct {
				Label string `json:"label"`
			} `json:"tlp"`
		} `json:"distribution"`
		Tracking struct {
			ID                 string `json:"id"`
			CurrentReleaseDate string `json:"current_release_date"`
			InitialReleaseDate string `json:"initial_release_date"`
		} `json:"tracking"`
		References []struct {
			Category string `json:"category"`
			URL      string `json:"url"`
		} `json:"references"`
	} `json:"document"`
	ProductTree struct {
		Branches         []csafBranch  `json:"branches"`
		FullProductNames []csafProduct `json:"full_product_names"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE           string              `json:"cve"`
		ProductStatus map[string][]string `json:"product_status"`
		Remediations  []struct {
			Category   string   `json:"category"`
			Details    string   `json:"details"`
			ProductIDs []string `json:"product_ids"`
		} `json:"remediations"`
	} `json:"vulnerabilities"`
}

type csafBranch struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Branches []csafBranch `json:"branches"`
	Product  *csafProduct `json:"product"`
}

type csafProduct struct {
	ProductID string `json:"product_id"`
	Name      string `json:"name"`
	Helper    *struct {
		CPE string `json:"cpe"`
	} `json:"product_identification_helper"`
}

// csafIdentity is what the tree says one product id is.
type csafIdentity struct {
	vendor, product string // as the document writes them
	version         string // an exact version ("" for none)
	rng             string // a version range as written ("" for none)
	key             string // the fact's product (advisoryfacts.FactProduct)
}

const (
	csafMaxDepth    = 12
	csafMaxProducts = 50_000
)

var (
	csafVersOpRE = regexp.MustCompile(`(>=|<=|!=|<|>|=)\s*[vV]?\s*([0-9][0-9A-Za-z._+-]*)`)
	csafAllRE    = regexp.MustCompile(`(?i)^\s*(?:vers:[a-z0-9.+-]+/\*|all versions|all|\*)\s*$`)
	// csafFixRE is the release a vendor_fix remediation's text names: "Update to V2.5 or later version", "Upgrade to version 7.1.2".
	csafFixRE = regexp.MustCompile(`(?i)\b(?:update|upgrade|migrate)\s+(?:\w+\s+){0,3}?to\s+(?:version\s+|release\s+)?[vV]?([0-9]+(?:\.[0-9A-Za-z]+)+)`)
	cveIDRE   = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
)

// csafFacts reads one CSAF document into facts for the CVEs in kev; kevSeen says it names one. docURL is where the fetch step got it
// ("" for a document saved by hand): a fact's address is the document's self reference when it has an https one, else docURL.
func csafFacts(data []byte, s advisorySource, docURL string, kev map[string]bool, st *aStat) (facts []advisoryfacts.Fact, kevSeen bool, err error) {
	var d csafJSON
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, false, errors.New("not a JSON document")
	}
	if !strings.HasPrefix(d.Document.CSAFVersion, "2.") {
		return nil, false, errors.New("not a CSAF 2 document")
	}
	if l := strings.ToUpper(d.Document.Distribution.TLP.Label); l != "" && l != "WHITE" && l != "CLEAR" {
		return nil, false, errors.New("TLP " + clipText(l, 20) + ": not public")
	}
	var cves []int
	for i, v := range d.Vulnerabilities {
		if cveIDRE.MatchString(v.CVE) && kev[v.CVE] {
			cves = append(cves, i)
		}
	}
	if len(cves) == 0 {
		return nil, false, nil
	}
	page := docURL
	for _, r := range d.Document.References {
		if r.Category == "self" && advisoryfacts.PageURL(r.URL) {
			page = r.URL
			break
		}
	}
	day := csafDay(d.Document.Tracking.CurrentReleaseDate)
	if day == "" {
		day = csafDay(d.Document.Tracking.InitialReleaseDate)
	}
	if page == "" || !advisoryfacts.PageURL(page) || day == "" {
		return nil, true, errors.New("no https address or no release date")
	}
	ids := map[string]csafIdentity{}
	n := 0
	var visit func(bs []csafBranch, at csafIdentity, depth int)
	visit = func(bs []csafBranch, at csafIdentity, depth int) {
		if depth > csafMaxDepth {
			return
		}
		for _, b := range bs {
			cur := at
			name := strings.TrimSpace(b.Name)
			switch b.Category {
			case "vendor":
				cur.vendor = name
			case "product_family":
				if cur.product == "" || at.product == "" {
					cur.product = name
				}
			case "product_name":
				cur.product = name
			case "product_version":
				cur.version = name
			case "product_version_range":
				cur.rng = name
			}
			if b.Product != nil && b.Product.ProductID != "" && n < csafMaxProducts {
				n++
				ids[b.Product.ProductID] = csafIdentify(cur, *b.Product, s)
			}
			visit(b.Branches, cur, depth+1)
		}
	}
	visit(d.ProductTree.Branches, csafIdentity{}, 0)
	for _, p := range d.ProductTree.FullProductNames {
		if _, ok := ids[p.ProductID]; !ok && p.ProductID != "" {
			ids[p.ProductID] = csafIdentify(csafIdentity{product: p.Name}, p, s)
		}
	}
	for _, i := range cves {
		v := d.Vulnerabilities[i]
		ps := v.ProductStatus
		fixes := map[string][]string{} // product key -> releases stated fixed
		for _, id := range append(slices.Clone(ps["fixed"]), ps["first_fixed"]...) {
			if c := ids[id]; c.key != "" && c.version != "" {
				if r, ok := advRelease(c.version); ok {
					fixes[c.key] = append(fixes[c.key], r)
				}
			}
		}
		firsts := map[string][]string{} // product key -> releases stated first affected
		for _, id := range ps["first_affected"] {
			if c := ids[id]; c.key != "" && c.version != "" {
				if r, ok := advRelease(c.version); ok {
					firsts[c.key] = append(firsts[c.key], r)
				}
			}
		}
		remedy := map[string]string{} // product id -> the one release its vendor_fix names
		for _, r := range v.Remediations {
			if r.Category != "vendor_fix" {
				continue
			}
			if rel, ok := remediationRelease(r.Details); ok {
				for _, id := range r.ProductIDs {
					remedy[id] = rel
				}
			}
		}
		emit := func(c csafIdentity, f advisoryfacts.Fact) {
			f.Source, f.URL, f.Date, f.CVE, f.Product = s.ID, page, day, v.CVE, c.key
			if f.Check() == nil {
				facts = append(facts, f)
			} else {
				st.noVersion++
			}
		}
		for status, list := range ps {
			if status != "known_affected" && status != "first_affected" && status != "last_affected" {
				continue
			}
			for _, id := range list {
				c, ok := ids[id]
				if !ok || c.key == "" {
					st.noVersion++
					continue
				}
				fix := lowestAbove(fixes[c.key], c.version)
				if fix == "" {
					fix = remedy[id]
				}
				switch {
				case c.rng != "":
					rows, all := versRanges(c.rng)
					if all && fix == "" {
						st.allVersions++
						continue
					}
					if all {
						rows = []advisoryfacts.Fact{{Fixed: fix}}
					}
					if len(rows) == 0 {
						st.noVersion++
					}
					for _, r := range rows {
						if r.Fixed == "" && r.LastAffected == "" && fix != "" && fix != r.Introduced {
							r.Fixed = fix // ">= 2.0" with "update to 2.5": the fix is the range's end
						}
						emit(c, r)
					}
				case c.version != "":
					r, ok := advRelease(c.version)
					if !ok {
						st.noVersion++
						continue
					}
					switch status {
					case "first_affected":
						f := advisoryfacts.Fact{Introduced: r, Fixed: fix}
						if fix == "" {
							f.LastAffected = r
						}
						emit(c, f)
					case "last_affected":
						emit(c, advisoryfacts.Fact{Introduced: highestUpTo(firsts[c.key], r), LastAffected: r})
					default:
						emit(c, advisoryfacts.Fact{Introduced: r, LastAffected: r}) // the version itself, nothing around it
					}
				case fix != "":
					emit(c, advisoryfacts.Fact{Fixed: fix}) // a product with no version: every version below the fix
				default:
					st.allVersions++
				}
			}
		}
	}
	return facts, true, nil
}

// csafIdentify is product p under the branches at: its key from its CPE when it has one, else from the vendor and product names.
func csafIdentify(at csafIdentity, p csafProduct, s advisorySource) csafIdentity {
	c := at
	if p.Helper != nil {
		if part, vendor, product, version, ok := cpeParts(p.Helper.CPE); ok && part != "" {
			if k, ok := advisoryfacts.FactProduct(strings.ReplaceAll(vendor, "_", " "), strings.ReplaceAll(product, "_", " ")); ok {
				c.key = k
				if version != "*" && version != "-" && version != "" && c.version == "" && c.rng == "" {
					c.version = version
				}
				return c
			}
		}
	}
	vendor := c.vendor
	if vendor == "" {
		vendor = s.Vendor
	}
	product := c.product
	if product == "" {
		product = p.Name
	}
	c.key, _ = advisoryfacts.FactProduct(vendor, withoutRelease(product))
	return c
}

// trailingReleaseRE is a release a product's name ends with: dotted numbers, a "V" and numbers, or a year ("Advanced Batch Management
// 1.1b", "SIMATIC WinCC OA V3.20", "Apex One 2019"); a lone number is a model's ("Integrated Lights-Out 4").
var trailingReleaseRE = regexp.MustCompile(`\s+(?:[vV][0-9]+(?:\.[0-9A-Za-z]+)*|[0-9]+(?:\.[0-9A-Za-z]+)+|(?:19|20)[0-9]{2})$`)

// withoutRelease is a product's name without a release it ends with, when two words or more stay: a device names the product, not
// its release ("Apex One 2019" is Apex One).
func withoutRelease(name string) string {
	n := trailingReleaseRE.ReplaceAllString(strings.TrimSpace(name), "")
	if len(strings.Fields(n)) < 2 {
		return name
	}
	return n
}

// cpeParts reads a CPE 2.3 name's part, vendor, product and version (escapes kept as written: "\" is dropped only before "." and "-").
func cpeParts(cpe string) (part, vendor, product, version string, ok bool) {
	rest, found := strings.CutPrefix(cpe, "cpe:2.3:")
	if !found {
		return "", "", "", "", false
	}
	f := strings.SplitN(rest, ":", 5)
	if len(f) < 4 {
		return "", "", "", "", false
	}
	un := strings.NewReplacer(`\.`, ".", `\-`, "-", `\_`, "_")
	part, vendor, product, version = f[0], un.Replace(f[1]), un.Replace(f[2]), un.Replace(f[3])
	if part != "a" && part != "o" && part != "h" || vendor == "" || vendor == "*" || product == "" || product == "*" || strings.Contains(vendor+product, `\`) {
		return "", "", "", "", false
	}
	return part, vendor, product, version, true
}

func csafDay(s string) string {
	if len(s) >= 10 && validDayText(s[:10]) {
		return s[:10]
	}
	return ""
}

// advRelease is a version as a fact keeps it: without a leading "V" or "v", read by ReleaseRE.
func advRelease(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	return s, advisoryfacts.ReleaseRE.MatchString(s)
}

// remediationRelease is the one release a vendor_fix's text names ("Update to V2.5 or later version"); false for none or several.
func remediationRelease(details string) (string, bool) {
	ms := csafFixRE.FindAllStringSubmatch(details, 3)
	var got string
	for _, m := range ms {
		r, ok := advRelease(m[1])
		if !ok || got != "" && r != got {
			return "", false
		}
		got = r
	}
	return got, got != ""
}

// highestUpTo is the highest of the releases at or below v ("" when none is, compared as dotted numbers).
func highestUpTo(rels []string, v string) string {
	best := ""
	for _, r := range rels {
		if c, ok := compareDotted(r, v); !ok || c > 0 {
			continue
		}
		if best == "" {
			best = r
		} else if c, ok := compareDotted(r, best); ok && c > 0 {
			best = r
		}
	}
	return best
}

// lowestAbove is the lowest of the releases above v ("" when v is "" or none is above it, compared as dotted numbers).
func lowestAbove(rels []string, v string) string {
	if v == "" {
		return ""
	}
	best := ""
	for _, r := range rels {
		if c, ok := compareDotted(r, v); !ok || c <= 0 {
			continue
		}
		if best == "" {
			best = r
		} else if c, ok := compareDotted(r, best); ok && c < 0 {
			best = r
		}
	}
	return best
}

// compareDotted compares two releases number by number (a missing number is 0); false when a part is not a number.
func compareDotted(a, b string) (int, bool) {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := 0, 0
		var okX, okY bool = true, true
		if i < len(pa) {
			x, okX = atoiStrict(pa[i])
		}
		if i < len(pb) {
			y, okY = atoiStrict(pb[i])
		}
		if !okX || !okY {
			return 0, false
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func atoiStrict(s string) (int, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// versRanges reads a product_version_range: a vers expression ("vers:intdot/>=2.0|<2.81") or the same comparators written as text
// ("<V3.1", "All versions < V3.1", ">=1.0 <2.0"), into one fact (bounds only) per affected interval; all says the range is every
// version. ">" and "!=" bounds are not read (no fact holds an excluded start); an "=" is an exact version.
func versRanges(text string) (rows []advisoryfacts.Fact, all bool) {
	if csafAllRE.MatchString(text) {
		return nil, true
	}
	body := text
	if rest, ok := strings.CutPrefix(text, "vers:"); ok {
		if _, after, found := strings.Cut(rest, "/"); found {
			body = after
		}
	}
	var cur advisoryfacts.Fact
	open := false
	for _, m := range csafVersOpRE.FindAllStringSubmatch(body, 20) {
		r, ok := advRelease(m[2])
		if !ok {
			return nil, false
		}
		switch m[1] {
		case ">=":
			if open {
				rows = append(rows, cur)
			}
			cur, open = advisoryfacts.Fact{Introduced: r}, true
		case "<":
			cur.Fixed = r
			rows, cur, open = append(rows, cur), advisoryfacts.Fact{}, false
		case "<=":
			cur.LastAffected = r
			rows, cur, open = append(rows, cur), advisoryfacts.Fact{}, false
		case "=":
			if open {
				rows, open = append(rows, cur), false
			}
			rows = append(rows, advisoryfacts.Fact{Introduced: r, LastAffected: r})
		}
	}
	if open {
		rows = append(rows, cur) // ">= 2.0" and no end: a fix may come from elsewhere
	}
	if len(rows) == 0 && strings.Contains(strings.ToLower(text), "all versions") {
		return nil, true
	}
	return rows, false
}
