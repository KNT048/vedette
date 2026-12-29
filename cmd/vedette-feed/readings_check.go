package main

// The checks of the readings step: code over the model's raw answer and the record it was asked about, run again every day on every
// answer of the ledger, so a better check costs nothing. A reading only says "these versions are affected", and a wrong one opens a
// finding, so every check drops: what is not in the record's own text, what is no release a device reports, and what would be read as
// affected although the record calls it fixed. Each check counts what it took out; the box's own reader has the last word.

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/knt048/vedette/content/cpenames"
	"github.com/knt048/vedette/core/cvereadings"
	"github.com/knt048/vedette/modules/feeds"
)

// The checks, by the name their counter has.
const (
	chkAnswer      = "no_answer"            // refused, cut, or not the answer asked for
	chkDistroCNA   = "distribution_record"  // the record of a Linux distribution's own CNA: its fixes come from the distribution's data
	chkDistro      = "distribution_product" // the product is a Linux distribution or the Linux kernel
	chkPlatform    = "platform_not_product" // an operating system or platform something else runs on
	chkProductWord = "product_not_in_text"  // the product's name is not in the record
	chkVendorWord  = "vendor_not_in_text"   // the vendor's name is not in the record (dropped, then filled)
	chkVendorFill  = "vendor_filled"        // no vendor: the one maker the CPE dictionary knows, or the product's own name
	chkNoVendor    = "no_vendor"            // no vendor and none to fill it with
	chkNotInText   = "version_not_in_text"  // a version the record does not write
	chkNotRelease  = "not_a_release"        // a commit id, a time stamp, a package build, a phrase
	chkDate        = "date"                 // a date
	chkOpenEnd     = "open_end"             // no end: "X and later"
	chkAll         = "all_versions"         // "all versions"
	chkFixIncluded = "fix_read_as_affected" // the end the record calls fixed, given as included
	chkLineStart   = "line_start"           // a fixed release without a start gets its own line's
	chkSameLine    = "same_line_fix"        // a second fix of a line already fixed: nothing is left to call affected
	chkEmpty       = "empty_range"          // the end is not after the start
	chkReader      = "reader_leaves_it_out" // the box's own reader does not read the entry back whole
	chkForm        = "form"                 // over the file's limits or forms
)

// Unasked says why a record is not sent to the model.
const (
	skipDistro    = "record of a Linux distribution's CNA"
	skipNoVersion = "no version anywhere in the record's text"
	skipNVD       = "NVD has analysed it"
	skipRegistry  = "packages of a language's registry only"
	skipEvery     = "every version is affected: the box reads it"
	skipOwnData   = "Microsoft's or Juniper's own product"
	skipChips     = "chips' or phones' platform list"
)

// distroCNAs are the CNAs whose records are about their own distribution's packages.
var distroCNAs = map[string]bool{"redhat": true, "redhat-cnalr": true, "debian": true, "canonical": true, "suse": true, "fedora": true,
	"gentoo": true, "alpine": true, "openeuler": true, "anolis": true, "rocky": true, "almalinux": true, "mageia": true}

var (
	distroRE = regexp.MustCompile(`(?i)\b(red ?hat enterprise linux|rhel|debian|ubuntu|opensuse|suse linux|fedora|centos|almalinux|rocky linux|alpine linux|gentoo|amazon linux|oracle linux|linux mint|mageia|openeuler|arch linux)\b`)
	// linuxRE is the kernel or "Linux" as a whole system.
	linuxRE = regexp.MustCompile(`(?i)^(gnu/)?linux( kernel)?$`)
	dateRE  = regexp.MustCompile(`^(19|20)[0-9]{2}(-(0?[1-9]|1[0-2])(-(0?[1-9]|[12][0-9]|3[01]))?|(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01]))$`)
	// describeRE is a source revision as git describes it ("N-122528-gdd2976b9e1").
	describeRE = regexp.MustCompile(`-g[0-9a-f]{7,40}$`)
	// partNumberRE is a chip's or a board's number written where a version goes ("IQX5121", "QCA6174A", "B10"): no dot, and letters
	// other than the "v" or "r" releases are numbered with, then digits.
	partNumberRE = regexp.MustCompile(`^([A-Z]{2,}[0-9][0-9A-Z]*|[A-QS-UW-Z][0-9]+[A-Z]?)$`)
	repositoryRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9._-]+)/([A-Za-z][A-Za-z0-9._-]{2,})$`)
	// versionWordRE is what a text holds when it states a version at all.
	versionWordRE = regexp.MustCompile(`(?i)([0-9]+\.[0-9a-z]|\b(versions?|releases?|builds?|v|before|prior to|through|up to|since|until)\s*v?[0-9])`)
	cveOrCWERE    = regexp.MustCompile(`(?i)\b(CVE|CWE|GHSA)-[0-9a-z-]+`)
)

// vendorNoise are the words of a maker's legal name that do not tell it.
var vendorNoise = map[string]bool{"inc": true, "incorporated": true, "ltd": true, "limited": true, "co": true, "company": true, "llc": true,
	"gmbh": true, "corp": true, "corporation": true, "ag": true, "sa": true, "srl": true, "s": true, "r": true, "l": true, "ab": true,
	"bv": true, "plc": true, "the": true, "foundation": true, "project": true, "team": true, "software": true, "systems": true,
	"technologies": true, "technology": true, "community": true, "developers": true, "org": true, "com": true}

// genericProducts name no product on their own.
var genericProducts = map[string]bool{"application": true, "app": true, "software": true, "firmware": true, "system": true, "server": true,
	"client": true, "plugin": true, "theme": true, "library": true, "module": true, "package": true, "platform": true, "product": true,
	"web": true, "api": true, "service": true, "device": true, "router": true, "framework": true, "component": true, "tool": true,
	"manager": true, "management": true, "portal": true, "website": true, "extension": true, "core": true, "engine": true, "the": true,
	"for": true, "of": true, "and": true, "a": true, "an": true}

// rdProducts is the answer the model is asked for.
type rdProducts struct {
	Products []rdProduct `json:"products"`
}

type rdProduct struct {
	Vendor      string    `json:"vendor"`
	Product     string    `json:"product"`
	Part        string    `json:"part"`
	Versions    []rdRange `json:"versions"`
	AllVersions bool      `json:"all_versions"`
}

type rdRange struct {
	From          string   `json:"from"`
	Until         string   `json:"until"`
	UntilIncluded bool     `json:"until_included"`
	Quote         string   `json:"quote,omitempty"` // of a page's answer: the line that states the range
	systems       []string // the systems the text gives this end alone (build)
}

// rdChecker runs the checks over answers and counts what each took out.
type rdChecker struct {
	off    map[string]bool // checks switched off (eval only)
	count  map[string]int
	makers map[string][]string // squashed product name -> the CPE dictionary's makers of it
	words  map[string][]string // word of a product name -> up to commonWord makers whose product names hold it
}

// commonWord is how many makers must use a word in their product names for it to tell no product on its own.
const commonWord = 3

// quiet is a checker with the same dictionary that counts on its own.
func (c *rdChecker) quiet(off ...string) *rdChecker {
	q := &rdChecker{off: map[string]bool{}, count: map[string]int{}, makers: c.makers, words: c.words}
	for _, name := range off {
		q.off[name] = true
	}
	return q
}

// newRDChecker is a checker that can fill an empty vendor for the products the answers name.
func newRDChecker(products map[string]bool) *rdChecker {
	c := &rdChecker{off: map[string]bool{}, count: map[string]int{}, makers: map[string][]string{}, words: map[string][]string{}}
	cpenames.Each(func(vendor, product string) {
		if k := squashName(product); products[k] && !slices.Contains(c.makers[k], vendor) {
			c.makers[k] = append(c.makers[k], vendor)
		}
		for _, w := range nameWords(product) {
			if m := c.words[w]; len(m) < commonWord && !slices.Contains(m, vendor) {
				c.words[w] = append(m, vendor)
			}
		}
	})
	return c
}

func squashName(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

func nameWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// recText is the record as the checks search it: every word the record itself writes, never its CVE id.
type recText struct {
	text     string // lower case, one field a line
	words    map[string]bool
	squashed string
	r        cvereadings.Record
}

func recTextOf(r cvereadings.Record) recText {
	parts := []string{r.Title, r.Text}
	for _, a := range r.Affected {
		parts = append(parts, a.Vendor, a.Product, a.Package, a.Collection)
		parts = append(parts, a.Platforms...)
		parts = append(parts, a.CPEs...)
		for _, v := range a.Versions {
			parts = append(parts, v.Version, v.LessThan, v.LessThanOrEqual)
		}
	}
	t := strings.ToLower(cveOrCWERE.ReplaceAllString(strings.Join(parts, "\n"), " "))
	e := recText{text: t, words: map[string]bool{}, squashed: squashName(t), r: r}
	for _, w := range nameWords(t) {
		e.words[w] = true
	}
	return e
}

// statesAVersion says the record's text or entries hold anything a version could be read from.
func statesAVersion(r cvereadings.Record) bool {
	parts := []string{r.Title, r.Text}
	for _, a := range r.Affected {
		parts = append(parts, a.Product)
		for _, v := range a.Versions {
			for _, s := range []string{v.Version, v.LessThan, v.LessThanOrEqual} {
				if s != "0" && strings.ContainsAny(s, "0123456789") {
					return true
				}
			}
		}
	}
	return versionWordRE.MatchString(cveOrCWERE.ReplaceAllString(strings.Join(parts, "\n"), " "))
}

// writes says the text writes v as a version of its own: not as a piece of a longer number.
func (e recText) writes(v string) bool {
	v = strings.ToLower(v)
	digit := func(i int) bool { return i >= 0 && i < len(e.text) && e.text[i] >= '0' && e.text[i] <= '9' }
	for from := 0; ; {
		i := strings.Index(e.text[from:], v)
		if i < 0 {
			return false
		}
		i += from
		j := i + len(v)
		before := !digit(i-1) && (i <= 0 || e.text[i-1] != '.' || !digit(i-2))
		after := !digit(j) && (j >= len(e.text) || e.text[j] != '.' || !digit(j+1))
		if before && after {
			return true
		}
		from = i + 1
	}
}

func (e recText) names(name string, noise map[string]bool) bool {
	words := nameWords(name)
	all, told := true, 0
	for _, w := range words {
		if noise[w] {
			continue
		}
		told++
		all = all && e.words[w]
	}
	if told > 0 && all {
		return true
	}
	s := squashName(name)
	return len(s) >= 4 && strings.Contains(e.squashed, s)
}

// callsFixed says the record words v as the release that fixes, never as one that is affected.
func (e recText) callsFixed(v string) bool {
	q := regexp.QuoteMeta(strings.ToLower(v))
	end := `($|[^0-9a-z.]|\.($|[^0-9a-z]))`
	fixed := regexp.MustCompile(`(\bbefore|\bprior to|\bfixed (in|by|with)|\bfix(es)? (is )?(in|available in)|\bpatched (in|with)|\bresolved in|\baddressed in|\bupgrad(e|ing) to|\bupdat(e|ing) to|[^<]<|^<)\s*(the )?(versions? |releases? )?v?` + q + end)
	included := regexp.MustCompile(`((\bthrough|\bup to( and including)?|<=|\bincluding)\s*(versions? |releases? )?v?` + q + end +
		`|` + q + `,? (and|or) (earlier|below|prior|before|older|lower))`)
	if fixed.MatchString(e.text) && !included.MatchString(e.text) {
		return true
	}
	for _, a := range e.r.Affected {
		for _, x := range a.Versions {
			if x.LessThan == v || strings.EqualFold(x.Status, "unaffected") && x.Version == v && x.LessThan == "" && x.LessThanOrEqual == "" {
				return true
			}
		}
	}
	return false
}

func cleanVersion(s string) string {
	s = strings.TrimSpace(s)
	for _, p := range []string{"versions ", "version ", "Versions ", "Version "} {
		s = strings.TrimPrefix(s, p)
	}
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	return strings.TrimRight(s, ".")
}

var numberRE = regexp.MustCompile(`[0-9]+`)

// preRelease are the words of a release that comes before the one without them ("2.4.9-beta1" is before "2.4.9"); any other letters
// come after it ("2.4.8-p3", "6.3.0r12b").
var preRelease = map[string]bool{"alpha": true, "beta": true, "rc": true, "pre": true, "preview": true, "dev": true, "snapshot": true,
	"cr": true, "m": true, "milestone": true}

// cmpVersion orders two releases by their runs of digits and letters; a missing number is 0.
func cmpVersion(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := range max(len(pa), len(pb)) {
		switch {
		case i >= len(pa):
			if isNumber(pb[i]) {
				if compareDigits("0", pb[i]) != 0 {
					return -1
				}
				continue
			}
			if preRelease[pb[i]] {
				return 1
			}
			return -1
		case i >= len(pb):
			if isNumber(pa[i]) {
				if compareDigits(pa[i], "0") != 0 {
					return 1
				}
				continue
			}
			if preRelease[pa[i]] {
				return -1
			}
			return 1
		}
		x, y := pa[i], pb[i]
		switch xn, yn := isNumber(x), isNumber(y); {
		case xn && yn:
			if c := compareDigits(x, y); c != 0 {
				return c
			}
		case xn != yn:
			if xn {
				return 1
			}
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return 0
}

var partRE = regexp.MustCompile(`[0-9]+|[a-z]+`)

func versionParts(s string) []string {
	return partRE.FindAllString(strings.TrimPrefix(strings.ToLower(s), "v"), -1)
}

func isNumber(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

func compareDigits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return max(-1, min(1, len(a)-len(b)))
	}
	return strings.Compare(a, b)
}

// lineStart is the first release of the line end is the fix of, told from the next lower fix: end up to the first number the two
// differ in ("9.1.4" after "9.0.1" starts at "9.1.0", "2.4.8-p3" after "2.4.7-p8" at "2.4.8"). When they differ in end's last number,
// which is its major or minor one, the lines between the two have no fix of their own: the start is the line after the lower fix's
// ("3.6" after "3.1.8" starts at "3.2"). ok is false otherwise: both are fixes of one line.
func lineStart(end, lower string) (string, bool) {
	at := numberRE.FindAllStringIndex(end, -1)
	low := numberRE.FindAllString(lower, -1)
	for i, m := range at {
		n := "0"
		if i < len(low) {
			n = low[i]
		}
		if compareDigits(end[m[0]:m[1]], n) == 0 {
			continue
		}
		if i < len(at)-1 {
			if strings.HasPrefix(end[m[1]:], ".") {
				return end[:m[1]] + ".0", true
			}
			return end[:m[1]], true
		}
		have, err1 := strconv.Atoi(end[m[0]:m[1]])
		was, err2 := strconv.Atoi(n)
		if i > 1 || err1 != nil || err2 != nil || have <= was+1 {
			return "", false
		}
		return end[:m[0]] + strconv.Itoa(was+1), true
	}
	return "", false
}

// check is the readings of one record that pass, from the model's answer about its text (empty: none was given).
func (c *rdChecker) check(rec cvereadings.Record, answer string) []cvereadings.Affected {
	var a rdProducts
	if answer == "" || json.Unmarshal([]byte(answer), &a) != nil {
		c.count[chkAnswer]++
		return nil
	}
	if !c.off[chkDistroCNA] && distroCNAs[strings.ToLower(rec.Assigner)] {
		c.count[chkDistroCNA]++
		return nil
	}
	return c.build(rec, c.screen(rec, recTextOf(rec), a.Products))
}

// screen is the checks that need the text the answer was read from (e): the products it names, each with its maker and the
// ranges that stand. rec is the record, for its entries.
func (c *rdChecker) screen(rec cvereadings.Record, e recText, products []rdProduct) []rdProduct {
	on := func(name string) bool { return !c.off[name] }
	drop := func(name string) { c.count[name]++ }
	var out []rdProduct
	for _, p := range products {
		product := strings.TrimSpace(p.Product)
		vendor := strings.TrimSpace(p.Vendor)
		switch strings.ToLower(vendor) {
		case "n/a", "na", "unknown", "-", "none":
			vendor = ""
		}
		if product == "" || strings.EqualFold(product, "n/a") {
			continue
		}
		// a repository's name ("nltk/nltk") is its owner and the product
		if m := repositoryRE.FindStringSubmatch(product); m != nil && (vendor == "" || squashName(vendor) == squashName(m[1]) || vendor == product) {
			vendor, product = m[1], m[2]
		}
		if on(chkDistro) && (distroRE.MatchString(product) || linuxRE.MatchString(product)) {
			drop(chkDistro)
			continue
		}
		if on(chkPlatform) && p.Part == "o" && platformOnly(rec, e, product, products) {
			drop(chkPlatform)
			continue
		}
		if on(chkProductWord) && (genericProducts[strings.ToLower(product)] || !e.names(product, genericProducts)) {
			drop(chkProductWord)
			continue
		}
		if vendor != "" && on(chkVendorWord) && !e.names(vendor, vendorNoise) && !strings.EqualFold(squashName(vendor), squashName(rec.Assigner)) {
			drop(chkVendorWord)
			vendor = ""
		}
		if vendor == "" {
			if vendor = c.maker(e, product); vendor == "" {
				drop(chkNoVendor)
				continue
			}
			drop(chkVendorFill)
		}
		if p.AllVersions && on(chkAll) {
			drop(chkAll)
		}
		var kept []rdRange
		for _, r := range p.Versions {
			if v, ok := c.checkRange(e, r); ok {
				kept = append(kept, v)
			}
		}
		if p.AllVersions && !on(chkAll) {
			kept = append(kept, rdRange{})
		}
		if len(kept) > 0 {
			out = append(out, rdProduct{Vendor: vendor, Product: product, Part: p.Part, Versions: kept})
		}
	}
	return out
}

// build is the entries of a reading from the screened products: each release line's start, the file's forms, and the box's own
// reader's word.
func (c *rdChecker) build(rec cvereadings.Record, products []rdProduct) []cvereadings.Affected {
	on := func(name string) bool { return !c.off[name] }
	drop := func(name string) { c.count[name]++ }
	type key struct{ vendor, product string }
	var order []key
	ranges := map[key][]rdRange{}
	device := map[key]bool{}
	for _, p := range products {
		k := key{p.Vendor, p.Product}
		device[k] = device[k] || p.Part == "o" || p.Part == "h"
		if _, seen := ranges[k]; !seen {
			order = append(order, k)
		}
		ranges[k] = append(ranges[k], p.Versions...)
	}
	var out []cvereadings.Affected
	for _, k := range order {
		rs := ranges[k]
		// an end the text gives to one system is a fix of that system's line, not of another's
		own := map[string][]string{}
		entries := entriesOf(rec, cvereadings.Affected{Vendor: k.vendor, Product: k.product})
		for i := range rs {
			if device[k] || rs[i].Until == "" {
				continue
			}
			s, named := platformLimit(entries, cvereadings.Version{Version: "0", LessThan: rs[i].Until})
			if !named {
				if s = endSystems(rec, rs[i].Until); len(s) > 0 {
					own[rs[i].Until] = s
				}
			}
			rs[i].systems = s
		}
		if on(chkLineStart) {
			rs = c.lineStarts(rs)
		}
		entry := cvereadings.Affected{Vendor: k.vendor, Product: k.product}
		for _, r := range rs {
			v := versionOfRange(r)
			if v.Check() != nil && !c.off[chkOpenEnd] && !c.off[chkAll] {
				drop(chkForm)
				continue
			}
			if !slices.Contains(entry.Versions, v) && len(entry.Versions) < cvereadings.MaxVersions {
				entry.Versions = append(entry.Versions, v)
			}
		}
		if len(entry.Versions) == 0 {
			continue
		}
		if c.off[chkOpenEnd] || c.off[chkAll] { // eval only: what the checks switched off would let through, unread by the box
			out = append(out, entry)
			continue
		}
		if entry.Check() != nil || len(out) >= cvereadings.MaxAffected {
			drop(chkForm)
			continue
		}
		if on(chkReader) && !readsBack(rec, entry) {
			drop(chkReader)
			continue
		}
		parts := c.limitSystems(rec, entry, device[k], own)
		out = append(out, parts[:min(len(parts), cvereadings.MaxAffected-len(out))]...)
	}
	return out
}

// checkRange is one range of the answer with its versions cleaned, or dropped.
func (c *rdChecker) checkRange(e recText, r rdRange) (rdRange, bool) {
	on := func(name string) bool { return !c.off[name] }
	drop := func(name string) (rdRange, bool) { c.count[name]++; return rdRange{}, false }
	r.From, r.Until = cleanVersion(r.From), cleanVersion(r.Until)
	if r.From == "0" {
		r.From = ""
	}
	if r.Until == "0" {
		r.Until = ""
	}
	for _, v := range []string{r.From, r.Until} {
		switch {
		case v == "":
		case on(chkNotInText) && !e.writes(v):
			return drop(chkNotInText)
		case on(chkNotRelease) && (!cvereadings.Bound(v) || describeRE.MatchString(v) || r.From == r.Until && partNumberRE.MatchString(v)):
			return drop(chkNotRelease)
		case on(chkDate) && dateRE.MatchString(v):
			return drop(chkDate)
		}
	}
	if r.Until == "" {
		if on(chkOpenEnd) || r.From == "" {
			return drop(chkOpenEnd)
		}
		return r, true
	}
	if r.UntilIncluded && on(chkFixIncluded) && e.callsFixed(r.Until) {
		c.count[chkFixIncluded]++
		r.UntilIncluded = false
	}
	if r.From != "" {
		if d := cmpVersion(r.From, r.Until); d > 0 || d == 0 && !r.UntilIncluded {
			return drop(chkEmpty)
		}
	}
	return r, true
}

// lineStarts gives each range without a start the start of its own line, unless its end is the lowest of the product's.
func (c *rdChecker) lineStarts(rs []rdRange) []rdRange {
	var out []rdRange
	for _, r := range rs {
		if r.From != "" || r.Until == "" {
			out = append(out, r)
			continue
		}
		lower := ""
		for _, o := range rs {
			if o.Until != "" && sharesSystem(r, o) && cmpVersion(o.Until, r.Until) < 0 && (lower == "" || cmpVersion(o.Until, lower) > 0) {
				lower = o.Until
			}
		}
		if lower == "" {
			out = append(out, r)
			continue
		}
		start, ok := lineStart(r.Until, lower)
		if !ok || cmpVersion(start, r.Until) > 0 || cmpVersion(start, r.Until) == 0 && !r.UntilIncluded {
			c.count[chkSameLine]++
			continue
		}
		c.count[chkLineStart]++
		r.From = start
		out = append(out, r)
	}
	return out
}

func versionOfRange(r rdRange) cvereadings.Version {
	v := cvereadings.Version{Version: r.From}
	switch {
	case r.Until != "" && r.UntilIncluded && r.From == r.Until:
		return v
	case r.Until == "":
	case r.UntilIncluded:
		v.LessThanOrEqual = r.Until
	default:
		v.LessThan = r.Until
	}
	if v.Version == "" {
		v.Version = "0"
	}
	return v
}

// maker is the vendor of a product the answer named none for: the one maker the CPE dictionary knows of that name, the maker of the
// same name when it knows several, or the product's own name when it knows none and the name is distinctive. A name of common
// words ("QR Code Generator", "iOS") is many makers' product although the dictionary has one: its maker is taken only when the text
// names it.
func (c *rdChecker) maker(e recText, product string) string {
	k := squashName(product)
	makers := c.makers[k]
	switch {
	case len(makers) == 1:
		m := strings.ReplaceAll(makers[0], "_", " ")
		rare := slices.ContainsFunc(nameWords(product), func(w string) bool { return len(c.words[w]) < commonWord })
		if !rare && !e.names(m, vendorNoise) {
			return ""
		}
		return m
	case len(makers) > 1:
		if slices.ContainsFunc(makers, func(m string) bool { return squashName(m) == k }) {
			return product
		}
		return ""
	case len(k) >= 6 && !genericProducts[strings.ToLower(product)] && distinctive(product):
		return product
	}
	return ""
}

// distinctive says a name has a word that is no generic one.
func distinctive(name string) bool {
	return slices.ContainsFunc(nameWords(name), func(w string) bool { return len(w) >= 4 && !genericProducts[w] })
}

// platformOnly says an operating system of the answer is one something else of the answer runs on: the record lists it as a
// platform and in no entry's product, or words it "on" or "for" it.
func platformOnly(rec cvereadings.Record, e recText, product string, all []rdProduct) bool {
	k := squashName(product)
	if !slices.ContainsFunc(all, func(p rdProduct) bool { return p.Part != "o" && squashName(p.Product) != k }) {
		return false
	}
	listed, own := false, false
	for _, a := range rec.Affected {
		own = own || strings.Contains(squashName(a.Product), k) || strings.Contains(squashName(a.Package), k)
		listed = listed || slices.ContainsFunc(a.Platforms, func(p string) bool { return strings.Contains(squashName(p), k) })
	}
	if own {
		return false
	}
	return listed || regexp.MustCompile(`\b(on|for|under|running on)\s+(the\s+)?(microsoft\s+|apple\s+)?`+regexp.QuoteMeta(strings.ToLower(product))+`\b`).MatchString(e.text)
}

// readsBack says the box's own reader reads the entry as rows with nothing left out, from a record that states it.
func readsBack(rec cvereadings.Record, entry cvereadings.Affected) bool {
	versions := make([]map[string]string, len(entry.Versions))
	for i, v := range entry.Versions {
		m := map[string]string{"version": v.Version, "status": "affected", "versionType": "custom"}
		if v.LessThan != "" {
			m["lessThan"] = v.LessThan
		}
		if v.LessThanOrEqual != "" {
			m["lessThanOrEqual"] = v.LessThanOrEqual
		}
		versions[i] = m
	}
	data, err := json.Marshal(map[string]any{
		"dataType": "CVE_RECORD", "dataVersion": "5.1",
		"cveMetadata": map[string]any{"cveId": rec.CVE, "state": feeds.RecordPublished, "assignerShortName": rec.Assigner},
		"containers": map[string]any{"cna": map[string]any{
			"descriptions": []map[string]any{{"lang": "en", "value": rec.Text}},
			"affected":     []map[string]any{{"vendor": entry.Vendor, "product": entry.Product, "versions": versions}},
		}},
	})
	if err != nil {
		return false
	}
	got, err := feeds.ParseCVERecord(data, rec.CVE)
	return err == nil && len(got.LeftOut) == 0 && len(got.Ranges) > 0 &&
		!slices.ContainsFunc(got.Ranges, func(r feeds.Range) bool { return r.Lost() || r.VersionType == feeds.UnreadNotation })
}
