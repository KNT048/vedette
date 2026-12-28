package productid

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// One maker, one product, however a list writes them. Every place that asks "is this the same maker" or "is this the same product of
// one maker" compares MakerKey and LooseKey: the IEEE card name "Fortinet, Inc.", a program's publisher "Fortinet Technologies Inc",
// a code-signing subject "CN=Fortinet, O=Fortinet, Inc., C=US" and NVD's "fortinet" are one maker; "Zabbix Agent (64-bit)" of
// "Zabbix SIA" and NVD's zabbix:zabbix_agent are one product. A missed match costs more than a wrong one (a wrong one is a question or a
// finding a person dismisses, a missed one is an exploited CVE nobody sees), so these keys drop everything that is spelling: case,
// punctuation, company and legal-form words, a version or a build written after the name, a parenthesised note, the maker's own name in
// front of the product and a trailing firmware/hardware/software word. Names that differ only by spelling are one; names that differ by
// a word are not (FortiClient and FortiClient EMS stay two products).

// looseCompanyWords are the legal-form and company words of makers' names besides companyWords (which NormVendor keeps as it is, since
// keys on disk are made with it): a maker key drops them too.
var looseCompanyWords = map[string]bool{
	"pte": true, "pty": true, "bv": true, "nv": true, "kk": true, "srl": true, "sarl": true, "sas": true, "spa": true, "oy": true,
	"oyj": true, "ab": true, "as": true, "asa": true, "sia": true, "kft": true, "sro": true, "doo": true, "ltda": true, "pbc": true,
	"lp": true, "llp": true, "labs": true, "lab": true, "project": true, "team": true, "studio": true, "studios": true,
	"solutions": true, "corporate": true, "ind": true, "industry": true, "enterprises": true, "com": true, "org": true, "net": true,
	"de": true, "cv": true, "bhd": true, "sdn": true, "zrt": true, "aps": true, "gmbh": true, "kg": true, "ug": true, "ulc": true,
	"ev": true, "spol": true, "pvt": true, "private": true, "lda": true, "slu": true, "ou": true,
	// who writes an open project's programs, after the project's name ("The Chromium Authors")
	"author": true, "authors": true, "developer": true, "developers": true, "development": true, "contributor": true,
	"contributors": true, "maintainers": true, "community": true,
}

func looseCompanyWord(w string) bool { return companyWords[w] || looseCompanyWords[w] }

// joinedSuffixes are the kind-of-company words a maker key also drops from the end of a name written as one word ("brotherindustries",
// "sudoproject", "westerndigital" as "Western Digital" is western), besides companyWords: the kinds of company of notBrand, long enough
// never to be the end of a brand by chance (no "net", "com" or "labs": fortinet).
var joinedSuffixes = []string{"industries", "industry", "corporate", "electronics", "electronic", "communications", "communication",
	"telecommunications", "international", "holdings", "project", "group", "enterprises", "solutions", "digital", "semiconductor",
	"intelligent", "information", "mobile", "authors", "developers", "contributors", "maintainers"}

// keyCache memoises a pure key function of names the lists repeat (a few thousand makers and listed products); past maxCachedKeys
// entries a key is computed and not kept, so a stream of odd names cannot grow it.
type keyCache struct {
	m  sync.Map
	mu sync.Mutex
	n  int
}

const maxCachedKeys = 1 << 17

func (c *keyCache) get(k string, f func() string) string {
	if v, ok := c.m.Load(k); ok {
		return v.(string)
	}
	v := f()
	c.mu.Lock()
	if c.n < maxCachedKeys {
		if _, dup := c.m.LoadOrStore(k, v); !dup {
			c.n++
		}
	}
	c.mu.Unlock()
	return v
}

var makerKeys, makerBrands, looseKeys keyCache

// MakerKey is the one comparison key of a maker's name: two names whose keys are equal are one maker (SameMaker also reads a whole-word
// run of a longer legal name). It reads the organisation of a certificate subject ("CN=…, O=Microsoft Corporation, …"), drops an
// e-mail address or a parenthesised note, a version written after the name ("Net-SNMP 5.5.0"), trailing company and legal-form words
// ("Zabbix SIA", "Bytedance Pte. Ltd."), also written with dots ("Acme s.r.o.", "Acme A/S"), a "The" in front, places and kinds of
// company (MakerBrand), and maps the reviewed spellings of one maker to one (makerClasses: hp and Hewlett Packard Enterprise). "" for
// no name.
func MakerKey(vendor string) string {
	return makerKeys.get(vendor, func() string { return makerKey(vendor) })
}

var (
	parenNote = regexp.MustCompile(`\([^()]*\)|\[[^\[\]]*\]|<[^<>]*>`)
	dnOrg     = regexp.MustCompile(`(?i)(?:^|,)\s*O\s*=\s*("[^"]*"|[^,]*)`)
	dnCommon  = regexp.MustCompile(`(?i)(?:^|,)\s*CN\s*=\s*("[^"]*"|[^,]*)`)
)

// statedMaker is the maker's name in vendor: the organisation of a code-signing subject, else its common name, or the first part of a registry
// path, without a note in brackets.
func statedMaker(vendor string) string {
	v := strings.TrimSpace(vendor)
	if strings.Contains(v, "=") {
		for _, re := range []*regexp.Regexp{dnOrg, dnCommon} {
			if m := re.FindStringSubmatch(v); m != nil && strings.Trim(m[1], `" `) != "" {
				v = strings.Trim(m[1], `" `)
				break
			}
		}
	}
	if a, _, ok := strings.Cut(v, `\`); ok && strings.TrimSpace(a) != "" { // "Google\Chrome"
		v = a
	}
	return parenNote.ReplaceAllString(v, " ")
}

func makerKey(vendor string) string {
	v := statedMaker(vendor)
	n := Norm(v)
	if n == "" {
		return ""
	}
	if i := classOf(n); i >= 0 {
		return makerClasses[i][0]
	}
	ws := withoutLegalForm(makerWords(v))
	for len(ws) > 1 && (looseCompanyWord(ws[len(ws)-1]) || allDigits(ws[len(ws)-1])) {
		ws = ws[:len(ws)-1]
	}
	var keep []string
	for _, w := range ws {
		if !notBrand[w] {
			keep = append(keep, w)
		}
	}
	b := strings.Join(ws, "")
	if j := strings.Join(keep, ""); j != "" {
		b = j
	}
	if i := classOf(b); i >= 0 {
		return makerClasses[i][0]
	}
	for { // a list that writes the name as one word: "prosofttechnologiesinc", a CVE record's vendor "brotherindustries"
		s := withoutCompanySuffix(b)
		for _, w := range joinedSuffixes {
			if s == b && len(b)-len(w) >= 4 && strings.HasSuffix(b, w) {
				s = strings.TrimSuffix(b, w)
			}
		}
		if s == b {
			break
		}
		b = s
	}
	if rest, ok := strings.CutPrefix(b, "the"); ok && len(rest) >= 5 { // "The Foreman" loses its first word above; a list writes "theforeman"
		b = rest
	}
	if i := classOf(b); i >= 0 {
		return makerClasses[i][0]
	}
	return b
}

// withoutLegalForm is the words of a maker's name without a legal form written with dots or a slash at its end: two or more single
// letters there are one ("s.r.o.", "S.p.A.", "B.V.", "L.L.C.", "A/S"), when a word stays before them.
func withoutLegalForm(ws []string) []string {
	n := len(ws)
	for n > 1 && len(ws[n-1]) == 1 && !allDigits(ws[n-1]) {
		n--
	}
	if len(ws)-n < 2 {
		return ws
	}
	return ws[:n]
}

func allDigits(w string) bool {
	for i := 0; i < len(w); i++ {
		if w[i] < '0' || w[i] > '9' {
			return false
		}
	}
	return w != ""
}

// SameMakerName says whether two names of makers (any list's spelling) have one MakerKey.
func SameMakerName(a, b string) bool {
	ka := MakerKey(a)
	return ka != "" && ka == MakerKey(b)
}

// versionWord is a version or build written after a product's name: "25.1.0", "v1.12.2", "5.7.0-rc1", "build 1234" is read as its words.
var versionWord = regexp.MustCompile(`(?i)^v?\d+(\.\d+)+[a-z0-9.+_-]*$`)

// noteWords are the words after a product's name that say which build of it is installed, not which product: bitness, architecture,
// the install's scope.
var noteWords = map[string]bool{
	"x64": true, "x86": true, "amd64": true, "arm64": true, "aarch64": true, "64bit": true, "32bit": true, "64": true, "32": true,
	"bit": true, "win64": true, "win32": true, "i386": true, "i686": true, "x8664": true,
}

// ProductStem is the comparison form of a product of vendor: Norm of the name without a parenthesised note ("(64-bit)", "(R)"), the
// trademark signs, a version or build written after the name ("DBeaver 25.1.0", "Alloy v1.12.2"), bitness words, the maker's name in
// front ("Zabbix Agent" of Zabbix is "agent", as NVD's zabbix_agent of zabbix is) and a trailing firmware/hardware/software word.
// A product named only by its maker's name keeps it ("Zalo" of Zalo is "zalo"), and so does one whose rest is a number or shorter
// than three characters ("PCRE2" of PCRE is "pcre2").
func ProductStem(product, vendor string) string {
	return productStem(product, vendor, MakerKey(vendor))
}

// productStem is ProductStem with the vendor's MakerKey given.
func productStem(product, vendor, maker string) string {
	p := product
	var ws []string // the product's words when it has any (a normalised name has none)
	if !normalised(p) {
		p = strings.NewReplacer("®", " ", "™", " ", "©", " ").Replace(p)
		p = parenNote.ReplaceAllString(p, " ")
		fs := strings.Fields(p)
		for len(fs) > 1 {
			last := strings.ToLower(strings.Trim(fs[len(fs)-1], "-–,;:"))
			if last == "" || versionWord.MatchString(last) || noteWords[Norm(last)] {
				fs = fs[:len(fs)-1]
				continue
			}
			break
		}
		if len(fs) > 2 && strings.EqualFold(fs[len(fs)-2], "build") && allDigits(fs[len(fs)-1]) {
			fs = fs[:len(fs)-2]
		}
		p = strings.Join(fs, " ")
		ws = makerWords(p)
		p = Norm(p)
	}
	return WithoutKind(withoutMaker(p, ws, vendor, maker))
}

// withoutMaker is normalised product p without the maker's name written in front of it: a spelling of vendor (its maker key, every
// spelling of its reviewed class, NormVendor, Norm). With the product's words (ws), only whole leading words that spell the maker go
// ("HPE OneView" of Hewlett Packard Enterprise is "oneview", never "eoneview" by the class key "hp"); for a normalised name the longest
// spelling that starts it ("hpeoneview" of hpe is "oneview"). The rest must still be a name: three characters or more and not only
// digits ("pcre2" of PCRE stays "pcre2", another product than PCRE).
func withoutMaker(p string, ws []string, vendor, mk string) string {
	class, nv, n := makerSpellingsOf(vendor, mk)
	spells := func(s string) bool { return s != "" && (s == mk || s == nv || s == n || slices.Contains(class, s)) }
	keep := func(rest string) bool { return len(rest) >= 3 && !allDigits(rest) }
	if len(ws) > 1 {
		lead := ""
		for i := 0; i < len(ws)-1; i++ {
			lead += ws[i]
			if spells(lead) {
				if rest, ok := strings.CutPrefix(p, lead); ok && keep(rest) {
					return rest
				}
			}
		}
		return p
	}
	best := ""
	try := func(s string) {
		if len(s) > len(best) && strings.HasPrefix(p, s) && keep(p[len(s):]) {
			best = s
		}
	}
	try(mk)
	try(nv)
	try(n)
	for _, s := range class {
		try(s)
	}
	return p[len(best):]
}

// makerSpellingsOf are the ways, besides its MakerKey mk, that a product name may write vendor in front of itself (withoutMaker, makerTail).
func makerSpellingsOf(vendor, mk string) (class []string, nv, n string) {
	if i := classOf(mk); i >= 0 {
		class = makerClasses[i]
	}
	nv, n = vendor, vendor
	if !normalised(vendor) { // a normalised vendor is its own NormVendor and Norm: no copy on the matcher's path
		nv, n = NormVendor(vendor), Norm(vendor)
	}
	return class, nv, n
}

// LooseKey is the comparison key of a vendor and product: MakerKey + "|" + ProductStem. Two names with one LooseKey are one product of
// one maker, however each list spells them; "" when either part is empty.
func LooseKey(vendor, product string) string {
	return looseKeys.get(vendor+"\x00"+product, func() string {
		m, p := MakerKey(vendor), ProductStem(product, vendor)
		if m == "" || p == "" {
			return ""
		}
		return m + "|" + p
	})
}

// LooseOfKey is LooseKey of a "vendor|product" key (Key's form, a catalogue's or an exploited list's).
func LooseOfKey(key string) string {
	v, p, ok := strings.Cut(key, "|")
	if !ok {
		return ""
	}
	return LooseKey(v, p)
}

// SameProductKey says whether two "vendor|product" keys name one product of one maker: equal as Key writes them, or one LooseKey.
func SameProductKey(a, b string) bool {
	if NormalizeKey(a) == NormalizeKey(b) {
		return true
	}
	la := LooseOfKey(a)
	return la != "" && la == LooseOfKey(b)
}

// SameName says whether two vendor and product pairs name one product of one maker: equal normalised (NormKey), or one LooseKey.
func SameName(vendor1, product1, vendor2, product2 string) bool {
	if NormKey(vendor1, product1) == NormKey(vendor2, product2) {
		return true
	}
	l := LooseKey(vendor1, product1)
	return l != "" && l == LooseKey(vendor2, product2)
}

// KeyOfMaker says whether a "vendor|product" key is of maker (any spelling): their MakerKeys are equal.
func KeyOfMaker(key, maker string) bool {
	v, _, ok := strings.Cut(key, "|")
	return ok && SameMakerName(v, maker)
}
