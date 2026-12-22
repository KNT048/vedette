package productid

import (
	"encoding/json"
	"hash/maphash"
	"regexp"
	"slices"
	"strings"
	"sync"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/content/cpenames"
)

// A program often calls itself by more words than the lists do, or by one fewer: a release year or an edition after the name ("X Server
// 2019" is "X Server"), the maker's company word in front ("Acme Software Tool"), and a last word "server" or "suite" that one side
// writes and the other does not. LineForms gives those further stems of the same maker. Only a line's name is widened; a list's names,
// ProductStem, LooseKey and stored keys stay as they are, so an exact name keeps its answer and a further stem can only open a finding.

var (
	languageTail = regexp.MustCompile(`(?i)\s+-\s*[a-z]{2}-[a-z]{2}$`) // " - en-us"
	yearWord     = regexp.MustCompile(`^20\d\d$`)
)

// tierWords are the words that name an edition of one product. "express", "essentials" and "foundation" name other products and are
// not among them, nor are "standard" and "pro", which join two listed names and reach no exploited one (forms_test.go counts each word).
var tierWords = map[string]bool{
	"enterprise": true, "professional": true, "community": true, "subscription": true, "datacenter": true, "ultimate": true,
	"premium": true, "home": true,
}

// names are the stems the lists hold, hashed: NVD's dictionary and the exploited list's products. Built on first use, one pass.
var names struct {
	once       sync.Once
	seed       maphash.Seed
	dictionary map[uint64]struct{}
	exploited  map[uint64]struct{}
}

func nameHash(maker, stem string) uint64 { return maphash.String(names.seed, maker+"|"+stem) }

func loadNames() {
	names.seed = maphash.MakeSeed()
	names.dictionary = make(map[uint64]struct{}, 1<<17)
	last, maker := "", ""
	cpenames.Each(func(v, p string) {
		if v != last {
			last, maker = v, makerKey(v) // not MakerKey, nor ProductStem below: their cache would keep every maker of the dictionary
		}
		names.dictionary[nameHash(maker, productStem(p, v, maker))] = struct{}{}
	})
	var kev []struct{ Vendor, Product string }
	_ = json.Unmarshal(catalogdata.KEVProducts, &kev) // embedded data the catalogue's load already reads
	names.exploited = make(map[uint64]struct{}, len(kev))
	for _, k := range kev {
		names.exploited[nameHash(MakerKey(k.Vendor), ProductStem(k.Product, k.Vendor))] = struct{}{}
	}
}

// inDictionary says NVD's dictionary has a product of maker (a MakerKey) with this stem.
func inDictionary(maker, stem string) bool {
	names.once.Do(loadNames)
	_, ok := names.dictionary[nameHash(maker, stem)]
	return ok
}

// listed says some list has a product of maker with this stem: the dictionary or the exploited list.
func listed(maker, stem string) bool {
	if inDictionary(maker, stem) {
		return true
	}
	_, ok := names.exploited[nameHash(maker, stem)]
	return ok
}

// releaseCuts are product without the release written after its name (a language tag, a year, an edition), one for each step of the
// cutting: a list's own name may end in such a word, so every step is kept. None when no release was there. A number that is not a year
// stays: it is often part of the name.
func releaseCuts(product string, tiers map[string]bool) (cuts []string) {
	p := strings.NewReplacer("®", " ", "™", " ", "©", " ", "\u00a0", " ", "\u202f", " ").Replace(product)
	p = strings.TrimSpace(parenNote.ReplaceAllString(p, " "))
	cut, year := false, false
	if q := languageTail.ReplaceAllString(p, ""); q != p {
		p, cut = q, true
	}
	ws := strings.Fields(p)
	keep := func() {
		if c := strings.Join(ws, " "); cut && !slices.Contains(cuts, c) {
			cuts = append(cuts, c)
		}
	}
	keep()
	for len(ws) > 1 {
		n := len(ws)
		last := strings.ToLower(strings.Trim(ws[n-1], "-–,;:"))
		switch {
		case yearWord.MatchString(last):
			ws, year, cut = ws[:n-1], true, true
		case year && tiers[last] && n > 2: // "Professional 2019"
			ws = ws[:n-1]
		case last == "" || versionWord.MatchString(last) || noteWords[Norm(last)] || last == "version":
			ws = ws[:n-1]
		case last == "edition" && n > 3 && tiers[strings.ToLower(ws[n-2])]: // "Subscription Edition"
			ws, cut = ws[:n-2], true
		default:
			return cuts
		}
		keep()
	}
	return cuts
}

// makerTail is product without the maker's name in front and the company words of that name after it ("Acme Software Tool" of "Acme
// Software" is "Tool"; ProductStem drops only "Acme"). ok only when a company word was dropped.
func makerTail(vendor, product string) (string, bool) {
	mk := MakerKey(vendor)
	class, nv, n := makerSpellingsOf(vendor, mk)
	of := makerWords(vendor)
	ws := strings.Fields(product)
	lead := ""
	for i := 0; i < len(ws)-1; i++ {
		lead += strings.Join(makerWords(ws[i]), "")
		if lead == "" || lead != mk && lead != nv && lead != n && !slices.Contains(class, lead) {
			continue
		}
		j := i + 1
		for j < len(ws)-1 {
			w := strings.Join(makerWords(ws[j]), "")
			if !looseCompanyWord(w) || !slices.Contains(of, w) {
				break
			}
			j++
		}
		if j == i+1 {
			return "", false
		}
		return strings.Join(ws[j:], " "), true
	}
	return "", false
}

// suiteWords are the last words one list writes after a product's name and another leaves out.
var suiteWords = []string{"server", "suite"}

// withoutSuiteWord is name without its last word when that word is "server" or "suite" (a version or bitness word after it aside) and
// two words or more stay.
func withoutSuiteWord(name string) (string, bool) {
	ws := strings.Fields(strings.ReplaceAll(parenNote.ReplaceAllString(name, " "), "_", " "))
	for len(ws) > 1 {
		last := strings.ToLower(ws[len(ws)-1])
		if !versionWord.MatchString(last) && !noteWords[Norm(last)] {
			break
		}
		ws = ws[:len(ws)-1]
	}
	if len(ws) < 3 || !slices.Contains(suiteWords, strings.ToLower(ws[len(ws)-1])) {
		return "", false
	}
	return strings.Join(ws[:len(ws)-1], " "), true
}

var lineForms keyCache

// LineForms are the stems, besides ProductStem, that a program or picked line of vendor is also known by. The caller reads them as
// further names of the line that may open a finding and never prove it safe.
func LineForms(vendor, product string) []string {
	joined := lineForms.get(vendor+"\x00"+product, func() string { return strings.Join(formsOf(vendor, product), "\x00") })
	if joined == "" {
		return nil
	}
	return strings.Split(joined, "\x00")
}

func formsOf(vendor, product string) []string {
	mk, s := MakerKey(vendor), ProductStem(product, vendor)
	if mk == "" || s == "" {
		return nil
	}
	spelled := append([]string{product}, releaseCuts(product, tierWords)...)
	for _, n := range spelled { // the range is over the names before any tail is added
		if t, ok := makerTail(vendor, n); ok {
			spelled = append(spelled, t)
		}
	}
	var out []string
	add := func(f string) {
		if f != "" && f != s && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	for _, n := range spelled {
		add(ProductStem(n, vendor))
		// "X Server" is "X" where the dictionary has no product "X" of the maker
		if short, ok := withoutSuiteWord(n); ok {
			if d := ProductStem(short, vendor); len(d) >= 3 && !allDigits(d) && d != mk && !inDictionary(mk, d) {
				add(d)
			}
		}
	}
	// "X" is "X Server" or "X Suite" where the dictionary has no "X" and a list has the longer name
	if b := ProductStem(spelled[len(spelled)-1], vendor); len(b) >= 3 && !inDictionary(mk, b) &&
		!slices.ContainsFunc(suiteWords, func(w string) bool { return strings.HasSuffix(b, w) }) {
		for _, w := range suiteWords {
			if listed(mk, b+w) {
				add(b + w)
			}
		}
	}
	return out
}
