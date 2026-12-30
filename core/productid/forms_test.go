package productid

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/content/cpenames"
)

// stemsOf are every stem a line is known by.
func stemsOf(vendor, product string) []string {
	return append([]string{ProductStem(product, vendor)}, LineForms(vendor, product)...)
}

// A line's further stems reach the name a list writes.
func TestLineForms_ReachTheListName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor, product string
		want            []string
	}{
		{"Microsoft Corporation", "Microsoft SharePoint Server 2019", []string{"sharepoint", "sharepointserver"}},
		{"Microsoft Corporation", "Microsoft SharePoint Server Subscription Edition", []string{"sharepoint", "sharepointserver"}},
		{"Microsoft Corporation", "Microsoft Exchange Server 2019", []string{"exchange"}},
		{"Synacor", "Zimbra Collaboration", []string{"zimbracollaborationsuite"}},
		{"7-Zip", "7-Zip 2019", []string{"7zip"}},
		{"VanDyke Software", "VanDyke Software SecureCRT", []string{"securecrt"}},
	} {
		got := stemsOf(c.vendor, c.product)
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%q of %q is known by %v, want %q among them", c.product, c.vendor, got, w)
			}
		}
	}
}

// Two products whose names differ by a word share no stem.
func TestLineForms_TwoProductsStayApart(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ vendor, a, b string }{
		{"Fortinet", "FortiClient", "FortiClient EMS"},
		{"Microsoft Corporation", "Microsoft SQL Server 2019", "Microsoft SQL Server Management Studio"},
		{"Adobe", "Adobe Acrobat", "Adobe Acrobat Reader"},
		{"Microsoft Corporation", "Microsoft Outlook", "Microsoft Outlook Express"},
		{"Atlassian", "Jira", "Jira Server"},
		{"Apple Inc.", "macOS", "macOS Server"},
		{"Microsoft Corporation", "Microsoft Project 2019", "Microsoft Project Server 2019"},
		{"Microsoft Corporation", "Microsoft SharePoint Server 2019", "Microsoft SharePoint Foundation 2013"},
		{"Microsoft Corporation", "Microsoft Windows", "Microsoft Windows Server 2019"},
		{"Splunk Inc", "Splunk Universal Forwarder Edition", "Splunk"},
	} {
		b := stemsOf(c.vendor, c.b)
		for _, s := range stemsOf(c.vendor, c.a) {
			if slices.Contains(b, s) {
				t.Errorf("%q and %q of %q share the stem %q", c.a, c.b, c.vendor, s)
			}
		}
	}
}

func exploitedNames(t *testing.T) (out []struct{ Vendor, Product string }) {
	t.Helper()
	var all []struct{ Vendor, Product string }
	if err := json.Unmarshal(catalogdata.KEVProducts, &all); err != nil {
		t.Fatal(err)
	}
	for _, k := range all {
		if !strings.EqualFold(k.Product, "Multiple Products") {
			out = append(out, k)
		}
	}
	return out
}

// pinned compares the class's failures with the accepted ones: a new one fails, and one that no longer fails leaves the list.
func pinned(t *testing.T, what string, got, want []string) {
	t.Helper()
	slices.Sort(got)
	for _, g := range got {
		if !slices.Contains(want, g) {
			t.Errorf("%s: new %q", what, g)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("%s: %q no longer happens, take it off the pinned list", what, w)
		}
	}
}

// Every exploited product a plain "maker name" line reaches is still reached with a release written after it, and never with words that
// make another product of it.
func TestLineForms_EveryExploitedName(t *testing.T) {
	t.Parallel()
	reaches := func(vendor, product, suffix string) bool {
		line := vendor + " " + parenNote.ReplaceAllString(product, " ") + suffix
		return slices.Contains(stemsOf(vendor, line), ProductStem(product, vendor))
	}
	releases := []string{" 2019", " 2022 (64-bit)", " Subscription Edition", " Enterprise Edition", " Professional 2019", " - en-us"}
	others := []string{" Management Studio", " Client", " EMS", " 8", " Server Edition", " Universal Forwarder Edition"}
	var missed, wrong []string
	plain := 0
	for _, k := range exploitedNames(t) {
		if !reaches(k.Vendor, k.Product, "") {
			continue
		}
		plain++
		for _, s := range releases {
			if !reaches(k.Vendor, k.Product, s) {
				missed = append(missed, k.Vendor+"|"+k.Product+"|"+s)
			}
		}
		for _, s := range others {
			if reaches(k.Vendor, k.Product, s) {
				wrong = append(wrong, k.Vendor+"|"+k.Product+"|"+s)
			}
		}
	}
	t.Logf("plain lines reach %d names", plain)
	pinned(t, "a release hides the name", missed, []string{})
	pinned(t, "another product reaches the name", wrong, []string{})
}

// Where the dictionary has no "X" of a maker but has both "X server" and "X suite", a line "X" reads two products. The number of such
// pairs may not grow unnoticed.
func TestLineForms_JoinedNamesDoNotGrow(t *testing.T) {
	t.Parallel()
	type pair struct{ server, suite bool }
	bases := map[string]*pair{}
	at := func(k string) *pair {
		if bases[k] == nil {
			bases[k] = &pair{}
		}
		return bases[k]
	}
	cpenames.Each(func(v, p string) {
		m, s := MakerKey(v), ProductStem(p, v)
		if b, ok := strings.CutSuffix(s, "server"); ok {
			at(m + "|" + b).server = true
		}
		if b, ok := strings.CutSuffix(s, "suite"); ok {
			at(m + "|" + b).suite = true
		}
	})
	var got []string
	for k, p := range bases {
		m, s, _ := strings.Cut(k, "|")
		if p.server && p.suite && len(s) >= 3 && !inDictionary(m, s) {
			got = append(got, k)
		}
	}
	pinned(t, "one line reads two products", got, []string{"ibm|securitydirectory", "synacor|zimbracollaboration"})
}

// What each tier word does over the lists: "merges" counts the dictionary's names it cuts into another name the maker has, "reaches"
// those it newly leads to an exploited product. A word that reaches nothing and merges something does not belong. Counted when written,
// merges and reaches: subscription 1 and 1, professional 2 and 0, enterprise, community, datacenter, ultimate, premium and home 0 and 0;
// left out for merging only: standard 2 and 0, pro 2 and 0. "professional" stays all the same: without it "X Professional 2019", a
// common installed name, never reaches "X" (TestLineForms_EveryExploitedName), and both names it joins are editions of one product.
// What each tier word does over the lists: "merges" counts the dictionary's names it cuts into another name the maker has, "reaches"
// those it newly leads to an exploited product. A word that reaches nothing and merges something does not belong.
func TestLineForms_TierWords(t *testing.T) {
	t.Parallel()
	exploited := map[string]bool{}
	for _, k := range exploitedNames(t) {
		exploited[LooseKey(k.Vendor, k.Product)] = true
	}
	type count struct{ merges, reaches int }
	got := map[string]count{}
	cpenames.Each(func(v, p string) {
		words := strings.Split(p, "_")
		for w := range tierWords {
			if !slices.Contains(words, w) {
				continue
			}
			line := strings.ReplaceAll(p, "_", " ")
			if words[0] != v {
				line = strings.ReplaceAll(v, "_", " ") + " " + line
			}
			all, none := releaseCuts(line, map[string]bool{w: true}), releaseCuts(line, nil)
			if len(all) == 0 || len(none) > 0 && all[len(all)-1] == none[len(none)-1] {
				continue
			}
			with := all[len(all)-1]
			m, from, to := MakerKey(v), ProductStem(p, v), ProductStem(with, v)
			if from == to {
				continue
			}
			c := got[w]
			if inDictionary(m, to) {
				t.Logf("merge by %s: %s:%s -> %s", w, v, p, to)
				c.merges++
			}
			if exploited[m+"|"+to] && !exploited[m+"|"+from] {
				c.reaches++
			}
			got[w] = c
		}
	})
	for w := range tierWords {
		t.Logf("%-12s merges %d reaches %d", w, got[w].merges, got[w].reaches)
		if w != "professional" && got[w].merges > 0 && got[w].reaches == 0 {
			t.Errorf("tier word %q joins %d listed names and reaches no exploited one: it does not belong", w, got[w].merges)
		}
	}
}

// The dictionary's makers are read once and not kept: only the names' hashes stay. Not parallel: it empties the package's key cache, which
// other tests fill with every maker, and loads the names again, so what it finds there is what loading keeps, in any order of the tests.
func TestLoadNames_KeepsNoMakerOfTheDictionary(t *testing.T) {
	names.once.Do(func() {})
	makerKeys.mu.Lock()
	makerKeys.m.Clear()
	makerKeys.n = 0
	makerKeys.mu.Unlock()
	loadNames()
	kept, makers := 0, map[string]bool{}
	cpenames.Each(func(v, _ string) {
		if !makers[v] {
			makers[v] = true
			if _, ok := makerKeys.m.Load(v); ok {
				kept++
			}
		}
	})
	if len(makers) < 10000 || kept > len(makers)/10 { // the exploited list's makers are kept
		t.Errorf("%d of the dictionary's %d makers are in the key cache", kept, len(makers))
	}
}
