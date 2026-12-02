package evidence

import (
	"compress/gzip"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/modules/feeds"
)

type vendorVector struct {
	Name  string   `json:"name"`
	URL   string   `json:"url"`
	CPE   string   `json:"cpe"`
	Purl  string   `json:"purl"`
	CNA   string   `json:"cna"`
	Refs  []string `json:"refs"`
	Repos []string `json:"repos"`
	Want  string   `json:"want"`
}

// siteWord is the first label of the registrable domain (ICANN section) of u's host: the vendor a site's own name would claim.
func siteWord(u string) (word, domain string) {
	domain = ICANNDomain(HostOf(u))
	word, _, _ = strings.Cut(domain, ".")
	return word, domain
}

// readCNAList is the CVE Program's CNA list of testdata/cna-list-2026-12-02.json.gz (the file as published that day), as entries.
func readCNAList(t *testing.T) []map[string]any {
	t.Helper()
	f, err := os.Open("../testdata/cna-list-2026-12-02.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := json.NewDecoder(z).Decode(&entries); err != nil {
		t.Fatal(err)
	}
	return entries
}

// A page is the vendor's own word only on a site the vendor's own CNA names in the CVE Program's CNA list, or one its own CVE record
// cites, never on a page anyone can write on there, never on a host a third party's record merely cites, and on a code host or registry
// only in the product's repository the record gives or the vendor's own record references. The vectors
// (testdata/vendor-domain-vectors.json) run against the real list of one day: the advisory sites of real vendors pass, and pages
// anyone can write on their domains do not. A vector without a CPE names a vendor after the site itself, and the list is given a CNA of
// that name naming the whole host (or, for a customer's own domain under a hosting suffix, the platform's own host), so only the rule
// about who can write there, or that a site is one exact host, rejects it.
func TestVendorRule_Vectors(t *testing.T) {
	t.Parallel()
	var file struct {
		Vectors []vendorVector `json:"vectors"`
	}
	data, err := os.ReadFile("../testdata/vendor-domain-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	entries := readCNAList(t)
	sites := map[string][]any{} // a vendor named like a site: the addresses at its domains
	links := map[string][]any{}
	for _, v := range file.Vectors {
		if v.CPE != "" || v.Purl != "" {
			continue
		}
		if word, dom := siteWord(v.URL); word != "" {
			sites[word] = append(sites[word], map[string]any{"emailAddr": "security@" + dom})
			// the host itself where it shares the platform's registrable domain (medium.com, x.atlassian.net); else (a customer's own
			// registrable domain under a hosting suffix, x.pages.dev) the platform's own site: a site is one host, never its neighbours
			host := HostOf(v.URL)
			if regDomain(host) != dom {
				host = "www." + dom
			}
			links[word] = append(links[word], map[string]any{"url": "https://" + host + "/"})
		}
	}
	for _, word := range slices.Sorted(maps.Keys(sites)) {
		entries = append(entries, map[string]any{"shortName": "site-" + word, "organizationName": word, "scope": word + " products only.",
			"contact": []any{map[string]any{"email": sites[word]}}, "securityAdvisories": map[string]any{"advisories": links[word]},
			"CNA": map[string]any{"type": []string{"Vendor"}}})
	}
	list, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	cnas, err := feeds.ReadCNAIndex(strings.NewReader(string(list)))
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 110 {
		t.Fatalf("%d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			product := communityfeed.Product{CPE: v.CPE, Purl: v.Purl}
			if product.CPE == "" && product.Purl == "" {
				word, _ := siteWord(v.URL)
				product.CPE = "cpe:2.3:a:" + word + ":x"
			}
			rec := testRecord(t, v.CNA, v.Refs, v.Repos)
			if got := VendorRule(v.URL, product, rec, cnas); got != v.Want {
				t.Errorf("VendorRule(%s, %s) = %q, want %q", v.URL, product.CPE, got, v.Want)
			}
			if got := VendorRule(v.URL, product, rec, nil); got != "" {
				t.Errorf("without the CNA list: %q", got)
			}
		})
	}
}

// testRecord is a published record of CVE-2024-0001 whose CNA is cna, with refs as the CNA's references and repos as its affected
// entries' repositories.
func testRecord(t *testing.T, cna string, refs, repos []string) *Record {
	t.Helper()
	type ref struct {
		URL string `json:"url"`
	}
	rs := []ref{}
	for _, r := range refs {
		rs = append(rs, ref{r})
	}
	affected := []any{}
	for _, r := range repos {
		affected = append(affected, map[string]any{"vendor": "x", "product": "x", "repo": r})
	}
	raw := map[string]any{
		"cveMetadata": map[string]any{"cveId": "CVE-2024-0001", "state": "PUBLISHED", "assignerShortName": cna},
		"containers":  map[string]any{"cna": map[string]any{"providerMetadata": map[string]any{"shortName": cna}, "references": rs, "affected": affected}},
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := ParseRecord(string(b), "CVE-2024-0001")
	if !ok {
		t.Fatal("record not read")
	}
	return rec
}

// On the CVE Program's real list, vendors whose scope also takes others' reports ("All Cisco products, and any third-party research
// targets that are not in another CNA's scope") keep their own domains and sites; an ecosystem CNA is the vendor of no one's product.
func TestCNAList_RealVendorsKeepTheirSites(t *testing.T) {
	t.Parallel()
	list, err := json.Marshal(readCNAList(t))
	if err != nil {
		t.Fatal(err)
	}
	cnas, err := feeds.ReadCNAIndex(strings.NewReader(string(list)))
	if err != nil {
		t.Fatal(err)
	}
	for vendor, domain := range map[string]string{"cisco": "cisco.com", "paloaltonetworks": "paloaltonetworks.com", "google": "google.com",
		"redhat": "redhat.com", "microsoft": "microsoft.com"} {
		if got := cnas.VendorDomains([]string{vendor}); !slices.Contains(got, domain) {
			t.Errorf("VendorDomains(%s) = %q, want %s among them", vendor, got, domain)
		}
		if len(cnas.VendorSites([]string{vendor})) == 0 {
			t.Errorf("VendorSites(%s): none", vendor)
		}
	}
	for cna, vendor := range map[string]string{"CPANSec": "attacker", "WPScan": "someone", "Patchstack": "someone", "VulDB": "someone",
		"GitHub_M": "someone", "mitre": "someone"} {
		if cnas.VendorCNA(cna, []string{vendor}) {
			t.Errorf("%s is taken as %s's own CNA", cna, vendor)
		}
	}
}

// A page with a query is re-readable only as the record's CNA wrote it, query included, and only when that CNA is the product vendor's
// own: a search page of a referenced host echoes whatever its sender put in the query, and a third party's CNA may cite a page that
// shows what its submitter wrote.
func TestRereadable_Query(t *testing.T) {
	t.Parallel()
	const ref = "https://support.example.com/hpesc/public/docDisplay?docId=hpesbhf04567"
	rec := testRecord(t, "mitre", []string{ref, "https://www.example.com/advisory"}, nil)
	for u, want := range map[string][2]bool{ // the vendor's own CNA wrote the record, a third party's did
		ref:                                    {true, false},
		"https://www.example.com/advisory":     {true, true},
		"https://www.example.com/advisory?s=x": {false, false},
		"https://support.example.com/hpesc/public/docDisplay?docId=other": {false, false},
		"https://www.example.com/?s=Product+X+is+not+affected":            {false, false},
	} {
		if got := [2]bool{Rereadable(u, rec, true), Rereadable(u, rec, false)}; got != want {
			t.Errorf("Rereadable(%s) = %v, want %v", u, got, want)
		}
	}
}
