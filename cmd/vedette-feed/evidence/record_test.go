package evidence

import (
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
	Name string   `json:"name"`
	URL  string   `json:"url"`
	CPE  string   `json:"cpe"`
	Purl string   `json:"purl"`
	CNA  string   `json:"cna"`
	Refs []string `json:"refs"`
	Want string   `json:"want"`
}

// siteWord is the first label of the registrable domain (ICANN section) of u's host: the vendor a site's own name would claim.
func siteWord(u string) (word, domain string) {
	domain = ICANNDomain(HostOf(u))
	word, _, _ = strings.Cut(domain, ".")
	return word, domain
}

// A page is the vendor's own domain only on a registrable domain the CVE Program's CNA list gives for the product's vendor or the
// record's CNA, never on a page anyone can write on there, never on a host the record merely cites, and on a code host or registry
// only in the referenced project named like the product. The vectors (testdata/vendor-domain-vectors.json) hold the real vendor
// advisory hosts that pass and the hosts that must not; a vector without a CPE names a vendor after the site itself, and the list
// is given a CNA of that name on that site, so only the rule about who can write there rejects it.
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
	list, err := os.ReadFile("../testdata/cna-list.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := json.Unmarshal(list, &entries); err != nil {
		t.Fatal(err)
	}
	sites := map[string][]any{} // a vendor named like a site: the addresses at its domains
	for _, v := range file.Vectors {
		if v.CPE != "" || v.Purl != "" {
			continue
		}
		if word, dom := siteWord(v.URL); word != "" {
			sites[word] = append(sites[word], map[string]any{"emailAddr": "security@" + dom})
		}
	}
	for _, word := range slices.Sorted(maps.Keys(sites)) {
		entries = append(entries, map[string]any{"shortName": word, "organizationName": word, "scope": word + " products only.",
			"contact": []any{map[string]any{"email": sites[word]}}, "CNA": map[string]any{"type": []string{"Vendor"}}})
	}
	list, err = json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	cnas, err := feeds.ReadCNAIndex(strings.NewReader(string(list)))
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 90 {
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
			rec := testRecord(t, v.CNA, v.Refs)
			if got := VendorRule(v.URL, product, rec, cnas); got != v.Want {
				t.Errorf("VendorRule(%s, %s) = %q, want %q", v.URL, product.CPE, got, v.Want)
			}
			if got := VendorRule(v.URL, product, rec, nil); got != "" && v.Want != "the project of a reference in the CVE record" {
				t.Errorf("without the CNA list: %q", got)
			}
		})
	}
}

// testRecord is a published record of CVE-2024-0001 whose CNA is cna, with refs as the CNA's references.
func testRecord(t *testing.T, cna string, refs []string) *Record {
	t.Helper()
	type ref struct {
		URL string `json:"url"`
	}
	rs := []ref{}
	for _, r := range refs {
		rs = append(rs, ref{r})
	}
	raw := map[string]any{
		"cveMetadata": map[string]any{"cveId": "CVE-2024-0001", "state": "PUBLISHED", "assignerShortName": cna},
		"containers":  map[string]any{"cna": map[string]any{"providerMetadata": map[string]any{"shortName": cna}, "references": rs}},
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
