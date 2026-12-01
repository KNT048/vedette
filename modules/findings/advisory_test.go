package findings

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// A page of plain text only opens: its ranges decide "affected", from a page about this CVE (alone or with others), never "not
// affected", whatever page it is (a regular expression over prose names no product, build or platform the way a stated proof does: the
// rest goes to the AI and a person). A page that does not name the CVE at all decides nothing either way.
func TestReadAdvisory_TextRangesOnlyFromAPageAboutThisCVE(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0001"
	id := CheckID{Product: "juniper|junos os", Line: "21.4", Version: "21.4R3-S6"}
	page := func(text string) []FetchedPage {
		return []FetchedPage{{URL: "https://advisory.example/1", Status: "ok", Text: text, Vendor: true}}
	}
	for _, tc := range []struct {
		name, text string
		ok         bool
		verdict    string
	}{
		{"another CVE's ranges", "Junos OS: CVE-2099-0002 affects 21.4 versions before 21.4R3-S5. " + cve + " affects every 21.4 release of the SRX line.", false, ""},
		{"no CVE named", "Junos OS: 21.4 versions before 21.4R3-S5 are affected.", false, ""},
		{"no CVE named, affected", "Junos OS: 21.4 versions before 21.4R3-S7 are affected.", false, ""},
		{"this CVE alone, fixed", cve + ": Junos OS: 21.4 versions before 21.4R3-S5 are affected.", false, ""},
		{"this CVE alone, affected", cve + ": Junos OS: 21.4 versions before 21.4R3-S7 are affected.", true, VerdictAffected},
		{"several CVEs, affected", "Junos OS: " + cve + " and CVE-2099-0002 affect 21.4 versions before 21.4R3-S7.", true, VerdictAffected},
	} {
		v, ok, _ := readAdvisory(page(tc.text), id, cve)
		if ok != tc.ok || v.verdict != tc.verdict {
			t.Errorf("%s: decided %v %q, want %v %q", tc.name, ok, v.verdict, tc.ok, tc.verdict)
		}
	}
}

// A quote names the version only as a whole version: "7.4.10" does not name 7.4.1, so a proposal resting on it is not confident.
func TestQuoteNamesRange_WholeVersionOnly(t *testing.T) {
	t.Parallel()
	id := CheckID{Product: "fortinet|fortios", Line: "7.4.1", Version: "7.4.1"}
	if quoteNamesRange("FortiOS 7.4.10 and earlier are affected", id) {
		t.Error("7.4.10 named 7.4.1")
	}
	if !quoteNamesRange("FortiOS 7.4.1 and earlier are affected", id) {
		t.Error("7.4.1 not named")
	}
}

// "Affected" may come from any page (it fails safe). Neither a page's prose nor a CSAF document's list of affected versions says "not
// affected" about a version it leaves out, even on the vendor's own advisory: only a stated status does (TestReadAdvisory_CSAFStatus).
func TestReadAdvisory_NotAffectedOnlyFromTheVendor(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0001"
	id := CheckID{Product: "juniper|junos os", Line: "21.4", Version: "21.4R3-S6"}
	fixed := cve + ": Junos OS: 21.4 versions before 21.4R3-S5 are affected."
	affected := cve + ": Junos OS: 21.4 versions before 21.4R3-S7 are affected."
	csaf := `{"product_tree":{"branches":[{"category":"product_name","name":"Junos OS","branches":[{"category":"product_version_range",
		"name":"vers:generic/>=21.4R1|<21.4R3-S5","product":{"product_id":"P1"}}]}]},"vulnerabilities":[{"cve":"` + cve + `",
		"product_status":{"known_affected":["P1"]}}]}`
	for _, tc := range []struct {
		name, text   string
		json, vendor bool
		ok           bool
		verdict      string
	}{
		{"third party, fixed", fixed, false, false, false, ""},
		{"vendor, fixed", fixed, false, true, false, ""},
		{"third party, affected", affected, false, false, true, VerdictAffected},
		{"third-party CSAF, fixed", csaf, true, false, false, ""},
		{"vendor CSAF, fixed", csaf, true, true, false, ""},
		{"vendor CSAF, inside", strings.Replace(csaf, "<21.4R3-S5", "<21.4R3-S7", 1), true, true, true, VerdictAffected},
	} {
		pages := []FetchedPage{{URL: "https://advisory.example/1", Status: "ok", Text: tc.text, JSON: tc.json, Vendor: tc.vendor}}
		v, ok, _ := readAdvisory(pages, id, cve)
		if ok != tc.ok || v.verdict != tc.verdict {
			t.Errorf("%s: decided %v %q, want %v %q", tc.name, ok, v.verdict, tc.ok, tc.verdict)
		}
	}
}

// A vendor's host is one whose registrable name is the vendor's: not a host that only carries the vendor's word elsewhere.
func TestVendorHost(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]bool{
		"supportportal.juniper.net": true, "juniper.net": true, "kb.juniper.co.jp": true, "security.paloaltonetworks.com": true,
		"juniper.example.com": false, "blog.example.org": false, "notjuniper.net": false, "": false,
	} {
		vendor := "juniper"
		if strings.Contains(host, "paloalto") {
			vendor = "palo alto networks"
		}
		if got := vendorHost(host, vendor); got != want {
			t.Errorf("vendorHost(%q, %q) = %v, want %v", host, vendor, got, want)
		}
	}
}

// "Upgrade from X to Y" names the upgrade path, not a range of affected releases: Y is the fixed release.
func TestTextRanges_UpgradeFromToIsNoRange(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]int{
		"Synology DiskStation Manager: upgrade from 7.2 to 7.2.1-69057-5 or above.": 0,
		"Customers should update from 7.0.1 to 7.0.12 as soon as possible.":         0,
		"Migrating from 6.4 to 7.0.2 resolves the issue.":                           0,
		"Affected: versions 7.0.0 to 7.0.12.":                                       1,
		"The flaw affects versions from 7.0.0 through 7.0.12.":                      1,
		"It affects FortiOS from 7.0.0 to 7.0.12.":                                  1,
	} {
		if got := len(textRanges(text)); got != want {
			t.Errorf("textRanges(%q): %d ranges, want %d", text, got, want)
		}
	}
}

// csafDoc is a CSAF 2.0 advisory of cve with one product, nginx (name, helper), under status.
func csafDoc(cve, status, name, helper string) string {
	return `{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"name":"F5"}},
		"product_tree":{"branches":[{"category":"vendor","name":"F5","branches":[{"category":"product_name","name":"nginx","branches":[
		{"category":"product_version","name":"` + name + `","product":{"product_id":"P1","name":"nginx ` + name + `","product_identification_helper":` + helper + `}}]}]}]},
		"vulnerabilities":[{"cve":"` + cve + `","product_status":{"` + status + `":["P1"]}}]}`
}

// A CSAF document's statuses are proofs with the scope they state, read through the closing gate: fixed, first_fixed and
// known_not_affected of a product whose identification helper (a CPE) names this product, at this version, on every platform, from the
// vendor's own advisory, settle "not affected"; known_affected, first_affected and last_affected open. A helper of another product, a
// purl the catalogue cannot place, another version, a platform-limited CPE, a build the version alone does not state, a third party's
// document or an affected status beside it leave it undecided (the AI and a person decide).
func TestReadAdvisory_CSAFStatus(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0101"
	id := CheckID{Product: productid.Key("F5", "nginx"), Line: "1.26", Version: "1.26.2"}
	cpe := func(c string) string { return `{"cpe":"` + c + `"}` }
	own := cpe("cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*")
	for _, tc := range []struct {
		name, doc string
		vendor    bool
		id        CheckID
		verdict   string // "" undecided
	}{
		{"fixed at this version", csafDoc(cve, "fixed", "1.26.2", own), true, id, VerdictNotAffected},
		{"first fixed at this version", csafDoc(cve, "first_fixed", "1.26.2", own), true, id, VerdictNotAffected},
		{"known not affected", csafDoc(cve, "known_not_affected", "1.26.2", own), true, id, VerdictNotAffected},
		{"another name NVD gives the product", csafDoc(cve, "known_not_affected", "1.26.2", cpe("cpe:2.3:a:nginx:nginx:1.26.2:*:*:*:*:*:*:*")), true, id, VerdictNotAffected},
		{"a third party's document", csafDoc(cve, "fixed", "1.26.2", own), false, id, ""},
		{"fixed at another version", csafDoc(cve, "fixed", "1.26.3", cpe("cpe:2.3:a:f5:nginx:1.26.3:*:*:*:*:*:*:*")), true, id, ""},
		{"another product", csafDoc(cve, "known_not_affected", "1.26.2", cpe("cpe:2.3:a:f5:nginx_plus:1.26.2:*:*:*:*:*:*:*")), true, id, ""},
		{"a purl only", csafDoc(cve, "known_not_affected", "1.26.2", `{"purl":"pkg:generic/nginx@1.26.2"}`), true, id, ""},
		{"no helper", csafDoc(cve, "known_not_affected", "1.26.2", `{}`), true, id, ""},
		{"one platform only", csafDoc(cve, "fixed", "1.26.2", cpe("cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:windows:*:*")), true, id, ""},
		{"a build the version does not state", csafDoc(cve, "fixed", "1.26.2", own), true, CheckID{Product: id.Product, Line: "1.26", Version: "1.26.2", Build: "7"}, ""},
		{"another CVE", csafDoc("CVE-2099-0102", "fixed", "1.26.2", own), true, id, ""},
		{"known affected", csafDoc(cve, "known_affected", "1.26.2", own), false, id, VerdictAffected},
		{"known affected, another version", csafDoc(cve, "known_affected", "1.26.1", cpe("cpe:2.3:a:f5:nginx:1.26.1:*:*:*:*:*:*:*")), true, id, ""},
	} {
		pages := []FetchedPage{{URL: "https://advisory.example/csaf.json", Status: "ok", Text: tc.doc, JSON: true, Vendor: tc.vendor}}
		v, ok, _ := readAdvisory(pages, tc.id, cve)
		if ok != (tc.verdict != "") || v.verdict != tc.verdict {
			t.Errorf("%s: decided %v %q, want %q", tc.name, ok, v.verdict, tc.verdict)
		}
		if ok && !strings.Contains(v.quote, "nginx") {
			t.Errorf("%s: quote %q", tc.name, v.quote)
		}
	}
	// a range of versions under a product name whose helper names the product: known_affected opens, known_not_affected beside an
	// affected status of the same version never closes
	ranged := `{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"name":"F5"}},"product_tree":{"branches":[{"category":"product_name","name":"nginx","branches":[
		{"category":"product_version_range","name":"vers:generic/>=1.25.0|<1.26.3","product":{"product_id":"R1","name":"nginx 1.25.0 - 1.26.2","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}}},
		{"category":"product_version","name":"1.26.2","product":{"product_id":"V1","name":"nginx 1.26.2","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}}}]}]},
		"vulnerabilities":[{"cve":"` + cve + `","product_status":{"known_affected":["R1"],"known_not_affected":["V1"]}}]}`
	pages := []FetchedPage{{URL: "https://advisory.example/csaf.json", Status: "ok", Text: ranged, JSON: true, Vendor: true}}
	if v, ok, _ := readAdvisory(pages, id, cve); !ok || v.verdict != VerdictAffected {
		t.Errorf("range beside a stated not affected: %v %+v, want affected", ok, v)
	}
}

// An OpenVEX document's statements are proofs too: not_affected and fixed of a product whose identifier is a CPE of this product at this
// version close (the vendor's own document); affected opens; under_investigation, a purl and another version decide nothing.
func TestReadAdvisory_OpenVEXStatement(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0103"
	id := CheckID{Product: productid.Key("F5", "nginx"), Line: "1.26", Version: "1.26.2"}
	doc := func(status, product string) string {
		return `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://advisory.example/vex/1","author":"F5","statements":[
			{"vulnerability":{"name":"` + cve + `"},"products":[` + product + `],"status":"` + status + `","justification":"vulnerable_code_not_present"}]}`
	}
	cpeID := `{"@id":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}`
	for _, tc := range []struct {
		name, doc string
		vendor    bool
		verdict   string
	}{
		{"not affected", doc("not_affected", cpeID), true, VerdictNotAffected},
		{"not affected, identifiers", doc("not_affected", `{"@id":"x","identifiers":{"cpe23":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}}`), true, VerdictNotAffected},
		{"fixed", doc("fixed", cpeID), true, VerdictNotAffected},
		{"a third party", doc("not_affected", cpeID), false, ""},
		{"under investigation", doc("under_investigation", cpeID), true, ""},
		{"a purl", doc("not_affected", `{"@id":"pkg:generic/nginx@1.26.2"}`), true, ""},
		{"another version", doc("not_affected", `{"@id":"cpe:2.3:a:f5:nginx:1.26.1:*:*:*:*:*:*:*"}`), true, ""},
		{"every version, not affected", doc("not_affected", `{"@id":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`), true, ""},
		{"affected", doc("affected", cpeID), false, VerdictAffected},
	} {
		pages := []FetchedPage{{URL: "https://advisory.example/vex.json", Status: "ok", Text: tc.doc, JSON: true, Vendor: tc.vendor}}
		v, ok, _ := readAdvisory(pages, id, cve)
		if ok != (tc.verdict != "") || v.verdict != tc.verdict {
			t.Errorf("%s: decided %v %q, want %q", tc.name, ok, v.verdict, tc.verdict)
		}
	}
}
