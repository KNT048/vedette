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
		v, ok, _ := readAdvisory(page(tc.text), id, cve, nil)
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
		v, ok, _ := readAdvisory(pages, id, cve, []string{"juniper.net"})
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

// csafHead is a CSAF 2.0 document's start: published by F5 (category vendor, namespace on f5.com), its product tree next.
const csafHead = `{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"name":"F5","category":"vendor","namespace":"https://www.f5.com"}},"product_tree":`

// f5Page is the address of a vendor page on F5's own host.
const f5Page = "https://my.f5.com/manage/s/article/K000000001.json"

// csafDoc is a CSAF 2.0 advisory of cve by F5 with one product, nginx (name, helper), under status.
func csafDoc(cve, status, name, helper string) string {
	return csafHead + `{"branches":[{"category":"vendor","name":"F5","branches":[{"category":"product_name","name":"nginx","branches":[
		{"category":"product_version","name":"` + name + `","product":{"product_id":"P1","name":"nginx ` + name + `","product_identification_helper":` + helper + `}}]}]}]},
		"vulnerabilities":[{"cve":"` + cve + `","product_status":{"` + status + `":["P1"]}}]}`
}

// csafRange is a CSAF advisory by F5 with one product, nginx at the vers range vers (any version in its CPE), under status.
func csafRange(cve, status, vers string) string {
	return csafHead + `{"branches":[{"category":"product_name","name":"nginx","branches":[{"category":"product_version_range","name":"` + vers + `",
		"product":{"product_id":"R1","name":"nginx","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}}}]}]},
		"vulnerabilities":[{"cve":"` + cve + `","product_status":{"` + status + `":["R1"]}}]}`
}

// f5Domains is F5's registrable domains as the CVE Program's CNA list gives them (PossibleChecker.VendorDomains).
var f5Domains = []string{"f5.com"}

// readCSAFPage reads doc as the page at url (Vendor as markVendorPages would set it for a vendor-advisory reference) for id, with F5's
// domains as the product vendor's.
func readCSAFPage(doc, url string, id CheckID, cve string) (string, bool) {
	return readDocAt(doc, url, id, cve, f5Domains)
}

// readDocAt reads doc as the page at url for id, with domains as the product vendor's registrable domains.
func readDocAt(doc, url string, id CheckID, cve string, domains []string) (string, bool) {
	v, ok, _ := readAdvisory([]FetchedPage{{URL: url, Status: "ok", Text: doc, JSON: true, Vendor: true}}, id, cve, domains)
	return v.verdict, ok
}

// A CSAF document's statuses are proofs with the scope they state, read through the closing gate: fixed, first_fixed and
// known_not_affected of a product whose identification helper (a CPE) names this product, at this version, on every platform, from the
// product vendor's own document, settle "not affected"; known_affected, first_affected and last_affected open. A helper of another
// product, a purl the catalogue cannot place, another version, a platform-limited CPE, a build the version alone does not state, or a
// page that is not the vendor's leave it undecided (the AI and a person decide).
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
		{"a third party's page", csafDoc(cve, "fixed", "1.26.2", own), false, id, ""},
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
		url := f5Page
		if !tc.vendor {
			url = "https://advisory.example/csaf.json"
		}
		v, ok := readCSAFPage(tc.doc, url, tc.id, cve)
		if ok != (tc.verdict != "") || v != tc.verdict {
			t.Errorf("%s: decided %v %q, want %q", tc.name, ok, v, tc.verdict)
		}
	}
	// a range of versions under a product name whose helper names the product: known_affected opens, known_not_affected beside an
	// affected status of the same version never closes
	ranged := csafHead + `{"branches":[{"category":"product_name","name":"nginx","branches":[
		{"category":"product_version_range","name":"vers:generic/>=1.25.0|<1.26.3","product":{"product_id":"R1","name":"nginx 1.25.0 - 1.26.2","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}}},
		{"category":"product_version","name":"1.26.2","product":{"product_id":"V1","name":"nginx 1.26.2","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}}}]}]},
		"vulnerabilities":[{"cve":"` + cve + `","product_status":{"known_affected":["R1"],"known_not_affected":["V1"]}}]}`
	if v, ok := readCSAFPage(ranged, f5Page, id, cve); !ok || v != VerdictAffected {
		t.Errorf("range beside a stated not affected: %v %q, want affected", ok, v)
	}
}

// "The vendor's own document" is the product vendor's: the document's publisher (CSAF: its namespace, category vendor; OpenVEX: the
// document's @id) and the page are both on a registrable domain of the product's catalogue vendor (never of a vendor only the document's
// CPE names), on a page only the vendor writes (never an attachment or a project anyone can add there).
// A vendor-advisory tag, which any CNA can put on any reference, is not enough: a multi-vendor CVE lists every affected vendor's
// advisory, and a downstream vendor's statement about the copy it bundles never closes the upstream product.
func TestReadAdvisory_OnlyTheProductVendorsDocumentCloses(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0104"
	id := CheckID{Product: productid.Key("F5", "nginx"), Line: "1.26", Version: "1.26.2"}
	doc := csafRange(cve, "known_not_affected", "vers:generic/>=1.0.0|<1.27.0")
	acme := strings.Replace(doc, `"name":"F5","category":"vendor","namespace":"https://www.f5.com"`, `"name":"Acme Corp","category":"vendor","namespace":"https://acme.example"`, 1)
	other := strings.Replace(doc, `"category":"vendor","namespace"`, `"category":"coordinator","namespace"`, 1)
	byNginx := strings.Replace(strings.Replace(doc, "https://www.f5.com", "https://nginx.org", 1), "cpe:2.3:a:f5:nginx:", "cpe:2.3:a:nginx:nginx:", 1)
	vex := func(at, cpe string) string {
		return `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"` + at + `","author":"x","statements":[
			{"vulnerability":{"name":"` + cve + `"},"products":[{"@id":"` + cpe + `"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
	}
	const nginx = "cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"
	for _, tc := range []struct {
		name, doc, url, verdict string
	}{
		{"F5's document on F5's host", doc, f5Page, VerdictNotAffected},
		{"another vendor's document on its own host (a multi-vendor CVE)", acme, "https://acme.example/csaf/2099-0104.json", ""},
		{"another vendor's document on F5's host", acme, f5Page, ""},
		{"F5's document mirrored on another host", doc, "https://mirror.example/f5/2099-0104.json", ""},
		// a file anyone can put on F5's domain: an attachment to a bug or a forum post, a project of a code forge there
		{"F5's document attached to a forum post on F5's domain", doc, "https://community.f5.com/t5/x/attachments/2099-0104.json", ""},
		{"F5's document attached to a bug on F5's domain", doc, "https://bugzilla.f5.com/attachment.cgi?id=1", ""},
		{"F5's document in a project of a code forge on F5's domain", doc, "https://gitlab.f5.com/someone/csaf/-/raw/main/2099-0104.json", ""},
		{"a coordinator's document under F5's namespace", other, f5Page, ""},
		{"the CPE vendor's own document (nginx.org), a domain F5's CNA does not give", byNginx, "https://nginx.org/csaf/2099-0104.json", ""},
		{"F5's VEX on F5's host", vex("https://www.f5.com/vex/2099-0104", nginx), "https://www.f5.com/vex/2099-0104.json", VerdictNotAffected},
		{"a downstream vendor's VEX about the nginx it bundles", vex("https://acme.example/vex/1", nginx), "https://acme.example/vex/1.json", ""},
		{"a downstream VEX on F5's host", vex("https://acme.example/vex/1", nginx), "https://www.f5.com/vex/2099-0104.json", ""},
	} {
		if v, ok := readCSAFPage(tc.doc, tc.url, id, cve); ok != (tc.verdict != "") || v != tc.verdict {
			t.Errorf("%s: decided %v %q, want %q", tc.name, ok, v, tc.verdict)
		}
	}
}

// A vers range proves "not affected" only when every constraint is one the reader models, in order: an exclusive start, an excluded
// version, constraints out of order, a range with no start, a wildcard or a vers scheme the product's versions are not compared in
// refuse the whole range (it may still open). A fix range needs a start.
func TestReadAdvisory_StrictVersForProofs(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0105"
	at := func(v string) CheckID {
		return CheckID{Product: productid.Key("F5", "nginx"), Line: "1.26", Version: v}
	}
	for _, tc := range []struct {
		status, vers, version, verdict string
	}{
		{"known_not_affected", "vers:generic/>=1.25.0|<1.27.0", "1.26.2", VerdictNotAffected},
		{"known_not_affected", "vers:generic/>=1.25.0|<=1.26.2", "1.26.2", VerdictNotAffected},
		{"known_not_affected", "vers:generic/1.26.2", "1.26.2", VerdictNotAffected},
		{"known_not_affected", "vers:generic/1.26.1|1.26.2", "1.26.2", VerdictNotAffected},
		{"known_not_affected", "vers:semver/>=1.26.0|<1.27.0", "1.26.2", VerdictNotAffected},
		{"known_not_affected", "vers:generic/>=1.25.0|<1.27.0", "1.20.1", ""},
		{"known_not_affected", "vers:generic/>1.25.0|<1.27.0", "1.20.1", ""},
		{"known_not_affected", "vers:generic/>1.25.0|<1.27.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/>=1.25.0|!=1.26.1|<1.27.0", "1.26.1", ""},
		{"known_not_affected", "vers:generic/>=1.25.0|!=1.26.1|<1.27.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/<1.27.0|>=1.26.0", "1.20.1", ""},
		{"known_not_affected", "vers:generic/<1.27.0|>=1.26.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/>=1.27.0|<1.26.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/<1.27.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/>=1.25.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/*", "1.26.2", ""},
		{"known_not_affected", "vers:generic/>=1.25.0|<1.27.0|>=1.28.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/=1.26.2", "1.26.2", ""},
		{"known_not_affected", "vers:deb/>=1.25.0|<1.27.0", "1.26.2", ""},
		{"known_not_affected", "vers:generic/>=1.25.0|~1.27.0", "1.26.2", ""},
		{"fixed", "vers:generic/>=1.26.2|<1.27.0", "1.26.2", VerdictNotAffected},
		{"fixed", "vers:generic/<=1.26.2", "1.26.2", ""},
		{"known_affected", "vers:generic/>1.25.0|<1.27.0", "1.26.2", VerdictAffected},
	} {
		if v, ok := readCSAFPage(csafRange(cve, tc.status, tc.vers), f5Page, at(tc.version), cve); ok != (tc.verdict != "") || v != tc.verdict {
			t.Errorf("%s %s at %s: decided %v %q, want %q", tc.status, tc.vers, tc.version, ok, v, tc.verdict)
		}
	}
}

// A CSAF product defined by a relationship (nginx installed on Windows, a component of an appliance) speaks for the product it refers
// to: its affected status is an affected statement of that product, and a relationship of the product that is affected, or has no
// status, keeps the product's own "not affected" from closing (the flaw may be on that platform). An affected status of a product the
// document names as this one without a CPE (a name, a range with no helper) opens, and the same holds on a third party's page; a
// product id defined twice identifies nothing.
func TestReadAdvisory_CSAFRelationshipsAndNamedProducts(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0106"
	id := CheckID{Product: productid.Key("F5", "nginx"), Line: "1.26", Version: "1.26.2"}
	tree := func(rel, status string) string {
		return csafHead + `{"branches":[{"category":"product_version","name":"1.26.2","product":{"product_id":"N1","name":"nginx 1.26.2","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}}}],
			"full_product_names":[{"product_id":"W1","name":"Windows","product_identification_helper":{"cpe":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}}],
			"relationships":[` + rel + `]},"vulnerabilities":[{"cve":"` + cve + `","product_status":{` + status + `}}]}`
	}
	const onWindows = `{"category":"installed_on","product_reference":"N1","relates_to_product_reference":"W1","full_product_name":{"product_id":"N1:W1","name":"nginx 1.26.2 on Windows"}}`
	named := csafHead + `{"branches":[{"category":"product_name","name":"nginx","branches":[
		{"category":"product_version","name":"1.26.2","product":{"product_id":"V1","name":"nginx 1.26.2","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}}},
		{"category":"product_version_range","name":"vers:generic/>=1.25.0|<1.26.3","product":{"product_id":"R2","name":"nginx 1.25.0 - 1.26.2"}}]}]},
		"vulnerabilities":[{"cve":"` + cve + `","product_status":{"known_not_affected":["V1"],"known_affected":["R2"]}}]}`
	widget := strings.NewReplacer(`"name":"nginx 1.25.0 - 1.26.2"`, `"name":"Widget Server 1.25"`, `"name":"nginx","branches"`, `"name":"F5 products","branches"`).Replace(named)
	twice := csafHead + `{"branches":[{"category":"product_name","name":"nginx","branches":[
		{"category":"product_version","name":"1.26.3","product":{"product_id":"P1","name":"nginx 1.26.3","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}}},
		{"category":"product_version","name":"1.26.2","product":{"product_id":"P1","name":"nginx 1.26.2","product_identification_helper":{"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}}}]}]},
		"vulnerabilities":[{"cve":"` + cve + `","product_status":{"known_not_affected":["P1"]}}]}`
	for _, tc := range []struct {
		name, doc string
		want      []string // the verdict on the vendor's page, then on a third party's
	}{
		{"affected on Windows", tree(onWindows, `"known_not_affected":["N1"],"known_affected":["N1:W1"]`), []string{VerdictAffected, VerdictAffected}},
		{"a relationship with no status", tree(onWindows, `"known_not_affected":["N1"]`), []string{"", ""}},
		{"not affected on Windows too", tree(onWindows, `"known_not_affected":["N1","N1:W1"]`), []string{VerdictNotAffected, ""}},
		{"a named range of this product, affected", named, []string{VerdictAffected, VerdictAffected}},
		{"a named range of another product, affected", widget, []string{VerdictNotAffected, ""}},
		{"a product id defined twice", twice, []string{"", ""}},
	} {
		for i, url := range []string{f5Page, "https://advisory.example/csaf.json"} {
			if v, ok := readCSAFPage(tc.doc, url, id, cve); ok != (tc.want[i] != "") || v != tc.want[i] {
				t.Errorf("%s (%s): decided %v %q, want %q", tc.name, url, ok, v, tc.want[i])
			}
		}
	}
}

// An OpenVEX document's statements are proofs too: not_affected and fixed of a product whose identifier is a CPE of this product at this
// version close (the product vendor's own document); affected opens, whatever order the statements come in; under_investigation, a
// purl and another version decide nothing.
func TestReadAdvisory_OpenVEXStatement(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0103"
	id := CheckID{Product: productid.Key("F5", "nginx"), Line: "1.26", Version: "1.26.2"}
	stmt := func(status, product, ts string) string {
		return `{"vulnerability":{"name":"` + cve + `"},"timestamp":"` + ts + `","products":[` + product + `],"status":"` + status + `","justification":"vulnerable_code_not_present"}`
	}
	doc := func(stmts ...string) string {
		return `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://www.f5.com/vex/2099-0103","author":"F5","statements":[` + strings.Join(stmts, ",") + `]}`
	}
	cpeID := `{"@id":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}`
	const early, late = "2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z"
	for _, tc := range []struct {
		name, doc string
		vendor    bool
		verdict   string
	}{
		{"not affected", doc(stmt("not_affected", cpeID, early)), true, VerdictNotAffected},
		{"not affected, identifiers", doc(stmt("not_affected", `{"@id":"x","identifiers":{"cpe23":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}}`, early)), true, VerdictNotAffected},
		{"fixed", doc(stmt("fixed", cpeID, early)), true, VerdictNotAffected},
		{"a third party's page", doc(stmt("not_affected", cpeID, early)), false, ""},
		{"under investigation", doc(stmt("under_investigation", cpeID, early)), true, ""},
		{"a purl", doc(stmt("not_affected", `{"@id":"pkg:generic/nginx@1.26.2"}`, early)), true, ""},
		{"another version", doc(stmt("not_affected", `{"@id":"cpe:2.3:a:f5:nginx:1.26.1:*:*:*:*:*:*:*"}`, early)), true, ""},
		{"every version, not affected", doc(stmt("not_affected", `{"@id":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`, early)), true, ""},
		{"affected", doc(stmt("affected", cpeID, early)), false, VerdictAffected},
		{"not affected, then affected", doc(stmt("not_affected", cpeID, early), stmt("affected", cpeID, late)), true, VerdictAffected},
		{"affected, then not affected", doc(stmt("affected", cpeID, early), stmt("not_affected", cpeID, late)), true, VerdictAffected},
		{"affected under a purl of this product", doc(stmt("not_affected", cpeID, early), stmt("affected", `{"@id":"pkg:generic/nginx@1.26.2"}`, late)), true, ""},
	} {
		url := "https://www.f5.com/vex/2099-0103.json"
		if !tc.vendor {
			url = "https://advisory.example/vex.json"
		}
		if v, ok := readCSAFPage(tc.doc, url, id, cve); ok != (tc.verdict != "") || v != tc.verdict {
			t.Errorf("%s: decided %v %q, want %q", tc.name, ok, v, tc.verdict)
		}
	}
}

// A host is the product vendor's only when its registrable domain (the Public Suffix List's) is one the vendor's CNA gives in the CVE
// Program's list: a subdomain of it is, while a lookalike top-level domain (f5.zip), the vendor's name as a label of another domain,
// a namespace on a shared host, a mirror, or any host of a vendor the list does not hold is not.
func TestReadAdvisory_OnlyTheVendorsRegistrableDomainsClose(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0105"
	id := CheckID{Product: productid.Key("F5", "nginx"), Line: "1.26", Version: "1.26.2"}
	csaf := func(namespace string) string {
		return strings.Replace(csafDoc(cve, "known_not_affected", "1.26.2", `{"cpe":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}`),
			`"namespace":"https://www.f5.com"`, `"namespace":"`+namespace+`"`, 1)
	}
	vex := func(at string) string {
		return `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"` + at + `","author":"F5","statements":[{"vulnerability":{"name":"` + cve +
			`"},"products":[{"@id":"cpe:2.3:a:f5:nginx:1.26.2:*:*:*:*:*:*:*"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
	}
	for _, tc := range []struct {
		name, doc, url string
		domains        []string
		verdict        string
	}{
		{"the vendor's own document on its domain", csaf("https://www.f5.com"), "https://www.f5.com/csaf.json", f5Domains, VerdictNotAffected},
		{"subdomains of the vendor's domain", csaf("https://my.f5.com"), "https://security.f5.com/csaf.json", f5Domains, VerdictNotAffected},
		{"a domain written in upper case", csaf("https://WWW.F5.COM"), "https://Security.F5.com/csaf.json", f5Domains, VerdictNotAffected},
		{"a lookalike top-level domain", csaf("https://f5.zip"), "https://f5.zip/csaf.json", f5Domains, ""},
		{"a lookalike second-level domain", csaf("https://f5.co.uk"), "https://f5.co.uk/csaf.json", f5Domains, ""},
		{"the vendor's name as a label of another domain", csaf("https://f5.com.evil.net"), "https://f5.com.evil.net/csaf.json", f5Domains, ""},
		{"a namespace on a shared host", csaf("https://f5.cdn-provider.net"), "https://www.f5.com/csaf.json", f5Domains, ""},
		{"a page on a mirror", csaf("https://www.f5.com"), "https://raw.githubusercontent.com/f5/csaf/main/x.json", f5Domains, ""},
		{"a vendor the CNA list does not hold", csaf("https://www.f5.com"), "https://www.f5.com/csaf.json", nil, ""},
		{"an address for a host", csaf("https://192.0.2.1"), "https://192.0.2.1/csaf.json", []string{"192.0.2.1"}, ""},
		{"OpenVEX on the vendor's domain", vex("https://www.f5.com/vex/1"), "https://www.f5.com/vex.json", f5Domains, VerdictNotAffected},
		{"OpenVEX on a lookalike top-level domain", vex("https://f5.zip/vex/1"), "https://f5.zip/vex.json", f5Domains, ""},
	} {
		if v, ok := readDocAt(tc.doc, tc.url, id, cve, tc.domains); ok != (tc.verdict != "") || v != tc.verdict {
			t.Errorf("%s: decided %v %q, want %q", tc.name, ok, v, tc.verdict)
		}
	}
}

// A product the catalogue knows in several builds (Java: Oracle's, Azul's Zulu, Red Hat's, Temurin...) is checked without knowing
// which build the device runs, so no vendor's document closes it: not a build vendor's own document about its build (whose CPE is one
// of the product's catalogue names), and not the product vendor's either. Each build ships its own parts, so "Zulu not affected,
// Oracle JDK affected" is a real case. A document still opens.
func TestReadAdvisory_ProductOfSeveralBuildsTakesNoBuildsWord(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2099-0106"
	id := CheckID{Product: productid.Key("Oracle", "Java SE"), Line: "17", Version: "17.0.9"}
	doc := func(publisher, namespace, cpe, status string) string {
		return `{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"name":"` + publisher + `","category":"vendor","namespace":"` + namespace + `"}},
			"product_tree":{"branches":[{"category":"product_version","name":"17.0.9","product":{"product_id":"P1","name":"JDK 17.0.9",
			"product_identification_helper":{"cpe":"` + cpe + `"}}}]},"vulnerabilities":[{"cve":"` + cve + `","product_status":{"` + status + `":["P1"]}}]}`
	}
	oracle := []string{"oracle.com"}
	for _, tc := range []struct {
		name, doc, url string
		domains        []string
		verdict        string
	}{
		{"Azul's document about Zulu on azul.com", doc("Azul", "https://www.azul.com", "cpe:2.3:a:azul:zulu:17.0.9:*:*:*:*:*:*:*", "known_not_affected"),
			"https://www.azul.com/csaf.json", oracle, ""},
		{"Red Hat's document about its build on redhat.com", doc("Red Hat", "https://www.redhat.com", "cpe:2.3:a:redhat:build_of_openjdk:17.0.9:*:*:*:*:*:*:*", "known_not_affected"),
			"https://access.redhat.com/csaf.json", oracle, ""},
		{"Oracle's own document, the build unknown", doc("Oracle", "https://www.oracle.com", "cpe:2.3:a:oracle:jdk:17.0.9:*:*:*:*:*:*:*", "known_not_affected"),
			"https://www.oracle.com/csaf.json", oracle, ""},
		{"Oracle's own document, affected", doc("Oracle", "https://www.oracle.com", "cpe:2.3:a:oracle:jdk:17.0.9:*:*:*:*:*:*:*", "known_affected"),
			"https://www.oracle.com/csaf.json", oracle, VerdictAffected},
	} {
		if v, ok := readDocAt(tc.doc, tc.url, id, cve, tc.domains); ok != (tc.verdict != "") || v != tc.verdict {
			t.Errorf("%s: decided %v %q, want %q", tc.name, ok, v, tc.verdict)
		}
	}
}
