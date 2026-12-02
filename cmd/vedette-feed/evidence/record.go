package evidence

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/feeds"
)

// recordBase is the CVE Program's public repository of CVE records (CVE JSON 5), the source the box's own "CVE records" feed reads.
const recordBase = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"

// RecordURL is the address of one CVE's record file: <base>/<year>/<number/1000>xxx/<CVE>.json ("CVE-2024-3400" -> 2024/3xxx).
func RecordURL(cve string) string {
	parts := strings.Split(cve, "-")
	if len(parts) != 3 {
		return ""
	}
	n, err := strconv.Atoi(parts[2])
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s/%s/%dxxx/%s.json", recordBase, parts[1], n/1000, cve)
}

// Record is what is read of a CVE record: the text of its CNA and ADP containers (each description, solution and
// workaround one line, as the box's own record text is), the CNA's short name and the CNA's references.
type Record struct {
	cnaText string
	adpText string
	cna     string
	refs    []string        // the CNA's references
	hosts   map[string]bool // the hosts of every reference of the record (CNA and ADP): the sites a receiving box re-reads
	tenants map[string]bool // host and project path ("github.com/bminor") of every reference on a site of many projects (communityfeed.Tenant)
	repos   map[string]bool // host, project path and name ("github.com/bminor/bash") of the CNA's affected[].repo and collectionURL
	updated time.Time       // the record's dateUpdated (UTC); zero when it states none that reads
}

type rawRecord struct {
	Meta struct {
		ID       string `json:"cveId"`
		State    string `json:"state"`
		Assigner string `json:"assignerShortName"`
		Updated  string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA rawContainer   `json:"cna"`
		ADP []rawContainer `json:"adp"`
	} `json:"containers"`
}

type rawContainer struct {
	Provider struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Descriptions []struct {
		Value string `json:"value"`
	} `json:"descriptions"`
	Solutions []struct {
		Value string `json:"value"`
	} `json:"solutions"`
	Workarounds []struct {
		Value string `json:"value"`
	} `json:"workarounds"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Repo          string `json:"repo"`
		CollectionURL string `json:"collectionURL"`
	} `json:"affected"`
}

func (c rawContainer) text() string {
	var lines []string
	for _, d := range c.Descriptions {
		lines = append(lines, d.Value)
	}
	for _, d := range c.Solutions {
		lines = append(lines, d.Value)
	}
	for _, d := range c.Workarounds {
		lines = append(lines, d.Value)
	}
	return strings.Join(lines, "\n")
}

// ParseRecord reads a published CVE record of cve; ok false for anything else (another CVE, a rejected or reserved record, a file
// that is not a record).
func ParseRecord(data, cve string) (*Record, bool) {
	var raw rawRecord
	if json.Unmarshal([]byte(data), &raw) != nil || raw.Meta.ID != cve || raw.Meta.State != "PUBLISHED" {
		return nil, false
	}
	rec := &Record{cnaText: raw.Containers.CNA.text(), cna: raw.Containers.CNA.Provider.ShortName}
	if rec.cna == "" {
		rec.cna = raw.Meta.Assigner
	}
	rec.updated = recordTime(raw.Meta.Updated)
	var adp []string
	for _, c := range raw.Containers.ADP {
		adp = append(adp, c.text())
	}
	rec.adpText = strings.Join(adp, "\n")
	rec.hosts = map[string]bool{}
	for _, r := range raw.Containers.CNA.References {
		if len(rec.refs) < 500 {
			rec.refs = append(rec.refs, r.URL)
		}
	}
	rec.repos = map[string]bool{}
	for _, a := range raw.Containers.CNA.Affected {
		for _, u := range []string{a.Repo, a.CollectionURL} {
			if h, p, n, ok := communityfeed.Tenant(u); ok && p != "" && len(rec.repos) < 500 {
				rec.repos[h+"/"+p+"/"+n] = true
			}
		}
	}
	rec.tenants = map[string]bool{}
	for _, c := range append([]rawContainer{raw.Containers.CNA}, raw.Containers.ADP...) {
		for _, r := range c.References {
			if h := HostOf(r.URL); h != "" && len(rec.hosts) < 1000 {
				rec.hosts[h] = true
			}
			if h, p, _, ok := communityfeed.Tenant(r.URL); ok && p != "" && len(rec.tenants) < 1000 {
				rec.tenants[h+"/"+p] = true
			}
		}
	}
	return rec, true
}

// sameTenant says a and b are on one site of many projects (communityfeed.Tenant) under the same project path.
func sameTenant(a, b string) bool {
	ha, pa, _, oka := communityfeed.Tenant(a)
	hb, pb, _, okb := communityfeed.Tenant(b)
	return oka && okb && pa != "" && ha == hb && pa == pb
}

// Rereadable says a receiving box can re-read the page u to check a shared quote (it is on a host the CVE record references) and no
// sender can write on it: not a page anyone can publish or write on (communityfeed.OpenToAnyone; an address with a query only when it
// is a reference of the record's CNA, query included, wroteWhole, and that CNA is the product vendor's own, own: OwnRecord; a third
// party's CNA may cite a page that shows what its submitter wrote), and on a site of many projects the project of a reference.
func Rereadable(u string, rec *Record, own bool) bool {
	if rec == nil || !rec.hosts[HostOf(u)] || communityfeed.OpenToAnyone(u) && (!own || !rec.wroteWhole(u)) {
		return false
	}
	if h, p, _, ok := communityfeed.Tenant(u); ok {
		return p != "" && rec.tenants[h+"/"+p]
	}
	return true
}

// VendorRule says how the page u is the vendor's own word for a not affected item about product, "" when it is not. A page is the
// vendor's only where the vendor itself says it publishes, never by its name alone:
//   - A page anyone can publish or write on (communityfeed.OpenToAnyone: a forum, a question site, a wiki, a bug tracker, a hosting
//     service, a marketplace, and any address with a query, which a search or error page echoes) never is, whatever its host; an
//     address with a query only when the vendor's own CNA wrote it whole as a reference of its record (Record.wroteWhole).
//   - On a site of many projects (communityfeed.Tenant: a code host, a package registry, a model host) only when the record's CNA is
//     the product vendor's own: in a project named like the product (the CPE product or the purl's name) that the record gives as
//     the product's repository (affected[].repo, collectionURL) or that one of its references names, and only on a page the owners
//     wrote (communityfeed.OwnerWritten: never a page addressed by a commit, which a fork can serve through the project's address).
//   - Elsewhere the page must be on a site (communityfeed.Site: an exact host, and the first segment of the path unless the vendor
//     names the whole host) that the CVE Program's CNA list gives for the product vendor's own CNA (its advisories, policy and
//     contact pages: cnas.VendorSites), or that a reference of the record names when the record's CNA is the vendor's own CNA
//     (cnas.VendorCNA) and the reference is on one of the vendor's registrable domains (cnas.VendorDomains) or on the registrable
//     domain named exactly as the vendor (namedDomain: fortiguard.fortinet.com of Fortinet's records, whose list entry gives only
//     fortiguard.com).
//
// cnas is the list as the aggregator reads it (feeds.CNAIndex); nil when it was not read, and then no page is. A domain the record
// merely cites, a CNA that assigns for an ecosystem of others' products, and another host of the vendor's domain are not the vendor's
// word: such a page counts only as a page the record references (Rereadable), where two boxes must agree.
func VendorRule(u string, product communityfeed.Product, rec *Record, cnas *feeds.CNAIndex) string {
	if HostOf(u) == "" || cnas == nil {
		return ""
	}
	vendors := []string{cpeVendor(product.CPE)}
	if vendors[0] == "" {
		vendors = nil
	}
	vendorCNA := rec != nil && len(vendors) > 0 && cnas.VendorCNA(rec.cna, vendors)
	if communityfeed.OpenToAnyone(u) && (!vendorCNA || !rec.wroteWhole(u)) {
		return ""
	}
	if h, p, name, ok := communityfeed.Tenant(u); ok {
		if !vendorCNA || p == "" || !namesProduct(name, product) || !communityfeed.OwnerWritten(u) {
			return ""
		}
		if rec.repos[h+"/"+p+"/"+name] {
			return "the product's repository in the vendor's own CVE record"
		}
		for _, r := range rec.refs {
			if _, _, rn, _ := communityfeed.Tenant(r); sameTenant(u, r) && rn == name {
				return "the project of a reference in the vendor's own CVE record"
			}
		}
		return ""
	}
	if len(vendors) == 0 {
		return ""
	}
	for _, s := range cnas.VendorSites(vendors) {
		if s.Holds(u) {
			return "the product vendor's site in the CNA list"
		}
	}
	if vendorCNA {
		domains := cnas.VendorDomains(vendors)
		for _, r := range rec.refs {
			if s, ok := communityfeed.SiteOf(r); ok && s.Holds(u) && (slices.Contains(domains, regDomain(s.Host)) || namedDomain(s.Host, vendors[0])) {
				return "the vendor's site its own CVE record cites"
			}
		}
	}
	return ""
}

// OwnRecord says the record's CNA is the product vendor's own (cnas.VendorCNA of the CPE vendor): the CNA's text in it is the vendor's
// word. false when the list or the record was not read.
func OwnRecord(product communityfeed.Product, rec *Record, cnas *feeds.CNAIndex) bool {
	v := cpeVendor(product.CPE)
	return rec != nil && cnas != nil && v != "" && cnas.VendorCNA(rec.cna, []string{v})
}

// wroteWhole says the address u, query included, is one of the references the record's CNA wrote, and it is not a page anyone
// writes apart from its query: a document viewer's address (?docId=...) as the CNA itself wrote it, whose query no sender chose.
func (r *Record) wroteWhole(u string) bool {
	return r != nil && communityfeed.HasQuery(u) && slices.Contains(r.refs, strings.TrimSpace(u)) && !communityfeed.OpenApartFromQuery(u)
}

// namedDomain says host is on the registrable domain (ICANN section) whose name is the vendor's exactly ("fortinet.com" of
// fortiguard.fortinet.com for fortinet): read only for a reference the vendor's own CNA wrote in its record, where the list gives
// another domain (fortiguard.com) and the record cites this one.
func namedDomain(host, vendor string) bool {
	dom := ICANNDomain(host)
	name, _, _ := strings.Cut(dom, ".")
	return dom != "" && regDomain(host) == dom && productid.Norm(vendor) != "" && productid.Norm(name) == productid.Norm(vendor)
}

// namesProduct says a project's name (communityfeed.Tenant) is the product's: its CPE product or its purl's name, compared as
// productid.Norm writes them.
func namesProduct(name string, p communityfeed.Product) bool {
	n := productid.Norm(name)
	if n == "" {
		return false
	}
	if parts := strings.Split(p.CPE, ":"); len(parts) >= 5 && productid.Norm(parts[4]) == n {
		return true
	}
	return purlName(p.Purl) != "" && productid.Norm(purlName(p.Purl)) == n
}

// purlName is the name of a package URL ("pkg:npm/%40scope/left-pad@1.0" -> "left-pad"), "" when it has none.
func purlName(purl string) string {
	s, _, _ := strings.Cut(purl, "?")
	s, _, _ = strings.Cut(s, "#")
	if i := strings.LastIndex(s, "@"); i > strings.LastIndex(s, "/") {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	if name, err := url.PathUnescape(s); err == nil {
		return name
	}
	return s
}

// HostOf is the lower-case host of an address, "" when it has none.
func HostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// regDomain is a host's registrable domain ("security.example.co.uk" -> "example.co.uk"), "" when it has none.
func regDomain(host string) string {
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return d
}

// ICANNDomain is a host's registrable domain under the ICANN section of the public suffix list only: "gnu.pages.dev" -> "pages.dev"
// (pages.dev is a private suffix), "security.example.co.uk" -> "example.co.uk"; "" when it has none.
func ICANNDomain(host string) string {
	labels := strings.Split(host, ".")
	for i := 1; i < len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		if s, icann := publicsuffix.PublicSuffix(suffix); icann && s == suffix {
			return strings.Join(labels[i-1:], ".")
		}
	}
	return ""
}

// cpeVendor is the vendor part of a CPE 2.3 vendor:product ("cpe:2.3:a:gnu:bash" -> "gnu").
func cpeVendor(cpe string) string {
	parts := strings.Split(cpe, ":")
	if len(parts) < 5 {
		return ""
	}
	return parts[3]
}

// recordTime reads a CVE record's date ("2024-04-12T17:15:08.123Z"; some records write it without the zone, in UTC).
func recordTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// Updated is the record's dateUpdated, ok false when it states none.
func (r *Record) Updated() (time.Time, bool) { return r.updated, !r.updated.IsZero() }
