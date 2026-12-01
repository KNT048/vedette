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

	"github.com/knt048/vedette/core/productid"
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
	tenants map[string]bool // host and project path ("github.com/bminor") of every reference on a site of many projects (tenant)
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
	rec.tenants = map[string]bool{}
	for _, c := range append([]rawContainer{raw.Containers.CNA}, raw.Containers.ADP...) {
		for _, r := range c.References {
			if h := HostOf(r.URL); h != "" && len(rec.hosts) < 1000 {
				rec.hosts[h] = true
			}
			if h, p, ok := tenant(r.URL); ok && p != "" && len(rec.tenants) < 1000 {
				rec.tenants[h+"/"+p] = true
			}
		}
	}
	return rec, true
}

// tenantHosted are sites of many projects, owners or packages, each under its own path (code hosts, package registries, file hosts):
// a page there is a project's own only under the same path as a reference of the record, its first n segments (the value:
// github.com/<owner>, npmjs.com/package/<name>). Keyed by host, or by registrable domain under the ICANN suffixes.
var tenantHosted = map[string]int{
	"github.com": 1, "gitlab.com": 1, "bitbucket.org": 1, "codeberg.org": 1, "gitee.com": 1, "launchpad.net": 1,
	"githubusercontent.com": 1, "sourceforge.net": 2, "npmjs.com": 2, "pypi.org": 2, "rubygems.org": 2, "crates.io": 2,
	"packagist.org": 2, "nuget.org": 2, "docker.com": 2, "wordpress.org": 2, "pkg.go.dev": 2,
}

// tenant is the host of u and, on a tenantHosted site, its project path in lower case ("bminor"; "package/bash"; "" when the
// address is shorter than that); ok false on any other site. Sourceforge's two paths of one project ("projects/x", "p/x") are one.
func tenant(u string) (host, path string, ok bool) {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Hostname() == "" {
		return "", "", false
	}
	host = strings.TrimSuffix(strings.ToLower(p.Hostname()), ".")
	n := tenantHosted[host]
	if n == 0 {
		n = tenantHosted[ICANNDomain(host)]
	}
	if n == 0 {
		return host, "", false
	}
	segs := strings.Split(strings.Trim(strings.ToLower(p.EscapedPath()), "/"), "/")
	if len(segs) < n || slices.Contains(segs[:n], "") {
		return host, "", true
	}
	if host == "sourceforge.net" && segs[0] == "projects" {
		segs[0] = "p"
	}
	return host, strings.Join(segs[:n], "/"), true
}

// sameTenant says a and b are on one tenantHosted host under the same project path.
func sameTenant(a, b string) bool {
	ha, pa, oka := tenant(a)
	hb, pb, okb := tenant(b)
	return oka && okb && pa != "" && ha == hb && pa == pb
}

// openPublishing are sites anyone can publish on (mailing-list archives, social networks, blogs, pastes, forums): never a vendor's own
// domain, whatever the record references.
var openPublishing = map[string]bool{
	"seclists.org": true, "openwall.com": true, "openwall.net": true, "marc.info": true, "mail-archive.com": true, "twitter.com": true,
	"x.com": true, "youtube.com": true, "medium.com": true, "reddit.com": true, "stackoverflow.com": true, "pastebin.com": true,
	"wordpress.com": true, "blogspot.com": true, "substack.com": true, "tumblr.com": true, "linkedin.com": true, "facebook.com": true,
	"packetstormsecurity.com": true, "exploit-db.com": true, "huntr.com": true, "huntr.dev": true, "hackerone.com": true,
}

// openHosts are single hosts of an otherwise vendor domain where anyone can publish.
var openHosts = map[string]bool{"sites.google.com": true, "groups.google.com": true, "docs.google.com": true, "gist.github.com": true}

// openLabels are the first labels of hosts where a vendor's domain carries what anyone writes: public bug trackers, forums,
// mailing-list archives (bugzilla.redhat.com, bugs.launchpad.net, community.example.com).
var openLabels = map[string]bool{
	"bugzilla": true, "bugs": true, "bug": true, "issues": true, "issuetracker": true, "jira": true, "forum": true, "forums": true,
	"community": true, "communities": true, "discuss": true, "discourse": true, "discussions": true, "lists": true, "lore": true,
	"mailman": true, "groups": true, "answers": true,
}

// openSegments are path segments of pages where anyone can write, on a vendor's domain or a code host: issues, pull or merge
// requests, discussions, wikis, and commit pages, which carry anyone's comments.
var openSegments = map[string]bool{
	"issues": true, "issue": true, "pull": true, "pulls": true, "merge_requests": true, "discussions": true, "discussion": true,
	"wiki": true, "wikis": true, "commit": true, "comments": true, "forum": true, "forums": true, "show_bug.cgi": true,
	"tickets": true, "ticket": true, "bugs": true, "topic": true, "topics": true,
}

// openPage says anyone can write on the page u: a host or path of openLabels and openSegments.
func openPage(u string) bool {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil {
		return true
	}
	label, _, _ := strings.Cut(strings.ToLower(p.Hostname()), ".")
	if openLabels[label] {
		return true
	}
	for seg := range strings.SplitSeq(strings.ToLower(p.EscapedPath()), "/") {
		if openSegments[seg] {
			return true
		}
	}
	return false
}

// openToAnyone says anyone can publish or write on the page u: a site of openPublishing or openHosts, or an openPage.
func openToAnyone(u string) bool {
	host := HostOf(u)
	return openPublishing[regDomain(host)] || openPublishing[ICANNDomain(host)] || openHosts[host] || openPage(u)
}

// Rereadable says a receiving box can re-read the page u to check a shared quote (it is on a host the CVE record references) and no
// sender can write on it: not a page anyone can publish or write on, and on a site of many projects the project of a reference.
func Rereadable(u string, rec *Record) bool {
	if rec == nil || !rec.hosts[HostOf(u)] || openToAnyone(u) {
		return false
	}
	if h, p, ok := tenant(u); ok {
		return p != "" && rec.tenants[h+"/"+p]
	}
	return true
}

// VendorRule says how the page u is the vendor's own domain for a not affected item, "" when it is not: the registrable domain
// (public suffix list) of u is the CPE vendor's name, the CNA's name, or the registrable domain of one of the CNA's references in
// the CVE record (rec nil: not read). On a site of many projects only the project path of a CNA reference counts; a site anyone can
// publish on never does, nor a page anyone can write on (openPage). A name only counts on a domain registered under a public suffix
// of the ICANN section: a subdomain of a hosting or blog service (gnu.pages.dev, gnu.blogspot.com) is anyone's to take.
func VendorRule(u, cpe string, rec *Record) string {
	host := HostOf(u)
	dom, own := regDomain(host), ICANNDomain(host)
	if dom == "" || own == "" || openToAnyone(u) {
		return ""
	}
	if _, _, ok := tenant(u); ok {
		if rec == nil {
			return ""
		}
		for _, r := range rec.refs {
			if sameTenant(u, r) {
				return "the project of a reference in the CVE record"
			}
		}
		return ""
	}
	name := productid.Norm(domainName(dom))
	if dom != own { // under a hosting service's suffix: only a reference of the record makes it the vendor's
		name = ""
	}
	if v := cpeVendor(cpe); v != "" && name != "" && name == productid.Norm(v) {
		return "the product vendor's domain"
	}
	if rec == nil {
		return ""
	}
	if rec.cna != "" && name != "" && name == productid.Norm(rec.cna) {
		return "the domain of the CVE record's CNA"
	}
	for _, r := range rec.refs {
		if h := HostOf(r); h != "" && regDomain(h) == dom {
			return "the domain of a reference in the CVE record"
		}
	}
	return ""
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

// domainName is a registrable domain without its public suffix ("example.co.uk" -> "example").
func domainName(dom string) string {
	suffix, _ := publicsuffix.PublicSuffix(dom)
	return strings.TrimSuffix(strings.TrimSuffix(dom, suffix), ".")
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
