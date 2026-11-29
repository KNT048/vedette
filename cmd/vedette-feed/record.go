package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/knt048/vedette/core/productid"
)

// recordBase is the CVE Program's public repository of CVE records (CVE JSON 5), the source the box's own "CVE records" feed reads.
const recordBase = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"

// recordURL is the address of one CVE's record file: <base>/<year>/<number/1000>xxx/<CVE>.json ("CVE-2024-3400" -> 2024/3xxx).
func recordURL(cve string) string {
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

// cveRecord is what the aggregator reads of a CVE record: the text of its CNA and ADP containers (each description, solution and
// workaround one line, as the box's own record text is), the CNA's short name and the CNA's references.
type cveRecord struct {
	cnaText string
	adpText string
	cna     string
	refs    []string
}

type rawRecord struct {
	Meta struct {
		ID       string `json:"cveId"`
		State    string `json:"state"`
		Assigner string `json:"assignerShortName"`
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

// parseRecord reads a published CVE record of cve; ok false for anything else (another CVE, a rejected or reserved record, a file
// that is not a record).
func parseRecord(data, cve string) (cveRecord, bool) {
	var raw rawRecord
	if json.Unmarshal([]byte(data), &raw) != nil || raw.Meta.ID != cve || raw.Meta.State != "PUBLISHED" {
		return cveRecord{}, false
	}
	rec := cveRecord{cnaText: raw.Containers.CNA.text(), cna: raw.Containers.CNA.Provider.ShortName}
	if rec.cna == "" {
		rec.cna = raw.Meta.Assigner
	}
	var adp []string
	for _, c := range raw.Containers.ADP {
		adp = append(adp, c.text())
	}
	rec.adpText = strings.Join(adp, "\n")
	for _, r := range raw.Containers.CNA.References {
		if len(rec.refs) < 500 {
			rec.refs = append(rec.refs, r.URL)
		}
	}
	return rec, true
}

// ownerHosted are code-hosting sites where every project has its own owner path: a page there is a vendor's own only under the same
// owner (github.com/<owner>/...) as a reference of the CNA.
var ownerHosted = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "codeberg.org": true, "sourceforge.net": true, "gitee.com": true,
	"launchpad.net": true,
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

// vendorRule says how the page u is the vendor's own domain for a not affected item, "" when it is not: the registrable domain
// (public suffix list) of u is the CPE vendor's name, the CNA's name, or the registrable domain of one of the CNA's references in
// the CVE record (rec nil: not read). On a code-hosting site only the same owner path as a CNA reference counts; a site anyone can
// publish on never does.
func vendorRule(u, cpe string, rec *cveRecord) string {
	host, owner := hostOwner(u)
	dom := regDomain(host)
	if dom == "" || openPublishing[dom] || openHosts[host] {
		return ""
	}
	if ownerHosted[dom] {
		if rec == nil || owner == "" {
			return ""
		}
		for _, r := range rec.refs {
			if h, o := hostOwner(r); h == host && strings.EqualFold(o, owner) {
				return "the project of a reference in the CVE record"
			}
		}
		return ""
	}
	name := productid.Norm(domainName(dom))
	if v := cpeVendor(cpe); v != "" && name == productid.Norm(v) {
		return "the product vendor's domain"
	}
	if rec == nil {
		return ""
	}
	if rec.cna != "" && name == productid.Norm(rec.cna) {
		return "the domain of the CVE record's CNA"
	}
	for _, r := range rec.refs {
		if h, _ := hostOwner(r); h != "" && regDomain(h) == dom {
			return "the domain of a reference in the CVE record"
		}
	}
	return ""
}

// hostOwner is the lower-case host of an address and the first segment of its path.
func hostOwner(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", ""
	}
	seg, _, _ := strings.Cut(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), seg
}

func hostOf(raw string) string {
	h, _ := hostOwner(raw)
	return h
}

// regDomain is a host's registrable domain ("security.example.co.uk" -> "example.co.uk"), "" when it has none.
func regDomain(host string) string {
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return d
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
