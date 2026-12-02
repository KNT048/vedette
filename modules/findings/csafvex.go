package findings

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/domainfence/proofat"
)

// A vendor's machine-readable statements about a CVE, read as the closing gate's proofs. A CSAF 2.0 advisory states, per product id,
// a product_status (fixed, first_fixed, known_not_affected; known_affected, first_affected, last_affected); an OpenVEX document states,
// per statement, a status of the products it lists (not_affected, fixed, affected). A status speaks for this installation only when the
// product it names is identified by a CPE whose vendor and product are a name the catalogue gives this product (its NVD names, or its own
// name), at a version the installation can be compared with, and with no platform the CPE pins: a purl, a product name alone or a CPE of
// another product identify nothing here (fail closed). Each status is a Proof with its scope (the vendor's own build, every platform, the
// version or range stated) and goes through Gate with the affected statements of the same document. A not-affected status closes only
// when Gate proves it, only from the product vendor's own document (ownDocument), only at versions a strict reading of the document
// states (strictVers), and never while the document says the product is affected somewhere the reader cannot place (a relationship of
// it, a product it names without a CPE). An affected status opens from any page.

// docStatus is one stated status of one identified product version.
type docStatus struct {
	says    Says
	kind    ProofKind // the not-affected kind (fixed: ProofFixedAt, not affected: ProofStatedUnaffected); ProofFixedAt for affected spans
	product ProductRef
	vs      VersionSet
	quote   string
}

// docRead is what a document states about one CVE: its statuses, its format and publisher, the host it says it is published from
// (CSAF: the namespace of a publisher of category vendor; OpenVEX: the document's @id; "" when none), and blocked: an affected status
// the reader cannot place may be about this product, so the document closes nothing.
type docRead struct {
	sts       []docStatus
	format    Format
	publisher string
	origin    string
	blocked   bool
}

// documentVerdict reads page p as a CSAF advisory or an OpenVEX document about cve and decides the installation id from the statuses
// whose product identifies it; ok is false when the page is neither, or states nothing that decides it. vendorDomains are the product
// vendor's registrable domains (ownDocument).
func documentVerdict(p FetchedPage, id CheckID, cve string, vendorDomains []string) (advisoryVerdict, bool) {
	in, ok := checkInstallation(id)
	if !ok {
		return advisoryVerdict{}, false
	}
	r := csafStatuses(p.Text, cve, id, in.Version.Scheme)
	if r.format == 0 {
		r = vexStatuses(p.Text, cve, id)
	}
	if len(r.sts) == 0 {
		return advisoryVerdict{}, false
	}
	// the vendor's own: the address asked for and the one the page was read from after redirects, both on its domain (a redirect
	// from the vendor's site to another never makes that site's document the vendor's)
	own := ownDocument(r.origin, p.URL, id, vendorDomains) && (p.Final == "" || ownDocument(r.origin, p.Final, id, vendorDomains))
	var ev []Proof
	for _, st := range r.sts {
		if st.says == SaysNotAffected && (!own || r.blocked) {
			continue // "not affected" is the product vendor's own word only, and never beside an affected status the reader cannot place
		}
		pr := Proof{Kind: st.kind, CVE: cve, Says: st.says, Producer: prodDocument, Quote: st.quote,
			Src:   ProofSource{Format: r.format, Publisher: r.publisher, OwnCNA: own, Ref: p.URL},
			Scope: Scope{Product: st.product, Origin: OriginSet{Upstream: true}, Versions: st.vs, Platform: PlatformSet{Any: true}}}
		if pr.Scope.Versions.Scheme == "" {
			pr.Scope.Versions.Scheme = in.Version.Scheme
		}
		ev = append(ev, pr)
	}
	// the CVE's exploitation is not known here: read as exploited, so nothing below where the document says the flaw came in closes
	return checkVerdictOf(Gate(cve, in, ev, nil, true), p.URL)
}

// ownDocument says a document published from origin (a host) and read at page is the product vendor's own word on the installation:
//   - the catalogue knows one build of the product at most: a check does not say whose build a device runs (Java's Oracle JDK, Zulu,
//     Temurin, Red Hat's), and each build ships its own parts, so no vendor's document, the product vendor's included, speaks for it;
//   - both hosts are on a registrable domain (the Public Suffix List's, both sections) the vendor's CNA gives in the CVE Program's list
//     (vendorDomains: PossibleChecker.VendorDomains of ownVendors). A subdomain of it is the vendor's; the vendor's name under another
//     top-level domain (f5.zip) or as a label of another domain is not, nor is any host of a vendor the list does not hold;
//   - the page is the vendor's to write (vendorPage): not a page anyone can write on there (a forum, a bug tracker's attachment, a
//     wiki), nor a page of a site of many projects, where a document is its uploader's.
//
// The vendor is the product's as the catalogue and the check name it, never a vendor only the document's CPE names: a build vendor's
// statement about its build (azul:zulu, one of Java's catalogue names) is not about the device's. A vendor-advisory tag on the
// reference is not enough either: any CNA can put it on any page, and a multi-vendor CVE lists every affected vendor's advisory, whose
// statement about the copy of the product it bundles is not about the product.
func ownDocument(origin, page string, id CheckID, vendorDomains []string) bool {
	p, ok := productOfKey(id.Product)
	if !ok || len(p.Builds) > 1 {
		return false
	}
	return ownDomain(origin, vendorDomains) && vendorPage(page, vendorDomains)
}

// vendorPage says the page u is the vendor's own word by its address: on a registrable domain of domains (ownDomain), and not a page
// anyone can publish or write on (communityfeed.OpenToAnyone: a forum, a question site, a wiki, a bug tracker, a hosting service on
// a vendor's domain) nor on a site of many projects (communityfeed.Tenant: a code host, a package registry, a model host), where a
// page is its project's or uploader's, whoever owns the site. The shared feed's aggregator (cmd/vedette-feed, evidence.VendorRule)
// reads the same two tables, and accepts a page only on a site the CNA list or the vendor's own CVE record names; here the domain
// stands, as the hosts vendors publish CSAF and OpenVEX documents on are rarely ones the list names.
func vendorPage(u string, domains []string) bool {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || !ownDomain(p.Hostname(), domains) || communityfeed.OpenToAnyone(u) {
		return false
	}
	_, _, _, tenant := communityfeed.Tenant(u)
	return !tenant
}

// ownDomain says host's registrable domain is one of domains; false for an address, a public suffix or an empty host.
func ownDomain(host string, domains []string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	d, ok := proofat.Registered(h)
	return ok && slices.Contains(domains, d)
}

// webHost is the host of an https or http address, "" for anything else (a urn, a purl, a bare name).
func webHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	return u.Hostname()
}

// prodDocument is the producer of a CSAF or OpenVEX status (documentVerdict).
const prodDocument = "vendor_document"

// checkInstallation is the installation of a check identity as the gate reads it: the product's catalogue names, the vendor's own build
// (a check reads the vendor's advisory, never one of a distribution's builds: askRow), and its version in the product's scheme. false
// when the version alone does not say the release (a stated build) or the product is not in the catalogue.
func checkInstallation(id CheckID) (Installation, bool) {
	p, ok := productOfKey(id.Product)
	if !ok || id.Build != "" || strings.TrimSpace(id.Version) == "" {
		return Installation{}, false
	}
	in := Installation{Origin: Origin{Kind: OriginUpstream}, Version: VersionValue{Scheme: cmpNonEmpty(p.Scheme, SchemeGeneric), Raw: strings.TrimSpace(id.Version)},
		ReleaseLine: id.Line}
	in.Product = append(in.Product, ProductRef{Vendor: p.Vendor, Product: p.Product})
	for _, c := range p.CPEs {
		if !c.Prefix {
			in.Product = append(in.Product, ProductRef{Vendor: c.Vendor, Product: c.Product})
		}
	}
	return in, true
}

// identifiedAt reads a product's CPE (an identification helper, an OpenVEX product id): its product and, when it states one, its version
// (every: "*"). ok is false for anything else than a CPE 2.3 name of an application or operating system with a vendor and a product, and
// for one that pins a platform, an edition or an update the version alone does not carry.
func identifiedAt(cpe string) (ref ProductRef, version string, every, ok bool) {
	if !strings.HasPrefix(cpe, "cpe:2.3:") {
		return ProductRef{}, "", false, false
	}
	c, err := ParseCPE(cpe)
	if err != nil {
		return ProductRef{}, "", false, false
	}
	vendor, okV := c.Vendor.Literal()
	product, okP := c.Product.Literal()
	if !okV || !okP {
		return ProductRef{}, "", false, false
	}
	for _, a := range []Attr{c.Update, c.Edition, c.SWEdition, c.TargetSW, c.TargetHW, c.Other} {
		if a.Kind == Value {
			return ProductRef{}, "", false, false
		}
	}
	ref = ProductRef{Vendor: vendor, Product: product}
	switch c.Version.Kind {
	case Value:
		v, _ := c.Version.Literal()
		return ref, v, false, v != ""
	case Any:
		return ref, "", true, true
	}
	return ProductRef{}, "", false, false
}

// docProduct is a product id a CPE identifies: its product, the versions as an affected statement reads them (open), the versions a
// not-affected statement may state (strict: nil when the document states them in a way the reader does not model), its name and CPE.
type docProduct struct {
	ref       ProductRef
	open      VersionSet
	strict    *VersionSet
	name, cpe string
}

// statusOf is a status of product p: an affected one reads its versions openly, a not-affected one only strictly; nil when the shape
// cannot state it (every version not affected, a fix from no version on, versions the reader does not model).
func statusOf(status string, p docProduct, quote string) *docStatus {
	switch status {
	case "known_affected", "first_affected", "last_affected", "affected":
		return &docStatus{says: SaysAffected, kind: ProofFixedAt, product: p.ref, vs: p.open, quote: quote}
	case "known_not_affected", "not_affected":
		if p.strict == nil {
			return nil // every version, or versions not read strictly: a product-wide word the scope cannot check against a version
		}
		return &docStatus{says: SaysNotAffected, kind: ProofStatedUnaffected, product: p.ref, vs: *p.strict, quote: quote}
	case "fixed", "first_fixed":
		if p.strict == nil {
			return nil
		}
		// the versions stated fixed, each one: a first fixed release says nothing here of the releases after it on other lines
		var spans []Span
		for _, x := range p.strict.Exact {
			spans = append(spans, Span{From: x, To: x, ToIncl: true})
		}
		spans = append(spans, p.strict.Ranges...) // strictVers gives no range without a start
		if len(spans) == 0 {
			return nil
		}
		return &docStatus{says: SaysNotAffected, kind: ProofFixedAt, product: p.ref, vs: VersionSet{Scheme: p.strict.Scheme, Ranges: spans}, quote: quote}
	}
	return nil
}

// affectedStatus says status is one of the statuses that state a product affected.
func affectedStatus(status string) bool {
	switch status {
	case "known_affected", "first_affected", "last_affected", "affected":
		return true
	}
	return false
}

// strictVers reads a vers range ("vers:generic/>=1.25.0|<1.27.0", "vers:generic/1.26.1|1.26.2") as the versions a not-affected
// statement states, in the product's scheme: only exact versions and ranges with an included start and an end, every bound after the
// one before. Anything it does not model refuses the whole range: an exclusive start, an excluded or a "=" version, a wildcard, an
// unknown operator, a range with no start or no end, constraints out of order, or a vers scheme the product's versions are not
// compared in (only generic and semver, for a product numbered in plain dotted versions).
func strictVers(vers, scheme string) (*VersionSet, bool) {
	head, body, ok := strings.Cut(strings.TrimSpace(vers), "/")
	vs := strings.ToLower(strings.TrimPrefix(strings.ToLower(head), "vers:"))
	if !ok || !strings.HasPrefix(strings.ToLower(head), "vers:") || scheme != SchemeGeneric || vs != "generic" && vs != "semver" {
		return nil, false
	}
	out := &VersionSet{Scheme: scheme}
	last, start := "", ""
	after := func(x string) bool { // x is after the last bound read
		if last == "" {
			return true
		}
		c, ok := compareIn(scheme, x, last)
		return ok && c > 0
	}
	for _, c := range strings.Split(body, "|") {
		c = strings.TrimSpace(c)
		var op, x string
		switch {
		case strings.HasPrefix(c, ">="), strings.HasPrefix(c, "<="):
			op, x = c[:2], c[2:]
		case strings.HasPrefix(c, "<"):
			op, x = "<", c[1:]
		default:
			x = c
		}
		x = strings.TrimSpace(x)
		if x == "" || strings.ContainsAny(x, "<>=!*~^ ") {
			return nil, false
		}
		switch {
		case op == ">=" && start == "" && after(x):
			start, last = x, x
		case (op == "<" || op == "<=") && start != "" && after(x):
			out.Ranges = append(out.Ranges, Span{From: start, To: x, ToIncl: op == "<="})
			start, last = "", x
		case op == "" && start == "" && after(x):
			out.Exact, last = append(out.Exact, x), x
		default:
			return nil, false
		}
	}
	if start != "" || len(out.Ranges)+len(out.Exact) == 0 {
		return nil, false
	}
	return out, true
}

// csafStatuses reads a CSAF 2.0 advisory's statuses of cve for the products its tree identifies by a CPE (scheme: the installation's
// version scheme, for strictVers). format is 0 when doc is no CSAF document. A product id defined twice identifies nothing. A
// relationship's product (a product installed on a platform, a component of another) speaks for the products it refers to: its affected
// status is theirs, and a relationship that is affected or has no status keeps their not-affected status from closing. An affected
// status of a product the reader cannot identify whose name names this product (id) blocks the document's not-affected verdicts.
func csafStatuses(doc, cve string, id CheckID, scheme string) docRead {
	var d struct {
		Document *struct {
			CSAFVersion string `json:"csaf_version"`
			Publisher   struct {
				Name      string `json:"name"`
				Category  string `json:"category"`
				Namespace string `json:"namespace"`
			} `json:"publisher"`
		} `json:"document"`
		ProductTree struct {
			Branches         []csafNode        `json:"branches"`
			FullProductNames []csafFullProduct `json:"full_product_names"`
			Relationships    []struct {
				ProductReference string          `json:"product_reference"`
				RelatesTo        string          `json:"relates_to_product_reference"`
				FullProductName  csafFullProduct `json:"full_product_name"`
			} `json:"relationships"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE           string              `json:"cve"`
			ProductStatus map[string][]string `json:"product_status"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil || d.Document == nil || d.Document.CSAFVersion == "" {
		return docRead{}
	}
	pub := d.Document.Publisher
	r := docRead{format: FormatCSAF, publisher: pub.Name}
	if pub.Category == "vendor" {
		r.origin = webHost(pub.Namespace)
	}
	t := csafTree{scheme: scheme, products: map[string]docProduct{}, names: map[string]string{}, seen: map[string]int{}}
	for _, b := range d.ProductTree.Branches {
		b.collect("", &t)
	}
	for _, f := range d.ProductTree.FullProductNames {
		t.add(f, "")
	}
	rels := map[string][]string{} // relationship id -> the identified products it refers to
	for _, rel := range d.ProductTree.Relationships {
		rid := rel.FullProductName.ProductID
		if rid == "" {
			continue
		}
		t.seen[rid]++
		t.names[rid] = rel.FullProductName.Name
		for _, ref := range []string{rel.ProductReference, rel.RelatesTo} {
			if _, ok := t.products[ref]; ok && t.seen[ref] == 1 {
				rels[rid] = append(rels[rid], ref)
			}
		}
	}
	for pid, n := range t.seen {
		if n > 1 { // CSAF requires unique ids: one defined twice identifies nothing
			delete(t.products, pid)
			delete(rels, pid)
		}
	}
	for _, v := range d.Vulnerabilities {
		if !strings.EqualFold(v.CVE, cve) {
			continue
		}
		stated := map[string]bool{} // every id the vulnerability gives a status
		held := map[string]bool{}   // identified products a relationship of which is affected or has no status
		for _, ids := range v.ProductStatus {
			for _, pid := range ids {
				stated[pid] = true
			}
		}
		for rid, refs := range rels {
			affected := false
			for status, ids := range v.ProductStatus {
				affected = affected || affectedStatus(status) && slices.Contains(ids, rid)
			}
			if affected || !stated[rid] {
				for _, ref := range refs {
					held[ref] = true
				}
			}
		}
		for _, status := range slices.Sorted(mapsKeys(v.ProductStatus)) {
			for _, pid := range v.ProductStatus[status] {
				var ps []docProduct
				if p, ok := t.products[pid]; ok {
					ps = append(ps, p)
				}
				for _, ref := range rels[pid] {
					if affectedStatus(status) { // a relationship's affected status is its products'; its not-affected status says nothing
						ps = append(ps, t.products[ref])
					}
				}
				if len(ps) == 0 && affectedStatus(status) && mentionsProduct(t.names[pid], id) {
					r.blocked = true // affected, about a product the document names as this one without a CPE
				}
				for _, p := range ps {
					if !affectedStatus(status) && held[pid] {
						continue
					}
					if st := statusOf(status, p, clipBytes(status+": "+p.name+" ("+p.cpe+")", 400)); st != nil {
						r.sts = append(r.sts, *st)
					}
				}
			}
		}
	}
	return r
}

type csafFullProduct struct {
	ProductID string `json:"product_id"`
	Name      string `json:"name"`
	Helper    *struct {
		CPE string `json:"cpe"`
	} `json:"product_identification_helper"`
}

type csafNode struct {
	Category string           `json:"category"`
	Name     string           `json:"name"`
	Branches []csafNode       `json:"branches"`
	Product  *csafFullProduct `json:"product"`
}

// csafTree is what a CSAF product tree defines: the products a CPE identifies, every product's name, and how often each id is defined.
type csafTree struct {
	scheme   string
	products map[string]docProduct
	names    map[string]string
	seen     map[string]int
}

func (b csafNode) collect(version string, t *csafTree) {
	if b.Category == "product_version" || b.Category == "product_version_range" {
		version = b.Name
	}
	if b.Product != nil {
		t.add(*b.Product, version)
	}
	for _, c := range b.Branches {
		c.collect(version, t)
	}
}

// add keeps product f, identified by its helper's CPE, at the version the CPE states, else the version of the branch it is under
// (version: a product_version, or a vers range of a product_version_range).
func (t *csafTree) add(f csafFullProduct, version string) {
	if f.ProductID == "" {
		return
	}
	t.seen[f.ProductID]++
	t.names[f.ProductID] = f.Name
	if f.Helper == nil {
		return
	}
	ref, v, every, ok := identifiedAt(f.Helper.CPE)
	if !ok {
		return
	}
	p := docProduct{ref: ref, name: cmpNonEmpty(f.Name, f.ProductID), cpe: f.Helper.CPE}
	switch {
	case !every:
		p.open = VersionSet{Exact: []string{v}}
		p.strict = &VersionSet{Exact: []string{v}}
	case strings.HasPrefix(strings.ToLower(version), "vers:"):
		for _, r := range versRanges(version, "") {
			if r.start == r.end && r.endIncl {
				p.open.Exact = append(p.open.Exact, r.start)
				continue
			}
			p.open.Ranges = append(p.open.Ranges, Span{From: r.start, To: r.end, ToIncl: r.endIncl})
		}
		if len(p.open.Exact)+len(p.open.Ranges) == 0 {
			p.open = VersionSet{Every: true} // a range the open reading cannot place: every version may be affected
		}
		p.strict, _ = strictVers(version, t.scheme)
	case version != "":
		p.open = VersionSet{Exact: []string{version}}
		p.strict = &VersionSet{Exact: []string{version}}
	default:
		p.open = VersionSet{Every: true}
	}
	t.products[f.ProductID] = p
}

// vexStatuses reads an OpenVEX document's statements about cve for the products a CPE identifies (the product's cpe23 identifier, or
// its id). format is 0 when doc is no OpenVEX document. An affected statement of a product the reader cannot identify whose id names
// this product (id) blocks the document's not-affected verdicts.
func vexStatuses(doc, cve string, id CheckID) docRead {
	var d struct {
		Context    string `json:"@context"`
		ID         string `json:"@id"`
		Author     string `json:"author"`
		Statements []struct {
			Vulnerability json.RawMessage `json:"vulnerability"`
			Products      []struct {
				ID          string `json:"@id"`
				Identifiers struct {
					CPE23 string `json:"cpe23"`
				} `json:"identifiers"`
			} `json:"products"`
			Status        string `json:"status"`
			Justification string `json:"justification"`
		} `json:"statements"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil || !strings.Contains(strings.ToLower(d.Context), "openvex") {
		return docRead{}
	}
	r := docRead{format: FormatOpenVEX, publisher: d.Author, origin: webHost(d.ID)}
	for _, s := range d.Statements {
		if !strings.EqualFold(vexVulnerability(s.Vulnerability), cve) {
			continue
		}
		for _, p := range s.Products {
			cpe := cmpNonEmpty(p.Identifiers.CPE23, p.ID)
			ref, v, every, ok := identifiedAt(cpe)
			if !ok {
				if affectedStatus(s.Status) && mentionsProduct(p.ID, id) {
					r.blocked = true
				}
				continue
			}
			dp := docProduct{ref: ref, open: VersionSet{Every: true}, cpe: cpe}
			if !every {
				dp.open = VersionSet{Exact: []string{v}}
				dp.strict = &VersionSet{Exact: []string{v}}
			}
			quote := s.Status
			if s.Justification != "" {
				quote += " (" + s.Justification + ")"
			}
			if st := statusOf(s.Status, dp, clipBytes(quote+": "+cpe, 400)); st != nil {
				r.sts = append(r.sts, *st)
			}
		}
	}
	return r
}

// vexVulnerability is the CVE an OpenVEX statement is about: its vulnerability's name, or the string itself (older documents).
func vexVulnerability(raw json.RawMessage) string {
	var name string
	if json.Unmarshal(raw, &name) == nil {
		return name
	}
	var v struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.Name
}
