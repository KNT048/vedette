package findings

import (
	"encoding/json"
	"slices"
	"strings"
)

// A vendor's machine-readable statements about a CVE, read as the closing gate's proofs. A CSAF 2.0 advisory states, per product id,
// a product_status (fixed, first_fixed, known_not_affected; known_affected, first_affected, last_affected); an OpenVEX document states,
// per statement, a status of the products it lists (not_affected, fixed, affected). A status speaks for this installation only when the
// product it names is identified by a CPE whose vendor and product are a name the catalogue gives this product (its NVD names, or its own
// name), at a version the installation can be compared with, and with no platform the CPE pins: a purl, a product name alone or a CPE of
// another product identify nothing here (fail closed). Each status is a Proof with its scope (the vendor's own build, every platform, the
// version or range stated) and goes through Gate with the affected statements of the same document: a not-affected status closes only
// when Gate proves it, and only on the vendor's own document (FetchedPage.Vendor); an affected one opens from any page.

// docStatus is one stated status of one identified product version.
type docStatus struct {
	says    Says
	kind    ProofKind // the not-affected kind (fixed: ProofFixedAt, not affected: ProofStatedUnaffected); ProofFixedAt for affected spans
	product ProductRef
	vs      VersionSet
	quote   string
}

// documentVerdict reads page p as a CSAF advisory or an OpenVEX document about cve and decides the installation id from the statuses
// whose product identifies it; ok is false when the page is neither, or states nothing that decides it.
func documentVerdict(p FetchedPage, id CheckID, cve string) (advisoryVerdict, bool) {
	sts, format, publisher := csafStatuses(p.Text, cve)
	if format == 0 {
		sts, format, publisher = vexStatuses(p.Text, cve)
	}
	if len(sts) == 0 {
		return advisoryVerdict{}, false
	}
	in, ok := checkInstallation(id)
	if !ok {
		return advisoryVerdict{}, false
	}
	var ev []Proof
	for _, st := range sts {
		pr := Proof{Kind: st.kind, CVE: cve, Says: st.says, Producer: prodDocument, Quote: st.quote,
			Src:   ProofSource{Format: format, Publisher: publisher, OwnCNA: p.Vendor, Ref: p.URL},
			Scope: Scope{Product: st.product, Origin: OriginSet{Upstream: true}, Versions: st.vs, Platform: PlatformSet{Any: true}}}
		if pr.Scope.Versions.Scheme == "" {
			pr.Scope.Versions.Scheme = in.Version.Scheme
		}
		if st.says == SaysNotAffected && !p.Vendor {
			continue // a third party's document may be wrong or out of date: "not affected" is the vendor's word only
		}
		ev = append(ev, pr)
	}
	// the CVE's exploitation is not known here: read as exploited, so nothing below where the document says the flaw came in closes
	d := Gate(cve, in, ev, nil, true)
	switch d.State {
	case GateAffected:
		return advisoryVerdict{verdict: VerdictAffected, quote: d.By.Quote, url: p.URL}, true
	case GateNotAffected:
		return advisoryVerdict{verdict: VerdictNotAffected, quote: d.By.Quote, url: p.URL}, true
	}
	return advisoryVerdict{}, false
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

// statusOf is the status st for versions vs of product ref: nil when the shape cannot state it (a fix from no version on).
func statusOf(status string, ref ProductRef, vs VersionSet, quote string) *docStatus {
	switch status {
	case "known_affected", "first_affected", "last_affected", "affected":
		return &docStatus{says: SaysAffected, kind: ProofFixedAt, product: ref, vs: vs, quote: quote}
	case "known_not_affected", "not_affected":
		if vs.Every {
			return nil // every version not affected: a product-wide word the scope cannot check against a version
		}
		return &docStatus{says: SaysNotAffected, kind: ProofStatedUnaffected, product: ref, vs: vs, quote: quote}
	case "fixed", "first_fixed":
		// the versions stated fixed, each one: a first fixed release says nothing here of the releases after it on other lines
		var spans []Span
		for _, x := range vs.Exact {
			spans = append(spans, Span{From: x, To: x, ToIncl: true})
		}
		for _, r := range vs.Ranges {
			if r.From == "" {
				return nil
			}
			spans = append(spans, r)
		}
		if len(spans) == 0 {
			return nil
		}
		return &docStatus{says: SaysNotAffected, kind: ProofFixedAt, product: ref, vs: VersionSet{Scheme: vs.Scheme, Ranges: spans}, quote: quote}
	}
	return nil
}

// csafStatuses reads a CSAF 2.0 advisory's statuses of cve for the products its tree identifies by a CPE. format is 0 when doc is no
// CSAF document.
func csafStatuses(doc, cve string) (out []docStatus, format Format, publisher string) {
	var d struct {
		Document *struct {
			CSAFVersion string `json:"csaf_version"`
			Publisher   struct {
				Name string `json:"name"`
			} `json:"publisher"`
		} `json:"document"`
		ProductTree struct {
			Branches         []csafNode        `json:"branches"`
			FullProductNames []csafFullProduct `json:"full_product_names"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE           string              `json:"cve"`
			ProductStatus map[string][]string `json:"product_status"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil || d.Document == nil || d.Document.CSAFVersion == "" {
		return nil, 0, ""
	}
	products := map[string]csafIdentified{}
	for _, b := range d.ProductTree.Branches {
		b.collect("", products)
	}
	for _, f := range d.ProductTree.FullProductNames {
		f.add("", products)
	}
	for _, v := range d.Vulnerabilities {
		if !strings.EqualFold(v.CVE, cve) {
			continue
		}
		for _, status := range slices.Sorted(mapsKeys(v.ProductStatus)) {
			for _, pid := range v.ProductStatus[status] {
				p, ok := products[pid]
				if !ok {
					continue
				}
				if st := statusOf(status, p.ref, p.vs, clipBytes(status+": "+p.name+" ("+p.cpe+")", 400)); st != nil {
					out = append(out, *st)
				}
			}
		}
	}
	return out, FormatCSAF, d.Document.Publisher.Name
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

// csafIdentified is a product id a CPE identifies: its product, the versions stated, the display name and the CPE.
type csafIdentified struct {
	ref       ProductRef
	vs        VersionSet
	name, cpe string
}

func (b csafNode) collect(version string, out map[string]csafIdentified) {
	if b.Category == "product_version" || b.Category == "product_version_range" {
		version = b.Name
	}
	if b.Product != nil {
		b.Product.add(version, out)
	}
	for _, c := range b.Branches {
		c.collect(version, out)
	}
}

// add keeps product f, identified by its helper's CPE, at the version the CPE states, else the version of the branch it is under
// (version: a product_version, or a vers range of a product_version_range).
func (f csafFullProduct) add(version string, out map[string]csafIdentified) {
	if f.ProductID == "" || f.Helper == nil {
		return
	}
	ref, v, every, ok := identifiedAt(f.Helper.CPE)
	if !ok {
		return
	}
	var vs VersionSet
	switch {
	case !every:
		vs = VersionSet{Exact: []string{v}}
	case strings.HasPrefix(strings.ToLower(version), "vers:"):
		for _, r := range versRanges(version, "") {
			if r.start == r.end && r.endIncl {
				vs.Exact = append(vs.Exact, r.start)
				continue
			}
			vs.Ranges = append(vs.Ranges, Span{From: r.start, To: r.end, ToIncl: r.endIncl})
		}
		if len(vs.Exact)+len(vs.Ranges) == 0 {
			return
		}
	case version != "":
		vs = VersionSet{Exact: []string{version}}
	default:
		vs = VersionSet{Every: true}
	}
	out[f.ProductID] = csafIdentified{ref: ref, vs: vs, name: cmpNonEmpty(f.Name, f.ProductID), cpe: f.Helper.CPE}
}

// vexStatuses reads an OpenVEX document's statements about cve for the products a CPE identifies (the product's id, or its cpe23
// identifier). format is 0 when doc is no OpenVEX document.
func vexStatuses(doc, cve string) (out []docStatus, format Format, publisher string) {
	var d struct {
		Context    string `json:"@context"`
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
		return nil, 0, ""
	}
	for _, s := range d.Statements {
		if !strings.EqualFold(vexVulnerability(s.Vulnerability), cve) {
			continue
		}
		for _, p := range s.Products {
			cpe := cmpNonEmpty(p.Identifiers.CPE23, p.ID)
			ref, v, every, ok := identifiedAt(cpe)
			if !ok {
				continue
			}
			vs := VersionSet{Every: true}
			if !every {
				vs = VersionSet{Exact: []string{v}}
			}
			quote := s.Status
			if s.Justification != "" {
				quote += " (" + s.Justification + ")"
			}
			if st := statusOf(s.Status, ref, vs, clipBytes(quote+": "+cpe, 400)); st != nil {
				out = append(out, *st)
			}
		}
	}
	return out, FormatOpenVEX, d.Author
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
