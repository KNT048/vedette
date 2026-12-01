package findings

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
)

// Package metadata identifies a vendor's own package. A package a vendor builds in its own repository (a database server from the
// vendor's apt repository) is named by no catalogue and no distribution: its line keeps its package name as vendor and product, so no
// CVE record reaches it. Its package database still says who made it: the domain of its maintainer's address, the hosts of its
// homepage and of the repository it came from (inventory's pkg_meta, core/observe PkgMeta). Feeds' identity index (feeds INV-42)
// joins those domains with the CVE Program's numbering authorities (CNAs) and the products their own records name, and proposes the
// candidates (ServiceConfig.Makers). The rule here takes one of them as the line's product, or none:
//
//   - only for a package its device's distribution did not build: never one whose origin is the distribution (pkg_meta's origin), nor
//     one the distribution's release form or data speaks for (swInfo.pkgBuilt), nor one with a CPE or a catalogue name of its own;
//   - the metadata must point at exactly one CNA (the vendor); a domain names a vendor, never a product;
//   - the product is one of that CNA's own products whose name the package's name spells (Fit at least 0) and that leaves no word of
//     the package's name unexplained: a word left is allowed only when it is a label of a domain that pointed at the vendor, a word
//     of the vendor's name ("org" of mongodb-org-server when mongodb.org pointed at it) or an edition word (editionWords). So an
//     add-on, a client or a documentation package ("-doc", "-dev", "-client") of the vendor never takes the product's CVEs: those
//     words name another package;
//   - the most specific such product wins (the largest Fit), when it is the only one; a tie or no fit goes to the customer's AI with
//     the index's products as candidates (aiidentity.go), and with no AI the line stays unidentified (identity none).
//
// A person's "Not this product" holds per package name and CNA, on every device (fnd_identity kind rejected, publisher
// metaPublisher). The identity is computed from the index each time findings reads a device, so it follows the index as it changes
// (the binary's adapter keeps the answers for one state of the index).
//
// The identity is weak: package metadata is self-declared (any package may name any maintainer or homepage). It may open a finding
// (a version inside the product's affected range), labelled with what it rests on; it never makes a pair "not affected" and asks
// nothing: whatever else the product's rows say decides nothing (devMatch.aiGuard, the same guard as the AI's choice), and the
// coverage counts such a pair undecided with the cause identity_unproven. The closing gate never reads it as the line's product,
// until a person confirms it for one line ("Confirm product", confirmidentity.go): for that line, while its package reads as it did
// then, the product is the line's own.

// IdentityMetadata is the identity method of a line whose product its package metadata gave (Software.AIProduct with this Method).
const IdentityMetadata = "metadata"

// metaPublisher is the publisher part of the name a person's word on a metadata identity is stored under (fnd_identity): the CNA the
// metadata pointed at, marked so that it never meets a publisher the AI's identification cleans (IdentityKey has no ':').
func metaPublisher(cna string) string { return "cna:" + cna }

// MakerQuery is what one line's package says about who made it, as feeds' identity index reads it (feeds IdentityQuery).
type MakerQuery struct {
	Package string // the package's name (the line's product)
	Source  string // its source package's name, "" when not known
	Maint   string // the domain of its maintainer's address
	Home    string // the host of its homepage
	Repo    string // the host of the repository its installed version came from
	Label   string // the rpm Vendor tag, else the apt archive's Origin label
}

// MakerAnswer is the index's candidates for one query (feeds IdentityAnswer).
type MakerAnswer struct {
	Vendors []MakerVendor
}

// MakerVendor is one CNA a package's metadata points at.
type MakerVendor struct {
	CNA          string // the CNA's short name
	Organization string // its organization name, "" when not known
	// Signals are the fields of the package that point at it and the registrable domain of each ("" for a label).
	Signals  []MakerSignal
	Products []MakerProduct
}

// MakerSignal is one field of the package that points at a CNA (feeds IdentitySignal).
type MakerSignal struct{ Field, Domain string }

// MakerProduct is one product the CNA's own records name (feeds IdentityProduct).
type MakerProduct struct {
	Vendor, Product string // the record rows' vendor and product key
	// CPE is a CPE 2.3 name of the product: the one the record rows give, else the name the catalogue knows the record's product by
	// (feeds MatchName); "" when neither.
	CPE     string
	Records int // the CNA's stored records naming it
	Fit     int // how many words of the package's name beyond the vendor's own the product's name spells in a row; -1: none
	Left    []string
}

// Makers proposes, for each query of qs (in order), who made the package (the binary's adapter over feeds' identity index). nil: no
// identity from package metadata.
type Makers func(ctx context.Context, qs []MakerQuery) ([]MakerAnswer, error)

// SetMakers sets the door to the identity index (the binary sets it once while wiring, before serving).
func (s *Service) SetMakers(m Makers) { s.cfg.Makers = m }

// metaTie is what a line's metadata proposes when it names no single product: the vendors it points at, as the AI is told, and their
// products as the AI's candidates.
type metaTie struct {
	maker string
	cands []CatalogueProduct
}

// metaQueryOf is the index query of line s (read as in), when its metadata may identify it (see the top of this file).
func metaQueryOf(s Software, in swInfo) (MakerQuery, bool) {
	m := s.Meta
	if s.Guess || s.CPE != "" || in.hasCPE || in.pkgBuilt() || s.builtBy() != "agent" || m.Origin == observe.OriginDistribution ||
		s.PkgOrigin == observe.OriginDistribution {
		return MakerQuery{}, false
	}
	if m.Maint == "" && m.Home == "" && m.Repo == "" && m.Vendor == "" && m.Archive == "" {
		return MakerQuery{}, false
	}
	if len(cpeAliases[identity{vendor: productid.Norm(s.Vendor), product: productid.Norm(s.Product)}]) > 0 {
		return MakerQuery{}, false // the catalogue names it
	}
	pkg := strings.TrimSpace(cmpNonEmpty(s.Product, s.Display))
	if pkg == "" {
		return MakerQuery{}, false
	}
	return MakerQuery{Package: pkg, Source: strings.TrimSpace(s.PkgSource), Maint: m.Maint, Home: m.Home, Repo: m.Repo,
		Label: cmpNonEmpty(m.Vendor, m.Archive)}, true
}

// metaChoice is the product the metadata gives line q (an AIProduct of Method IdentityMetadata), or, when it names none, what the AI
// is offered (nil when the metadata points at no vendor). rejected is the person's "Not this product" per name (identities.rejected).
func metaChoice(q MakerQuery, ans MakerAnswer, rejected map[nameKey]map[string]bool) (*AIProduct, *metaTie) {
	if len(ans.Vendors) == 0 {
		return nil, nil
	}
	if len(ans.Vendors) == 1 {
		v := ans.Vendors[0]
		no := rejected[nameKey{metaPublisher(v.CNA), q.Package}]
		own := vendorWords(v)
		var best []MakerProduct
		for _, p := range v.Products {
			if no[productid.NormKey(p.Vendor, p.Product)] || p.Fit < 0 || slices.ContainsFunc(p.Left, func(w string) bool { return !own[w] && !editionWords[w] }) {
				continue
			}
			switch {
			case len(best) == 0 || p.Fit > best[0].Fit:
				best = []MakerProduct{p}
			case p.Fit == best[0].Fit:
				best = append(best, p)
			}
		}
		if len(best) == 1 {
			p := best[0]
			return &AIProduct{Method: IdentityMetadata, Vendor: p.Vendor, Product: p.Product, Record: true, CPE: p.CPE,
				Title: titleOf(CatalogueProduct{Vendor: p.Vendor, Product: p.Product}), Publisher: metaPublisher(v.CNA), Name: q.Package,
				Basis: metaBasis(v)}, nil
		}
	}
	tie := &metaTie{maker: makerText(ans.Vendors)}
	type ranked struct {
		p    CatalogueProduct
		fit  int
		left int
		recs int
	}
	var all []ranked
	seen := map[string]bool{}
	for _, v := range ans.Vendors {
		no := rejected[nameKey{metaPublisher(v.CNA), q.Package}]
		for _, p := range v.Products {
			if no[productid.NormKey(p.Vendor, p.Product)] {
				continue
			}
			c := CatalogueProduct{Vendor: p.Vendor, Product: p.Product, Record: true, CVEs: p.Records}
			if cv, cp, ok := cpeVendorProduct(p.CPE); ok { // the names the matcher reads both the record's rows and NVD's by
				c = CatalogueProduct{Vendor: cv, Product: cp, CVEs: p.Records}
			}
			if seen[c.key()] {
				continue
			}
			seen[c.key()] = true
			all = append(all, ranked{p: c, fit: p.Fit, left: len(p.Left), recs: p.Records})
		}
	}
	slices.SortStableFunc(all, func(a, b ranked) int {
		return cmp.Or(cmp.Compare(b.fit, a.fit), cmp.Compare(a.left, b.left), cmp.Compare(b.recs, a.recs), strings.Compare(a.p.key(), b.p.key()))
	})
	for i, r := range all {
		if i == identityCandidateMax {
			break
		}
		tie.cands = append(tie.cands, r.p)
	}
	return nil, tie
}

// editionWords are the words of a package name that name an edition of the product, not another product: CPE 2.3 writes them in a
// product's edition attribute, never in its product name ("vault-enterprise" is Vault's enterprise edition). Measured on public vendor
// repositories (HashiCorp, Percona, ClickHouse, Wazuh, Microsoft, InfluxData, Fluent Bit, Tailscale, Caddy package indexes): the one
// word left unexplained most often on a package that otherwise names its product. Debian Policy's package suffixes (-dev, -doc,
// -dbg, -data, -common) and component words (client, agent, server, tools) are not: they name another package than the product.
var editionWords = map[string]bool{"enterprise": true}

// vendorWords are the words that name vendor v and never a part of its products: the labels of the domains that pointed at it, the
// words of its organization's name and its short name.
func vendorWords(v MakerVendor) map[string]bool {
	out := map[string]bool{v.CNA: true}
	for _, sg := range v.Signals {
		for _, l := range strings.Split(sg.Domain, ".") {
			if l != "" {
				out[l] = true
			}
		}
	}
	for _, w := range strings.FieldsFunc(strings.ToLower(v.Organization), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		out[w] = true
	}
	return out
}

// metaFields names a signal's field as the evidence says it.
var metaFields = map[string]string{"maintainer": "maintainer address", "homepage": "homepage", "repository": "repository", "label": "archive or vendor label"}

// metaBasis says, for the evidence of a finding, which of the package's fields pointed at vendor v, by domain ("The package's
// maintainer address (mongodb.com) and homepage and repository (mongodb.org) point at MongoDB, Inc., ..."); a label counts only when
// no domain did.
func metaBasis(v MakerVendor) string {
	var domains []string
	fields := map[string][]string{}
	for _, sg := range v.Signals {
		if sg.Domain == "" {
			continue
		}
		if fields[sg.Domain] == nil {
			domains = append(domains, sg.Domain)
		}
		if f := cmpNonEmpty(metaFields[sg.Field], sg.Field); !slices.Contains(fields[sg.Domain], f) {
			fields[sg.Domain] = append(fields[sg.Domain], f)
		}
	}
	var parts []string
	for _, d := range domains {
		parts = append(parts, strings.Join(fields[d], " and ")+" ("+d+")")
	}
	if len(parts) == 0 {
		parts = []string{metaFields["label"]}
	}
	return oneLine("The package's "+joinAnd(parts)+" point at "+cmpNonEmpty(v.Organization, v.CNA)+", whose CVE records name this product.", 300)
}

// makerText is the vendors a package's metadata points at, as the AI is told who published it ("MongoDB, Inc. (mongodb.com)").
func makerText(vs []MakerVendor) string {
	var out []string
	for _, v := range vs {
		var ds []string
		for _, sg := range v.Signals {
			if sg.Domain != "" && !slices.Contains(ds, sg.Domain) {
				ds = append(ds, sg.Domain)
			}
		}
		t := cmpNonEmpty(v.Organization, v.CNA)
		if len(ds) > 0 {
			t += " (" + strings.Join(ds, ", ") + ")"
		}
		out = append(out, t)
	}
	return clipRunes(strings.Join(out, " or "), 200)
}

func joinAnd(parts []string) string {
	switch len(parts) {
	case 0:
		return "metadata"
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// cpeVendorProduct is the vendor and product of a CPE 2.3 name, ok false when it is none or names no single product.
func cpeVendorProduct(s string) (vendor, product string, ok bool) {
	if s == "" {
		return "", "", false
	}
	c, err := ParseCPE(s)
	if err != nil {
		return "", "", false
	}
	v, okV := c.Vendor.Literal()
	p, okP := c.Product.Literal()
	return v, p, okV && okP && v != "" && p != ""
}

// withMetaProducts gives each line of sws (a device of operating system osName) the product its package metadata names
// (Software.AIProduct of Method IdentityMetadata), or the tie the AI is asked about; changed says whether any line got either. The
// caller copies sws first.
func (s *Service) withMetaProducts(ctx context.Context, sws []Software, osName string, ids *identities) (changed bool, err error) {
	if s.cfg.Makers == nil {
		return false, nil
	}
	var qs []MakerQuery
	var at []int
	for i, sw := range sws {
		if sw.Meta.IsZero() {
			continue
		}
		if q, ok := metaQueryOf(sw, newSWInfo(sw, osName)); ok {
			qs, at = append(qs, q), append(at, i)
		}
	}
	if len(qs) == 0 {
		return false, nil
	}
	answers, err := s.cfg.Makers(ctx, qs)
	if err != nil {
		return false, err
	}
	for k, i := range at {
		if k >= len(answers) {
			break
		}
		p, tie := metaChoice(qs[k], answers[k], ids.rejected)
		if p != nil {
			p.meta = metaHash(qs[k], p)
		}
		if p != nil || tie != nil {
			sws[i].AIProduct, sws[i].metaTie, changed = p, tie, true
		}
	}
	return changed, nil
}
