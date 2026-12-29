package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/cvereadings"
	"github.com/knt048/vedette/core/productid"
)

// PackProduct is a product a CVE pack and CISA's list name, as a box's catalogue names it (CatalogueProduct), with one CVE that names
// it: the feed run's view of the catalogue, without a box's database.
type PackProduct struct {
	CatalogueProduct
	Example string
	// About is the start of that CVE's description: what the product is, in the record's words.
	About string
}

// packAbout bounds the description kept of a CVE (bytes).
const packAbout = 300

// CVEText is the start of a CVE's description as PackProducts keeps one, "" for a CVE the catalogue does not hold.
func (s *Store) CVEText(ctx context.Context, cve string) (string, error) {
	var text string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT substr(description, 1, ?) FROM feeds_cve WHERE cve = ?`, packAbout, cve).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return text, err
}

// PackProducts are the products the parts of a pack and the exploited list name (parts: one reader per file of m, in m's order), each
// once, with its CVE counts, sorted: what CatalogueProducts answers on a box that loaded both parts. The CVE records were read by the
// box's reader when the pack was built, and NVD's names are split as the catalogue splits them. readings are the CVE readings of the
// release before: the products they name are offered as the box offers them.
func PackProducts(ctx context.Context, m PackManifest, parts []io.Reader, kev []Vuln, readings []cvereadings.Reading) ([]PackProduct, error) {
	if len(parts) != len(m.Files) {
		return nil, packBad("a part is missing")
	}
	listed := map[string]bool{}
	for _, v := range kev {
		listed[v.CVE] = true
	}
	type key struct {
		vendor, product string
		record, kev     bool
	}
	cves := map[key]map[string]bool{}
	about := map[string]string{}
	say := func(cve, text string) {
		if about[cve] == "" {
			about[cve] = strings.ToValidUTF8(text[:min(len(text), packAbout)], "")
		}
	}
	add := func(k key, cve string) {
		if k.vendor == "" || k.product == "" || k.vendor == "wordpressplugin" || k.vendor == "wordpresstheme" {
			return
		}
		if cves[k] == nil {
			cves[k] = map[string]bool{}
		}
		cves[k][cve] = true
	}
	for i, f := range m.Files {
		err := readPackPart(parts[i], f, 0, nil, func(l packLine, _ int) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			switch {
			case l.NVD != nil && !strings.EqualFold(l.NVD.Status, "Rejected"):
				say(l.NVD.CVE, l.NVD.Description)
				for _, a := range l.NVD.Affected {
					_, v, p := cpeParts(a.CPE)
					add(key{vendor: clipBytes(v), product: clipBytes(p)}, l.NVD.CVE)
				}
			case l.Record != nil && l.Record.State != RecordRejected:
				say(l.Record.CVE, l.Record.Description)
				for _, r := range l.Record.Ranges {
					add(key{vendor: clipBytes(r.Vendor), product: clipBytes(r.Product), record: r.CPE == ""}, l.Record.CVE)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	for _, r := range readings {
		for _, x := range readingRows(r) {
			add(key{vendor: x.Vendor, product: x.Product, record: x.CPE == ""}, r.CVE)
		}
	}
	for _, v := range kev {
		add(key{vendor: v.Vendor, product: v.Product, record: true, kev: true}, v.CVE)
	}
	out := make([]PackProduct, 0, len(cves))
	for k, set := range cves {
		p := PackProduct{CatalogueProduct: CatalogueProduct{Vendor: k.vendor, Product: k.product, Record: k.record, Kev: k.kev, CVEs: len(set)}}
		for cve := range set {
			if listed[cve] {
				p.Exploited++
			}
			if p.Example == "" || cmp.Or(boolOrder(listed[cve], listed[p.Example]), cveOrder(cve, p.Example)) < 0 {
				p.Example = cve
			}
		}
		p.About = about[p.Example]
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b PackProduct) int {
		return cmp.Or(strings.Compare(productid.Key(a.Vendor, a.Product), productid.Key(b.Vendor, b.Product)), strings.Compare(a.Vendor, b.Vendor),
			strings.Compare(a.Product, b.Product), boolOrder(b.Record, a.Record), boolOrder(b.Kev, a.Kev))
	})
	return out, nil
}

// boolOrder puts true before false.
func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// cveOrder orders two CVE ids by year, then number.
func cveOrder(a, b string) int {
	num := func(s string) int {
		n, _ := strconv.Atoi(s)
		return n
	}
	if len(a) < 10 || len(b) < 10 {
		return strings.Compare(a, b)
	}
	return cmp.Or(num(a[4:8])-num(b[4:8]), num(a[9:])-num(b[9:]))
}
