package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// ProductEnds is every upper bound the rows of one CVE state for one product, whatever source and notation they come in: fixed
// releases (Before, excluded) and last affected ones (UpTo, included). Open: some row of the product has no end, is for every version
// or none, calls every version it does not list affected, or is one the generic comparison does not read (kept in the vendor's
// notation, lost by the record reader, a product findings compares with rules of its own). The rows the match does not compare count:
// a later release is past a CVE only when it is past all of them.
type ProductEnds struct {
	Vendor, Product string
	Open            bool
	Before, UpTo    []string
}

// ProductEnds is the ProductEnds of each product of each CVE of cves; a product is named as FixBounds names it. CVEs with no row of a
// named product are absent.
func (s *Store) ProductEnds(ctx context.Context, cves []string) (map[string][]ProductEnds, error) {
	out := map[string][]ProductEnds{}
	for chunk := range slices.Chunk(cves, 400) {
		list, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: product ends: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?))`, string(list))
		if err != nil {
			return nil, fmt.Errorf("feeds: product ends: %w", err)
		}
		for _, per := range groupByCVE(rows) {
			if ends := productEndsOf(per); len(ends) > 0 {
				out[per[0].CVE] = ends
			}
		}
	}
	return out, nil
}

// productEndsOf is ProductEnds of one CVE's rows. As in fixBoundsOf, a record row that may spell another row's product its own way
// counts for that product too.
func productEndsOf(rows []Range) []ProductEnds {
	var out []*ProductEnds
	byKey := map[string]*ProductEnds{}
	type record struct {
		r     Range
		names [][2]string
	}
	var records []record
	for _, r := range rows {
		if r.Unaffected() {
			continue
		}
		names := fixNames(r)
		for _, n := range names {
			k := productid.NormKey(n[0], n[1])
			e, ok := byKey[k]
			if !ok {
				e = &ProductEnds{Vendor: n[0], Product: n[1]}
				byKey[k] = e
				out = append(out, e)
			}
			e.add(r)
		}
		if r.Origin != OriginNVD && len(names) > 0 {
			records = append(records, record{r, append(names, [2]string{r.Vendor, r.Product})})
		}
	}
	for _, rec := range records {
		for _, e := range out {
			key := productid.NormKey(e.Vendor, e.Product)
			if slices.ContainsFunc(rec.names, func(n [2]string) bool { return productid.NormKey(n[0], n[1]) == key }) {
				continue
			}
			if slices.ContainsFunc(rec.names, func(n [2]string) bool { return fixAttributed(n[0], n[1], e.Vendor, e.Product) }) {
				e.add(rec.r)
			}
		}
	}
	ends := make([]ProductEnds, len(out))
	for i, e := range out {
		ends[i] = *e
	}
	return ends
}

// add reads the upper bound of row r into e.
func (e *ProductEnds) add(r Range) {
	bound := func(list []string, v string) []string {
		if slices.Contains(list, v) {
			return list
		}
		return append(list, v)
	}
	switch {
	case !r.Generic() || r.Lost() || recordSkipped(r) || r.DefaultStatus == DefaultAffected:
		e.Open = true
	case r.LineFix() != "":
		e.Before = bound(e.Before, r.LineFix())
	case r.EndExcl != "":
		e.Before = bound(e.Before, r.EndExcl)
	case r.EndIncl != "":
		e.UpTo = bound(e.UpTo, r.EndIncl)
	default:
		// one version of a CPE with no range; anything else (a start with no end, every version, none) is open
		f := strings.Split(r.CPE, ":")
		if r.StartIncl != "" || r.StartExcl != "" || len(f) < 7 || f[5] == "" || f[5] == "*" || f[5] == "-" || f[6] != "*" && f[6] != "-" {
			e.Open = true
			return
		}
		e.UpTo = bound(e.UpTo, strings.ReplaceAll(f[5], `\`, ""))
	}
}
