package feeds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
)

// The readers MatchReads replaced, as they were: each read the CVEs' range rows on its own. The tests compare MatchReads and
// RecordStamps with them (TestMatchReads_SameAsTheSeparateReaders, TestPerfMatchReads).

// refRangesOf is RangesOf as it was: it returns the ranges of these CVEs as the match reads them per CVE (matchRows), sorted by CVE, then as stored. A CVE
// the catalogue does not hold, or holds without ranges, is absent.
func (s *Store) refRangesOf(ctx context.Context, cves []string) ([]Range, error) {
	var out []Range
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: ranges: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?))`, string(part))
		if err != nil {
			return nil, err
		}
		for _, per := range groupByCVE(rows) {
			out = append(out, matchRows(per)...)
		}
	}
	return out, nil
}

// refUnlistedUnaffected is UnlistedUnaffected as it was: it returns, per CVE, the products whose own CNA states in the CVE record that every version it does not list is
// unaffected (Range.UnlistedUnaffectedCPE), as the matcher's CPE names, each once. Findings reads it before it calls a version of a
// release line the rows do not list undecided: the vendor's own word decides that line. lists is, per CVE, every row of those
// products' lists as the generic comparison reads them (Range.MatchRow): what the vendor lists as affected, so that the closing gate
// can state every other version unaffected. A list is given only when it is the product's whole word in the record: every CNA row of
// the product (any entry, under any spelling that names the same product, MatchName) is the vendor's own, says every unlisted version
// is unaffected (StatesUnlisted with defaultStatus "unaffected": an entry with another default, or none, may list versions the
// others do not), is limited to no operating system, and is one the generic comparison reads.
func (s *Store) refUnlistedUnaffected(ctx context.Context, cves []string) (names map[string][]string, lists map[string][]AffectedRow, err error) {
	names, lists = map[string][]string{}, map[string][]AffectedRow{}
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, nil, fmt.Errorf("feeds: unlisted unaffected: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.origin = 'cna' AND r.cve IN (SELECT value FROM json_each(?))`, string(part))
		if err != nil {
			return nil, nil, err
		}
		whole := map[[3]string]bool{} // (CVE, vendor, product as the match names them) -> every CNA row of the product is of a whole list
		for _, r := range rows {
			v, p := MatchName(r.Vendor, r.Product, true)
			k := [3]string{r.CVE, v, p}
			w, seen := whole[k]
			whole[k] = (w || !seen) && r.VendorCNA && r.StatesUnlisted() && r.DefaultStatus == DefaultUnaffected && recordSystem(r) == "" &&
				r.Generic() && !recordSkipped(r)
			if c, ok := r.UnlistedUnaffectedCPE(); ok && !slices.Contains(names[r.CVE], c) {
				names[r.CVE] = append(names[r.CVE], c)
			}
		}
		for _, r := range rows {
			v, p := MatchName(r.Vendor, r.Product, true)
			if !whole[[3]string{r.CVE, v, p}] {
				continue
			}
			if row, ok := r.MatchRow(); ok {
				lists[r.CVE] = append(lists[r.CVE], row)
			}
		}
	}
	return names, lists, nil
}

// refSchemeRangesOf is SchemeRangesOf as it was: it returns the ranges of these CVEs a product's version scheme reads (RangeScheme): the rows kept in their vendor's
// notation (Range.Generic false), the CVE records' rows of a product that has a scheme (SchemeProduct: the vendor's own word, read per
// release train, never by the generic comparison), and for a product whose vendor states its releases in the description (Described)
// the rows the description gives (describedRows, statedUnaffected). Sorted by CVE, then as stored.
func (s *Store) refSchemeRangesOf(ctx context.Context, cves []string) ([]Range, error) {
	var out, worded []Range // worded: record rows of a Described product, whose description may say more
	nvdNamed, err := json.Marshal(nvdNotationCPEs())
	if err != nil {
		return nil, fmt.Errorf("feeds: vendor ranges: %w", err)
	}
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: vendor ranges: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?)) AND (NOT (`+genericRowSQL+`) OR r.origin <> 'nvd'
OR r.part || ':' || r.vendor || ':' || r.product IN (SELECT value FROM json_each(?)))`, string(part), string(nvdNamed))
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if !r.Generic() || SchemeProduct(r) {
				out = append(out, r)
			}
			if r.Origin != OriginNVD && describedProduct(r) {
				worded = append(worded, r)
			}
		}
	}
	if out, err = s.refEsxiWords(ctx, out); err != nil {
		return nil, err
	}
	if len(worded) == 0 {
		slices.SortStableFunc(out, func(a, b Range) int { return strings.Compare(a.CVE, b.CVE) })
		return out, nil
	}
	desc, err := s.refDescriptionsOf(ctx, worded)
	if err != nil {
		return nil, err
	}
	stated := map[string]bool{} // CVE and product whose stated lines are added
	for _, r := range worded {
		if recordBounded(r) {
			if k := r.CVE + "|" + r.Part + ":" + r.Vendor + ":" + r.Product; !stated[k] {
				stated[k] = true
				out = append(out, statedUnaffected(r, desc[r.CVE])...)
			}
			continue
		}
		out = append(out, describedRows(r, desc[r.CVE])...)
	}
	slices.SortStableFunc(out, func(a, b Range) int { return strings.Compare(a.CVE, b.CVE) })
	return out, nil
}

// refEsxiWords applies, per CVE whose record states ESXi's versions in words (RecordTextType rows), what esxiLineRows says: the rows of
// the updates that began after the stated fixes are added, and a line the CVE's generic rows (NVD's, CISA's) state affected where the
// words say it is not keeps no row read from the words.
func (s *Store) refEsxiWords(ctx context.Context, out []Range) ([]Range, error) {
	var cves []string
	for _, r := range out {
		if r.VersionType == RecordTextType && esxiRow(r) && !slices.Contains(cves, r.CVE) {
			cves = append(cves, r.CVE)
		}
	}
	if len(cves) == 0 {
		return out, nil
	}
	named := map[string][]Range{}
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: vendor ranges: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?)) AND `+genericRowSQL, string(part))
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if esxiRow(r) {
				named[r.CVE] = append(named[r.CVE], r)
			}
		}
	}
	for _, cve := range cves {
		var of []Range
		for _, r := range out {
			if r.CVE == cve {
				of = append(of, r)
			}
		}
		add, drop := esxiLineRows(of, named[cve])
		if len(drop) > 0 {
			out = slices.DeleteFunc(out, func(r Range) bool {
				return r.CVE == cve && r.VersionType == RecordTextType && esxiRow(r) && drop[r.StartIncl]
			})
		}
		out = append(out, add...)
	}
	return out, nil
}

// refDescriptionsOf is the description of each CVE of rows.
func (s *Store) refDescriptionsOf(ctx context.Context, rows []Range) (map[string]string, error) {
	cves := make([]string, 0, len(rows))
	for _, r := range rows {
		cves = append(cves, r.CVE)
	}
	part, err := json.Marshal(slices.Compact(slices.Sorted(slices.Values(cves))))
	if err != nil {
		return nil, fmt.Errorf("feeds: descriptions: %w", err)
	}
	q, err := s.db.Reader().QueryContext(ctx, `SELECT cve, description FROM feeds_cve WHERE cve IN (SELECT value FROM json_each(?))`, string(part))
	if err != nil {
		return nil, fmt.Errorf("feeds: descriptions: %w", err)
	}
	defer func() { _ = q.Close() }()
	out := map[string]string{}
	for q.Next() {
		var c, d string
		if err := q.Scan(&c, &d); err != nil {
			return nil, fmt.Errorf("feeds: descriptions: %w", err)
		}
		out[c] = d
	}
	return out, q.Err()
}

// refRangeStamps puts the stamp fields of the ranges of the CVEs of part (a JSON array): every stored column, the defaultStatus as the row
// is read (trustRow).
func (s *Store) refRangeStamps(ctx context.Context, part string, put func(cve string, fields ...string)) error {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT r.cve, 'range', r.origin, r.part, r.vendor, r.product, r.cpe, r.start_incl, r.start_excl, r.end_incl,
	r.end_excl, r.fixed, r.version_type, r.default_status, ifnull(r.platforms, ''), ifnull((SELECT c.assigner FROM feeds_cve c WHERE c.cve = r.cve), ''), `+cnaOrgSQL+`
	FROM json_each(?) j JOIN feeds_cve_range r ON r.cve = j.value
	ORDER BY r.cve, r.origin, r.part, r.vendor, r.product, r.cpe, r.start_incl, r.start_excl, r.end_incl, r.end_excl, r.fixed, r.version_type,
	r.default_status, ifnull(r.platforms, '')`, part)
	if err != nil {
		return err
	}
	vals := make([]string, 17)
	ptrs := make([]any, len(vals))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			_ = rows.Close()
			return err
		}
		r := Range{Origin: vals[2], Vendor: vals[4], VersionType: vals[12], DefaultStatus: vals[13], Platforms: []string{}}
		if vals[14] != "" && json.Unmarshal([]byte(vals[14]), &r.Platforms) != nil {
			r.Platforms = []string{}
		}
		trustRow(&r, vals[15], vals[16])
		vals[13] = r.DefaultStatus
		put(vals[0], vals[1:15]...)
	}
	return errors.Join(rows.Err(), rows.Close())
}

// refRecordStamps is RecordStamps as it was: it returns, for each CVE asked for that the catalogue holds, a stamp that changes whenever its record says something new: a
// hash of what the catalogue holds of it (NVD's change time and status, the description, every reference with its tags and every
// affected range of every origin). It never moves when the box only reads the same record again (nvd_at and record_at are read times:
// an exploited CVE without NVD ranges is read again every recordRecheck). findings keys a check of a CVE's advisories on it, so a
// changed record is checked again and an unchanged one never is.
func (s *Store) refRecordStamps(ctx context.Context, cves []string) (map[string]string, error) {
	hs := make(map[string]hash.Hash, len(cves))
	put := func(cve string, fields ...string) {
		h, ok := hs[cve]
		if !ok {
			return
		}
		for _, f := range fields {
			_, _ = h.Write([]byte(f))
			_, _ = h.Write([]byte{0x1f})
		}
		_, _ = h.Write([]byte{0x1e})
	}
	read := func(query, part string, n int, open bool) error {
		rows, err := s.db.Reader().QueryContext(ctx, query, part)
		if err != nil {
			return err
		}
		vals := make([]string, n)
		ptrs := make([]any, n)
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				return err
			}
			if open { // the CVE's own row opens its hash; a CVE the catalogue does not hold has none
				hs[vals[0]] = sha256.New()
			}
			put(vals[0], vals[1:]...)
		}
		return errors.Join(rows.Err(), rows.Close())
	}
	for chunk := range slices.Chunk(cves, publishedChunk) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: read record stamps: %w", err)
		}
		if err := read(`SELECT c.cve, 'cve', ifnull(c.modified, ''), ifnull(c.nvd_status, ''), c.description
			FROM json_each(?) j JOIN feeds_cve c ON c.cve = j.value ORDER BY c.cve`, string(part), 5, true); err != nil {
			return nil, fmt.Errorf("feeds: read record stamps: %w", err)
		}
		if err := read(`SELECT r.cve, 'ref', r.url, r.tags FROM json_each(?) j JOIN feeds_cve_ref r ON r.cve = j.value
			ORDER BY r.cve, r.url`, string(part), 4, false); err != nil {
			return nil, fmt.Errorf("feeds: read record stamps: %w", err)
		}
		// a range's defaultStatus as it is read (trustRow): a CNA list that changes what a record's word is worth changes the stamp,
		// and a record read again into the same rows does not
		if err := s.refRangeStamps(ctx, string(part), put); err != nil {
			return nil, fmt.Errorf("feeds: read record stamps: %w", err)
		}
	}
	out := make(map[string]string, len(hs))
	for cve, h := range hs {
		out[cve] = hex.EncodeToString(h.Sum(nil))
	}
	return out, nil
}
