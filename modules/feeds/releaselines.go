package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// Release lines and fix bounds: the two facts of a "not affected" proof findings' closing gate reads for a release line first
// released after the vendor's fix (findings lineAfterFix). endoflife.date's products/full, already read for the line support, names
// most products by CPE and dates each release line's first release (feeds_release_line); the catalogue's rows and dates bound the day
// a stated fix existed (FixBounds). Neither is a CVE verdict on its own.

// releaseLine is the first release day of one release line of a product endoflife.date names by a CPE (feeds_release_line).
type releaseLine struct {
	Vendor, Product, Line, Released string // Released: YYYY-MM-DD
}

// eolReleaseLines is, for every product of f that names a CPE of an application or an operating system, each release line with a
// name and a release day, under each CPE's vendor and product. Two products naming one CPE and line keep the earlier day.
func eolReleaseLines(f eolFile) []releaseLine {
	at := map[[3]string]int{}
	var out []releaseLine
	for _, p := range f.Result {
		var keys [][2]string
		for _, id := range p.Identifiers {
			if id.Type != "cpe" {
				continue
			}
			if v, pr, ok := cpeVendorProduct(id.ID); ok && !slices.Contains(keys, [2]string{v, pr}) {
				keys = append(keys, [2]string{v, pr})
			}
		}
		for _, r := range p.Releases {
			line := strings.TrimSpace(r.Name)
			if line == "" || len(line) > 40 || !isDay(r.ReleaseDate) {
				continue
			}
			for _, k := range keys {
				id := [3]string{k[0], k[1], line}
				if i, ok := at[id]; ok {
					out[i].Released = min(out[i].Released, r.ReleaseDate)
					continue
				}
				at[id] = len(out)
				out = append(out, releaseLine{Vendor: k[0], Product: k[1], Line: line, Released: r.ReleaseDate})
			}
		}
	}
	return out
}

// cpeVendorProduct is the vendor and product of a CPE 2.3 name ("cpe:2.3:a:mozilla:firefox") or a CPE 2.2 URI ("cpe:/a:mozilla:firefox"),
// lower case and unescaped; ok only for an application's or an operating system's with both names given.
func cpeVendorProduct(id string) (vendor, product string, ok bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	var f []string
	switch {
	case strings.HasPrefix(id, "cpe:2.3:"):
		f = splitCPE(strings.TrimPrefix(id, "cpe:2.3:"))
	case strings.HasPrefix(id, "cpe:/"):
		f = strings.Split(strings.TrimPrefix(id, "cpe:/"), ":")
	default:
		return "", "", false
	}
	if len(f) < 3 || f[0] != "a" && f[0] != "o" {
		return "", "", false
	}
	vendor, product = f[1], f[2]
	for _, s := range []string{vendor, product} {
		if s == "" || s == "*" || s == "-" || len(s) > 200 {
			return "", "", false
		}
	}
	return vendor, product, true
}

// splitCPE splits the fields of a CPE 2.3 name after its prefix at the colons no backslash escapes, and unescapes them.
func splitCPE(s string) []string {
	var out []string
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			i++
			sb.WriteByte(s[i])
		case c == ':':
			out = append(out, sb.String())
			sb.Reset()
		default:
			sb.WriteByte(c)
		}
	}
	return append(out, sb.String())
}

// applyReleaseLines replaces the release lines a source states with rows; changed says whether any row changed.
func applyReleaseLines(ctx context.Context, tx *sql.Tx, sourceID string, rows []releaseLine) (changed bool, err error) {
	sig := func() (string, error) {
		var s sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT group_concat(vendor || '|' || product || '|' || line || '|' || released, ';') FROM (SELECT * FROM feeds_release_line
WHERE source_id = ? ORDER BY vendor, product, line)`, sourceID).Scan(&s)
		return s.String, err
	}
	before, err := sig()
	if err != nil {
		return false, fmt.Errorf("feeds: read release lines: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_release_line WHERE source_id = ?`, sourceID); err != nil {
		return false, fmt.Errorf("feeds: clear release lines: %w", err)
	}
	st, err := tx.PrepareContext(ctx, `INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (vendor, product, line, source_id) DO UPDATE SET released = min(released, excluded.released)`)
	if err != nil {
		return false, fmt.Errorf("feeds: write release lines: %w", err)
	}
	defer func() { _ = st.Close() }()
	for _, r := range rows {
		if _, err := st.ExecContext(ctx, r.Vendor, r.Product, r.Line, sourceID, r.Released); err != nil {
			return false, fmt.Errorf("feeds: write release lines: %w", err)
		}
	}
	after, err := sig()
	if err != nil {
		return false, fmt.Errorf("feeds: read release lines: %w", err)
	}
	return before != after, nil
}

// ReleaseLine is one release line of a product and the day it was first released (feeds_release_line).
type ReleaseLine struct {
	Line     string
	Released time.Time
}

// ReleaseLines is, for each of keys (a CPE's vendor and product) that a release-date source which is on names, its release lines with
// the day each was first released, by line; the earliest day when two sources date one line. A source switched off says nothing.
func (s *Store) ReleaseLines(ctx context.Context, keys []ProductKey) (map[ProductKey][]ReleaseLine, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	pairs := make([][2]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, [2]string{strings.ToLower(k.Vendor), strings.ToLower(k.Product)})
	}
	slices.SortFunc(pairs, func(a, b [2]string) int { return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1])) })
	pairs = slices.Compact(pairs)
	out := map[ProductKey][]ReleaseLine{}
	for chunk := range slices.Chunk(pairs, 500) {
		list, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: release lines: %w", err)
		}
		q, err := s.db.Reader().QueryContext(ctx, `SELECT r.vendor, r.product, r.line, min(r.released) FROM feeds_release_line r
JOIN feeds_source s ON s.id = r.source_id AND s.enabled = 1
WHERE (r.vendor, r.product) IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?))
GROUP BY r.vendor, r.product, r.line ORDER BY r.vendor, r.product, r.line`, string(list))
		if err != nil {
			return nil, fmt.Errorf("feeds: release lines: %w", err)
		}
		for q.Next() {
			var k ProductKey
			var line, day string
			if err := q.Scan(&k.Vendor, &k.Product, &line, &day); err != nil {
				_ = q.Close()
				return nil, fmt.Errorf("feeds: release lines: %w", err)
			}
			t, err := time.Parse(time.DateOnly, day)
			if err != nil {
				continue // a day the table's check let through but no calendar has: no release day
			}
			out[k] = append(out[k], ReleaseLine{Line: line, Released: t})
		}
		_ = q.Close()
		if err := q.Err(); err != nil {
			return nil, fmt.Errorf("feeds: release lines: %w", err)
		}
	}
	return out, nil
}

// FixBound is an upper bound on when a fix for a CVE existed: a source's rows of the product state a fix (an excluded end, or a fixed
// release a CVE record names), and the source is no older than At. Origin is the source of the earliest bound: OriginNVD (At: NVD's
// last modification of the CVE, feeds_cve.modified), or OriginCNA or OriginADP (At: the time the box's copy of the CVE record was
// current, feeds_cve.record_at: when the box read it, or the time the CVE Program's archive it came from was current; a record waiting
// for its next read gives none). Either is the time of a source that already stated the fix, so the fix existed by then; record_at is
// coarser (a later read of an unchanged record moves it later), never earlier than the statement.
type FixBound struct {
	Vendor, Product, Origin string
	At                      time.Time
}

// FixBounds is, per CVE of cves, the earliest FixBound of each product a row states a fix for, the product named as the matcher reads
// the row (its CPE's vendor and product; a record row without a CPE by the catalogue's name for it, and its own). A row the generic
// comparison does not read (recordSkipped) bounds nothing. CVEs no row states a fix for are absent.
func (s *Store) FixBounds(ctx context.Context, cves []string) (map[string][]FixBound, error) {
	out := map[string][]FixBound{}
	for chunk := range slices.Chunk(cves, 400) {
		list, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: fix bounds: %w", err)
		}
		q, err := s.db.Reader().QueryContext(ctx, `SELECT r.cve, r.origin, r.part, r.vendor, r.product, r.cpe, r.start_incl, r.start_excl, r.end_incl, r.end_excl, r.fixed,
ifnull(c.modified, ''), ifnull(c.record_at, '') FROM feeds_cve_range r JOIN feeds_cve c ON c.cve = r.cve
WHERE r.cve IN (SELECT value FROM json_each(?)) AND (r.end_excl <> '' OR r.fixed <> '') ORDER BY r.cve, r.id`, string(list))
		if err != nil {
			return nil, fmt.Errorf("feeds: fix bounds: %w", err)
		}
		for q.Next() {
			var r Range
			var modified, recordAt string
			if err := q.Scan(&r.CVE, &r.Origin, &r.Part, &r.Vendor, &r.Product, &r.CPE, &r.StartIncl, &r.StartExcl, &r.EndIncl, &r.EndExcl, &r.Fixed, &modified, &recordAt); err != nil {
				_ = q.Close()
				return nil, fmt.Errorf("feeds: fix bounds: %w", err)
			}
			if recordSkipped(r) {
				continue
			}
			when := recordAt
			switch {
			case r.Origin == OriginNVD:
				when = modified
			case recordAt == recordWaiting: // the stored record is older than the source's and its read time is not known
				continue
			}
			at, err := parseTS(when)
			if when == "" || err != nil || at.IsZero() {
				continue
			}
			for _, name := range fixNames(r) {
				out[r.CVE] = addBound(out[r.CVE], FixBound{Vendor: name[0], Product: name[1], Origin: r.Origin, At: at})
			}
		}
		_ = q.Close()
		if err := q.Err(); err != nil {
			return nil, fmt.Errorf("feeds: fix bounds: %w", err)
		}
	}
	return out, nil
}

// fixNames is the product a row names as the matcher reads it: its CPE's vendor and product, or for a record row without a CPE the
// catalogue's name for it (MatchName) and its own.
func fixNames(r Range) [][2]string {
	if r.Vendor == "" || r.Product == "" {
		return nil
	}
	if r.CPE != "" {
		return [][2]string{{r.Vendor, r.Product}}
	}
	v, p := MatchName(r.Vendor, r.Product, true)
	out := [][2]string{{v, p}}
	if productid.NormKey(v, p) != productid.NormKey(r.Vendor, r.Product) {
		out = append(out, [2]string{r.Vendor, r.Product})
	}
	return out
}

// addBound keeps b in bs, the earliest bound per product.
func addBound(bs []FixBound, b FixBound) []FixBound {
	k := productid.NormKey(b.Vendor, b.Product)
	for i, x := range bs {
		if productid.NormKey(x.Vendor, x.Product) == k {
			if b.At.Before(x.At) {
				bs[i] = b
			}
			return bs
		}
	}
	return append(bs, b)
}
