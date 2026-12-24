package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// Release lines and fix bounds: the two facts of a "not affected" proof findings' closing gate reads for a release line first
// released after the vendor's fix (findings lineAfterFix). endoflife.date's products/full, already read for the line support, names
// most products by CPE and dates each release line's first release (feeds_release_line); the catalogue's rows and dates bound the day
// a stated fix existed (FixBounds). Neither is a CVE verdict on its own.

// releaseLine is one release line of a product endoflife.date names by a CPE (feeds_release_line): the day it was first released, and
// the day it stopped being maintained by anyone (lineEnd; "" while someone maintains it, or when no day says).
type releaseLine struct {
	Vendor, Product, Line, Released, EOL string // days as YYYY-MM-DD
}

// eolReleaseLines is, for every product of f that names a CPE of an application or an operating system, each release line with a
// name and a release day, with the day its maintenance ended (lineEnd), under each CPE's vendor and product. A line given twice keeps
// the earlier release day and the later end, and is maintained when either says so. A CPE two products name is ambiguous and gives none: endoflife.date
// files one CPE under two products when they number their lines differently (a community package and its core, a product and its
// fork: ansible and ansible-core, varnish and vinyl-cache), so a line name under it does not say which numbering, nor which day.
func eolReleaseLines(f eolFile) []releaseLine {
	owners := map[[2]string]int{} // CPE vendor and product -> the products naming it
	keysOf := make([][][2]string, len(f.Result))
	for i, p := range f.Result {
		for _, id := range p.Identifiers {
			if id.Type != "cpe" {
				continue
			}
			if v, pr, ok := cpeVendorProduct(id.ID); ok && !slices.Contains(keysOf[i], [2]string{v, pr}) {
				keysOf[i] = append(keysOf[i], [2]string{v, pr})
				owners[[2]string{v, pr}]++
			}
		}
	}
	at := map[[3]string]int{}
	var out []releaseLine
	for i, p := range f.Result {
		for _, r := range p.Releases {
			line := strings.TrimSpace(r.Name)
			if line == "" || len(line) > 40 || !isDay(r.ReleaseDate) {
				continue
			}
			for _, k := range keysOf[i] {
				if owners[k] != 1 {
					continue
				}
				id := [3]string{k[0], k[1], line}
				end := lineEnd(r.IsMaintained, r.EolFrom, r.EoesFrom)
				if j, ok := at[id]; ok { // a product naming a line twice: the earlier release day, the later end
					out[j].Released = min(out[j].Released, r.ReleaseDate)
					out[j].EOL = laterEnd(out[j].EOL, end)
					continue
				}
				at[id] = len(out)
				out = append(out, releaseLine{Vendor: k[0], Product: k[1], Line: line, Released: r.ReleaseDate, EOL: end})
			}
		}
	}
	return out
}

// lineEnd is the day a release line stopped being maintained by anyone: only where the source says it is not maintained (not saying is
// maintained), the later of its end of life and its end of extended support that is a day; "" when neither is.
func lineEnd(maintained *bool, eol, extended *string) string {
	if maintained == nil || *maintained {
		return ""
	}
	end := ""
	for _, d := range []*string{eol, extended} {
		if d != nil && isDay(*d) && *d > end {
			end = *d
		}
	}
	return end
}

// laterEnd is the end of a line stated twice: the later day, and none ("": still maintained) over any day.
func laterEnd(a, b string) string {
	if a == "" || b == "" {
		return ""
	}
	return max(a, b)
}

// askLineEnds asks, once per start, for a pull of the support source when it is on, pulled before and no stored release line has an
// end day: the rows were written before the column existed (migration 0024), and the next scheduled pull may be a day away. The line
// sources that are on are asked with it: the same older release kept their statements of the catalogue's CVEs only. After a start every
// one of them reads its whole file, whatever it read before. A failure to read is logged: the schedule pulls them.
func (s *Service) askLineEnds(ctx context.Context) {
	var owed bool
	err := s.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feeds_source f WHERE f.id = ?1 AND f.builtin = 1 AND f.enabled = 1 AND f.last_success IS NOT NULL
AND EXISTS (SELECT 1 FROM feeds_release_line r WHERE r.source_id = f.id) AND NOT EXISTS (SELECT 1 FROM feeds_release_line r WHERE r.source_id = f.id AND r.eol IS NOT NULL))`,
		eolFeedID).Scan(&owed)
	if err != nil {
		s.Log.WarnContext(ctx, "reading whether the release lines owe their end days failed", "error", err)
		return
	}
	if !owed {
		return
	}
	s.request(eolFeedID, false)
	srcs, err := s.st.sources(ctx)
	if err != nil {
		s.Log.WarnContext(ctx, "reading which line sources owe their other statements failed", "error", err)
		return
	}
	cat, err := lineCat()
	if err != nil {
		return // logged where the sources are pulled
	}
	for _, r := range srcs {
		if src, ok := cat.sources[r.ID]; ok && !src.ByName && r.Enabled && r.LastSuccess != nil { // a by-name source kept every statement
			s.request(r.ID, false)
		}
	}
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

// applyReleaseLines replaces the release lines a source states with rows, a line given twice keeping its earliest release day and its
// later end (laterEnd), and writes only the difference: the kept match entries follow the products whose rows a commit wrote (MatchChanges), so a row written again
// unchanged would build again every entry that names its product. changed says whether any row changed.
func applyReleaseLines(ctx context.Context, tx *sql.Tx, sourceID string, rows []releaseLine) (changed bool, err error) {
	type lineKey struct{ vendor, product, line string }
	type days struct{ released, eol string }
	want := make(map[lineKey]days, len(rows))
	for _, r := range rows {
		k := lineKey{r.Vendor, r.Product, r.Line}
		d, ok := want[k]
		if !ok {
			d = days{r.Released, r.EOL}
		}
		want[k] = days{min(d.released, r.Released), laterEnd(d.eol, r.EOL)}
	}
	q, err := tx.QueryContext(ctx, `SELECT vendor, product, line, released, ifnull(eol, '') FROM feeds_release_line WHERE source_id = ?`, sourceID)
	if err != nil {
		return false, fmt.Errorf("feeds: read release lines: %w", err)
	}
	var gone []lineKey
	for q.Next() {
		var k lineKey
		var d days
		if err := q.Scan(&k.vendor, &k.product, &k.line, &d.released, &d.eol); err != nil {
			_ = q.Close()
			return false, fmt.Errorf("feeds: read release lines: %w", err)
		}
		switch w, ok := want[k]; {
		case !ok:
			gone = append(gone, k)
		case w == d: // stored as stated: not written
			delete(want, k)
		}
	}
	if err := errors.Join(q.Err(), q.Close()); err != nil {
		return false, fmt.Errorf("feeds: read release lines: %w", err)
	}
	for _, k := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_release_line WHERE vendor = ? AND product = ? AND line = ? AND source_id = ?`,
			k.vendor, k.product, k.line, sourceID); err != nil {
			return false, fmt.Errorf("feeds: clear release lines: %w", err)
		}
	}
	if len(want) > 0 {
		st, err := tx.PrepareContext(ctx, `INSERT INTO feeds_release_line (vendor, product, line, source_id, released, eol) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (vendor, product, line, source_id) DO UPDATE SET released = excluded.released, eol = excluded.eol`)
		if err != nil {
			return false, fmt.Errorf("feeds: write release lines: %w", err)
		}
		defer func() { _ = st.Close() }()
		for k, d := range want {
			if _, err := st.ExecContext(ctx, k.vendor, k.product, k.line, sourceID, d.released, nullStr(d.eol)); err != nil {
				return false, fmt.Errorf("feeds: write release lines: %w", err)
			}
		}
	}
	return len(gone) > 0 || len(want) > 0, nil
}

// ReleaseLine is one release line of a product, the day it was first released (feeds_release_line) and the day its last support ended.
type ReleaseLine struct {
	Line     string
	Released time.Time
	EOL      time.Time // zero while someone still maintains the line, or when no source says
}

// ReleaseLines is, for each of keys (a CPE's vendor and product) that a release-date source which is on names, its release lines with
// the day each was first released and the day its maintenance ended, by line; when two sources date one line, the earliest release day
// and the later end, none when either gives none. A key is matched by its normalised names
// (productid.NormKey, as findings compares products), so what a key gets never depends on which spelling of it was asked or on the
// other keys asked with it: the lines of every product the table names by the same normalised names come under one key, the first of
// those spellings in the table's order, each line once at its earliest day. A source switched off says nothing.
func (s *Store) ReleaseLines(ctx context.Context, keys []ProductKey) (map[ProductKey][]ReleaseLine, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	asked := make(map[string]bool, len(keys))
	for _, k := range keys {
		asked[productid.NormKey(k.Vendor, k.Product)] = true
	}
	// the table's spellings of the asked products, and the one each normalised key is answered under (the table names a few hundred)
	q, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT vendor, product FROM feeds_release_line ORDER BY vendor, product`)
	if err != nil {
		return nil, fmt.Errorf("feeds: release lines: %w", err)
	}
	var pairs [][2]string
	under := map[[2]string]ProductKey{}
	first := map[string]ProductKey{}
	for q.Next() {
		var p [2]string
		if err := q.Scan(&p[0], &p[1]); err != nil {
			_ = q.Close()
			return nil, fmt.Errorf("feeds: release lines: %w", err)
		}
		nk := productid.NormKey(p[0], p[1])
		if !asked[nk] {
			continue
		}
		k, ok := first[nk]
		if !ok {
			k = ProductKey{Vendor: p[0], Product: p[1]}
			first[nk] = k
		}
		pairs, under[p] = append(pairs, p), k
	}
	_ = q.Close()
	if err := q.Err(); err != nil {
		return nil, fmt.Errorf("feeds: release lines: %w", err)
	}
	days := map[ProductKey]map[string]ReleaseLine{}
	for chunk := range slices.Chunk(pairs, 500) {
		list, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: release lines: %w", err)
		}
		q, err := s.db.Reader().QueryContext(ctx, `SELECT r.vendor, r.product, r.line, min(r.released),
CASE WHEN count(r.eol) = count(*) THEN max(r.eol) ELSE '' END FROM feeds_release_line r
JOIN feeds_source s ON s.id = r.source_id AND s.enabled = 1
WHERE (r.vendor, r.product) IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?))
GROUP BY r.vendor, r.product, r.line`, string(list))
		if err != nil {
			return nil, fmt.Errorf("feeds: release lines: %w", err)
		}
		for q.Next() {
			var p [2]string
			var line, day, end string
			if err := q.Scan(&p[0], &p[1], &line, &day, &end); err != nil {
				_ = q.Close()
				return nil, fmt.Errorf("feeds: release lines: %w", err)
			}
			t, err := time.Parse(time.DateOnly, day)
			if err != nil {
				continue // a day the table's check let through but no calendar has: no release day
			}
			eol, _ := time.Parse(time.DateOnly, end) // zero for none
			k := under[p]
			if days[k] == nil {
				days[k] = map[string]ReleaseLine{}
			}
			l, ok := days[k][line]
			switch {
			case !ok:
				l = ReleaseLine{Line: line, Released: t, EOL: eol}
			case l.EOL.IsZero() || eol.IsZero():
				l.EOL = time.Time{}
			case eol.After(l.EOL):
				l.EOL = eol
			}
			if t.Before(l.Released) {
				l.Released = t
			}
			days[k][line] = l
		}
		_ = q.Close()
		if err := q.Err(); err != nil {
			return nil, fmt.Errorf("feeds: release lines: %w", err)
		}
	}
	out := make(map[ProductKey][]ReleaseLine, len(days))
	for k, byLine := range days {
		ls := make([]ReleaseLine, 0, len(byLine))
		for _, line := range slices.Sorted(maps.Keys(byLine)) {
			ls = append(ls, byLine[line])
		}
		out[k] = ls
	}
	return out, nil
}

// FixBound is, for one product of a CVE, every fix the CVE's sources state for it and an upper bound on when the last of those
// statements was made: once a vendor shipped a fix, every release it ships after it contains it. At is the latest, over the fixes, of
// the time each was known to be stated. A fix is dated by the update time of the source of each row that states it (NVD's last
// modification of the CVE, feeds_cve.modified, for NVD's rows; the time the box's copy of the CVE record was current,
// feeds_cve.record_at: when the box read it, or the time the CVE Program's archive it came from was current, for the record's rows),
// or earlier by the NVD change that introduced that fix value for the product when NVD's change history dates it (feeds_fix_history,
// while the feed nvd-fix-history is on): whichever row states it, the value existed by then. Each time is
// no earlier than the statement it dates; record_at is coarser (a later read of an unchanged record moves it later). Origin is the
// source of the latest time (OriginNVD or OriginCNA). Fixes are the fixed releases the rows state (an excluded end, or a fixed release
// the record names past the row's end), each once.
type FixBound struct {
	Vendor, Product, Origin string
	At                      time.Time
	Fixes                   []string
}

// FixBounds is, per CVE of cves, the FixBound of each product whose every row states a fix, from a source trusted to state the
// vendor's fixes and with a known update time. The rows of a product are all of the CVE's rows that name it as the matcher reads them
// (fixNames: its CPE's vendor and product, a record row without a CPE by the catalogue's name for it and its own), whatever source
// and notation they come in, and every CVE record row (a CNA's or an ADP's, with a CPE or without) whose names share the product's
// vendor or product name (fixAttributed: the record may spell the product its own way, in its CPE too). A product has no bound, so
// the closing gate proves nothing for it, when any of its rows:
//   - states no fix: an open end, a last affected release with no fix, an exact version, no version at all, a record entry that calls
//     every version it does not list affected (beside ranges that end at a version: its older-lines row, which ends included);
//   - is one the generic comparison does not read: kept in the vendor's notation, lost by the record reader, a product with its own
//     version scheme or a vendor whose versions findings compares with rules of its own (recordSkipped), limited to some models;
//   - comes from a source that is not the vendor's: an ADP's, or a CNA's other than the product's own (VendorCNA);
//   - has no update time: no lastModified from NVD, no record time, or a record waiting for its next read.
//
// A fix only a CNA's row states keeps the record's time: NVD's history dates only the values NVD's configurations state.
// CVEs with no bound are absent.
func (s *Store) FixBounds(ctx context.Context, cves []string) (map[string][]FixBound, error) {
	return s.fixBounds(ctx, cves, nil)
}

// fixBounds is FixBounds; with earliest (CVE -> its publication day, as stored) it is the bound NVD's history could give at best:
// every fix an NVD row of the product states dated by the CVE's publication (historyDue).
func (s *Store) fixBounds(ctx context.Context, cves []string, earliest map[string]string) (map[string][]FixBound, error) {
	out := map[string][]FixBound{}
	for chunk := range slices.Chunk(cves, 400) {
		list, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: fix bounds: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?))`, string(list))
		if err != nil {
			return nil, fmt.Errorf("feeds: fix bounds: %w", err)
		}
		times := map[string][2]string{} // CVE -> NVD's last modification, the record's time
		q, err := s.db.Reader().QueryContext(ctx, `SELECT cve, ifnull(modified, ''), ifnull(record_at, '') FROM feeds_cve WHERE cve IN (SELECT value FROM json_each(?))`, string(list))
		if err != nil {
			return nil, fmt.Errorf("feeds: fix bounds: %w", err)
		}
		for q.Next() {
			var cve, modified, recordAt string
			if err := q.Scan(&cve, &modified, &recordAt); err != nil {
				_ = q.Close()
				return nil, fmt.Errorf("feeds: fix bounds: %w", err)
			}
			times[cve] = [2]string{modified, recordAt}
		}
		_ = q.Close()
		if err := q.Err(); err != nil {
			return nil, fmt.Errorf("feeds: fix bounds: %w", err)
		}
		var stated map[string]map[string]map[string]time.Time
		if earliest == nil {
			if stated, err = historyStated(ctx, s.db.Reader(), string(list)); err != nil {
				return nil, err
			}
		}
		for _, per := range groupByCVE(rows) {
			cve := per[0].CVE
			st := stated[cve]
			if earliest != nil {
				st = nvdStatedAt(per, earliest[cve])
			}
			if bs := fixBoundsOf(per, times[cve], st); len(bs) > 0 {
				out[cve] = bs
			}
		}
	}
	return out, nil
}

// nvdStatedAt dates every fix an NVD row of rows states by the CVE's publication (published, as stored; the start of 1970 when it is
// not known), by productid.NormKey of the row's vendor and product, then the fix.
func nvdStatedAt(rows []Range, published string) map[string]map[string]time.Time {
	at, err := parseTS(published)
	if err != nil || at.IsZero() {
		at = time.Unix(0, 0).UTC()
	}
	out := map[string]map[string]time.Time{}
	for _, r := range rows {
		if r.Origin != OriginNVD || r.EndExcl == "" {
			continue
		}
		k := productid.NormKey(r.Vendor, r.Product)
		if out[k] == nil {
			out[k] = map[string]time.Time{}
		}
		out[k][r.EndExcl] = at
	}
	return out
}

// fixBoundsOf is FixBounds of one CVE's rows, with its NVD and record times and the days NVD's history dates its fixes (stated: by
// productid.NormKey of the product, then the fix; nil for none).
func fixBoundsOf(rows []Range, times [2]string, stated map[string]map[string]time.Time) []FixBound {
	type group struct {
		b       FixBound
		blocked bool
	}
	var groups []*group
	byKey := map[string]*group{} // productid.NormKey -> group
	add := func(g *group, r Range) {
		if g.blocked {
			return
		}
		fix, at, ok := rowFix(r, times)
		if !ok {
			g.blocked = true
			return
		}
		origin := r.Origin
		if t, ok := stated[productid.NormKey(g.b.Vendor, g.b.Product)][fix]; ok && !t.IsZero() && t.Before(at) {
			at, origin = t, OriginNVD // NVD stated this value for the product by then, whichever row states it now
		}
		if !slices.Contains(g.b.Fixes, fix) {
			g.b.Fixes = append(g.b.Fixes, fix)
		}
		if g.b.At.IsZero() || at.After(g.b.At) {
			g.b.At, g.b.Origin = at, origin
		}
	}
	type record struct {
		r     Range
		names [][2]string
	}
	var records []record // every CVE record row (a CNA's, an ADP's), whatever names it carries
	for _, r := range rows {
		names := fixNames(r)
		if len(names) == 0 {
			continue // no product named: no product's bound to speak for
		}
		for _, n := range names {
			k := productid.NormKey(n[0], n[1])
			g, ok := byKey[k]
			if !ok {
				g = &group{b: FixBound{Vendor: n[0], Product: n[1]}}
				byKey[k] = g
				groups = append(groups, g)
			}
			add(g, r)
		}
		if r.Origin != OriginNVD {
			records = append(records, record{r, append(names, [2]string{r.Vendor, r.Product})})
		}
	}
	for _, rec := range records { // a record may spell the product its own way, in its CPE too: it counts for every product it may name
		for _, g := range groups {
			if slices.ContainsFunc(rec.names, func(n [2]string) bool {
				return productid.NormKey(n[0], n[1]) == productid.NormKey(g.b.Vendor, g.b.Product)
			}) {
				continue // the row's own product: already read
			}
			if slices.ContainsFunc(rec.names, func(n [2]string) bool { return fixAttributed(n[0], n[1], g.b.Vendor, g.b.Product) }) {
				add(g, rec.r)
			}
		}
	}
	var out []FixBound
	for _, g := range groups {
		if !g.blocked && len(g.b.Fixes) > 0 {
			slices.Sort(g.b.Fixes)
			out = append(out, g.b)
		}
	}
	return out
}

// rowFix is the fix row r states and the update time of its source; ok is false when the row states no fix, is one the generic
// comparison does not read, comes from a source that is not the vendor's, or its source's time is not known (FixBounds). A record row
// of an entry whose unlisted versions are affected (defaultStatus "affected") states no fix for a line it does not list. An entry with
// defaultStatus "affected" beside ranges that end at a version is read as those ranges (endsAffected): its excluded ends are the
// vendor's fixes, as NVD reads them; its older-lines row (belowStarts) ends included, so it states none.
func rowFix(r Range, times [2]string) (fix string, at time.Time, ok bool) {
	if !r.Generic() || r.Lost() || recordSkipped(r) || r.ModelLimited() || r.DefaultStatus == DefaultAffected {
		return "", time.Time{}, false
	}
	when := times[0]
	switch {
	case r.Origin == OriginNVD:
		fix = r.EndExcl
	case r.Origin == OriginCNA && r.VendorCNA && times[1] != recordWaiting:
		fix, when = cmp.Or(r.LineFix(), r.EndExcl), times[1]
	default: // an ADP's row, another CNA's, a record waiting for its next read
		return "", time.Time{}, false
	}
	if fix == "" || when == "" {
		return "", time.Time{}, false
	}
	t, err := parseTS(when)
	if err != nil || t.IsZero() {
		return "", time.Time{}, false
	}
	return fix, t, true
}

// fixAttributed says a record row naming rv and rp may speak of the product vendor and product, spelled its own way: it shares the
// vendor ("AcmeCorp" and "acmecorp") or the product without the vendor's name in front ("Widget Server" and "widget_server"),
// whether it names them by a CPE of its own spelling or by the record's words.
func fixAttributed(rv, rp, vendor, product string) bool {
	return productid.NormVendor(rv) == productid.NormVendor(vendor) || productid.SameMakerName(rv, vendor) ||
		productid.NormProduct(rp, rv) == productid.NormProduct(product, vendor)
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
