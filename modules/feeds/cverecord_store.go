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
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// What a CVE record writes into the catalogue. The record reader is the one writer of feeds_cve.record_at, record_updated (the record's own dateUpdated), title, solution, workaround
// and the ssvc columns and of the cna and adp rows of feeds_cve_range. It writes the description and the published day only while NVD
// has given none (NVD's English description wins as soon as NVD answers), the weaknesses (cwe) while NVD has not answered or listed none,
// and the references (feeds_cve_ref) while NVD has tagged none (nvdRefs): NVD's record carries the CNA's and CISA's weaknesses and
// references, tagged by an analyst. CVSS scores stay NVD's: NVD's record carries the CNA's and CISA's scores too. Whatever NVD has, it
// keeps whether the record's own CNA tagged a reference patch or release notes, or only vendor advisory (feeds_cve.cna_fix_ref,
// cnaFixLevel): NVD's copy of the reference carries its analyst's tags, not the vendor's word that it shipped a fix (FixReferenced).

// recordKeep says which records the box stores.
type recordKeep struct {
	have map[string]bool // in the catalogue, or kept whatever their age (Window.keptSQL, a pin)
	// askable are the kept CVEs whose record may be asked for by ID because every box asks the same: one a public source names
	// (publicListedSQL), or one published inside the window. Never a CVE kept only for a finding or a custom list.
	askable  map[string]bool
	cutoff   time.Time // a CVE published since is kept (the reporting window)
	everyAge bool      // every published record is kept (an administrator reports CVEs of every age)
	// old admits the older records of the devices' software (the old tier, oldtier.go); set by the pull from Deps.Reach, zero admits none.
	old oldAdmit
}

// recordKeepOf reads the reporting window and the keep sets.
func recordKeepOf(ctx context.Context, q coredb.DBTX, now time.Time, pinned []string) (recordKeep, error) {
	w, err := windowOf(ctx, q, now)
	if err != nil {
		return recordKeep{}, err
	}
	have, err := stringSet(ctx, q, `SELECT cve FROM feeds_cve UNION `+w.keptSQL())
	if err != nil {
		return recordKeep{}, err
	}
	for _, c := range pinned {
		have[c] = true
	}
	ask, err := stringSet(ctx, q, w.publicListedSQL()+` UNION SELECT cve FROM feeds_cve WHERE published >= ?`, store.FormatTS(w.Cutoff))
	if err != nil {
		return recordKeep{}, err
	}
	return recordKeep{have: have, askable: ask, cutoff: w.Cutoff, everyAge: w.EveryAge}, nil
}

// recordKeepIn is recordKeepOf as the write of a batch of records reads it: about their CVEs alone, and without askable. The catalogue
// holds nearly all of them; only the others are looked up among the CVEs kept whatever their age, each by itself (unkeptWith). The keep
// sets of the whole catalogue cost about a tenth of a second a batch, more than half of a re-read of every record (INV-68).
func recordKeepIn(ctx context.Context, q coredb.DBTX, now time.Time, pinned, cves []string) (recordKeep, error) {
	w, err := windowOf(ctx, q, now)
	if err != nil {
		return recordKeep{}, err
	}
	of := func(cves []string, sql string) (map[string]bool, error) {
		part, err := json.Marshal(nonNil(cves))
		if err != nil {
			return nil, err
		}
		return stringSet(ctx, q, sql, string(part))
	}
	have, err := of(cves, `SELECT cve FROM feeds_cve WHERE cve IN (SELECT value FROM json_each(?))`)
	if err != nil {
		return recordKeep{}, err
	}
	for _, c := range pinned {
		have[c] = true
	}
	if rest := slices.DeleteFunc(slices.Clone(cves), func(c string) bool { return have[c] }); len(rest) > 0 {
		kept, err := of(rest, w.unkeptWith(`SELECT value FROM json_each(?)`)+`SELECT cve FROM asked WHERE cve NOT IN (SELECT cve FROM unkept)`)
		if err != nil {
			return recordKeep{}, err
		}
		maps.Copy(have, kept)
	}
	return recordKeep{have: have, cutoff: w.Cutoff, everyAge: w.EveryAge}, nil
}

// keeps says whether a record read is stored: its CVE is in the catalogue or kept, or it was published inside the window (any day
// while every age is reported).
func (k recordKeep) keeps(r CVERecord) bool {
	return k.have[r.CVE] || r.State == RecordPublished && !r.Published.IsZero() && (k.everyAge || !r.Published.Before(k.cutoff)) || k.old.record(r)
}

// recordWrite is what writeRecords did.
type recordWrite struct {
	Stored     int      // records written
	KEVChanged []string // exploited-list CVEs whose record ranges changed (findings matches them again)
	KEVFirst   bool     // every one of them was read for the first time
	Catalogue  bool     // the rows a matcher reads of a CVE on no exploited list changed: findings' match pass reads them again
}

// recordCols are the columns of feeds_cve a record gives, each with its value (the parameters of recordStmts.update): NVD's weaknesses,
// description and published day stand where it gave them.
var recordCols = [][2]string{
	{"record_at", "?1"}, {"title", "?2"}, {"cwe", "CASE WHEN nvd_at IS NULL OR cwe = '[]' THEN ?3 ELSE cwe END"}, {"solution", "?4"}, {"workaround", "?5"},
	{"ssvc_exploitation", "?6"}, {"ssvc_automatable", "?7"}, {"ssvc_impact", "?8"},
	{"description", "CASE WHEN nvd_at IS NULL OR description = '' THEN ?9 ELSE description END"},
	{"published", "CASE WHEN nvd_at IS NULL THEN coalesce(?10, published) ELSE coalesce(published, ?10) END"},
	{"assigner", "?11"}, {"record_updated", "?12"}, {"cna_fix_ref", "?13"},
}

// updateRecordSQL writes recordCols of CVE ?14 when one of them differs. A row that is written names its CVE as changed to everything
// that keeps an answer about it (matchJournal), and a re-read with a new reader reads every record of the box (INV-68), nearly all of
// them to what is stored.
var updateRecordSQL = func() string {
	var set, cols, vals []string
	for _, c := range recordCols {
		set, cols, vals = append(set, c[0]+" = "+c[1]), append(cols, c[0]), append(vals, c[1])
	}
	return "UPDATE feeds_cve SET " + strings.Join(set, ", ") + " WHERE cve = ?14 AND (" + strings.Join(cols, ", ") + ") IS NOT (" + strings.Join(vals, ", ") + ")"
}()

// recordStmts are the prepared statements of one writeRecords call.
type recordStmts struct {
	ensure, update, readAt, delRanges, insRange, refs, delRefs, insRef, keepCopy *sql.Stmt
}

func prepareRecordStmts(ctx context.Context, tx *sql.Tx) (*recordStmts, error) {
	var s recordStmts
	var err error
	for _, p := range []struct {
		st *(*sql.Stmt)
		q  string
	}{
		{&s.ensure, `INSERT INTO feeds_cve (cve, updated_at) VALUES (?, ?) ON CONFLICT(cve) DO NOTHING`},
		{&s.update, updateRecordSQL},
		{&s.readAt, `SELECT record_at IS NOT NULL, EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = feeds_cve.cve AND r.origin = 'nvd') FROM feeds_cve WHERE cve = ?`},
		{&s.delRanges, `DELETE FROM feeds_cve_range WHERE cve = ? AND origin IN ('cna', 'adp')`},
		{&s.insRange, `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, fixed, version_type, default_status,
platforms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`},
		{&s.refs, `SELECT url, tags, source FROM feeds_cve_ref WHERE cve = ? ORDER BY url`},
		{&s.delRefs, `DELETE FROM feeds_cve_ref WHERE cve = ?`},
		{&s.insRef, `INSERT INTO feeds_cve_ref (cve, url, tags, source) VALUES (?, ?, ?, ?)`},
		{&s.keepCopy, `INSERT INTO feeds_cve_copy (cve, body, reader, read_at) VALUES (?, ?, ?, ?)
ON CONFLICT(cve) DO UPDATE SET body = excluded.body, reader = excluded.reader, read_at = excluded.read_at`},
	} {
		if *p.st, err = tx.PrepareContext(ctx, p.q); err != nil {
			s.close()
			return nil, fmt.Errorf("feeds: CVE records: %w", err)
		}
	}
	return &s, nil
}

func (s *recordStmts) close() {
	for _, st := range []*sql.Stmt{s.ensure, s.update, s.readAt, s.delRanges, s.insRange, s.refs, s.delRefs, s.insRef, s.keepCopy} {
		if st != nil {
			_ = st.Close()
		}
	}
}

// writeRecords writes the records the keep rule keeps (recordKeep.keeps), each whole: its catalogue row's record columns, its record
// ranges (cna and adp, replacing the ones it had) and its references (every CVE the catalogue holds keeps them); of each only what differs
// from what is stored. A rejected record of a CVE the catalogue
// holds drops its record ranges and references (NVD's status and the retention rule decide whether the CVE stays). Every CVE written
// is stamped read (record_at) and, when it was read from a record's bytes, keeps them (feeds_cve_copy, stamped with recordReader).
func writeRecords(ctx context.Context, tx *sql.Tx, recs []CVERecord, k recordKeep, now time.Time) (recordWrite, error) {
	out := recordWrite{KEVFirst: true}
	if len(recs) == 0 {
		return out, nil
	}
	ts := store.FormatTS(now)
	kev, err := stringSet(ctx, tx, `SELECT cve FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev')`)
	if err != nil {
		return out, err
	}
	st, err := prepareRecordStmts(ctx, tx)
	if err != nil {
		return out, err
	}
	defer st.close()
	added := map[string]bool{} // CVEs whose description gains Apple's claim in this write (appleNoteAdded)
	for i, r := range recs {
		if i%ctxEvery == 0 {
			if err := ctx.Err(); err != nil {
				return out, err
			}
		}
		if err := markRejectedReading(ctx, tx, r.CVE, r.State == RecordRejected); err != nil {
			return out, err
		}
		if r.State == RecordRejected {
			if !k.have[r.CVE] {
				continue
			}
		} else if !k.keeps(r) {
			continue
		}
		if _, err := st.ensure.ExecContext(ctx, r.CVE, ts); err != nil {
			return out, fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err)
		}
		if !k.have[r.CVE] && k.old.outside(r.Published) && k.old.record(r) { // kept only for the devices' software
			if err := touchOld(ctx, tx, r.CVE, now); err != nil {
				return out, err
			}
		}
		var seen, hasNVD bool
		if err := st.readAt.QueryRowContext(ctx, r.CVE).Scan(&seen, &hasNVD); err != nil {
			return out, fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err)
		}
		cwe, err := json.Marshal(append([]string{}, r.CWE...))
		if err != nil {
			return out, err
		}
		var published any
		if !r.Published.IsZero() {
			published = store.FormatTS(r.Published)
		}
		readAt := ts
		if !r.asOf.IsZero() && r.asOf.Before(now) {
			readAt = store.FormatTS(r.asOf)
		}
		if err := appleNoteAdded(ctx, tx, r.CVE, r.Description, added); err != nil {
			return out, err
		}
		if _, err := st.update.ExecContext(ctx, readAt, r.Title, string(cwe), r.Solution, r.Workaround, nullWord(r.SSVC.Exploitation),
			nullWord(r.SSVC.Automatable), nullWord(r.SSVC.Impact), r.Description, published, clipAssigner(r.Assigner), tsOrNull(r.Updated),
			int(cnaFixLevel(r)), r.CVE); err != nil {
			return out, fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err)
		}
		changed, matched, err := replaceRecordRanges(ctx, tx, st, r)
		if err != nil {
			return out, err
		}
		if changed {
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET updated_at = ? WHERE cve = ?`, ts, r.CVE); err != nil {
				return out, fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err)
			}
			if kev[r.CVE] && !hasNVD && matched { // only rows the matcher reads are news for findings
				out.KEVChanged, out.KEVFirst = append(out.KEVChanged, r.CVE), out.KEVFirst && !seen
			}
			out.Catalogue = out.Catalogue || !kev[r.CVE] && matched
		}
		if err := replaceRecordRefs(ctx, st, r); err != nil {
			return out, err
		}
		if c := copyOf(r); c != nil {
			if _, err := st.keepCopy.ExecContext(ctx, r.CVE, c, recordReader, readAt); err != nil {
				return out, fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err)
			}
		}
		out.Stored++
	}
	out.KEVFirst = out.KEVFirst && len(out.KEVChanged) > 0
	if err := applyAppleClaims(ctx, tx, now, added, recordCVEs(recs)); err != nil { // the descriptions written may carry Apple's word on exploitation
		return out, err
	}
	return out, nil
}

// replaceRecordRefs replaces the references of r's CVE when they differ from the stored ones. A rejected record drops every one of them;
// otherwise NVD's tagged references, once there, stand (nvdRefs).
func replaceRecordRefs(ctx context.Context, st *recordStmts, r CVERecord) error {
	fail := func(err error) error { return fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err) }
	type ref struct{ url, tags, source string }
	rows, err := st.refs.QueryContext(ctx, r.CVE)
	if err != nil {
		return fail(err)
	}
	var have, want []ref
	for rows.Next() {
		var x ref
		if err := rows.Scan(&x.url, &x.tags, &x.source); err != nil {
			_ = rows.Close()
			return fail(err)
		}
		have = append(have, x)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fail(err)
	}
	if r.State != RecordRejected && slices.ContainsFunc(have, func(x ref) bool { return x.source == RefsNVD }) {
		return nil
	}
	if r.State == RecordPublished {
		for _, x := range r.Refs {
			tags, err := json.Marshal(x.Tags)
			if err != nil {
				return err
			}
			want = append(want, ref{x.URL, string(tags), x.Source})
		}
		slices.SortFunc(want, func(a, b ref) int { return strings.Compare(a.url, b.url) })
	}
	if slices.Equal(have, want) {
		return nil
	}
	if _, err := st.delRefs.ExecContext(ctx, r.CVE); err != nil {
		return fail(err)
	}
	for _, x := range want {
		if _, err := st.insRef.ExecContext(ctx, r.CVE, x.url, x.tags, x.source); err != nil {
			return fail(err)
		}
	}
	return nil
}

// nullWord is a stored word, NULL for none.
func nullWord(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// replaceRecordRanges replaces the record ranges of r's CVE when they differ from the stored ones, and says whether they did and
// whether the rows a matcher reads did (Range.Generic, or a product's version scheme: SchemeProduct; the other rows kept in a
// vendor's notation are display-only).
func replaceRecordRanges(ctx context.Context, tx *sql.Tx, st *recordStmts, r CVERecord) (changed, matched bool, err error) {
	have, err := readStoredRanges(ctx, tx, `WHERE r.cve = ? AND r.origin IN ('cna', 'adp')`, r.CVE)
	if err != nil {
		return false, false, err
	}
	want := r.Ranges
	if r.State == RecordRejected {
		want = nil
	}
	same := func(have, want []Range) bool {
		return len(have) == len(want) && !slices.ContainsFunc(want, func(w Range) bool {
			return !slices.ContainsFunc(have, func(h Range) bool { return sameRecordRange(h, w) })
		})
	}
	if same(have, want) {
		return false, false, nil
	}
	read := func(rs []Range) []Range { // the rows a matcher reads: generic ones, and those a product's version scheme reads
		return slices.DeleteFunc(slices.Clone(rs), func(x Range) bool { return !x.Generic() && !SchemeProduct(x) && !x.OpensOnly() })
	}
	matched = !same(read(have), read(want))
	if _, err := st.delRanges.ExecContext(ctx, r.CVE); err != nil {
		return false, false, fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err)
	}
	for _, w := range want {
		if _, err := st.insRange.ExecContext(ctx, r.CVE, w.Origin, w.Part, clipBytes(w.Vendor), clipBytes(w.Product), w.CPE, w.StartIncl, w.StartExcl,
			w.EndIncl, w.EndExcl, w.Fixed, w.VersionType, w.DefaultStatus, recordPlatforms(w.Platforms)); err != nil {
			return false, false, fmt.Errorf("feeds: CVE record %s: %w", r.CVE, err)
		}
	}
	return true, matched, nil
}

// sameRecordRange compares two record ranges of one CVE on every stored column.
func sameRecordRange(a, b Range) bool {
	return a.Origin == b.Origin && a.Part == b.Part && a.Vendor == clipBytes(b.Vendor) && a.Product == clipBytes(b.Product) && a.CPE == b.CPE &&
		sameSpan(a, b) && a.DefaultStatus == b.DefaultStatus && slices.Equal(a.Platforms, b.Platforms)
}

// recordPlatforms is the platforms column of a record row: the models a model-limited entry names (Range.ModelLimited, entryModels
// bounds them), NULL for a row of every device.
func recordPlatforms(ps []string) any {
	if len(ps) == 0 {
		return nil
	}
	b, err := json.Marshal(ps)
	if err != nil {
		return nil
	}
	return string(b)
}

// ---- the exploited lists' view, as findings reads it today (KevAffected, RangesFromCVEOrg) ----

// recordSkipVendors are the vendors whose NVD rows findings reads with a comparator of its own: the CNA's versions of their products
// without a version scheme, written another way, would reach the generic comparison and could close an affected device. Juniper:
// Junos releases "21.4R3-S5" of its other products; Microsoft: Office editions and Windows builds. Their record ranges are stored,
// and left out of the generic views. A product with a version scheme needs no entry (recordSkipped leaves its record rows to the
// scheme): Citrix left this list when NetScaler's builds ("13.1-49.13") got theirs.
var recordSkipVendors = map[string]bool{"juniper": true, "microsoft": true}

// kevRecordView is, for each exploited-list CVE, the record ranges of the product its owner entry names (the CNA's rows keyed
// RecordProductKey of the entry's vendor and product), as the matcher's CPE entries: CPE "cpe:2.3:*:<vendor>:<product>:<version or
// *>:…" with the entry's own names (never a guessed NVD name), an exact version written in the CPE. source is rangesCVEOrg for a
// complete list (every row says affected or unaffected) and rangesCVEOrgPartial otherwise. A CVE whose entry names several products
// ("Multiple Products"), a vendor of recordSkipVendors or a product with a version scheme (recordSkipped) has none. nvd names the CVEs
// NVD gives ranges for: their record rows are read beside NVD's (matchRows' rule: a partial list's rows only say "affected"), with
// the CNA's rows of the record's other products, which only ever say "affected" (otherRecordRows).
func kevRecordView(ctx context.Context, q queryer, only ...string) (aff map[string][]AffectedRow, src map[string]string, nvd map[string]bool, err error) {
	filter, args := onlyCVEs("k.cve", only)
	source := "k.source_id"
	if only != nil {
		source = "+k.source_id" // the few are looked up by their CVE, as kevCVEs does
	}
	rows, err := q.QueryContext(ctx, `SELECT k.cve, k.vendor, k.product, EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = k.cve AND r.origin = 'nvd') FROM feeds_kev k
WHERE `+source+` IN ('cisa-kev', 'vulncheck-kev')`+filter+`
  AND k.list = (SELECT k2.list FROM feeds_kev k2 WHERE k2.cve = k.cve AND k2.source_id IN ('cisa-kev', 'vulncheck-kev') ORDER BY `+ownerOrder+` LIMIT 1)
  AND EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = k.cve AND r.origin = 'cna' AND `+genericRowSQL+`)`, args...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("feeds: read record ranges: %w", err)
	}
	type owner struct{ vendor, product string }
	owners := map[string]owner{}
	nvd = map[string]bool{}
	for rows.Next() {
		var cve string
		var o owner
		var hasNVD bool
		if err := rows.Scan(&cve, &o.vendor, &o.product, &hasNVD); err != nil {
			_ = rows.Close()
			return nil, nil, nil, fmt.Errorf("feeds: read record ranges: %w", err)
		}
		owners[cve] = o
		if hasNVD {
			nvd[cve] = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, nil, fmt.Errorf("feeds: read record ranges: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, nil, nil, fmt.Errorf("feeds: read record ranges: %w", err)
	}
	aff, src = map[string][]AffectedRow{}, map[string]string{}
	if len(owners) == 0 {
		return aff, src, nvd, nil
	}
	cves := slices.Sorted(mapsKeys(boolKeys(owners)))
	for chunk := range slices.Chunk(cves, 500) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, nil, nil, err
		}
		got, err := readRanges(ctx, q, `WHERE r.origin = 'cna' AND `+genericRowSQL+` AND r.cve IN (SELECT value FROM json_each(?))`, string(part))
		if err != nil {
			return nil, nil, nil, err
		}
		for _, per := range groupByCVE(got) {
			cve := per[0].CVE
			if nvd[cve] {
				per = describedAside(per) // NVD's rows decide instead of the CNA's "X lessThan X" (matchRows)
			}
			rows, source := KEVRecordRows(per, owners[cve].vendor, owners[cve].product)
			if len(rows) == 0 && !nvd[cve] {
				rows, source = KEVRecordRows(asListed(per, owners[cve].vendor, owners[cve].product), owners[cve].vendor, owners[cve].product)
			}
			if len(rows) > 0 {
				aff[cve], src[cve] = rows, source
			}
			if nvd[cve] {
				aff[cve] = append(aff[cve], otherRecordRows(per, owners[cve].vendor, owners[cve].product)...)
			}
		}
	}
	return aff, src, nvd, nil
}

// asListed is one exploited-list CVE's record ranges, those of the product its list entry names under that entry's name when the record
// files the product under another vendor or spelling ("LiteLLM" "LiteLLM" of the list is "BerriAI" "litellm" of the record; the maker's
// longer name). One CVE is about one flaw, so a product of the same name in both is one product, whoever each calls its maker; a product of
// another name (a plugin, a component, an edition) stays another. Where none has the entry's name and the entry or the record gives only the
// maker's ("XWiki" "xwiki" of the list is "xwiki" "platform" of the record), the maker's rows are read under both names. Without it the rows
// go unread, and every version of the product, a fixed one too, is a finding of an exploited CVE that no version can be compared for. A
// WordPress folder's rows are kevSlugView's.
func asListed(ranges []Range, vendor, product string) []Range {
	k, l := RecordProductKey(vendor, product), productid.ListedNameOf(vendor, product)
	out, named := slices.Clone(ranges), false
	for i, r := range out {
		n := productid.ListedNameOf(r.Vendor, r.Product)
		if !IsWordPressSlugVendor(r.Vendor) && n.SameProduct(&l) {
			out[i].Vendor, out[i].Product, named = k.Vendor, k.Product, true
		}
	}
	if named {
		return out
	}
	for _, r := range ranges {
		n := productid.ListedNameOf(r.Vendor, r.Product)
		if !IsWordPressSlugVendor(r.Vendor) && l.MakersOwn(&n) {
			r.Vendor, r.Product = k.Vendor, k.Product
			out = append(out, r)
		}
	}
	return out
}

// otherRecordRows are, of one exploited-list CVE's record ranges, the CNA's rows of the products its list entry does not name (an entry
// "MongoDB and MongoDB Server" beside the record's product "MongoDB Server"), as the catalogue's view writes them (MatchRow: the name
// the catalogue knows the record's product by), read beside NVD's rows and only ever saying "affected" (AffectedOnly): the record's
// word that a version is affected is not lost because the list words the product otherwise, and a list of another product than the
// entry's never decides "not affected" for an exploited CVE. A line reaches them only by the names the record writes for that product
// (its own, or one chosen for it: findings' identity from package metadata). A row that calls another row's fixed release affected
// (callsAFixAffected) is not read.
func otherRecordRows(ranges []Range, vendor, product string) []AffectedRow {
	k := RecordProductKey(vendor, product)
	if k.Vendor == "" || k.Product == "" || productid.Norm(product) == "multipleproducts" {
		return nil
	}
	var out []AffectedRow
	cut := CutCatchAll(ranges)
	for i, r := range cut {
		if r.Origin != OriginCNA || r.Part != "" || !r.Generic() || r.Vendor == k.Vendor && r.Product == k.Product || callsAFixAffected(i, cut) {
			continue
		}
		row, ok := r.MatchRow()
		if !ok {
			continue
		}
		row.AffectedOnly, row.VendorList = true, false
		out = append(out, row)
	}
	return out
}

// callsAFixAffected says record row rows[i], read alone, calls affected a release that another row of the same product names as its
// fixed release: a vendor that lists its trains as rows from no start, each before its own fix ("before 131.0.1", "before 128.3.1",
// "before 115.16.0"), or each up to its last affected release ("31.0.0 and earlier", "28.3.0 and earlier": the release after it is
// that train's fix), means each row for its own train, which the record does not bound. Read beside NVD's rows for a product the
// exploited list does not name (otherRecordRows), such a row would open the CVE on a device that installed its line's fix. A release
// listed alone is no train, and a row for other operating systems (platforms) is no train of this one. A version either side cannot
// compare is no contradiction.
func callsAFixAffected(i int, rows []Range) bool {
	r := rows[i]
	for j, b := range rows {
		if j == i || !sameRecordProduct(r, b) || !slices.Equal(r.Platforms, b.Platforms) || !b.Generic() {
			continue
		}
		// a row up to and including r's own start meets r there (an older-lines row, belowStarts): no fix inside r
		if b.EndExcl != "" && rangeHolds(r, b.EndExcl) || b.EndIncl != "" && b.EndIncl != b.StartIncl && b.EndIncl != r.StartIncl && rangeHolds(r, b.EndIncl) && endsAbove(r, b.EndIncl) {
			return true
		}
	}
	return false
}

// rangeHolds says version v is inside record row r as its numbers compare (cmpLead); false when a bound and v do not compare.
func rangeHolds(r Range, v string) bool {
	in := func(bound string, ok func(int) bool) bool {
		c, known := cmpVersions(v, bound)
		return known && ok(c)
	}
	switch {
	case r.StartIncl != "" && !in(r.StartIncl, func(c int) bool { return c >= 0 }):
		return false
	case r.StartExcl != "" && !in(r.StartExcl, func(c int) bool { return c > 0 }):
		return false
	case r.EndExcl != "":
		return in(r.EndExcl, func(c int) bool { return c < 0 })
	case r.EndIncl != "":
		return in(r.EndIncl, func(c int) bool { return c <= 0 })
	}
	return true
}

// endsAbove says record row r holds versions above v (its end, or no end, is above v); false when its end and v do not compare.
func endsAbove(r Range, v string) bool {
	end := cmp.Or(r.EndExcl, r.EndIncl)
	if end == "" {
		return true
	}
	c, known := cmpVersions(end, v)
	return known && c > 0
}

// cmpVersions is cmpLead, except that two versions whose numbers are equal and whose texts differ by more than numbers ("2.0-h1" and
// "2.0") do not compare: a suffix is a later hotfix in one vendor's scheme and an earlier candidate in another's. Letter case is no
// difference ("20.4R3-S10" and "20.4r3-s10" are one release: findings SameVersion).
func cmpVersions(a, b string) (int, bool) {
	c, ok := cmpLead(a, b)
	if ok && c == 0 && !strings.EqualFold(a, b) && (strings.Trim(a, "0123456789.") != "" || strings.Trim(b, "0123456789.") != "") {
		return 0, false
	}
	return c, ok
}

// KEVRecordRows is the view of kevRecordView for one CVE: of its record ranges, the CNA's rows of the product an exploited-list entry
// names (vendor, product), as the matcher's CPE entries, with "cve.org" for a complete list or "cve.org-partial"; none for a vendor of
// recordSkipVendors or a "Multiple Products" entry. A product the catalogue knows is named as MatchRow names it (MatchName: its NVD
// name), so the rows reach a line named by that CPE as its own; any other keeps the list's words. An entry of Microsoft's Windows (the
// lists name the family, "Microsoft" "Windows") has the record's rows of each Windows release (windowsReleaseRow), each under its
// release's NVD name: Microsoft's record names the releases one by one.
func KEVRecordRows(ranges []Range, vendor, product string) ([]AffectedRow, string) {
	k := RecordProductKey(vendor, product)
	cpeVendor, cpeProduct := productid.Norm(vendor), productid.Norm(product)
	family := k == ProductKey{Vendor: "microsoft", Product: "windows"} // the releases of the family are the entry's product
	if k.Vendor == "" || k.Product == "" || cpeProduct == "multipleproducts" || recordSkipVendors[k.Vendor] && !family {
		return nil, ""
	}
	var rows []AffectedRow
	complete := true
	for _, r := range CutCatchAll(ranges) { // a record's "every later version" row stops at the trains it names fixes for
		if family && r.Origin == OriginCNA && r.Generic() && windowsReleaseRow(r) {
			rows = append(rows, r.AffectedRow())
			complete = complete && r.StatesUnlisted()
			continue
		}
		if r.Origin != OriginCNA || r.Vendor != k.Vendor || r.Product != k.Product || r.Part != "" || !r.Generic() || recordSkipped(r) {
			continue
		}
		v, p := cpeVendor, cpeProduct
		if _, known := productid.ByRangeName("", r.Vendor, r.Product); known {
			// the name the catalogue knows the record's product by, as the catalogue's view writes it (MatchRow): a line named by NVD's
			// CPE ("apache:http_server") reads the vendor's word as its own, not only through the list's words ("apache:httpserver")
			mv, mp := MatchName(r.Vendor, r.Product, true)
			v, p = cpeEscape(mv), cpeEscape(mp)
		}
		rows = append(rows, kevRecordRow(r, v, p))
		complete = complete && r.StatesUnlisted()
	}
	switch {
	case len(rows) == 0:
		return nil, ""
	case complete:
		for i := range rows {
			rows[i].VendorList = true
		}
		return rows, rangesCVEOrg
	}
	return rows, rangesCVEOrgPartial
}

// kevRecordRow is a record range as the matcher's CPE entry: an exact version ([v, v]) in the CPE, a range beside a CPE of any version.
// A row limited to one operating system (recordSystem) names it as the CPE's target_sw, as NVD writes a row for one system.
func kevRecordRow(r Range, vendor, product string) AffectedRow {
	sys := cmp.Or(recordSystem(r), "*")
	cpe := func(version string) string {
		return "cpe:2.3:*:" + vendor + ":" + product + ":" + version + ":*:*:*:*:" + sys + ":*:*"
	}
	if r.StartIncl != "" && r.StartIncl == r.EndIncl && r.StartExcl == "" && r.EndExcl == "" {
		return AffectedRow{CPE: cpe(cpeEscape(r.StartIncl)), AffectedOnly: r.AffectedOnly || r.Lost(), VendorList: r.VendorList && !r.Lost(), Lost: r.Lost(),
			VendorCNA: r.VendorCNA, LineFix: r.LineFix(), DefaultUnaffected: r.defaultUnaffected(), VendorBranch: r.VendorBranch}
	}
	start := r.StartIncl
	if recordEvery(r) {
		start = "0" // every version (recordEvery)
	}
	return AffectedRow{CPE: cpe("*"), StartIncl: start, StartExcl: r.StartExcl, EndIncl: r.EndIncl, EndExcl: r.EndExcl,
		AffectedOnly: r.AffectedOnly || r.Lost(), VendorList: r.VendorList && !r.Lost(), Lost: r.Lost(), VendorCNA: r.VendorCNA, LineFix: r.LineFix(),
		DefaultUnaffected: r.defaultUnaffected(), VendorBranch: r.VendorBranch}
}

// ---- counts ----

// recordDue lists the CVEs whose record is asked for by its ID this pull, at most limit: only kept CVEs a public source names
// (Window.publicListedSQL: never a custom list's, a box-built signal's or a finding's CVE), whose record was never read, or, without NVD
// ranges, not read since recordRecheck before now when the CVE is on an exploited list or published inside the window (an older
// signalled CVE without ranges, often Deferred or Rejected by NVD, is not asked again and again: the change log brings its changes).
// Never read first, then the longest ago.
func (s *Store) recordDue(ctx context.Context, now time.Time, limit int) ([]string, error) {
	w, err := s.Window(ctx, now)
	if err != nil {
		return nil, err
	}
	return s.recordDueOf(ctx, w.publicListedSQL(), now, limit)
}

// recordDueOf is recordDue over the CVEs of listed (a SELECT of one cve column, never one a box builds from its own data).
func (s *Store) recordDueOf(ctx context.Context, listed string, now time.Time, limit int) ([]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT i.cve FROM (`+listed+`) i LEFT JOIN feeds_cve c ON c.cve = i.cve
WHERE c.record_at IS NULL
   OR (c.record_at < ? AND NOT EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = i.cve AND r.origin = 'nvd')
       AND (i.cve IN (`+missingKEVSQL+`) OR c.published >= ?))
ORDER BY c.record_at IS NOT NULL, c.record_at, i.cve DESC
LIMIT ?`, store.FormatTS(now.Add(-recordRecheck)), store.FormatTS(now.AddDate(0, 0, -windowDays)), limit)
	if err != nil {
		return nil, fmt.Errorf("feeds: CVE records due: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("feeds: CVE records due: %w", err)
		}
		if cveRE.MatchString(c) {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// recordBacklogSQL is the CVEs every box keeps whose record was never read: those a public list or signal names that the window keeps
// (Window.publicListedSQL) and the catalogue's CVEs published since the window's start (the first argument). A stamped record (read,
// not published, waiting) is not one of them; a CVE only a custom list, a box-built signal or a finding keeps never is.
func recordBacklogSQL(w Window) string {
	return `SELECT i.cve FROM (` + w.publicListedSQL() + ` UNION SELECT cve FROM feeds_cve WHERE published >= ? AND record_at IS NULL) i
LEFT JOIN feeds_cve c ON c.cve = i.cve WHERE c.record_at IS NULL`
}

// recordBacklog lists at most limit CVEs of recordBacklogSQL: the exploited lists' first, then the newest IDs (a new CVE before an
// older one an exploit index names).
func (s *Store) recordBacklog(ctx context.Context, w Window, limit int) ([]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT b.cve FROM (`+recordBacklogSQL(w)+`) b
ORDER BY b.cve IN (`+missingKEVSQL+`) DESC, substr(b.cve, 5, 4) DESC, length(b.cve) DESC, b.cve DESC LIMIT ?`, store.FormatTS(w.Cutoff), limit)
	if err != nil {
		return nil, fmt.Errorf("feeds: CVE records missing: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("feeds: CVE records missing: %w", err)
		}
		if cveRE.MatchString(c) {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// recordBacklogCount is how many CVEs recordBacklogSQL holds.
func (s *Store) recordBacklogCount(ctx context.Context, w Window) (int, error) {
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM (`+recordBacklogSQL(w)+`)`, store.FormatTS(w.Cutoff)).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: CVE records missing: %w", err)
	}
	return n, nil
}

// recordUnread counts the kept CVEs a public list or signal names (Window.publicListedSQL, as the NVD twin missingCount) whose record
// was never read: many of them (a new signal source that names thousands of older CVEs) are read from the daily archive, not one by one.
func (s *Store) recordUnread(ctx context.Context, w Window) (int, error) {
	var n int
	err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM (`+w.publicListedSQL()+`) i LEFT JOIN feeds_cve c ON c.cve = i.cve WHERE c.record_at IS NULL`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("feeds: CVE records unread: %w", err)
	}
	return n, nil
}

// recordOwnUnread counts the CVEs only this box's own lists or signals keep (Window.keptSQL but not publicListedSQL: a custom list's
// entry, a signal the box builds) whose record was never read and that no by-ID ask brings (not published since the window's start):
// their record comes only from a read of the whole list (recordsOwn). An ID that is not a CVE ID never counts (nothing would stamp it).
func (s *Store) recordOwnUnread(ctx context.Context, w Window) (int, error) {
	own, err := stringSet(ctx, s.db.Reader(), `SELECT k.cve FROM (`+w.keptSQL()+`) k LEFT JOIN feeds_cve c ON c.cve = k.cve
WHERE c.record_at IS NULL AND (c.published IS NULL OR c.published < ?) AND k.cve NOT IN (`+w.publicListedSQL()+`)`, store.FormatTS(w.Cutoff))
	if err != nil {
		return 0, fmt.Errorf("feeds: CVE records of own lists: %w", err)
	}
	n := 0
	for cve := range own {
		if cveRE.MatchString(cve) {
			n++
		}
	}
	return n, nil
}

// recordWaiting is the record_at of a CVE whose record changed in a day's last hour that no archive of changes held, and that is never
// asked for by ID (only this box keeps it): the stored record is older than the source's; the next read of the whole list replaces it.
// A real read time is never this one.
const recordWaiting = "1970-01-01T00:00:00.000Z"

// markRecordsWaiting marks these CVEs' records waiting (recordWaiting), unless the feed was edited or turned off meanwhile.
func (s *Service) markRecordsWaiting(ctx context.Context, run *recordRun, cves []string) error {
	part, err := json.Marshal(cves)
	if err != nil {
		return err
	}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		row, err := sourceTx(ctx, tx, run.src.ID)
		if err != nil || row.Rev != run.src.Rev || !row.Enabled {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET record_at = ? WHERE cve IN (SELECT value FROM json_each(?))`, recordWaiting, string(part)); err != nil {
			return fmt.Errorf("feeds: CVE records waiting: %w", err)
		}
		// the rows still come from the copy kept (a re-read keeps them waiting: it writes the record's read time)
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve_copy SET read_at = ? WHERE cve IN (SELECT value FROM json_each(?))`, recordWaiting, string(part)); err != nil {
			return fmt.Errorf("feeds: CVE records waiting: %w", err)
		}
		return nil
	})
}

// recordWaitingCount is how many records wait for the next read of the whole list.
func (s *Store) recordWaitingCount(ctx context.Context) (int, error) {
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve WHERE record_at = ?`, recordWaiting).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: CVE records waiting: %w", err)
	}
	return n, nil
}

// recordReadAt is when the record of each of these CVEs was last read (absent: never; a waiting record reads as never).
func (s *Store) recordReadAt(ctx context.Context, cves []string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	for chunk := range slices.Chunk(cves, 500) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, err
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT cve, record_at FROM feeds_cve WHERE record_at IS NOT NULL AND record_at <> ? AND cve IN (SELECT value FROM json_each(?))`,
			recordWaiting, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: CVE records read: %w", err)
		}
		for rows.Next() {
			var cve, at string
			if err := rows.Scan(&cve, &at); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: CVE records read: %w", err)
			}
			if t, err := parseTS(at); err == nil {
				out[cve] = t
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: CVE records read: %w", err)
		}
	}
	return out, nil
}

// recordCount is how many catalogue CVEs have their record read.
func recordCount(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (int, error) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve WHERE record_at IS NOT NULL`).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: count CVE records: %w", err)
	}
	return n, nil
}

// recordCVEs is the CVEs of recs.
func recordCVEs(recs []CVERecord) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.CVE
	}
	return out
}
