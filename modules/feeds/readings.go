package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/cvereadings"
	"github.com/knt048/vedette/core/feedguard"
	"github.com/knt048/vedette/core/productid"
)

// CVE records read by an AI model (cve-readings). For a CVE whose affected versions stand only in words, the project's daily feed run
// reads them with a model and publishes what the record's own text names as affected (core/cvereadings), signed with the release key
// beside the other feed files. A box downloads the file, checks it as it checks them, and stores the ranges apart from the record's
// and NVD's (feeds_reading_range, origin OriginReading). A reading says "affected" and nothing else:
//   - it counts only while NVD has no row for the CVE and the record's own rows give no usable version (readingCounts), for the whole
//     CVE, decided when it is read, so an answer of NVD's or of the record that arrives later takes over at once;
//   - it is never among a CVE's ranges (Range), so it is no origin of them, no part of a list, and nothing a statement of "not
//     affected" or a closing rests on. A reader that wants it asks for it (MatchRead.Reading, Brief.Reading) and labels it.

const (
	readingsFeedID = "cve-readings"

	// DecoderReadings is the decoder of the CVE readings (buildReadings).
	DecoderReadings Decoder = "cve-readings"

	// OriginReading is the origin of a range read by a model from a CVE record's text.
	OriginReading = "reading"

	// readingsURL is the file of the latest release of the feed repository; its signature is readingsURL + ".minisig".
	readingsURL    = "https://github.com/KNT048/vedette-feed/releases/latest/download/" + cvereadings.File
	readingsNotice = "Affected products and versions read by an AI model from the text of CVE records that state them only in words, published " +
		"signed in the Vedette project's feed releases on GitHub. CVE records: copyright The MITRE Corporation, CVE Terms of Use. A reading " +
		"is not the word of the CVE Numbering Authority, the CVE Program or CISA."

	// readingsUnpublished is the Feeds page note of a pull that found no readings in the latest feed release before any were applied.
	readingsUnpublished = "The Vedette project has not published the CVE readings yet; Vedette checks again at the next pull."
)

// buildReadings pulls the CVE readings: the file and its signature (signedFacts), the signature checked over the file's statement
// (cvereadings.Statement) before the file is parsed, a version older than the one applied refused. Any failure fails the pull: the
// stored readings stay and the Feeds page shows why.
func (s *Service) buildReadings(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	data, sig, published, err := s.signedFacts(ctx, src, cvereadings.MaxBytes, "CVE readings")
	if err != nil {
		return p, err
	}
	if !published {
		p.out = outcome{OK: true, Note: readingsUnpublished}
		return p, nil
	}
	f, left, err := readingsRead(data, sig, s.VerifyRelease, orEmpty(src.CatalogVersion))
	if err != nil {
		return p, err
	}
	p.readings, p.hasReadings = f, true
	p.factsHash = factsHash(data, sig)
	p.out = outcome{OK: true, Bytes: len(data) + len(sig), CatalogVersion: f.Version}
	p.out.fill(Stats{Accepted: len(f.Readings), Rejected: left}, len(f.Readings))
	return p, nil
}

// readingsRead reads a downloaded file and its signature: the signature checked with verify over the file's statement before the file
// is parsed, a version older than applied refused. left is the readings that did not have their form.
func readingsRead(data, sig []byte, verify func(msg, sig []byte) error, applied string) (f cvereadings.Readings, left int, err error) {
	stmt, err := cvereadings.Statement(cvereadings.VersionOf(data), data)
	if err != nil {
		return f, 0, fail(ErrBadSample, "The CVE readings have no valid version, so they were refused; the stored readings were kept.")
	}
	if err := verify(stmt, sig); err != nil {
		return f, 0, fail(ErrBadSample, "The CVE readings' signature does not verify with the release keys, so they were refused; the stored readings were kept.")
	}
	if f, left, err = cvereadings.Parse(data); err != nil {
		return f, 0, fail(ErrBadSample, "The signed CVE readings are not well formed, so they were refused; the stored readings were kept.")
	}
	if cvereadings.NewerVersion(applied, f.Version) {
		return f, 0, fail(ErrBadSample, "The CVE readings offered (%s) are older than the ones already applied (%s), so they were refused.", f.Version, applied)
	}
	return f, left, nil
}

// readRange is one range of a reading: the range, and the operating systems its entry is limited to (cvereadings System constants,
// sorted; none for every system). The systems are kept apart from Range.Platforms: only findings' reading of a reading takes them.
type readRange struct {
	Range
	Systems []string
}

// readingRows is the ranges of one reading, made by the reader a CVE record is read with: each entry as CVE JSON 5 writes it, every
// version "affected" and nothing said of the others. Entries limited to the same systems are read together, as the entries of one list;
// a row without a version, or one the generic comparison does not order, is left out.
func readingRows(r cvereadings.Reading) []readRange {
	entries := map[string][]cnaAffected{} // by the systems, joined
	for _, a := range r.Affected {
		e := cnaAffected{Vendor: a.Vendor, Product: a.Product}
		for _, v := range a.Versions {
			cv := cnaVersion{Version: v.Version, Status: "affected"}
			if v.LessThan != "" {
				cv.LessThan = &v.LessThan
			}
			if v.LessThanOrEqual != "" {
				cv.LessThanOrEqual = &v.LessThanOrEqual
			}
			e.Versions = append(e.Versions, cv)
		}
		k := strings.Join(a.Systems, ",")
		entries[k] = append(entries[k], e)
	}
	var out []readRange
	for k, list := range entries {
		rows, _ := recordRanges(r.CVE, "", "", list, nil, wpHints{})
		for _, x := range rows {
			if x.Generic() && recordBounded(x) {
				out = append(out, readRange{Range: readingRow(x), Systems: splitSystems(k)})
			}
		}
	}
	slices.SortFunc(out, compareReadingRows)
	return slices.CompactFunc(out, func(a, b readRange) bool { return compareReadingRows(a, b) == 0 })
}

func splitSystems(joined string) []string {
	if joined == "" {
		return nil
	}
	return strings.Split(joined, ",")
}

// readingRow is x with what a reading's row carries: its names, CPE and bounds, nothing that states a fix or an unlisted version.
func readingRow(x Range) Range {
	return Range{CVE: x.CVE, Origin: OriginReading, Part: x.Part, Vendor: clipBytes(x.Vendor), Product: clipBytes(x.Product), CPE: x.CPE,
		StartIncl: x.StartIncl, StartExcl: x.StartExcl, EndIncl: x.EndIncl, EndExcl: x.EndExcl, DefaultStatus: DefaultUnknown, AffectedOnly: true,
		Platforms: []string{}}
}

func compareReadingRows(a, b readRange) int {
	x := []string{a.Part, a.Vendor, a.Product, a.CPE, a.StartIncl, a.StartExcl, a.EndIncl, a.EndExcl, strings.Join(a.Systems, ",")}
	y := []string{b.Part, b.Vendor, b.Product, b.CPE, b.StartIncl, b.StartExcl, b.EndIncl, b.EndExcl, strings.Join(b.Systems, ",")}
	return slices.Compare(x, y)
}

// applyReadings makes the stored readings those of f, writing only what differs: a file that states what is stored changes no row, so
// nothing is matched again. changed is the CVEs whose reading changed.
func applyReadings(ctx context.Context, tx *sql.Tx, f cvereadings.Readings) (changed []string, err error) {
	type stored struct {
		model, day, page string
		rows             []readRange
	}
	have := map[string]*stored{}
	if err := scanStrings(ctx, tx, 4, func(v []string) { have[v[0]] = &stored{model: v[1], day: v[2], page: v[3]} }, `SELECT cve, model, day, page FROM feeds_reading`); err != nil {
		return nil, fmt.Errorf("feeds: CVE readings: %w", err)
	}
	rows, err := scanReadingRows(ctx, tx, ``)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if h := have[r.CVE]; h != nil {
			h.rows = append(h.rows, r)
		}
	}
	for _, r := range f.Readings {
		want := readingRows(r)
		h := have[r.CVE]
		delete(have, r.CVE)
		if h != nil {
			slices.SortFunc(h.rows, compareReadingRows)
			if h.model == r.Model && h.day == r.Day && h.page == r.Page && slices.EqualFunc(h.rows, want, func(a, b readRange) bool { return compareReadingRows(a, b) == 0 }) {
				continue
			}
		}
		changed = append(changed, r.CVE)
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_reading (cve, model, day, page) VALUES (?, ?, ?, ?)
ON CONFLICT(cve) DO UPDATE SET model = excluded.model, day = excluded.day, page = excluded.page`, r.CVE, r.Model, r.Day, r.Page); err != nil {
			return nil, fmt.Errorf("feeds: CVE reading %s: %w", r.CVE, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_reading_range WHERE cve = ?`, r.CVE); err != nil {
			return nil, fmt.Errorf("feeds: CVE reading %s: %w", r.CVE, err)
		}
		for _, w := range want {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_reading_range (cve, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, systems)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, w.CVE, w.Part, w.Vendor, w.Product, w.CPE, w.StartIncl, w.StartExcl, w.EndIncl, w.EndExcl, strings.Join(w.Systems, ",")); err != nil {
				return nil, fmt.Errorf("feeds: CVE reading %s: %w", r.CVE, err)
			}
		}
	}
	for cve := range have { // no longer in the file
		changed = append(changed, cve)
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_reading WHERE cve = ?`, cve); err != nil {
			return nil, fmt.Errorf("feeds: CVE reading %s: %w", cve, err)
		}
	}
	slices.Sort(changed)
	return changed, nil
}

// readingsChanged splits the CVEs whose reading changed as findings is told of them: kev are those of the catalogue on an exploited
// list, catalogue says another CVE of the catalogue is among them.
func readingsChanged(ctx context.Context, q queryer, changed []string) (kev []string, catalogue bool, err error) {
	if len(changed) == 0 {
		return nil, false, nil
	}
	part, err := json.Marshal(changed)
	if err != nil {
		return nil, false, err
	}
	listed, err := stringSet(ctx, q, `SELECT DISTINCT cve FROM feeds_kev WHERE cve IN (SELECT value FROM json_each(?))`, string(part))
	if err != nil {
		return nil, false, fmt.Errorf("feeds: CVE readings: %w", err)
	}
	held, err := stringSet(ctx, q, `SELECT cve FROM feeds_cve WHERE cve IN (SELECT value FROM json_each(?))`, string(part))
	if err != nil {
		return nil, false, fmt.Errorf("feeds: CVE readings: %w", err)
	}
	for _, c := range changed {
		switch {
		case listed[c]:
			kev = append(kev, c)
		case held[c]:
			catalogue = true
		}
	}
	return kev, catalogue, nil
}

// notRejected is the condition on a stored reading x that the box did not last read its CVE's record as rejected.
const notRejected = `NOT EXISTS (SELECT 1 FROM feeds_record_rejected j WHERE j.cve = x.cve)`

// markRejectedReading keeps whether the box read the record of cve as rejected: a reading of it, stored now or later, does not count
// while it is.
func markRejectedReading(ctx context.Context, tx *sql.Tx, cve string, rejected bool) error {
	q := `DELETE FROM feeds_record_rejected WHERE cve = ?`
	if rejected {
		q = `INSERT OR IGNORE INTO feeds_record_rejected (cve) VALUES (?)`
	}
	if _, err := tx.ExecContext(ctx, q, cve); err != nil {
		return fmt.Errorf("feeds: CVE reading %s: %w", cve, err)
	}
	return nil
}

func scanReadingRows(ctx context.Context, q queryer, where string, args ...any) ([]readRange, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.cve, r.part, r.vendor, r.product, r.cpe, r.start_incl, r.start_excl, r.end_incl, r.end_excl, r.systems
FROM feeds_reading_range r `+where+` ORDER BY r.cve, r.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("feeds: CVE readings: %w", err)
	}
	var out []readRange
	for rows.Next() {
		var x Range
		var systems string
		if err := rows.Scan(&x.CVE, &x.Part, &x.Vendor, &x.Product, &x.CPE, &x.StartIncl, &x.StartExcl, &x.EndIncl, &x.EndExcl, &systems); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: CVE readings: %w", err)
		}
		out = append(out, readRange{Range: readingRow(x), Systems: splitSystems(systems)})
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// storedReading is one CVE's reading as a reader of the catalogue takes it.
type storedReading struct {
	model, day, page string
	rows             []readRange
}

// readingsOf is the reading of each of these CVEs (part: a JSON array) that may count: of a CVE the catalogue holds, whose record the
// box has read and not as rejected, while the source is on. Whether it does count depends on the CVE's other rows (readingCounts).
func readingsOf(ctx context.Context, q queryer, part string) (map[string]storedReading, error) {
	out := map[string]storedReading{}
	err := scanStrings(ctx, q, 4, func(v []string) { out[v[0]] = storedReading{model: v[1], day: v[2], page: v[3]} }, `SELECT x.cve, x.model, x.day, x.page
FROM json_each(?) j JOIN feeds_reading x ON x.cve = j.value AND `+notRejected+`
JOIN feeds_cve c ON c.cve = x.cve AND c.record_at IS NOT NULL AND ifnull(c.nvd_status, '') <> 'Rejected'
JOIN feeds_source s ON s.id = '`+readingsFeedID+`' AND s.enabled = 1`, part)
	if err != nil {
		return nil, fmt.Errorf("feeds: CVE readings: %w", err)
	}
	if len(out) == 0 {
		return out, nil
	}
	rows, err := scanReadingRows(ctx, q, `WHERE r.cve IN (SELECT value FROM json_each(?))`, part)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if x, ok := out[r.CVE]; ok {
			x.rows = append(x.rows, r)
			out[r.CVE] = x
		}
	}
	return out, nil
}

// readingCounts says a CVE's reading counts beside its other rows: NVD gives none, and no row of the record is one a device's version
// is compared with (comparableRow, the rule the feed run lists its unread records by). The whole CVE: one product the record states a
// version for silences the reading of all. description is the CVE's, where a vendor may state its fixed releases.
func readingCounts(rows []Range, description string) bool {
	return !hasNVD(rows) && !slices.ContainsFunc(rows, func(r Range) bool { return comparableRow(r, description) })
}

// ReadByAI is a CVE's reading where it counts (readingCounts): the model's family and the day it read the record.
type ReadByAI struct {
	Model, Day string
	// Page is the maker's page the versions were read from, the one the record names in their place; "" for the record's own text.
	Page string
	Rows []ReadRow
}

// ReadRow is one range of a reading as the matcher's entry, only ever "affected", and the operating systems it is limited to (none for
// every system): a device not known to run one of them is told nothing.
type ReadRow struct {
	AffectedRow
	Systems []string
}

// readByAI is the reading rd of one CVE as the matcher reads it beside its rows per (nil when it does not count or names no product the
// generic comparison reads), with the CVE's description for a product name several products share (nameShared).
func readByAI(rd storedReading, per []Range, description string) *ReadByAI {
	if len(rd.rows) == 0 || !readingCounts(per, description) {
		return nil
	}
	out := &ReadByAI{Model: rd.model, Day: rd.day, Page: rd.page}
	for _, x := range rd.rows {
		r := x.Range
		if productid.Shared(r.Vendor, r.Product) {
			if v, p, ok := productid.SharedName(r.Vendor, r.Product, description); ok {
				r.Vendor, r.Product = v, p
			}
		}
		if row, ok := r.MatchRow(); ok {
			row.AffectedOnly, row.VendorList = true, false
			out.Rows = append(out.Rows, ReadRow{AffectedRow: row, Systems: x.Systems})
		}
	}
	if len(out.Rows) == 0 {
		return nil
	}
	return out
}

// readingInUse is the condition on a stored reading x under which it is used, read in the database as readingCounts reads it: a CVE
// the catalogue holds with its record read, not rejected, with no NVD row and no record row that states a version.
const readingInUse = notRejected + `
AND EXISTS (SELECT 1 FROM feeds_cve c WHERE c.cve = x.cve AND c.record_at IS NOT NULL)
AND NOT EXISTS (SELECT 1 FROM feeds_cve_range g WHERE g.cve = x.cve AND (g.origin = 'nvd' OR g.version_type NOT LIKE 'vendor:%'
  AND (g.start_incl <> '' OR g.start_excl <> '' OR g.end_incl <> '' OR g.end_excl <> '' OR g.fixed <> '' OR g.origin = 'cna' AND g.default_status = 'affected')))`

// heldReadingsRelease is heldRelease for the CVE readings (core/feedguard): a scheduled pull does not apply a file that would close an
// abnormal share of the open findings that stand on readings in use, or that no longer reads an abnormal share of the readings in use
// (at least feedguard.MaxCount of them, so that records the box has since read itself do not count), or that has the version applied
// and other content. ledger is what to store with the readings once written; an administrator's pull is never held.
func (s *Service) heldReadingsRelease(ctx context.Context, src sourceRow, actor, version, sha string, f cvereadings.Readings) (ledger *feedguard.Ledger, err error) {
	if s.OpenCVEs == nil {
		return nil, nil
	}
	all, err := s.guardLedgers(ctx, s.DB.Reader())
	if err != nil {
		return nil, err
	}
	l := all[src.ID]
	if l.SHA != "" && l.SHA == sha {
		return nil, nil
	}
	closing, standing, lost, inUse, err := s.readingsClosing(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("feeds: counting what a feed release would close: %w", err)
	}
	now := s.now()
	v := l.Judge(now, sha, version == orEmpty(src.CatalogVersion), closing, standing)
	mostLost := lost >= feedguard.MaxCount && lost*100 >= inUse*feedguard.SharePercent
	if !(v.Hold || mostLost) || actor != "" {
		l.Applied(now, sha, closing)
		return &l, nil
	}
	what := fmt.Sprintf("The %s release %s", src.Name, version)
	const accept = "an administrator can apply it with Fetch now on the Feeds page; otherwise the next release is checked again."
	var text string
	switch {
	case v.SameVersion:
		text = feedguard.SameVersionNotice(what, "An administrator can apply it with Fetch now on the Feeds page.")
	case v.Hold:
		text = feedguard.Notice(what, v.Closing, v.Standing, "CVEs", accept)
	default:
		text = fmt.Sprintf("%s was not applied: it no longer reads %d of the %d CVE readings in use, far more than a normal release does. "+
			"The readings applied before are kept. If the Vedette project announced this change, %s", what, lost, inUse, accept)
	}
	s.Log.WarnContext(ctx, "feeds: a feed release was held", "feed", src.ID, "version", version, "same_version", v.SameVersion,
		"closing", v.Closing, "standing", v.Standing, "lost", lost, "in_use", inUse)
	id := HeldNoticePrefix + src.ID + "-" + version + "-" + sha[:min(12, len(sha))]
	if _, told := s.heldTold.LoadOrStore(id, true); !told && s.Alert != nil { // one notice per release (since the start)
		if err := s.Alert(ctx, id, "A feed release was held", text, false); err != nil {
			s.Log.InfoContext(ctx, "feeds: the notice of a held feed release was not sent", "error", err)
		}
	}
	return nil, fail(ErrBadSample, "%s", text)
}

// readingsClosing counts what applying f would take from the readings in use: closing are the CVEs with an open finding that have a
// stored row f no longer states, of standing with an open finding and a reading in use; lost are the readings in use f gives no
// version for, of inUse.
func (s *Service) readingsClosing(ctx context.Context, f cvereadings.Readings) (closing []string, standing, lost, inUse int, err error) {
	open, err := s.OpenCVEs(ctx)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	stored, err := scanReadingRows(ctx, s.DB.Reader(), `JOIN feeds_reading x ON x.cve = r.cve WHERE `+readingInUse)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	next := make(map[string]cvereadings.Reading, len(f.Readings))
	for _, r := range f.Readings {
		next[r.CVE] = r
	}
	for i := 0; i < len(stored); {
		cve, j := stored[i].CVE, i+1
		for j < len(stored) && stored[j].CVE == cve {
			j++
		}
		want := readingRows(next[cve])
		inUse++
		if len(want) == 0 {
			lost++
		}
		if open[cve] {
			standing++
			if slices.ContainsFunc(stored[i:j], func(x readRange) bool {
				return !slices.ContainsFunc(want, func(w readRange) bool { return compareReadingRows(x, w) == 0 })
			}) {
				closing = append(closing, cve)
			}
		}
		i = j
	}
	return closing, standing, lost, inUse, nil
}
