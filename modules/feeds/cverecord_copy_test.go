package feeds

import (
	"bytes"
	"compress/zlib"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/adler32"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

const copyArchivePath = "/repo/releases/download/cve_2026-11-20_2300Z/2026-11-20_all_CVEs_at_midnight.zip.zip"

// copyEnv is a box that read the whole list of 2026-11-20 (and the exploited list's records by ID): every record it stores has its copy.
func copyEnv(t *testing.T) (*env, *origin) {
	t.Helper()
	e, o, _ := recordEnv(t, true)
	e.setNow(time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC))
	write(t, e.db, func(tx *sql.Tx) error { return ensureCVE(t.Context(), tx, briefCVE, store.FormatTS(e.clock())) }) // in the catalogue
	files := map[string][]byte{
		"cves/2024/3xxx/CVE-2024-3400.json":     fixture(t, "cveorg/CVE-2024-3400.json"),
		"cves/2026/0xxx/CVE-2026-0001.json":     fixture(t, "cveorg/CVE-2026-0001-unknown.json"),
		"cves/2025/22xxx/" + briefCVE + ".json": fixture(t, "brief/"+briefCVE+".record.json"),
		"cves/2026/114xxx/CVE-2026-114938.json": fixture(t, "cverecord/CVE-2026-114938.json"),
		"cves/2026/7xxx/CVE-2026-7000.json":     recordJSON("CVE-2026-7000", "2026-10-01", `{"vendor":"Acme","product":"Box","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}`),
		"cves/2019/7xxx/CVE-2019-7000.json":     recordJSON("CVE-2019-7000", "2019-10-01", `{"vendor":"Acme","product":"Old","defaultStatus":"affected"}`),
	}
	archive := dailyArchive(t, files)
	o.serve(copyArchivePath, func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "a.zip", time.Time{}, bytes.NewReader(archive))
	})
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count(copyArchivePath) != 1 {
		t.Fatalf("archive asked %d times", o.count(copyArchivePath))
	}
	if n, err := e.svc.st.recordCopiesMissing(t.Context()); err != nil || n != 0 {
		t.Fatalf("%d stored records without a copy after the first read: %v", n, err)
	}
	return e, o
}

// olderReader makes the box's records an older reader's: the cursor and the copies carry another revision.
func olderReader(t *testing.T, e *env, o *origin) {
	t.Helper()
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve_copy SET reader = 'ranges-0' WHERE body IS NOT NULL`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_nvd_cursor SET url = ? WHERE selector = ?`, o.url("/repo")+"#ranges-0", selectorRecord)
		return err
	})
}

// wipeRecordRows undoes what the record reader wrote for cves (as a reader that read nothing of them would have left it).
func wipeRecordRows(t *testing.T, e *env, cves ...string) {
	t.Helper()
	write(t, e.db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM feeds_cve_range WHERE origin IN ('cna', 'adp') AND cve = ?`,
			`DELETE FROM feeds_cve_ref WHERE cve = ?`,
			`UPDATE feeds_cve SET title = '', description = '', cwe = '[]', solution = '', workaround = '', ssvc_exploitation = NULL, ssvc_automatable = NULL,
ssvc_impact = NULL, assigner = '' WHERE cve = ?`,
		} {
			for _, cve := range cves {
				if _, err := tx.ExecContext(t.Context(), q, cve); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// recordRows is everything the record reader wrote, one line a row, sorted.
func recordRows(t *testing.T, db *store.DB) []string {
	t.Helper()
	var out []string
	for _, q := range []string{
		`SELECT 'cve', cve, coalesce(record_at, ''), title, description, cwe, solution, workaround, coalesce(ssvc_exploitation, ''), coalesce(ssvc_automatable, ''),
coalesce(ssvc_impact, ''), coalesce(published, ''), assigner, updated_at FROM feeds_cve`,
		`SELECT 'range', cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, fixed, version_type, default_status, coalesce(platforms, '') FROM feeds_cve_range`,
		`SELECT 'ref', cve, url, tags, source FROM feeds_cve_ref`,
	} {
		rows, err := db.Reader().QueryContext(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprint(vals...))
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(out)
	return out
}

// lastFetch is the CVE records feed's last fetch log row: its bytes and status.
func lastFetch(t *testing.T, db *store.DB) (bytes int64, status string) {
	t.Helper()
	var b sql.NullInt64
	if err := db.Reader().QueryRowContext(t.Context(), `SELECT bytes, status FROM feeds_fetch_log WHERE source_id = ? ORDER BY rowid DESC LIMIT 1`, cveOrgFeedID).Scan(&b, &status); err != nil {
		t.Fatal(err)
	}
	return b.Int64, status
}

// After a reader change, a box that keeps the copies of its records reads them again with the new reader on the box: no request for the
// whole list, the rows the older reader lost come back, the data stays as current as it was (the cursor does not go back to a
// midnight), and the fetch log says so with 0 bytes.
func TestCVERecords_ReaderChangeReadsTheStoredCopiesWithoutDownload(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	before, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord)
	olderReader(t, e, o)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_cve_range WHERE cve = ? AND version_type LIKE 'vendor:%'`, briefCVE) // as the older reader stored it
		return err
	})
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve SET record_updated = NULL`) // an older reader stored none
		return err
	})
	if owed, _ := e.svc.st.recordsOwed(t.Context(), o.url("/repo")); !owed {
		t.Fatal("a cursor of an older reader is not owed a pull")
	}
	hits := len(o.all())
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count(copyArchivePath) != 1 || len(o.all()) != hits {
		t.Fatalf("the re-read asked the source: archive %d times, %d requests", o.count(copyArchivePath), len(o.all())-hits)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = ? AND version_type = 'vendor:custom' AND product = 'esxi'`, briefCVE); n != 3 {
		t.Fatalf("VMware's rows after the re-read: %d", n)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2026-7000' AND record_updated = '2026-10-01T12:00:00.000Z'`); n != 1 {
		t.Fatal("the re-read from the copies did not store the record's dateUpdated")
	}
	cur, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord)
	if cur.URL != recordCursorURL(o.url("/repo")) || cur.Mode != modeDone || !cur.Until.Equal(before.Until) || !cur.From.Equal(before.From) {
		t.Fatalf("cursor %+v, before %+v", cur, before)
	}
	if owed, _ := e.svc.st.recordsOwed(t.Context(), o.url("/repo")); owed {
		t.Fatal("still owed after the re-read")
	}
	if left, _ := e.svc.st.recordCopiesLeft(t.Context()); left != 0 {
		t.Fatalf("%d copies of the older reader left", left)
	}
	stored := count(t, e.db, `SELECT count(*) FROM feeds_cve_copy WHERE body IS NOT NULL`)
	f := e.feed(cveOrgFeedID)
	if b, status := lastFetch(t, e.db); b != 0 || status != "ok" || !strings.Contains(deref(f.Error), fmt.Sprintf("Re-read %d stored CVE records with the new reader, no download", stored)) {
		t.Fatalf("fetch log %d bytes %s, note %q", b, status, deref(f.Error))
	}

	// a record changed upstream since is still read through the change log, from where the data was
	e.setNow(time.Date(2026, 11, 21, 23, 0, 0, 0, time.UTC))
	o.serve("/repo/cves/deltaLog.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"fetchTime":"2026-11-19T09:00:00.000Z","new":[],"updated":[]},` +
			`{"fetchTime":"2026-11-21T20:00:00.000Z","new":[],"updated":[{"cveId":"CVE-2026-7000","dateUpdated":"2026-11-21T19:59:00.000Z"}]}]`))
	})
	o.serve("/repo/cves/2026/7xxx/CVE-2026-7000.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(recordJSON("CVE-2026-7000", "2026-10-01", `{"vendor":"Acme","product":"Box","versions":[{"version":"1.0","lessThan":"1.3","status":"affected"}]}`))
	})
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-7000' AND end_excl = '1.3'`); n != 1 || o.count(copyArchivePath) != 1 {
		t.Fatalf("the change after the re-read: %d rows, archive asked %d times, note %q", n, o.count(copyArchivePath), deref(e.feed(cveOrgFeedID).Error))
	}
}

// A record read while the box's clock ran ahead is stored as read now by a re-read, and its copy stays the one of its rows: no copy
// counts as missing, which would download the whole list.
func TestCVERecords_AReReadAfterTheClockWentBackMissesNoCopy(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	olderReader(t, e, o)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve SET record_at = '2031-01-01T00:00:00.000Z' WHERE cve = ?`, briefCVE)
		if err == nil {
			_, err = tx.ExecContext(t.Context(), `UPDATE feeds_cve_copy SET read_at = '2031-01-01T00:00:00.000Z' WHERE cve = ?`, briefCVE)
		}
		return err
	})
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.st.recordCopiesMissing(t.Context()); err != nil || n != 0 || o.count(copyArchivePath) != 1 {
		t.Fatalf("%d copies missing (%v), archive asked %d times", n, err, o.count(copyArchivePath))
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve = ? AND record_at < '2031'`, briefCVE); n != 1 {
		t.Fatal("the record is still stored as read later than now")
	}
}

// The re-read from the copies writes exactly what reading the same records from the whole list writes.
func TestCVERecords_ReparseWritesWhatTheArchiveWrites(t *testing.T) {
	t.Parallel()
	a, _ := copyEnv(t)
	want := recordRows(t, a.db)
	if len(want) < 20 {
		t.Fatalf("too few rows to compare: %d", len(want))
	}
	b, o := copyEnv(t)
	olderReader(t, b, o)
	var cves []string
	for cve := range stringSetT(t, b.db, `SELECT cve FROM feeds_cve`) {
		cves = append(cves, cve)
	}
	wipeRecordRows(t, b, cves...)
	if err := b.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	got := recordRows(t, b.db)
	if !slices.Equal(got, want) {
		for _, l := range got {
			if !slices.Contains(want, l) {
				t.Errorf("re-read only: %s", l)
			}
		}
		for _, l := range want {
			if !slices.Contains(got, l) {
				t.Errorf("archive only: %s", l)
			}
		}
	}
	// and record by record: a copy reads back to the record it was made from
	for _, name := range []string{"cveorg/CVE-2024-3400.json", "cveorg/CVE-2026-0001-unknown.json", "cveorg/CVE-2026-95101.json",
		"brief/" + briefCVE + ".record.json", "cverecord/CVE-2026-114938.json"} {
		raw := fixture(t, name)
		cve := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(name), ".json"), ".record")
		cve = strings.TrimSuffix(cve, "-unknown")
		direct, err := ParseCVERecord(raw, cve)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		packed, err := packRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		back, err := unpackRecord(packed)
		if err != nil || !bytes.Equal(back, raw) {
			t.Fatalf("%s: the copy does not read back: %v", name, err)
		}
		again, err := ParseCVERecord(back, cve)
		if err != nil {
			t.Fatal(err)
		}
		direct.raw, again.raw = nil, nil
		if !reflect.DeepEqual(direct, again) {
			t.Fatalf("%s: read from its copy\n%+v\nwant\n%+v", name, again, direct)
		}
	}
}

// A new reader reads every stored record again (INV-68) and nearly all of them come out as they are stored: only the CVEs it reads
// otherwise are written, and so named as changed to what follows the journal, whatever part of them differs.
func TestCVERecords_AReReadChangesOnlyWhatTheNewReaderReadsOtherwise(t *testing.T) {
	t.Parallel()
	for part, older := range map[string]string{ // what an older reader stored otherwise, of one CVE
		"nothing":            ``,
		"a text":             `UPDATE feeds_cve SET solution = 'as an older reader read it' WHERE cve = ? AND solution = ''`,
		"a word it lacked":   `UPDATE feeds_cve SET ssvc_exploitation = NULL WHERE cve = ? AND ssvc_exploitation IS NOT NULL`,
		"a range it lacked":  `DELETE FROM feeds_cve_range WHERE rowid = (SELECT min(rowid) FROM feeds_cve_range WHERE cve = ? AND origin = 'cna')`,
		"a reference's tags": `UPDATE feeds_cve_ref SET tags = '[]' WHERE cve = ? AND tags <> '[]'`,
		"a reference more":   `INSERT INTO feeds_cve_ref (cve, url, tags, source) VALUES (?, 'https://example.test/', '[]', 'cna')`,
	} {
		t.Run(part, func(t *testing.T) {
			t.Parallel()
			e, o := copyEnv(t)
			want, now := recordRows(t, e.db), e.clock()
			olderReader(t, e, o)
			var names []string
			if older != "" {
				names = []string{briefCVE}
				write(t, e.db, func(tx *sql.Tx) error {
					r, err := tx.ExecContext(t.Context(), older, briefCVE)
					if err == nil {
						if n, _ := r.RowsAffected(); n == 0 {
							t.Error("the older reader's rows are the current one's: this step tests nothing")
						}
					}
					return err
				})
			}
			at, err := e.svc.st.MatchChanges(t.Context(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
				t.Fatal(err)
			}
			ch, err := e.svc.st.MatchChanges(t.Context(), at.Seq)
			if err != nil || ch.All || !slices.Equal(ch.CVEs, names) {
				t.Errorf("the re-read names %v as changed (all %v, %v), want %v", ch.CVEs, ch.All, err, names)
			}
			stamp := func(rows []string) []string { // updated_at moves with the ranges
				out := make([]string, len(rows))
				for i, l := range rows {
					out[i] = strings.ReplaceAll(l, store.FormatTS(now), "")
				}
				return out
			}
			if got := recordRows(t, e.db); !slices.Equal(stamp(got), stamp(want)) {
				t.Errorf("after the re-read\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if left, err := e.svc.st.recordCopiesLeft(t.Context()); err != nil || left != 0 {
				t.Errorf("%d copies still another reader's (%v)", left, err)
			}
		})
	}
}

// A re-read stopped by the pull's budget says how many are left and goes on at the next pull with the copies it has not read: one read
// with the new reader before the stop (or a restart) is not read again.
func TestCVERecords_ReparseGoesOnWhereItStopped(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	olderReader(t, e, o)
	wipeRecordRows(t, e, "CVE-2024-3400", "CVE-2026-7000")
	run := &recordRun{src: e.feed(cveOrgFeedID), tl: newTally()}
	cur, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(recordReparseReserve/2)) // the pull's budget is spent
	defer cancel()
	if err := e.svc.recordsReparse(ctx, run, *cur, e.clock()); !errors.Is(err, errRecordsLater) {
		t.Fatalf("a re-read past its budget: %v", err)
	}
	copies := count(t, e.db, `SELECT count(*) FROM feeds_cve_copy WHERE body IS NOT NULL`)
	if len(run.notes) != 1 || run.notes[0] != fmt.Sprintf("Reading the stored CVE records again with the new reader: %d left; Vedette goes on at the next check.", copies) || run.reparsed != 0 {
		t.Fatalf("notes %q, %d read", run.notes, run.reparsed)
	}
	c, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord)
	if c.URL != cur.URL || !c.Until.Equal(cur.Until) {
		t.Fatalf("the cursor of a re-read begun: %+v", c)
	}
	// a re-read that read nothing wrote nothing: beginning one does not rewrite every copy (each holds its record) in one transaction
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_copy WHERE body IS NOT NULL AND reader = 'ranges-0'`); n != copies {
		t.Fatalf("%d of %d copies left as the older reader read them", n, copies)
	}
	if owed, _ := e.svc.st.recordsOwed(t.Context(), o.url("/repo")); !owed {
		t.Fatal("an unfinished re-read is not owed a pull")
	}
	// as if the step before a restart read CVE-2026-7000 with the new reader (its rows are wiped here only to see it is not read again)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve_copy SET reader = ? WHERE cve = 'CVE-2026-7000'`, recordReader)
		return err
	})
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("Re-read %d stored CVE records with the new reader, no download.", copies-1); deref(e.feed(cveOrgFeedID).Error) != want {
		t.Fatalf("note %q, want %q", deref(e.feed(cveOrgFeedID).Error), want)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2024-3400' AND origin = 'cna'`); n == 0 {
		t.Fatal("a copy of the older reader was not read again")
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-7000'`); n != 0 {
		t.Fatal("a copy the new reader had read was read again")
	}
	if c, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord); c.URL != recordCursorURL(o.url("/repo")) || o.count(copyArchivePath) != 1 {
		t.Fatalf("cursor %+v, archive asked %d times", c, o.count(copyArchivePath))
	}
}

// A box that stored records before copies were kept (or whose copy is damaged) reads the whole list again after a reader change, as
// before; that read keeps the copies, so the next reader change needs no download.
func TestCVERecords_ReaderChangeWithoutCopiesReadsTheWholeList(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve_copy SET body = x'00' WHERE cve = 'CVE-2026-7000'`) // damaged
		return err
	})
	olderReader(t, e, o)
	wipeRecordRows(t, e, "CVE-2026-7000")
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count(copyArchivePath) != 2 {
		t.Fatalf("archive asked %d times, want once more", o.count(copyArchivePath))
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-7000' AND end_excl = '1.2'`); n != 1 {
		t.Fatal("the record of the damaged copy was not read from the whole list")
	}
	cur, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord)
	if cur.URL != recordCursorURL(o.url("/repo")) || !cur.Until.Equal(time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("cursor %+v", cur)
	}
	if n, _ := e.svc.st.recordCopiesMissing(t.Context()); n != 0 {
		t.Fatalf("%d records still without a copy", n)
	}
	if b, _ := lastFetch(t, e.db); b == 0 {
		t.Fatal("the fetch log of a whole-list read counts no bytes")
	}

	// stored before copies were kept: no copy at all
	e2, o2 := copyEnv(t)
	write(t, e2.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_cve_copy WHERE cve = 'CVE-2024-3400'`)
		return err
	})
	olderReader(t, e2, o2)
	if err := e2.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if o2.count(copyArchivePath) != 2 || !strings.Contains(deref(e2.feed(cveOrgFeedID).Error), "1 stored records have no copy on this box: reading the whole list again") {
		t.Fatalf("archive asked %d times, note %q", o2.count(copyArchivePath), deref(e2.feed(cveOrgFeedID).Error))
	}
}

// A stored copy is untrusted input like the archive: it inflates to at most RecordMaxBytes, with its checksum and dictionary checked,
// and the record read from it passes ParseCVERecord's checks.
func TestRecordCopy_SizeCapsAndDamage(t *testing.T) {
	t.Parallel()
	big := bytes.Repeat([]byte(" "), RecordMaxBytes+1)
	packed, err := packRecord(big)
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) > RecordMaxBytes {
		t.Fatalf("packed %d", len(packed))
	}
	if _, err := unpackRecord(packed); !errors.Is(err, errCopyDamaged) {
		t.Fatalf("a copy larger than a record: %v", err)
	}
	if _, err := unpackRecord(make([]byte, RecordMaxBytes+1)); !errors.Is(err, errCopyDamaged) {
		t.Fatalf("a stored copy past the cap: %v", err)
	}
	rec := fixture(t, "cveorg/CVE-2024-3400.json")
	good, _ := packRecord(rec)
	var plain bytes.Buffer // made with another dictionary
	w, _ := zlib.NewWriterLevelDict(&plain, zlib.DefaultCompression, []byte(`{"dataType": "CVE_RECORD"}`))
	_, _ = w.Write(rec)
	_ = w.Close()
	cut := good[:len(good)-3]
	flipped := slices.Clone(good)
	flipped[len(flipped)/2] ^= 0xff
	for name, b := range map[string][]byte{"another dictionary": plain.Bytes(), "cut": cut, "changed": flipped, "empty": nil, "not zlib": []byte("{}")} {
		if _, err := unpackRecord(b); !errors.Is(err, errCopyDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if back, err := unpackRecord(good); err != nil || !bytes.Equal(back, rec) {
		t.Fatalf("a good copy: %v", err)
	}
	// the dictionary never changes: copies made with it stop reading otherwise
	if a := adler32.Checksum(copyDict); a != copyDictAdler {
		t.Fatalf("copyDict's Adler-32 is %#x: a changed dictionary makes every stored copy unreadable", a)
	}
}

// copyDictAdler is copyDict's Adler-32, as zlib names it in each copy.
const copyDictAdler = 0x457e4a2c

// stringSetT is stringSet in a test.
func stringSetT(t *testing.T, db *store.DB, q string) map[string]bool {
	t.Helper()
	s, err := stringSet(t.Context(), db.Reader(), q)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// An updated box had no CVE record cursor and records an earlier release read by ID after the archive's midnight, with that release's
// reader: its first pull reads the whole list, which keeps those newer records as they are; they are then read again from their copies
// in the same pull, so no stored record stays an older reader's once the cursor carries the current one (feeds INV-68).
func TestCVERecords_AWholeReadReadsTheNewerRecordsOfAnOlderReaderAgain(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	const late = "2026-11-20T16:53:00.000Z" // read by ID the afternoon after the archive's midnight
	write(t, e.db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`UPDATE feeds_cve SET record_at = '` + late + `' WHERE cve = 'CVE-2026-7000'`,
			`UPDATE feeds_cve_copy SET reader = 'ranges-0', read_at = '` + late + `' WHERE cve = 'CVE-2026-7000'`,
			`DELETE FROM feeds_nvd_cursor WHERE selector = '` + selectorRecord + `'`, // the earlier release left no cursor
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		return nil
	})
	wipeRecordRows(t, e, "CVE-2026-7000") // the older reader's rows, which the current reader writes otherwise
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count(copyArchivePath) != 2 {
		t.Fatalf("archive asked %d times, want once more", o.count(copyArchivePath))
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-7000' AND end_excl = '1.2'`); n != 1 {
		t.Fatalf("the newer record of the older reader was not read again: %d rows, note %q", n, deref(e.feed(cveOrgFeedID).Error))
	}
	if left, _ := e.svc.st.recordCopiesLeft(t.Context()); left != 0 {
		t.Fatalf("%d copies of the older reader left", left)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2026-7000' AND record_at = '`+late+`'`); n != 1 {
		t.Fatal("the re-read moved the record's read time")
	}
	cur, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord)
	if cur.URL != recordCursorURL(o.url("/repo")) || cur.Mode != modeDone {
		t.Fatalf("cursor %+v", cur)
	}
	if owed, _ := e.svc.st.recordsOwed(t.Context(), o.url("/repo")); owed {
		t.Fatal("still owed after the re-read")
	}

	// a re-read that could not finish in that pull leaves the cursor marked: the records are owed a pull at the next check
	write(t, e.db, func(tx *sql.Tx) error {
		return saveNVDCursor(t.Context(), tx, selectorRecord, recentCursor{URL: recordCursorURL(o.url("/repo")) + recordCopiesMark, Mode: modeDone,
			From: cur.From, Until: cur.Until})
	})
	if owed, _ := e.svc.st.recordsOwed(t.Context(), o.url("/repo")); !owed {
		t.Fatal("a marked cursor is not owed a pull")
	}

	// a box whose cursor carries the current reader while a copy is still an older reader's (a release before this check left it so)
	// reads it at its next pull, with no download
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve_copy SET reader = 'ranges-0' WHERE cve = 'CVE-2024-3400'`); err != nil {
			return err
		}
		return saveNVDCursor(t.Context(), tx, selectorRecord, *cur)
	})
	wipeRecordRows(t, e, "CVE-2024-3400")
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2024-3400' AND origin = 'cna'`); n == 0 || o.count(copyArchivePath) != 2 {
		t.Fatalf("the copy of the older reader: %d rows, archive asked %d times", n, o.count(copyArchivePath))
	}
	if left, _ := e.svc.st.recordCopiesLeft(t.Context()); left != 0 {
		t.Fatalf("%d copies of the older reader left", left)
	}
}

// A re-read the current reader starts itself (copies a read left at an older reader) reads those copies only. A record whose rows have
// no copy and that the whole list cannot give again (read after its midnight, not in it) never sends it to the whole list: that read
// would leave the same record without a copy, and start again at every pull.
func TestCVERecords_ACopiesOnlyReReadNeverReadsTheWholeList(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	const late = "2026-11-20T16:53:00.000Z"
	body, err := packRecord(recordJSON("CVE-2026-9999", "2026-10-01", `{"vendor":"Acme","product":"Gate","versions":[{"version":"2.0","lessThan":"2.4","status":"affected"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	write(t, e.db, func(tx *sql.Tx) error {
		ctx := t.Context()
		if err := ensureCVE(ctx, tx, "CVE-2026-9999", late); err != nil { // not in the archive, an older reader's copy
			return err
		}
		for _, q := range []string{
			`UPDATE feeds_cve SET record_at = '` + late + `' WHERE cve IN ('CVE-2026-9999', 'CVE-2026-7000')`,
			`DELETE FROM feeds_cve_copy WHERE cve = 'CVE-2026-7000'`, // read after the midnight, its copy gone: missing
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_copy (cve, body, reader, read_at) VALUES ('CVE-2026-9999', ?, 'ranges-0', ?)`, body, late)
		return err
	})
	if n, _ := e.svc.st.recordCopiesMissing(t.Context()); n != 1 {
		t.Fatalf("setup: %d missing", n)
	}
	o.serve("/repo/cves/deltaLog.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) }) // no change since
	for range 2 {
		if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
			t.Fatal(err)
		}
	}
	if o.count(copyArchivePath) != 1 {
		t.Fatalf("archive asked %d times, want no more after the first read", o.count(copyArchivePath))
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-9999' AND end_excl = '2.4'`); n != 1 {
		t.Fatalf("the copy left at an older reader was not read again: %d rows, note %q", n, deref(e.feed(cveOrgFeedID).Error))
	}
	if left, _ := e.svc.st.recordCopiesLeft(t.Context()); left != 0 {
		t.Fatalf("%d copies of an older reader left", left)
	}
	if cur, _ := e.svc.st.nvdCursor(t.Context(), selectorRecord); cur.URL != recordCursorURL(o.url("/repo")) || cur.Mode != modeDone {
		t.Fatalf("cursor %+v", cur)
	}
	// a re-read that a whole list left marked reads the copies left only, too
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve_copy SET reader = 'ranges-0' WHERE cve = 'CVE-2026-9999'`); err != nil {
			return err
		}
		cur, err := e.svc.st.nvdCursor(t.Context(), selectorRecord)
		if err != nil {
			return err
		}
		cur.URL += recordCopiesMark
		return saveNVDCursor(t.Context(), tx, selectorRecord, *cur)
	})
	if err := e.svc.Fetch(t.Context(), cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if left, _ := e.svc.st.recordCopiesLeft(t.Context()); left != 0 || o.count(copyArchivePath) != 1 {
		t.Fatalf("marked: %d left, archive asked %d times", left, o.count(copyArchivePath))
	}
}
