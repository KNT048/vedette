package feeds

import (
	"bytes"
	"compress/zlib"
	"context"
	"database/sql"
	_ "embed" // copyDict
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The copies of the CVE records the box stores (feeds_cve_copy). A record's rows are what the reader of its revision (recordReader)
// made of it; with the record kept beside them, a new revision reads the stored records again on the box (recordsReparse) instead of
// downloading the CVE Program's whole list (669 MB in 2026) once more. Measured 2026-11-29 on the whole list (433,412 records, 3.6 GB
// of JSON): the 110,843 records published within 365 days are 943 MB of JSON, 188 MB with zlib alone and about 121 MB with zlib and
// copyDict (64% of zlib alone). A copy is the record's exact bytes: read again, it gives the rows the archive's copy of the same
// record gives, through the same ParseCVERecord and its caps.

// copyDict is the preset dictionary of every copy: the 571 lines (29 KB) found in at least 1% of the records published in the year to
// 2026-11-29 (the JSON keys and indentation of CVE JSON 5, CISA's ADP container, common CWE names and CVSS vectors), in the order
// records give them. It never changes: zlib names the dictionary a stream was made with (its Adler-32), and a copy made with another one
// does not read (unpackRecord fails, the copy counts as missing and the whole list is read again).
//
//go:embed cverecord_copy.dict
var copyDict []byte

// packRecord compresses a record for feeds_cve_copy.
func packRecord(raw []byte) ([]byte, error) {
	var b bytes.Buffer
	w, err := zlib.NewWriterLevelDict(&b, zlib.DefaultCompression, copyDict)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(raw); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// errCopyDamaged is a stored copy that does not inflate to a record: cut, another dictionary, or larger than RecordMaxBytes.
var errCopyDamaged = errors.New("feeds: a stored CVE record copy is damaged")

// unpackRecord inflates a stored copy, at most RecordMaxBytes (the cap of the record it was made from), its checksum checked.
func unpackRecord(packed []byte) ([]byte, error) {
	if len(packed) == 0 || len(packed) > RecordMaxBytes {
		return nil, errCopyDamaged
	}
	r, err := zlib.NewReaderDict(bytes.NewReader(packed), copyDict)
	if err != nil {
		return nil, errCopyDamaged
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, RecordMaxBytes+1))
	if err != nil || len(b) == 0 || len(b) > RecordMaxBytes {
		return nil, errCopyDamaged
	}
	return b, nil
}

// packCopies compresses the copies of recs that are not compressed yet (before the write transaction, so the writer is not held for
// it). A record that does not compress keeps no copy.
func packCopies(recs []CVERecord) {
	for i := range recs {
		if recs[i].packed == nil && recs[i].raw != nil {
			recs[i].packed, _ = packRecord(recs[i].raw)
			recs[i].raw = nil
		}
	}
}

// copyOf is the copy writeRecords keeps of r: compressed already (packCopies, a copy read again), or now; nil when r was not read from
// a record's bytes.
func copyOf(r CVERecord) []byte {
	if r.packed != nil || r.raw == nil {
		return r.packed
	}
	p, err := packRecord(r.raw)
	if err != nil {
		return nil
	}
	return p
}

// stampCopySQL stamps the copy of a CVE whose record_at changed without a record written (asked, nothing to keep: not published,
// unreadable, not in the whole list): the copy kept before stays, as the rows it gave do, and stays the one they came from; a CVE without
// one gets a row without a body (nothing to read again).
const stampCopySQL = `INSERT INTO feeds_cve_copy (cve, body, reader, read_at) VALUES (?, NULL, ?, ?) ON CONFLICT(cve) DO UPDATE SET read_at = excluded.read_at`

// copyPending is the reader of a copy a re-read has still to read (recordsReparse).
const copyPending = "pending"

// recordCopiesMissingSQL counts the CVEs whose record was read without a copy of the rows' record: before copies were kept, by a release
// that does not keep them, or a copy found damaged. A new reader can read their rows again only from the whole list.
const recordCopiesMissingSQL = `SELECT count(*) FROM feeds_cve c WHERE c.record_at IS NOT NULL
AND NOT EXISTS (SELECT 1 FROM feeds_cve_copy p WHERE p.cve = c.cve AND p.read_at = c.record_at)`

func (s *Store) recordCopiesMissing(ctx context.Context) (int, error) {
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, recordCopiesMissingSQL).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: CVE record copies: %w", err)
	}
	return n, nil
}

// recordCopiesLeft counts the copies a re-read has still to read.
func (s *Store) recordCopiesLeft(ctx context.Context) (int, error) {
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve_copy WHERE body IS NOT NULL AND reader = ?`, copyPending).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: CVE record copies: %w", err)
	}
	return n, nil
}

// storedCopy is one copy to read again, with the time its record was read.
type storedCopy struct {
	cve    string
	body   []byte
	readAt time.Time
}

// recordReparseBytes bounds the compressed copies one step of recordsReparse holds (about 5 times as much once inflated); recordBatch
// bounds their number.
const recordReparseBytes = 4 << 20

// recordCopiesAfter reads the next copies a re-read has still to read, in CVE order after after, up to recordBatch of them or
// recordReparseBytes.
func (s *Store) recordCopiesAfter(ctx context.Context, after string) ([]storedCopy, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT p.cve, p.body, p.read_at FROM feeds_cve_copy p
WHERE p.cve > ? AND p.body IS NOT NULL AND p.reader = ? ORDER BY p.cve LIMIT ?`, after, copyPending, recordBatch)
	if err != nil {
		return nil, fmt.Errorf("feeds: CVE record copies: %w", err)
	}
	var out []storedCopy
	size := 0
	for rows.Next() {
		var c storedCopy
		var at string
		if err := rows.Scan(&c.cve, &c.body, &at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: CVE record copies: %w", err)
		}
		c.readAt, _ = parseTS(at)
		out = append(out, c)
		if size += len(c.body); size >= recordReparseBytes {
			break
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: CVE record copies: %w", err)
	}
	return out, nil
}

// recordReparseMark marks a cursor whose re-read from the copies has begun (recordsReparse): its copies were marked to read
// (copyPending), and it goes on with those not read yet.
const recordReparseMark = "-reparse"

// recordReparseReserve is the part of a pull's budget a re-read of the stored records leaves: it stops there and goes on at the next
// check.
const recordReparseReserve = time.Minute

// recordsReparse reads every stored record again with the current reader after a reader change, from the copies the box keeps: no
// download. It begins by marking every copy to read (copyPending) and the cursor with recordReparseMark, in one transaction; each step
// then writes its records as any read does (writeRecords: the rows, the read time the record had, the changes findings matches again,
// the copy stamped with the reader), so a re-read that stops (the pull's budget, a restart) goes on with the copies not read yet. A copy
// that does not inflate is dropped; a record the new reader cannot read keeps its rows, as a record the archive holds and the reader
// cannot read does. Only when a record has no copy of what its rows came from (read before copies were kept, or by a release that does
// not keep them, or a copy damaged) is the whole list read again as before (recordsWhole, every record replaced). Done, the cursor
// carries the current reader and stays where the data is: the change log goes on from there.
func (s *Service) recordsReparse(ctx context.Context, run *recordRun, cur recentCursor, now time.Time) error {
	whole := func(missing int) error {
		day := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
		run.notes = append(run.notes, fmt.Sprintf("Vedette reads CVE records in a newer way and %s stored records have no copy on this box: reading the whole list again.", grouped(missing)))
		return s.recordsWhole(ctx, run, recentCursor{URL: recordCursorURL(run.src.URL) + recordRereadMark, Mode: modeFill, From: day, To: day, Until: day}, now)
	}
	missing, err := s.st.recordCopiesMissing(ctx)
	if err != nil {
		return err
	}
	if missing > 0 {
		return whole(missing)
	}
	if mark := recordCursorURL(run.src.URL) + recordReparseMark; cur.URL != mark {
		cur.URL = mark
		if err := s.beginReparse(ctx, run, cur); err != nil {
			return err
		}
	}
	start := time.Now()
	after := ""
	for {
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < recordReparseReserve {
			left, err := s.st.recordCopiesLeft(ctx)
			if err != nil {
				return err
			}
			run.notes = append(run.notes, fmt.Sprintf("Reading the stored CVE records again with the new reader: %s left; Vedette goes on at the next check.", grouped(left)))
			return errRecordsLater
		}
		copies, err := s.st.recordCopiesAfter(ctx, after)
		if err != nil {
			return err
		}
		if len(copies) == 0 {
			break
		}
		after = copies[len(copies)-1].cve
		recs := make([]CVERecord, 0, len(copies))
		var unreadable, damaged []string
		for _, c := range copies {
			raw, err := unpackRecord(c.body)
			if err != nil {
				damaged = append(damaged, c.cve)
				continue
			}
			rec, err := ParseCVERecord(raw, c.cve)
			if err != nil {
				unreadable, run.unreadable = append(unreadable, c.cve), run.unreadable+1
				continue
			}
			rec.raw, rec.packed, rec.asOf = nil, c.body, c.readAt
			recs = append(recs, rec)
		}
		if err := s.storeRecords(ctx, run, recs, nil, now); err != nil {
			return err
		}
		if err := s.settleCopies(ctx, run, unreadable, damaged); err != nil {
			return err
		}
		run.reparsed += len(recs)
	}
	if missing, err = s.st.recordCopiesMissing(ctx); err != nil {
		return err
	} else if missing > 0 { // a copy was damaged: the whole list brings that record again
		return whole(missing)
	}
	s.Log.InfoContext(ctx, "CVE records read again with the new reader from the copies on this box, no download", "reader", recordReader,
		"records", run.reparsed, "took", time.Since(start).Round(time.Millisecond))
	return s.saveRecordCursor(ctx, run, recentCursor{URL: recordCursorURL(run.src.URL), Mode: modeDone, From: cur.From, To: cur.To, Until: cur.Until})
}

// beginReparse marks every copy to read and saves cur (marked recordReparseMark) in one transaction, unless the feed was edited or
// turned off meanwhile.
func (s *Service) beginReparse(ctx context.Context, run *recordRun, cur recentCursor) error {
	stale := false
	err := s.DB.Write(ctx, func(tx *sql.Tx) error {
		row, err := sourceTx(ctx, tx, run.src.ID)
		if err != nil {
			return err
		}
		if row.Rev != run.src.Rev || !row.Enabled {
			stale = true
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve_copy SET reader = ? WHERE body IS NOT NULL`, copyPending); err != nil {
			return fmt.Errorf("feeds: CVE record copies: %w", err)
		}
		return saveNVDCursor(ctx, tx, selectorRecord, cur)
	})
	if err == nil && stale {
		return ErrFeedDisabled
	}
	return err
}

// settleCopies stamps the copies the current reader could not read with its revision (their rows stay; a re-read that goes on does not
// try them again) and drops the damaged ones, unless the feed was edited or turned off meanwhile.
func (s *Service) settleCopies(ctx context.Context, run *recordRun, unreadable, damaged []string) error {
	if len(unreadable)+len(damaged) == 0 {
		return nil
	}
	return s.DB.Write(ctx, func(tx *sql.Tx) error {
		row, err := sourceTx(ctx, tx, run.src.ID)
		if err != nil || row.Rev != run.src.Rev || !row.Enabled {
			return err
		}
		mark := func(q string, cves []string, args ...any) error {
			if len(cves) == 0 {
				return nil
			}
			part, err := json.Marshal(cves)
			if err == nil {
				_, err = tx.ExecContext(ctx, q, append(args, string(part))...)
			}
			if err != nil {
				return fmt.Errorf("feeds: CVE record copies: %w", err)
			}
			return nil
		}
		if err := mark(`UPDATE feeds_cve_copy SET reader = ? WHERE cve IN (SELECT value FROM json_each(?))`, unreadable, recordReader); err != nil {
			return err
		}
		return mark(`DELETE FROM feeds_cve_copy WHERE cve IN (SELECT value FROM json_each(?))`, damaged)
	})
}

// markNoCopies marks, after a complete read of the whole list, the CVEs read up to its midnight that it gave no copy of (not in the
// list, unreadable, too large): there is nothing to read again for them, so they do not count as missing (recordCopiesMissingSQL); a
// copy of another read than their rows' is dropped. One read after the archive's midnight without its copy (read by a release that did
// not keep copies) still counts.
func markNoCopies(ctx context.Context, tx *sql.Tx, midnight time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_copy (cve, body, reader, read_at) SELECT c.cve, NULL, ?, c.record_at FROM feeds_cve c
WHERE c.record_at IS NOT NULL AND c.record_at <= ? AND NOT EXISTS (SELECT 1 FROM feeds_cve_copy p WHERE p.cve = c.cve AND p.read_at = c.record_at)
ON CONFLICT(cve) DO UPDATE SET body = NULL, reader = excluded.reader, read_at = excluded.read_at`, recordReader, store.FormatTS(midnight))
	if err != nil {
		return fmt.Errorf("feeds: CVE record copies: %w", err)
	}
	return nil
}
