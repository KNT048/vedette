package feeds

import (
	"database/sql"
	"maps"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// A batch of records reads the keep sets of its own CVEs only (the write holds the database writer): for those CVEs it says what the
// sets of the whole catalogue say, and nothing about any other.
func TestRecordKeepIn_IsTheWholeKeepOfTheBatch(t *testing.T) {
	t.Parallel()
	db := seededDB(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	write(t, db, func(tx *sql.Tx) error {
		for i, c := range []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2010-0003"} {
			if err := ensureCVE(t.Context(), tx, c, store.FormatTS(now)); err != nil {
				return err
			}
			if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve SET published = ? WHERE cve = ?`, store.FormatTS(now.AddDate(-5*i, 0, 0)), c); err != nil {
				return err
			}
		}
		// kept whatever their age: an exploited-list entry (also asked for by ID) and an exploited signal of a CVE the catalogue does not hold
		if err := ensureCVE(t.Context(), tx, "CVE-2009-0004", store.FormatTS(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at)
VALUES ('CVE-2009-0004', 'cisa', 'cisa-kev', 'Acme', 'Box', 'x', '2026-05-01', '2026-05-01T00:00:00.000Z')`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies)
VALUES ('CVE-2008-0005', 'exploited', 'ids-local', '2026-05-01T00:00:00.000Z', '2026-05-01T00:00:00.000Z', '2026-05-01T00:00:00.000Z', 1)`)
		return err
	})
	whole, err := recordKeepOf(t.Context(), db.Reader(), now, []string{"CVE-2026-0009"})
	if err != nil {
		t.Fatal(err)
	}
	batch := []string{"CVE-2026-0001", "CVE-2010-0003", "CVE-2026-0404", "CVE-2009-0004", "CVE-2008-0005"}
	part, err := recordKeepIn(t.Context(), db.Reader(), now, []string{"CVE-2026-0009"}, batch)
	if err != nil {
		t.Fatal(err)
	}
	only := func(m map[string]bool) map[string]bool {
		out := map[string]bool{}
		for _, c := range batch {
			if m[c] {
				out[c] = true
			}
		}
		return out
	}
	if !maps.Equal(only(whole.have), only(part.have)) || !maps.Equal(only(whole.askable), only(part.askable)) || len(only(part.have)) != 4 || !part.have["CVE-2008-0005"] || !part.askable["CVE-2009-0004"] ||
		!part.have["CVE-2026-0009"] || part.have["CVE-2026-0002"] || part.cutoff != whole.cutoff {
		t.Fatalf("batch keep %v %v, whole %v %v", part.have, part.askable, whole.have, whole.askable)
	}
}
