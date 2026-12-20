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
		return nil
	})
	whole, err := recordKeepOf(t.Context(), db.Reader(), now, []string{"CVE-2026-0009"})
	if err != nil {
		t.Fatal(err)
	}
	batch := []string{"CVE-2026-0001", "CVE-2010-0003", "CVE-2026-0404"}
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
	if !maps.Equal(only(whole.have), only(part.have)) || !maps.Equal(only(whole.askable), only(part.askable)) || len(only(part.have)) != 2 ||
		!part.have["CVE-2026-0009"] || part.have["CVE-2026-0002"] || part.cutoff != whole.cutoff {
		t.Fatalf("batch keep %v %v, whole %v %v", part.have, part.askable, whole.have, whole.askable)
	}
}
