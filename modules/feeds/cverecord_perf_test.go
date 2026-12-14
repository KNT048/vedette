//go:build perf

package feeds

import (
	"database/sql"
	"strings"
	"testing"
)

// The measurement's re-read reads the copies another reader made and says which reader it used; with none left it reads nothing.
func TestPerfReread_ReadsOnlyWhatAnotherReaderRead(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	olderReader(t, e, o)
	reader, before, n, skipped, err := e.svc.RereadStoredRecords(t.Context())
	if err != nil || skipped || n == 0 || reader != recordReader || before["ranges-0"] != n {
		t.Fatalf("a re-read of older copies: reader %q, before %v, %d read, skipped %v, %v", reader, before, n, skipped, err)
	}
	if _, before, n, _, err = e.svc.RereadStoredRecords(t.Context()); err != nil || n != 0 || before["ranges-0"] != 0 {
		t.Fatalf("a second re-read read %d again (before %v): %v", n, before, err)
	}
}

// A copy that lacks the stored record of some CVEs is an error, not a quiet skip: a box would download the whole list there.
func TestPerfReread_ACopyWithoutRecordsIsAnError(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	olderReader(t, e, o)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_cve_copy WHERE cve = 'CVE-2026-7000'`)
		return err
	})
	if _, _, n, _, err := e.svc.RereadStoredRecords(t.Context()); err == nil || n != 0 || !strings.Contains(err.Error(), "--refresh") {
		t.Fatalf("a copy with a record missing: %d read, %v", n, err)
	}
}

// With the CVE records feed turned off the box does not read again either: nothing is read, and the caller is told.
func TestPerfReread_AFeedTurnedOffIsSaid(t *testing.T) {
	t.Parallel()
	e, o := copyEnv(t)
	olderReader(t, e, o)
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 0 WHERE id = ?`, cveOrgFeedID)
		return err
	})
	if _, _, n, skipped, err := e.svc.RereadStoredRecords(t.Context()); err != nil || n != 0 || !skipped {
		t.Fatalf("a feed turned off: %d read, skipped %v, %v", n, skipped, err)
	}
}
