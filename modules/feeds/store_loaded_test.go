package feeds

import (
	"database/sql"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// The exploited list counts as loaded once its first pull ended: before that no device has a match to show.
func TestExploitedListLoaded(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	if ok, err := s.ExploitedListLoaded(t.Context()); err != nil || ok {
		t.Fatalf("before the first pull: %v %v, want not loaded", ok, err)
	}
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET last_fetch = ?1, last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'nvd-recent', 'cve-org')`, store.FormatTS(epoch0))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ExploitedListLoaded(t.Context()); err != nil || !ok {
		t.Fatalf("after the first pull: %v %v, want loaded", ok, err)
	}
}

// Loaded means every enabled source a match reads had one successful pull: a failed first pull, or a source still to load, is not it,
// and a later failure does not undo it.
func TestVulnerabilityDataLoadedNeedsEverySuccess(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	exec := func(q string) {
		t.Helper()
		if err := db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	loaded := func() bool {
		t.Helper()
		ok, err := s.ExploitedListLoaded(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	at := store.FormatTS(epoch0)
	exec(`UPDATE feeds_source SET last_fetch = '` + at + `', status = 'error' WHERE id = 'cisa-kev'`)
	if loaded() {
		t.Fatal("a failed first pull counted as loaded")
	}
	exec(`UPDATE feeds_source SET last_fetch = '` + at + `', last_success = '` + at + `' WHERE id = 'cisa-kev'`)
	if loaded() {
		t.Fatal("loaded with NVD and the CVE records still to load")
	}
	exec(`UPDATE feeds_source SET last_success = '` + at + `' WHERE id IN ('nvd-kev', 'nvd-recent', 'cve-org')`)
	if !loaded() {
		t.Fatal("every source pulled once: want loaded")
	}
	exec(`UPDATE feeds_source SET last_fetch = '` + at + `', status = 'error', failures = 3 WHERE id = 'nvd-recent'`)
	if !loaded() {
		t.Fatal("a later failed pull pushed the box back to loading")
	}
}
