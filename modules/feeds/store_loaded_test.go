package feeds

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

func loadState(t *testing.T, s *Store, now time.Time) DataLoad {
	t.Helper()
	l, err := s.DataLoadState(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func sqlDo(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	if err := db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// Loaded means: one exploited list pulled, and every enabled vulnerability source pulled once (or its first pass put data in). A failed
// first pull is not it, and a box whose CISA list is switched off does not wait for it forever.
func TestDataLoadState_NeedsOneExploitedListAndEveryEnabledSource(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	soon := epoch0.Add(time.Minute)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_fetch = ?1, failures = 1, status = 'error' WHERE id = 'cisa-kev'`, at)
	if l := loadState(t, s, soon); l.Ready() {
		t.Fatalf("a failed first pull counted as loaded: %+v", l)
	}
	sqlDo(t, db, `UPDATE feeds_source SET last_fetch = ?1, last_success = ?1 WHERE id = 'cisa-kev'`, at)
	if l := loadState(t, s, soon); l.Ready() || !slices.Contains(l.Waiting, "nvd-kev") {
		t.Fatalf("with NVD and the CVE records still to load: %+v", l)
	}
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('nvd-kev', 'nvd-recent', 'cve-org')`, at)
	if l := loadState(t, s, soon); !l.Ready() {
		t.Fatalf("every source pulled once: %+v, want ready", l)
	}
}

func TestDataLoadState_ExploitedListOffDoesNotWaitForever(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET enabled = 0 WHERE id IN ('cisa-kev', 'vulncheck-kev')`)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('nvd-kev', 'nvd-recent', 'cve-org')`, at)
	if l := loadState(t, s, epoch0.Add(time.Minute)); !l.Ready() {
		t.Fatalf("CISA list off, the rest loaded: %+v, want ready", l)
	}
}

// A paused first pass of the paged NVD pull is progress, not a missing source.
func TestDataLoadState_PausedFirstPassCounts(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'cve-org')`, at)
	soon := epoch0.Add(time.Minute)
	if l := loadState(t, s, soon); l.Ready() {
		t.Fatalf("nvd-recent untouched: %+v", l)
	}
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('recent', 'u', 'fill', ?1, ?1, ?1, 2000, 90000)`, at)
	if l := loadState(t, s, soon); !l.Ready() {
		t.Fatalf("first pass put data in: %+v, want ready", l)
	}
}

// Once ready it stays ready: a source turned on later, a reset pull state and a failing pull never send the box back to waiting.
func TestDataLoadState_ReadyIsNeverCleared(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'nvd-recent', 'cve-org')`, at)
	if l := loadState(t, s, epoch0.Add(time.Minute)); !l.Ready() {
		t.Fatalf("%+v", l)
	}
	sqlDo(t, db, `UPDATE feeds_source SET last_success = NULL, failures = 9, status = 'error', records = 0`)
	sqlDo(t, db, `UPDATE feeds_source SET enabled = 1`)
	if l := loadState(t, s, epoch0.Add(time.Minute)); !l.Ready() {
		t.Fatalf("after a reset and failures: %+v, want still ready", l)
	}
}

// Give-up: a source that fails again and again, or gives nothing for hours, is no longer waited for; the box names it.
func TestDataLoadState_GivesUpAndNamesTheSource(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'cve-org')`, at)
	sqlDo(t, db, `UPDATE feeds_source SET failures = 5, status = 'error' WHERE id = 'nvd-recent'`)
	l := loadState(t, s, epoch0.Add(time.Minute))
	if !l.Ready() || !slices.Equal(l.GaveUp, []string{"nvd-recent"}) {
		t.Fatalf("five failures in a row: %+v, want ready, gave up on nvd-recent", l)
	}
	// and by time, on a fresh box
	s2, db2 := newStore(t)
	sqlDo(t, db2, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'nvd-recent')`, at)
	if l := loadState(t, s2, epoch0.Add(time.Hour)); l.Ready() || !slices.Equal(l.Waiting, []string{"cve-org"}) {
		t.Fatalf("an hour in: %+v, want waiting for cve-org", l)
	}
	if l := loadState(t, s2, epoch0.Add(7*time.Hour)); !l.Ready() || !slices.Equal(l.GaveUp, []string{"cve-org"}) {
		t.Fatalf("seven hours in: %+v, want gave up on cve-org", l)
	}
}
