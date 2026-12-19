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

// wholeListRead marks the CVE Program's whole list read once (the cve_record cursor done), cve-org's first full pull.
func wholeListRead(t *testing.T, db *store.DB, at string) {
	t.Helper()
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('cve_record', 'u', 'done', ?1, ?1, ?1, 0, 0)`, at)
}

func sqlDo(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	if err := db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// Loaded means: one exploited list pulled, and every enabled vulnerability source's first full pull ended. A failed first pull is not
// it, and a box whose CISA list is switched off does not wait for it forever.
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
	wholeListRead(t, db, at)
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
	wholeListRead(t, db, at)
	if l := loadState(t, s, epoch0.Add(time.Minute)); !l.Ready() {
		t.Fatalf("CISA list off, the rest loaded: %+v, want ready", l)
	}
}

// A first pull counts only once it ended: the paged NVD pull paused mid-way (its cursor moved, pages stored, no success written) and
// cve-org's records by ID (a success, the whole list not read) are not loaded; the end of each is.
func TestDataLoadState_OnlyAFinishedFirstPullCounts(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev')`, at)
	soon := epoch0.Add(time.Minute)
	// nvd-recent part way through its first load: the window's cursor and NVD's copy moved, records stored
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('recent', 'u', 'fill', ?1, ?1, ?1, 2000, 90000)`, at)
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('mirror', 'u', 'update', ?1, ?1, ?1, 328339, 450196)`, at)
	sqlDo(t, db, `UPDATE feeds_source SET records = 328339 WHERE id = 'nvd-recent'`)
	// cve-org: the new entries' records by ID read (a success), the whole list downloading
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1, records = 40 WHERE id = 'cve-org'`, at)
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('cve_record', 'u', 'fill', ?1, ?1, ?1, 1000, 700000000)`, at)
	if l := loadState(t, s, soon); l.Ready() || !slices.Equal(l.Waiting, []string{"nvd-recent", "cve-org"}) {
		t.Fatalf("both first pulls part way: %+v, want waiting for nvd-recent and cve-org", l)
	}
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id = 'nvd-recent'`, at) // its first load ended
	if l := loadState(t, s, soon); l.Ready() || !slices.Equal(l.Waiting, []string{"cve-org"}) {
		t.Fatalf("nvd-recent loaded, the whole list still downloading: %+v, want waiting for cve-org", l)
	}
	sqlDo(t, db, `UPDATE feeds_nvd_cursor SET mode = 'done' WHERE selector = 'cve_record'`) // the whole list read
	if l := loadState(t, s, soon); !l.Ready() {
		t.Fatalf("every first pull ended: %+v, want ready", l)
	}
	// the old tier's fill reads the whole list again: the first read ended, cve-org stays loaded (checked before the row is written)
	sqlDo(t, db, `DELETE FROM feeds_data_loaded`)
	sqlDo(t, db, `UPDATE feeds_nvd_cursor SET mode = 'fill' WHERE selector = 'cve_record'`)
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('old_tier', 'old', 'fill', ?1, ?1, ?1, 0, 0)`, at)
	if l := loadState(t, s, soon); !l.Ready() {
		t.Fatalf("a fill of the old tier reading the whole list again: %+v, want ready", l)
	}
	// kept across a restart: a new store on the same database reads the row, whatever the pull state says now
	sqlDo(t, db, `DELETE FROM feeds_nvd_cursor WHERE selector = 'old_tier'`)
	sqlDo(t, db, `UPDATE feeds_nvd_cursor SET mode = 'fill' WHERE selector = 'cve_record'`)
	if l := loadState(t, NewStore(db), soon.Add(time.Hour)); !l.Ready() {
		t.Fatalf("after a restart and a new read of the whole list: %+v, want still ready", l)
	}
}

// A box updated from a release that loaded its data long ago is loaded, though no pull of this release ended yet: its devices never go
// back to waiting for a whole list an earlier release never read.
func TestDataLoadState_AnUpdatedBoxIsLoaded(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'cve-org')`, at)
	if l := loadState(t, s, epoch0.Add(time.Hour)); l.Ready() {
		t.Fatalf("a new box an hour in: %+v, want waiting", l)
	}
	if l := loadState(t, s, epoch0.Add(25*time.Hour)); !l.Ready() || len(l.GaveUp) != 0 {
		t.Fatalf("the CISA list and nvd-kev held for a day: %+v, want ready, nothing given up", l)
	}
}

// Once ready it stays ready: a source turned on later, a reset pull state and a failing pull never send the box back to waiting.
func TestDataLoadState_ReadyIsNeverCleared(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'nvd-recent', 'cve-org')`, at)
	wholeListRead(t, db, at)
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
	wholeListRead(t, db, at)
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
