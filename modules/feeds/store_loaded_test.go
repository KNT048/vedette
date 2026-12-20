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

// A first pull counts only once it ended: nvd-recent paused part way through its first load (its cursor and NVD's copy moved, records
// stored, no success written) is not loaded; its end is. cve-org is loaded with its first pull of the records asked for by ID, while
// the CVE Program's whole list still downloads (a background load that adds findings later).
func TestDataLoadState_OnlyAFinishedFirstPullCounts(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0)
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev')`, at)
	soon := epoch0.Add(time.Minute)
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('recent', 'u', 'fill', ?1, ?1, ?1, 2000, 90000)`, at)
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('mirror', 'u', 'update', ?1, ?1, ?1, 328339, 450196)`, at)
	sqlDo(t, db, `UPDATE feeds_source SET records = 328339 WHERE id = 'nvd-recent'`)
	sqlDo(t, db, `INSERT INTO feeds_nvd_cursor (selector, url, mode, win_from, win_to, until, next_index, total) VALUES ('cve_record', 'u', 'fill', ?1, ?1, ?1, 1000, 700000000)`, at)
	if l := loadState(t, s, soon); l.Ready() || !slices.Equal(l.Waiting, []string{"nvd-recent", "cve-org"}) {
		t.Fatalf("both first pulls part way: %+v, want waiting for nvd-recent and cve-org", l)
	}
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1, records = 40 WHERE id = 'cve-org'`, at) // the records by ID read
	if l := loadState(t, s, soon); l.Ready() || !slices.Equal(l.Waiting, []string{"nvd-recent"}) {
		t.Fatalf("cve-org's records by ID read, the whole list still downloading: %+v, want waiting for nvd-recent alone", l)
	}
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id = 'nvd-recent'`, at) // its first load ended
	if l := loadState(t, s, soon); !l.Ready() {
		t.Fatalf("every first pull ended, the whole list still downloading: %+v, want ready", l)
	}
	// kept across a restart: a new store on the same database reads the row, whatever the pull state says now
	sqlDo(t, db, `UPDATE feeds_source SET last_success = NULL`)
	if l := loadState(t, NewStore(db), soon.Add(time.Hour)); !l.Ready() {
		t.Fatalf("after a restart and a reset pull state: %+v, want still ready", l)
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
	// the CISA list alone held for a day is no earlier release's load: nvd-kev never loaded, so it is given up on and named
	s2, db2 := newStore(t)
	sqlDo(t, db2, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-recent', 'cve-org')`, at)
	if l := loadState(t, s2, epoch0.Add(25*time.Hour)); !l.Ready() || !slices.Equal(l.GaveUp, []string{"nvd-kev"}) {
		t.Fatalf("only the CISA list held for a day: %+v, want ready with nvd-kev given up", l)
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

// The give-up list stays live after the first load: an update of a box installed hours before found nvd-recent known for seven hours
// with no pull ended, gave it up and wrote the "loaded" row; five minutes later its pull ended. From then on no device names it as
// missing, though the row stays (the box never waits again). A given-up source a person turns off is not named either; one still
// failing is.
func TestDataLoadState_GivenUpSourceThatLoadsLaterIsNoLongerNamed(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	at := store.FormatTS(epoch0.Add(2 * time.Minute))
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'cve-org')`, at)
	start := epoch0.Add(6*time.Hour + 57*time.Minute) // the updated release starts: nvd-recent known for 6 h 57 min, nothing loaded
	if l := loadState(t, s, start); !l.Ready() || !slices.Equal(l.GaveUp, []string{"nvd-recent"}) {
		t.Fatalf("at the update's start: %+v, want ready with nvd-recent given up", l)
	}
	sqlDo(t, db, `UPDATE feeds_source SET last_success = ?1 WHERE id = 'nvd-recent'`, store.FormatTS(start.Add(5*time.Minute)))
	later := start.Add(time.Hour)
	if l := loadState(t, s, later); !l.Ready() || len(l.GaveUp) != 0 {
		t.Fatalf("nvd-recent's pull ended after the give-up: %+v, want ready, nothing named", l)
	}
	var n int
	if err := db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM feeds_data_loaded`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the loaded row: %d %v, want kept", n, err)
	}
	// its pull state reset again: still loaded, nvd-recent named again as missing from the data
	sqlDo(t, db, `UPDATE feeds_source SET last_success = NULL WHERE id = 'nvd-recent'`)
	if l := loadState(t, s, later); !l.Ready() || !slices.Equal(l.GaveUp, []string{"nvd-recent"}) {
		t.Fatalf("pull state reset: %+v, want ready with nvd-recent named", l)
	}
	// turned off by a person: no longer part of the data, so not named
	sqlDo(t, db, `UPDATE feeds_source SET enabled = 0 WHERE id = 'nvd-recent'`)
	if l := loadState(t, s, later); !l.Ready() || len(l.GaveUp) != 0 {
		t.Fatalf("given-up source turned off: %+v, want ready, nothing named", l)
	}
}
