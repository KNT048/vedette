package feeds

import (
	"database/sql"
	"maps"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// execSQL runs one statement in a write transaction.
func execSQL(t *testing.T, db *store.DB, q string) {
	t.Helper()
	write(t, db, func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q); return err })
}

// A distribution feed that never completed a pull is waited for during its window from the source's creation, however many pulls
// failed: 48 hours for the fixed and affected rows, 3 hours for Ubuntu's statements, and only while the CISA list it waits for is on
// the box or can still come. DistroLoading, DistroFirstLoad, DistroOn and the readiness answer read the same rule.
func TestDistroFirstLoadOneRule(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	set := func(id, set string) {
		t.Helper()
		execSQL(t, e.db, `UPDATE feeds_source SET `+set+` WHERE id = '`+id+`'`)
	}
	for _, id := range []string{alpineOSVFeedID, debianTrackerFeedID, ubuntuOSVFeedID, ubuntuVEXFeedID, redhatOSVFeedID, almaOSVFeedID} {
		set(id, `enabled = 1, failures = 40, status = 'error'`)
	}
	read := func(after time.Duration) (loading, on map[string]bool, first map[string]DistroLoad) {
		t.Helper()
		now := e.clock().Add(after)
		loading, err := e.svc.st.DistroLoading(t.Context(), now)
		if err != nil {
			t.Fatal(err)
		}
		if on, err = e.svc.st.DistroOn(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if first, err = e.svc.st.DistroFirstLoad(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		return loading, on, first
	}
	all := map[string]bool{DistroAlpine: true, DistroDebian: true, DistroUbuntu: true, DistroRHEL: true}
	loading, on, first := read(time.Hour)
	if !maps.Equal(loading, all) || !maps.Equal(on, map[string]bool{DistroDebian: true, DistroUbuntu: true, DistroRHEL: true}) ||
		first[DistroUbuntu] != (DistroLoad{Fixed: true, Statements: true}) {
		t.Fatalf("within both windows: loading %v on %v first %v", loading, on, first)
	}
	loading, on, first = read(4 * time.Hour)
	if !maps.Equal(loading, all) || !on[DistroUbuntu] || first[DistroUbuntu] != (DistroLoad{Fixed: true}) {
		t.Fatalf("after the statements' window: loading %v on %v first %v", loading, on, first)
	}
	if loading, on, first = read(DistroFirstLoadWindow + time.Minute); len(loading)+len(on)+len(first) != 0 {
		t.Fatalf("after the window: loading %v on %v first %v", loading, on, first)
	}
	// rows or a completed pull end the wait and keep the distribution on, long after the window
	set(ubuntuOSVFeedID, `last_success = '2026-11-05T11:00:00.000Z', status = 'ok'`)
	if loading, on, _ = read(30 * 24 * time.Hour); !maps.Equal(on, map[string]bool{DistroUbuntu: true}) || len(loading) != 0 {
		t.Fatalf("loaded once: loading %v on %v", loading, on)
	}
	// a feed that is off, or one that waits on a CISA list that cannot come, is not waited for
	set(debianTrackerFeedID, `enabled = 0`)
	if loading, _, _ = read(time.Hour); loading[DistroDebian] {
		t.Fatalf("a feed that is off is loading: %v", loading)
	}
	set(debianTrackerFeedID, `enabled = 1`)
	set(kevFeedID, `enabled = 0`)
	if loading, _, first = read(time.Hour); len(loading)+len(first) != 0 {
		t.Fatalf("the CISA list is off: loading %v first %v", loading, first)
	}
	set(kevFeedID, `enabled = 1, failures = 6, status = 'error'`)
	if loading, _, _ = read(time.Hour); len(loading) != 0 {
		t.Fatalf("the CISA list is blocked: %v", loading)
	}
}

// A distribution's data decides its own packages while one of its feeds is on and loaded (a completed pull) or waited for; a feed that is off,
// or never loaded past its window, leaves its packages to NVD's ranges. Alpine keeps the platform list's rule.
func TestDistroOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	set := func(id, set string) {
		t.Helper()
		execSQL(t, e.db, `UPDATE feeds_source SET `+set+` WHERE id = '`+id+`'`)
	}
	age := time.Duration(0) // how long after the sources' creation
	on := func() map[string]bool {
		t.Helper()
		l, err := e.svc.st.DistroOn(t.Context(), e.clock().Add(age))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, id := range []string{alpineOSVFeedID, debianTrackerFeedID, ubuntuOSVFeedID, ubuntuVEXFeedID, redhatOSVFeedID, almaOSVFeedID, redhatVEXFeedID} {
		set(id, `enabled = 0`)
	}
	if got := on(); len(got) != 0 {
		t.Fatalf("every feed off: %v", got)
	}
	set(ubuntuOSVFeedID, `enabled = 1, last_success = '2026-11-05T11:00:00.000Z', status = 'ok', failures = 0`)
	set(alpineOSVFeedID, `enabled = 1, last_success = '2026-11-05T11:00:00.000Z', status = 'ok', failures = 0`)
	if got := on(); !maps.Equal(got, map[string]bool{DistroUbuntu: true}) {
		t.Fatalf("Ubuntu loaded, Alpine left to its own rule: %v", got)
	}
	set(debianTrackerFeedID, `enabled = 1, last_success = NULL, status = 'error', failures = 6`)
	if got := on(); !got[DistroDebian] {
		t.Fatalf("a Debian feed failing within its window is off: %v", got)
	}
	// RHEL decides its packages while one of its two feeds is on and loaded or loading (its silence is a question, not NVD's ranges)
	set(almaOSVFeedID, `enabled = 1`) // never pulled: loading
	if got := on(); !got[DistroRHEL] {
		t.Fatalf("alma-osv loading: %v", got)
	}
	set(almaOSVFeedID, `enabled = 1, last_success = NULL, status = 'error', failures = 6`)
	age = DistroFirstLoadWindow + time.Minute
	if got := on(); got[DistroDebian] || got[DistroRHEL] {
		t.Fatalf("a feed never loaded past its window is on: %v", got)
	}
	set(redhatOSVFeedID, `enabled = 1, last_success = '2026-11-05T11:00:00.000Z', status = 'ok', failures = 0`)
	if got := on(); !got[DistroRHEL] {
		t.Fatalf("redhat-osv loaded, alma-osv given up: %v", got)
	}
	set(redhatOSVFeedID, `enabled = 0`)
	if got := on(); got[DistroRHEL] {
		t.Fatalf("redhat-osv off, alma-osv given up: %v", got)
	}
	// Red Hat's VEX documents never pulled are not waited for (their first load comes in parts; redhat-osv has the fixed builds)
	age = 0
	set(almaOSVFeedID, `enabled = 0`)
	set(redhatVEXFeedID, `enabled = 1`)
	if l, err := e.svc.st.DistroLoading(t.Context(), e.clock()); err != nil || l[DistroRHEL] {
		t.Fatalf("redhat-vex never pulled: loading %v %v", l, err)
	}
	// Red Hat's VEX documents give fixed builds too: on and loaded, they decide the family's packages alone
	set(redhatVEXFeedID, `enabled = 1, last_success = '2026-11-05T11:00:00.000Z', status = 'ok', failures = 0`)
	if got := on(); !got[DistroRHEL] {
		t.Fatalf("redhat-vex loaded, the OSV.dev files off or given up: %v", got)
	}
}

// ubuntu-vex never gives a fixed version (its "fixed" statements are not kept): it cannot say a package is fixed. Ubuntu's data decides Ubuntu's own
// packages only while ubuntu-osv (the feed with Ubuntu's fixed and "affected, no fix yet" rows) is on; with ubuntu-osv off, loaded VEX
// rows alone would leave every Ubuntu-built package with an exploited CVE unjudged (no finding at all).
func TestDistroOnNeedsAFeedThatSaysAffected(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	set := func(id, set string) {
		t.Helper()
		execSQL(t, e.db, `UPDATE feeds_source SET `+set+` WHERE id = '`+id+`'`)
	}
	on := func() map[string]bool {
		t.Helper()
		l, err := e.svc.st.DistroOn(t.Context(), e.clock())
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, id := range []string{alpineOSVFeedID, debianTrackerFeedID, ubuntuOSVFeedID, ubuntuVEXFeedID, redhatOSVFeedID, almaOSVFeedID} {
		set(id, `enabled = 0`)
	}
	set(ubuntuVEXFeedID, `enabled = 1`) // never pulled: loading
	if got := on(); got[DistroUbuntu] {
		t.Fatalf("ubuntu-vex loading, ubuntu-osv off: Ubuntu decides its packages: %v", got)
	}
	set(ubuntuVEXFeedID, `enabled = 1, last_success = '2026-11-05T11:00:00.000Z', status = 'ok', failures = 0`)
	if got := on(); got[DistroUbuntu] {
		t.Fatalf("ubuntu-vex loaded, ubuntu-osv off: Ubuntu decides its packages: %v", got)
	}
	set(ubuntuOSVFeedID, `enabled = 1, last_success = '2026-11-05T11:00:00.000Z', status = 'ok', failures = 0`)
	if got := on(); !got[DistroUbuntu] {
		t.Fatalf("ubuntu-osv loaded: Ubuntu does not decide its packages: %v", got)
	}
}
