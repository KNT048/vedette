package feeds

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// DistroKept: per distribution, what its feeds' stored rows were kept for; Ubuntu's two feeds only what both kept. It follows what
// was stored, not the feed's health: a failing feed keeps its list. A feed that is off adds nothing.
func TestDistroKept(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID, alpineOSVFeedID)
	set := func(id string, kept *string, failures int) {
		t.Helper()
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET distro_packages = ?, failures = ?, last_success = '2026-11-05T11:00:00.000Z' WHERE id = ?`, kept, failures, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	str := func(s string) *string { return &s }
	set(ubuntuOSVFeedID, str(`["*","sudo","openssh","@26.04"]`), 0)
	set(ubuntuVEXFeedID, str(`["openssh","@26.04"]`), 0) // an older release's list, with no opening mark
	set(debianTrackerFeedID, str(`["*"]`), 0)            // kept for nothing
	set(alpineOSVFeedID, str(`["*","busybox"]`), 40)     // failing since
	got, err := e.svc.st.DistroKept(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !slices.Equal(got[DistroUbuntu], []string{"@26.04", "openssh"}) || got[DistroDebian] == nil || len(got[DistroDebian]) != 0 ||
		!slices.Equal(got[DistroAlpine], []string{"busybox"}) {
		t.Fatalf("kept: %v", got)
	}
	// an older release's pull with no list and no row off the CISA list was kept for nothing
	set(debianTrackerFeedID, nil, 0)
	if got, err = e.svc.st.DistroKept(t.Context()); err != nil || got[DistroDebian] == nil || len(got[DistroDebian]) != 0 {
		t.Fatalf("no list, no row: %v %v", got, err)
	}
	// Ubuntu's statements with no list and no row narrow nothing (they may hold no row at all)
	set(ubuntuVEXFeedID, nil, 0)
	if got, err = e.svc.st.DistroKept(t.Context()); err != nil || !slices.Equal(got[DistroUbuntu], []string{"@26.04", "openssh", "sudo"}) {
		t.Fatalf("ubuntu-vex with no list: %v %v", got, err)
	}
	set(ubuntuVEXFeedID, str(`["*","openssh","@26.04"]`), 0)
	if c, _ := e.put(ubuntuVEXFeedID, `{"enabled":false}`); c != 200 {
		t.Fatal(c)
	}
	if got, err = e.svc.st.DistroKept(t.Context()); err != nil || !slices.Equal(got[DistroUbuntu], []string{"@26.04", "openssh", "sudo"}) {
		t.Fatalf("with ubuntu-vex off: %v %v", got, err)
	}
}

// One broken source never holds back what the other states: a feed that fails while the other feed of its distribution went on more than
// distroStatementsWindow past it no longer narrows the list. An outage of both keeps both lists, and a failing ubuntu-osv always
// narrows: only its rows name Ubuntu's fixed versions.
func TestDistroKept_ABrokenFeedDoesNotHoldBackTheOther(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(ubuntuOSVFeedID, ubuntuVEXFeedID)
	const hour = time.Hour
	for _, c := range []struct {
		name                     string
		osvFailures, vexFailures int
		osvAge, vexAge           time.Duration
		want                     []string
	}{
		{"both pull", 0, 0, hour, 20 * hour, []string{"openssh"}},
		{"the statements fail", 0, 4, hour, 20 * hour, []string{"openssh", "sudo"}},
		{"the statements fail since a moment", 0, 4, hour, 4 * hour, []string{"openssh"}},
		{"an outage of both", 9, 9, 49 * hour, 50 * hour, []string{"openssh"}},
		{"the fixes fail", 9, 0, 49 * hour, hour, []string{"openssh"}},
	} {
		for _, f := range []struct {
			id, kept string
			failures int
			age      time.Duration
		}{{ubuntuOSVFeedID, `["*","sudo","openssh"]`, c.osvFailures, c.osvAge}, {ubuntuVEXFeedID, `["*","openssh","zlib"]`, c.vexFailures, c.vexAge}} {
			write(t, e.db, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET distro_packages = ?, failures = ?, last_success = ? WHERE id = ?`,
					f.kept, f.failures, store.FormatTS(e.clock().Add(-f.age)), f.id)
				return err
			})
		}
		if got, err := e.svc.st.DistroKept(t.Context()); err != nil || !slices.Equal(got[DistroUbuntu], c.want) {
			t.Errorf("%s: %v %v, want %v", c.name, got[DistroUbuntu], err, c.want)
		}
	}
}

// DistroFirstLoad: a distribution feed on, never loaded and created within DistroFirstLoadWindow; one older than that, loaded, or off is not.
func TestDistroFirstLoad(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(kevFeedID, ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID)
	e.loadKEV()
	now := e.clock()
	got, err := e.svc.st.DistroFirstLoad(t.Context(), now)
	if err != nil || got[DistroUbuntu] != (DistroLoad{Fixed: true, Statements: true}) || !got[DistroDebian].Fixed || got[DistroAlpine] != (DistroLoad{}) {
		t.Fatalf("a new box: %v %v", got, err)
	}
	if got, err = e.svc.st.DistroFirstLoad(t.Context(), now.Add(DistroFirstLoadWindow+time.Minute)); err != nil || len(got) != 0 {
		t.Fatalf("after the window: %v %v", got, err)
	}
}
