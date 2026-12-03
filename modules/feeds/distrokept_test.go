package feeds

import (
	"database/sql"
	"slices"
	"testing"
)

// DistroKept: per distribution, what its feeds' stored rows were kept for; Ubuntu's two feeds only what both kept; a feed that is
// off, kept nothing narrowed, or was given up adds nothing.
func TestDistroKept(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID, alpineOSVFeedID)
	set := func(id string, kept *string, failures int) {
		t.Helper()
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET distro_packages = ?, failures = ? WHERE id = ?`, kept, failures, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	str := func(s string) *string { return &s }
	set(ubuntuOSVFeedID, str(`["sudo","openssh","@26.04"]`), 0)
	set(ubuntuVEXFeedID, str(`["openssh","@26.04"]`), 0)
	set(debianTrackerFeedID, nil, 0)                               // no rows narrowed
	set(alpineOSVFeedID, str(`["busybox"]`), DistroGiveUpFailures) // given up
	got, err := e.svc.st.DistroKept(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !slices.Equal(got[DistroUbuntu], []string{"@26.04", "openssh"}) {
		t.Fatalf("kept %v", got)
	}
	if c, _ := e.put(ubuntuVEXFeedID, `{"enabled":false}`); c != 200 {
		t.Fatal(c)
	}
	if got, err = e.svc.st.DistroKept(t.Context()); err != nil || !slices.Equal(got[DistroUbuntu], []string{"@26.04", "openssh", "sudo"}) {
		t.Fatalf("with ubuntu-vex off: %v %v", got, err)
	}
}
