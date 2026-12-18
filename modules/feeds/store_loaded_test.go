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
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET last_fetch = ? WHERE id = 'cisa-kev'`, store.FormatTS(epoch0))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ExploitedListLoaded(t.Context()); err != nil || !ok {
		t.Fatalf("after the first pull: %v %v, want loaded", ok, err)
	}
}
