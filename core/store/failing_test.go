package store_test

import (
	"database/sql"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// A write the database refuses for a fault of its own is remembered until a write works; a bad statement is not a fault.
func TestAFailingDatabaseIsKnown(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exec := func(q string) error {
		return db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), q)
			return err
		})
	}
	if err := exec(`CREATE TABLE t (b BLOB)`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO nowhere VALUES (1)`); err == nil {
		t.Fatal("no error")
	}
	if since, _ := db.Failing(); !since.IsZero() {
		t.Fatal("a bad statement is not the database's fault")
	}
	if err := exec(`PRAGMA max_page_count = 4`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO t VALUES (zeroblob(1000000))`); err == nil {
		t.Fatal("the database is not full")
	}
	if since, why := db.Failing(); since.IsZero() || why != "the disk is full" {
		t.Fatal(since, why)
	}
	if err := exec(`PRAGMA max_page_count = 100000`); err != nil {
		t.Fatal(err)
	}
	if since, _ := db.Failing(); !since.IsZero() {
		t.Fatal("still failing after a write that worked")
	}
}
