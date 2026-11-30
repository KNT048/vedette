package store_test

import (
	"database/sql"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// A file OpenIncremental creates is incremental (auto_vacuum = 2), so freed pages can go back to the filesystem a step at a time:
// after a big delete, incremental_vacuum makes the file smaller. A file made by Open keeps its mode (0) when reopened incrementally.
func TestOpenIncrementalMakesAFileThatShrinks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "logs.db")
	db, err := store.OpenIncremental(ctx, path, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	err = db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE x (a TEXT)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 5000) INSERT INTO x SELECT hex(randomblob(500)) FROM c`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := pragma(t, db.Reader(), "auto_vacuum"); got != "2" {
		t.Fatalf("auto_vacuum = %s, want 2 (incremental)", got)
	}
	pages := func() (count, free int) {
		t.Helper()
		if err := db.Reader().QueryRowContext(ctx, `SELECT p.page_count, f.freelist_count FROM pragma_page_count() p, pragma_freelist_count() f`).Scan(&count, &free); err != nil {
			t.Fatal(err)
		}
		return count, free
	}
	before, _ := pages()
	err = db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM x WHERE rowid <= 4000`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, free := pages(); n != before || free == 0 {
		t.Fatalf("after the delete: %d pages (%d free), want %d with free ones (no shrink before the vacuum)", n, free, before)
	}
	err = db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `PRAGMA incremental_vacuum`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, free := pages(); free != 0 || n > before/3 {
		t.Fatalf("after incremental_vacuum: %d pages (%d free), want at most %d and none free", n, free, before/3)
	}

	plain := filepath.Join(t.TempDir(), "old.db")
	old, err := store.Open(ctx, plain, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, `CREATE TABLE x (a)`); return err }); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := store.OpenIncremental(ctx, plain, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("an existing file must still open: %v", err)
	}
	t.Cleanup(func() { _ = again.Close() })
	if got := pragma(t, again.Reader(), "auto_vacuum"); got != "0" {
		t.Fatalf("an existing file's auto_vacuum = %s, want 0 (kept as made)", got)
	}
}

// DiskSpace reads the free and the total space of a directory's filesystem; DiskFree is its free part.
func TestDiskSpace(t *testing.T) {
	t.Parallel()
	free, total, err := store.DiskSpace(t.TempDir())
	if err != nil || free <= 0 || total < free {
		t.Fatalf("DiskSpace = %d, %d, %v", free, total, err)
	}
	if _, _, err := store.DiskSpace(""); err == nil {
		t.Fatal("no directory must be an error")
	}
	if n, err := store.DiskFree(t.TempDir()); err != nil || n <= 0 {
		t.Fatalf("DiskFree = %d, %v", n, err)
	}
}
