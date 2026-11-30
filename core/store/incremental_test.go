package store_test

import (
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"os"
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

// A file made before logs.db was opened incrementally is converted once at the start: afterwards it is incremental, keeps its rows and
// its private mode, is in WAL mode again when opened, and shrinks after a delete. A second start leaves it as it is, and so does a
// missing file.
func TestMakeIncrementalConvertsAnOldFileOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	log := slog.New(slog.DiscardHandler)
	path := filepath.Join(t.TempDir(), "logs.db")
	old, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	err = old.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE x (a TEXT)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 5000) INSERT INTO x SELECT hex(randomblob(500)) FROM c`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := pragma(t, old.Reader(), "auto_vacuum"); got != "0" {
		t.Fatalf("auto_vacuum = %s before, want 0", got)
	}
	// As after a crash: the last rows are only in the write-ahead log of a copy taken while the file was open.
	err = old.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO x SELECT a FROM x WHERE rowid <= 100`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	crashed := filepath.Join(t.TempDir(), "logs.db")
	for _, suffix := range []string{"", "-wal"} {
		if err := copyFile(path+suffix, crashed+suffix); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Stat(crashed + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("the copy has no write-ahead log to replay: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if converted, err := store.MakeIncremental(ctx, crashed, log); err != nil || !converted {
		t.Fatalf("a file with a write-ahead log: %v, %v; want converted", converted, err)
	}
	cdb, err := store.OpenIncremental(ctx, crashed, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cdb.Close() })
	var rows int
	if err := cdb.Reader().QueryRowContext(ctx, `SELECT count(*) FROM x`).Scan(&rows); err != nil || rows != 5100 || pragma(t, cdb.Reader(), "auto_vacuum") != "2" {
		t.Fatalf("%d rows %v, want the 5100 rows of the file and its write-ahead log, incremental", rows, err)
	}
	if converted, err := store.MakeIncremental(ctx, path, log); err != nil || !converted {
		t.Fatalf("MakeIncremental = %v, %v; want converted", converted, err)
	}
	if _, err := os.Stat(path + ".incremental"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy was left next to the file: %v", err)
	}
	db, err := store.OpenIncremental(ctx, path, log) // refuses a file with group or other access
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if got := pragma(t, db.Reader(), "auto_vacuum"); got != "2" {
		t.Fatalf("auto_vacuum = %s after, want 2 (incremental)", got)
	}
	if got := pragma(t, db.Reader(), "journal_mode"); got != "wal" {
		t.Fatalf("journal_mode = %s, want wal", got)
	}
	var n int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM x`).Scan(&n); err != nil || n != 5100 {
		t.Fatalf("%d rows %v, want the 5100 rows kept", n, err)
	}
	err = db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM x WHERE rowid <= 4000`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `PRAGMA incremental_vacuum`) // the delete frees well over a tenth of the file
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := pragma(t, db.Reader(), "freelist_count"); got != "0" {
		t.Fatalf("freelist_count = %s after incremental_vacuum, want 0: the converted file does not shrink", got)
	}
	if converted, err := store.MakeIncremental(ctx, filepath.Join(t.TempDir(), "none.db"), log); err != nil || converted {
		t.Fatalf("a missing file: %v, %v; want nothing done", converted, err)
	}
	again := filepath.Join(t.TempDir(), "again.db")
	if err := copyFile(path, again); err != nil {
		t.Fatal(err)
	}
	if converted, err := store.MakeIncremental(ctx, again, log); err != nil || converted {
		t.Fatalf("an incremental file: %v, %v; want nothing done", converted, err)
	}
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from) //nolint:gosec // a test file in a temporary directory
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o600) //nolint:gosec // a test file in a temporary directory
}
