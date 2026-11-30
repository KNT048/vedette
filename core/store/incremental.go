package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// MakeIncremental converts the database file at path to auto_vacuum = INCREMENTAL once, when it was made before it was opened with
// OpenIncremental (SQLite only takes the setting before the first table, or through a VACUUM), so that incremental_vacuum can hand the
// pages of deleted rows back to the filesystem. Call it before the file is opened: nothing else may have it open.
//
// It asks for INCREMENTAL on its own connection and copies the file with VACUUM INTO a file next to it (in the data directory: an
// in-place VACUUM builds its copy in the temporary directory, a small tmpfs in the container), checks the copy and renames it over the
// file. The write-ahead log is emptied first and must be gone after the connection closes, so no frame of the old file can be read
// into the new one. It only runs when the filesystem has room for the copy (roomToConvert); otherwise it logs a warning and leaves the
// file for the next start. Until the rename, the file is untouched: an error or a crash costs only the attempt. A missing file, or one
// already incremental, is left as it is. It logs the start, the end and how long it took.
//
// A copy left by an attempt that was cut (a kill, a power loss) is removed first, whatever happens next. ctx bounds the copy: the
// caller gives it a deadline. When ctx ends during the copy (SQLite interrupts VACUUM INTO), the copy is removed, the file is left as it
// is and a marker (SkippedSuffix, holding the time and the size) is written next to it: later starts leave the file as it is instead
// of spending the same time again at every start.
func MakeIncremental(ctx context.Context, path string, log *slog.Logger) (converted bool, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, fmt.Errorf("store: make incremental: %w", err)
	}
	tmp := abs + ".incremental"
	if err := removeCopy(tmp); err != nil {
		return false, err
	}
	size, err := fileAndWALSize(abs)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: make incremental: %w", err)
	}
	src, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: abs, RawQuery: url.Values{"_pragma": {"busy_timeout(5000)"}}.Encode()}).String())
	if err != nil {
		return false, fmt.Errorf("store: make incremental: %w", err)
	}
	defer func() { _ = src.Close() }()
	src.SetMaxOpenConns(1)
	var mode, objects int
	if err := src.QueryRowContext(ctx, `SELECT a.auto_vacuum, (SELECT count(*) FROM sqlite_schema) FROM pragma_auto_vacuum() a`).Scan(&mode, &objects); err != nil {
		return false, fmt.Errorf("store: make incremental: reading auto_vacuum: %w", err)
	}
	if mode == 2 {
		return false, nil
	}
	if _, err := os.Stat(abs + SkippedSuffix); err == nil {
		log.InfoContext(ctx, "store: the database stays as it is: an earlier start could not make it incremental in time", "file", filepath.Base(abs), "marker", filepath.Base(abs)+SkippedSuffix)
		return false, nil
	}
	free, _, err := DiskSpace(filepath.Dir(abs))
	if err != nil {
		return false, fmt.Errorf("store: make incremental: %w", err)
	}
	if !roomToConvert(size, free) {
		log.WarnContext(ctx, "store: not enough free disk space to make the database incremental; it is tried again at the next start", "file", filepath.Base(abs), "bytes", size, "free", free)
		return false, nil
	}
	start := time.Now()
	log.InfoContext(ctx, "store: making the database incremental (a one-time copy)", "file", filepath.Base(abs), "bytes", size)
	if err := copyIncremental(ctx, src, tmp); err != nil {
		_ = removeCopy(tmp)
		if ctx.Err() != nil {
			note := fmt.Sprintf("%s %d\n", time.Now().UTC().Format(time.RFC3339), size)
			if werr := os.WriteFile(abs+SkippedSuffix, []byte(note), 0o600); werr != nil { //nolint:gosec // the database path of the caller's data directory plus a suffix
				err = errors.Join(err, werr)
			}
			log.WarnContext(ctx, "store: making the database incremental took too long; it stays as it is and is not tried again", "file", filepath.Base(abs), "bytes", size, "after", time.Since(start).Round(time.Millisecond))
		}
		return false, err
	}
	if err := src.Close(); err != nil { // the last connection: SQLite checkpoints and removes the write-ahead log
		_ = removeCopy(tmp)
		return false, fmt.Errorf("store: make incremental: %w", err)
	}
	if err := checkCopy(ctx, tmp, objects); err != nil {
		_ = removeCopy(tmp)
		return false, err
	}
	if info, err := os.Stat(abs + "-wal"); err == nil && info.Size() > 0 {
		_ = removeCopy(tmp)
		return false, errors.New("store: make incremental: the write-ahead log was not emptied; the file is left as it is")
	}
	if err := syncFile(tmp); err != nil {
		_ = removeCopy(tmp)
		return false, err
	}
	if err := os.Rename(tmp, abs); err != nil {
		_ = removeCopy(tmp)
		return false, fmt.Errorf("store: make incremental: %w", err)
	}
	for _, f := range []string{abs + "-wal", abs + "-shm"} { // empty ones of the old file
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true, fmt.Errorf("store: make incremental: %w", err)
		}
	}
	if err := syncFile(filepath.Dir(abs)); err != nil {
		return true, err
	}
	log.InfoContext(ctx, "store: the database is incremental now", "file", filepath.Base(abs), "took", time.Since(start).Round(time.Millisecond))
	return true, nil
}

// SkippedSuffix names the marker MakeIncremental writes next to a file it could not convert in time: while it is there, the file is left
// as it is.
const SkippedSuffix = ".incremental-skipped"

// removeCopy removes a copy MakeIncremental made (or left when it was cut) and the journal files SQLite may have made for it.
func removeCopy(tmp string) error {
	for _, f := range []string{tmp, tmp + "-journal", tmp + "-wal", tmp + "-shm"} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("store: make incremental: removing a copy: %w", err)
		}
	}
	return nil
}

// roomToConvert says whether a filesystem with free bytes has room for the copy MakeIncremental makes of a file of size bytes: the size
// and a fifth more, and 1 GB that stays free.
func roomToConvert(size, free int64) bool { return free >= size+size/5+1_000_000_000 }

func fileAndWALSize(abs string) (int64, error) {
	info, err := os.Stat(abs)
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if wal, err := os.Stat(abs + "-wal"); err == nil {
		size += wal.Size()
	}
	return size, nil
}

// copyIncremental writes an incremental copy of the database of src to tmp, created first with mode 0600 like every database file.
func copyIncremental(ctx context.Context, src *sql.DB, tmp string) error {
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // tmp is the database path of the caller's data directory plus a suffix
	if err != nil {
		return fmt.Errorf("store: make incremental: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("store: make incremental: %w", err)
	}
	conn, err := src.Conn(ctx) // one connection: the auto_vacuum it asks for is what its VACUUM INTO writes
	if err != nil {
		return fmt.Errorf("store: make incremental: %w", err)
	}
	defer func() { _ = conn.Close() }()
	for _, q := range []string{"PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA auto_vacuum = INCREMENTAL"} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("store: make incremental: %s: %w", q, err)
		}
	}
	if _, err := conn.ExecContext(ctx, "VACUUM INTO ?", tmp); err != nil {
		return fmt.Errorf("store: make incremental: copying: %w", err)
	}
	return nil
}

// checkCopy reads the copy back: incremental, with as many schema objects as the file it was made from.
func checkCopy(ctx context.Context, tmp string, objects int) error {
	q := url.Values{}
	q.Set("mode", "ro")
	c, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: tmp, RawQuery: q.Encode()}).String())
	if err != nil {
		return fmt.Errorf("store: make incremental: %w", err)
	}
	defer func() { _ = c.Close() }()
	var mode, n int
	if err := c.QueryRowContext(ctx, `SELECT a.auto_vacuum, (SELECT count(*) FROM sqlite_schema) FROM pragma_auto_vacuum() a`).Scan(&mode, &n); err != nil {
		return fmt.Errorf("store: make incremental: reading the copy: %w", err)
	}
	if mode != 2 || n != objects {
		return fmt.Errorf("store: make incremental: the copy has auto_vacuum %d and %d schema objects (want 2 and %d)", mode, n, objects)
	}
	return nil
}

// syncFile flushes a file or a directory to the disk.
func syncFile(path string) error {
	f, err := os.Open(path) //nolint:gosec // the database file or its directory
	if err != nil {
		return fmt.Errorf("store: make incremental: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("store: make incremental: %w", err)
	}
	return f.Close()
}
