// Package store opens the SQLite database (WAL, one writer plus a reader pool),
// runs module migrations and provides the transaction helper every write goes through
// (docs/DATA_MODEL.md section 6 and 7). Pure Go driver (modernc.org/sqlite), no cgo.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pressly/goose/v3"
	"modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

// DB is the application database: one writer connection and a pool of read-only connections.
type DB struct {
	w    *sql.DB
	r    *sql.DB
	path string // absolute path of the database file
	log  *slog.Logger
	// frozen makes every later Write fail: the factory reset sets it inside its own transaction, so nothing (a job, a request) can
	// write between the wipe and the process stopping. It is not a lock for normal use.
	frozen atomic.Bool

	hookMu sync.Mutex
	hooks  map[*sql.Tx][]func() // AfterCommit: run once the transaction committed, dropped when it rolls back

	rows   rowWatch    // WatchRows
	health writeHealth // Failing
}

// ErrFrozen is what Write answers while the database is frozen.
var ErrFrozen = errors.New("store: the database is frozen: the box is being reset")

// Freeze makes every Write that starts after the current one commits fail with ErrFrozen. Call it from inside a Write callback; if
// that transaction then fails to commit, call Unfreeze.
func (db *DB) Freeze() { db.frozen.Store(true) }

// Unfreeze undoes Freeze.
func (db *DB) Unfreeze() { db.frozen.Store(false) }

// Open opens the database at path. A missing file is created with mode 0600; an existing file
// with any group or other permission bit is refused (it holds audit data and encrypted secrets).
// The parent directory must exist. log must not be nil.
func Open(ctx context.Context, path string, log *slog.Logger) (*DB, error) {
	return open(ctx, path, log, false)
}

// OpenIncremental is Open for a database whose rows come and go in bulk (logs.db): a file it creates gets auto_vacuum =
// INCREMENTAL, so "PRAGMA incremental_vacuum" can hand the pages that deletes freed back to the filesystem a little at a time,
// without a VACUUM that rewrites the whole file and holds the writer for minutes. SQLite only takes the setting before the first
// table: a file that already has tables keeps the mode it was made with (incremental_vacuum is then a no-op) until MakeIncremental
// converts it.
func OpenIncremental(ctx context.Context, path string, log *slog.Logger) (*DB, error) {
	return open(ctx, path, log, true)
}

func open(ctx context.Context, path string, log *slog.Logger, incremental bool) (*DB, error) {
	if path == "" {
		return nil, errors.New("store: open: empty path")
	}
	if log == nil {
		return nil, errors.New("store: open: nil logger")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: resolve path: %w", err)
	}
	if err := ensurePrivateFile(abs); err != nil {
		return nil, err
	}
	w, err := openPool(abs, true, incremental)
	if err != nil {
		return nil, fmt.Errorf("store: open writer: %w", err)
	}
	w.SetMaxOpenConns(1)
	if err := verifyWAL(ctx, w); err != nil {
		_ = w.Close()
		return nil, err
	}
	r, err := openPool(abs, false, false)
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("store: open reader: %w", err)
	}
	if err := r.PingContext(ctx); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, fmt.Errorf("store: ping reader: %w", err)
	}
	return &DB{w: w, r: r, path: abs, log: log}, nil
}

// ensurePrivateFile creates path with mode 0600 if it does not exist, and otherwise refuses a
// file that is not a regular file or is accessible to group or others. SQLite gives the -wal and
// -shm files the mode of the main file.
func ensurePrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path comes from configuration, not from a request
	if err == nil {
		if err := f.Close(); err != nil {
			return fmt.Errorf("store: create database file: %w", err)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("store: create database file: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("store: stat database file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("store: %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("store: database file %s has mode %#o; group and other access must be off (chmod 600)", path, perm)
	}
	return nil
}

func openPool(abs string, writer, incremental bool) (*sql.DB, error) {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	if incremental { // before journal_mode, and before any table: SQLite ignores it on a file that has tables
		q.Add("_pragma", "auto_vacuum(2)")
	}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	if writer {
		q.Set("_txlock", "immediate") // BEGIN IMMEDIATE: take the write lock up front, no upgrade deadlocks
		q.Add("_pragma", fmt.Sprintf("journal_size_limit(%d)", walKeepBytes))
	} else {
		q.Set("mode", "ro") // read-only at the file level: even PRAGMA query_only=0 cannot enable writes
		q.Add("_pragma", "query_only(1)")
		// Readers do the big scans (catalogue, findings), so each connection gets a bigger page cache than SQLite's 2 MB default,
		// memory-mapped reads (the mapped pages are the OS file cache, shared by all connections and reclaimable) and in-memory
		// temp b-trees for sorts and group-bys.
		q.Add("_pragma", fmt.Sprintf("cache_size(-%d)", readerCacheKiB))
		q.Add("_pragma", fmt.Sprintf("mmap_size(%d)", readerMmapBytes))
		q.Add("_pragma", "temp_store(2)")
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: q.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	if !writer {
		// A closed connection takes its page cache with it, so keep a few open (database/sql keeps 2 by default and closes the
		// rest as soon as they are returned) and let them go after a quiet spell. There is deliberately no open-connection cap:
		// some read paths hold a reader connection while asking the pool for a second one, and a cap could deadlock them (TestReaderPoolServesNestedReadsWithoutACap).
		db.SetMaxIdleConns(ReaderIdleConns)
		db.SetConnMaxIdleTime(readerIdleTime)
	}
	return db, nil
}

// Reader pool sizing. The mmap window is shared file cache, which the system takes back when it needs memory: it is as large as SQLite
// allows (2 GB), so that every page of a box's database is read from it. Page cache = readerCacheKiB per open connection, for what the
// window does not hold (the write-ahead log, a database past 2 GB): memory of the process that Go does not count (cmd/vedette
// fitMemory). With a window of 256 MB, 40 connections of an 800 MB database held 360 MB of copied pages. Connections beyond
// ReaderIdleConns close when returned. Note that a disk I/O error or an outside truncation of the file under a mapping is a SIGBUS
// (the process dies and the service manager restarts it) instead of an SQLite error.
const (
	readerCacheKiB  = 16 * 1024
	readerMmapBytes = 2<<30 - 64<<10 // SQLITE_MAX_MMAP_SIZE
	readerIdleTime  = 5 * time.Minute
)

// walKeepBytes is how large the write-ahead log's file stays once its content is in the database file. A read that lasts while a feed
// loads makes the log grow by all that is written meanwhile (hundreds of MB on a new box), and SQLite otherwise keeps the file at its
// largest for good.
const walKeepBytes = 64 << 20

// ReaderIdleConns is how many connections the reader pool keeps open between reads. A read that finds them all busy opens a new
// connection, which is closed again when it is returned: opening one applies the DSN pragmas and parses the whole schema, and its page
// cache is lost. Code that starts many reads at once (the event bus) keeps its share of the pool below this number.
const ReaderIdleConns = 4

// verifyWAL reads the journal mode back: a DSN pragma that the driver ignored must not go unnoticed.
func verifyWAL(ctx context.Context, w *sql.DB) error {
	var mode string
	if err := w.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("store: read journal_mode: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("store: journal_mode is %q, want wal", mode)
	}
	return nil
}

// Close closes both pools.
func (db *DB) Close() error {
	return errors.Join(db.r.Close(), db.w.Close())
}

// Reader returns the read-only pool. Writes through it fail (query_only).
func (db *DB) Reader() *sql.DB { return db.r }

// RequestWriteWait is how long a request waits for the writer connection before it is refused with ErrBusy. The HTTP
// servers set it on every request context with LimitWriteWait; jobs and other background work wait on their own context. (BEGIN
// IMMEDIATE may then still wait up to the busy_timeout of 5 s if another process held the file's write lock; nothing in the
// box does that in normal running.)
const RequestWriteWait = 5 * time.Second

// SlowWrite is the time holding the writer past which Write logs a warning with its caller: every other write waits
// that long.
const SlowWrite = time.Second

// ErrBusy is what Write answers when ctx carries a write wait limit (LimitWriteWait) and the writer stayed taken by another
// transaction for that long. Nothing was written. The HTTP layer answers it with 503 server_busy and Retry-After.
var ErrBusy = errors.New("store: the database writer is busy")

type waitKey struct{}

type waitLimit struct {
	d    time.Duration
	done <-chan struct{} // of the request: once it is closed, the limit no longer applies
}

// LimitWriteWait returns ctx with a limit of d on the time a Write waits for the writer connection; past it Write answers
// ErrBusy. The limit binds only while the request behind ctx is live: a context made with Detach waits on its own (its own
// deadline, if it has one), and so does any write once the request has ended, also one that was already waiting.
func LimitWriteWait(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, waitKey{}, waitLimit{d: d, done: ctx.Done()})
}

// writeWait is the wait limit in force for ctx, if any, and the Done channel of its request.
func writeWait(ctx context.Context) (waitLimit, bool) {
	l, ok := ctx.Value(waitKey{}).(waitLimit)
	if !ok || l.d <= 0 {
		return waitLimit{}, false
	}
	select {
	case <-l.done: // nil (never closes) for a request context that cannot be cancelled: the limit stays
		return waitLimit{}, false
	default:
		return l, true
	}
}

// Detach returns a context that keeps the values of ctx but is not cancelled by it and carries no write wait limit: work that
// must happen even if the caller leaves (a record to keep, a background job) waits for the writer on its own deadline, never on
// the short limit of the request that started it. Use it instead of context.WithoutCancel in any code that writes through the
// store (forbidigo enforces this); wrap it with context.WithTimeout for a deadline of its own.
func Detach(ctx context.Context) context.Context {
	return LimitWriteWait(context.WithoutCancel(ctx), 0)
}

var errWaitLimit = errors.New("store: write wait limit")

// writer takes the single writer connection, within the wait limit of ctx when one is in force.
func (db *DB) writer(ctx context.Context) (*sql.Conn, error) {
	l, limited := writeWait(ctx)
	if !limited {
		c, err := db.w.Conn(ctx)
		if err != nil {
			return nil, fmt.Errorf("store: begin: %w", err)
		}
		return c, nil
	}
	// The context only bounds the wait for the connection: sql.Conn does not keep it. At the limit the wait is cut only if the
	// request is still live; a request that ended while this write waited leaves it waiting on ctx alone.
	wctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	t := time.AfterFunc(l.d, func() {
		select {
		case <-l.done:
		default:
			cancel(errWaitLimit)
		}
	})
	defer t.Stop()
	c, err := db.w.Conn(wctx)
	if err == nil {
		return c, nil
	}
	if ctx.Err() == nil && errors.Is(context.Cause(wctx), errWaitLimit) {
		mod, fn := caller()
		db.log.WarnContext(ctx, "store: request refused, the database writer stayed busy", "module", mod, "caller", fn, "waited", l.d)
		return nil, ErrBusy
	}
	return nil, fmt.Errorf("store: begin: %w", err)
}

const repoPrefix = "github.com/knt048/vedette/"

// caller names the function that called Write (the frame below the last (*DB).Write on the stack, so also during a panic
// unwinding through Write) and its module: "feeds" for modules/feeds, else the package path in the repository ("core/jobs").
// Only names, never arguments.
func caller() (module, fn string) {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	next := false
	for {
		f, more := frames.Next()
		switch {
		case f.Function == repoPrefix+"core/store.(*DB).Write":
			next = true
		case next:
			next = false
			fn = f.Function
		}
		if !more {
			break
		}
	}
	pkg := fn
	if i := strings.LastIndex(pkg, "/"); i >= 0 {
		if j := strings.Index(pkg[i:], "."); j >= 0 {
			pkg = pkg[:i+j]
		}
	}
	return strings.TrimPrefix(strings.TrimPrefix(pkg, repoPrefix), "modules/"), fn
}

// Write runs fn in a BEGIN IMMEDIATE transaction on the single writer connection.
// It commits only when fn returns nil. On an error, a panic (re-raised) or runtime.Goexit
// (t.FailNow in a test) the transaction is rolled back, so the writer connection is never leaked.
// When ctx carries a wait limit (LimitWriteWait) and the writer stays taken past it, Write answers ErrBusy without running fn.
// A transaction that holds the writer longer than SlowWrite is logged with its caller (no SQL, no values).
// Once it committed it tells the WatchRows watchers what it changed, then runs the AfterCommit functions.
func (db *DB) Write(ctx context.Context, fn func(tx *sql.Tx) error) (result error) {
	conn, err := db.writer(ctx)
	if err != nil {
		return err
	}
	defer func() { db.noteWrite(result) }()
	start := time.Now()
	var after []func() // AfterCommit's functions of a committed transaction: run once the writer is back in the pool
	defer func() {
		for _, f := range after {
			f()
		}
	}()
	defer func() { // runs after the commit or the rollback below, also on a panic
		_ = conn.Close() // back to the pool
		if held := time.Since(start); held > SlowWrite {
			mod, fn := caller()
			db.log.WarnContext(ctx, "store: a write transaction held the database writer", "module", mod, "caller", fn, "held", held.Round(time.Millisecond))
		}
	}()
	rb, err := db.beginRows(conn) // nil while nobody watches
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer rb.close() // before the writer goes back to the pool
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	if db.frozen.Load() { // checked with the write lock held: a writer that queued behind the purge lands here
		db.rollback(ctx, tx)
		return ErrFrozen
	}
	defer db.takeHooks(tx) // a rolled-back transaction drops what AfterCommit registered
	committed := false
	defer func() {
		if committed {
			return
		}
		p := recover() // nil on a normal error return and on Goexit
		db.rollback(ctx, tx)
		if p != nil {
			panic(p)
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if rb != nil {
		db.rowsBeforeCommit(ctx, conn, tx, rb)
	}
	if err := tx.Commit(); err != nil {
		db.rowsCommitted(conn, rb, true)
		return fmt.Errorf("store: commit: %w", err)
	}
	committed = true
	after = db.takeHooks(tx) // taken first: they still run if a watcher panics
	db.rowsCommitted(conn, rb, false)
	return nil
}

// AfterCommit registers fn to run once tx, a transaction of Write on db, has committed; when it rolls back fn never runs. fn runs on
// Write's goroutine before Write returns, after the writer is back in the pool (core/events wakes its subscribers with it).
func (db *DB) AfterCommit(tx *sql.Tx, fn func()) {
	db.hookMu.Lock()
	defer db.hookMu.Unlock()
	if db.hooks == nil {
		db.hooks = map[*sql.Tx][]func(){}
	}
	db.hooks[tx] = append(db.hooks[tx], fn)
}

// takeHooks removes and returns the AfterCommit functions of tx.
func (db *DB) takeHooks(tx *sql.Tx) []func() {
	db.hookMu.Lock()
	defer db.hookMu.Unlock()
	fns := db.hooks[tx]
	delete(db.hooks, tx)
	return fns
}

// rollback ends a transaction that is not committed. A rollback that finds no transaction is not a failure: SQLite has already rolled
// it back itself, which it does when a statement is interrupted (the driver interrupts it when ctx ends, so every write cut by a
// shutdown can land here) and on some I/O errors, and its documentation says the ROLLBACK that follows then fails with no harm
// (https://www.sqlite.org/lang_transaction.html, "Response To Errors Within A Transaction"). Whether that ROLLBACK reaches SQLite or
// database/sql's own rollback on the end of ctx gets there first (sql.ErrTxDone) is a race; either way nothing is left half-written.
func (db *DB) rollback(ctx context.Context, tx *sql.Tx) { db.logRollback(ctx, tx.Rollback()) }

// logRollback logs what a rollback answered: nothing for a success or a transaction database/sql had already ended, debug for one SQLite
// had already rolled back, ERROR for anything else (another SQLITE_ERROR included).
func (db *DB) logRollback(ctx context.Context, err error) {
	switch {
	case err == nil || errors.Is(err, sql.ErrTxDone):
	case isNoTransaction(err):
		db.log.DebugContext(ctx, "rollback: SQLite had already rolled the transaction back", "error", err)
	default:
		db.log.ErrorContext(ctx, "rollback failed", "error", err)
	}
}

// sqliteError is SQLITE_ERROR, the code of "cannot rollback - no transaction is active".
const sqliteError = 1

// isNoTransaction reports the driver's error for a ROLLBACK with no transaction active.
func isNoTransaction(err error) bool {
	var se *sqlite.Error
	return errors.As(err, &se) && se.Code() == sqliteError && strings.Contains(se.Error(), "no transaction is active")
}

// ErrDamaged is a database that SQLite's own check finds broken.
var ErrDamaged = errors.New("store: the database is damaged")

// Check runs PRAGMA integrity_check and foreign_key_check (DATA_MODEL section 6 rule 7).
func (db *DB) Check(ctx context.Context) error {
	if err := db.pragmaCheck(ctx, "integrity_check"); err != nil {
		return err
	}
	return db.foreignKeyCheck(ctx)
}

// readAheadMax is how much of a database file ReadAhead reads: what the file cache of the smallest container (2 GB) can hold beside the
// process.
const readAheadMax = 1 << 30

// ReadAhead reads the database file at path from its start to its end, so that its pages are in the system's file cache. QuickCheck and
// the first pages people open read all over the file: after a reboot a disk answers them a page at a time (the check of an 800 MB
// database took 19 s on a SATA SSD and more than 5 minutes on a hard disk), while the whole file read in order takes seconds (3 s and
// 7 s). Call it before Open: closing a file that is open as a database in the same process drops SQLite's locks on it. A failure is
// left to the reader that needs the page.
func ReadAhead(ctx context.Context, path string) {
	f, err := os.Open(path) //nolint:gosec // path comes from configuration, not from a request
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 1<<20)
	for left := readAheadMax; left > 0 && ctx.Err() == nil; {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		left -= n
	}
}

// QuickCheck runs PRAGMA quick_check (at most 20 problems): the structure of every page and index, without the slow comparison of
// index contents. The process runs it at start, before the migrations (INV-32): a damaged database is refused (ErrDamaged), so the
// program stops instead of writing on top of the damage. ReadAhead first makes it quick.
func (db *DB) QuickCheck(ctx context.Context) error { return db.pragmaCheck(ctx, "quick_check(20)") }

func (db *DB) pragmaCheck(ctx context.Context, pragma string) error {
	name, _, _ := strings.Cut(pragma, "(")
	rows, err := db.r.QueryContext(ctx, "PRAGMA "+pragma)
	if err != nil {
		return fmt.Errorf("store: %s: %w", name, err)
	}
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: %s: %w", name, err)
		}
		if line != "ok" {
			problems = append(problems, line)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("store: %s: %w", name, err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s failed: %s", ErrDamaged, name, strings.Join(problems, "; "))
	}
	return nil
}

func (db *DB) foreignKeyCheck(ctx context.Context) error {
	rows, err := db.r.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("store: foreign_key_check: %w", err)
	}
	violations := 0
	for rows.Next() {
		violations++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("store: foreign_key_check: %w", err)
	}
	if violations > 0 {
		return fmt.Errorf("store: foreign_key_check: %d violating rows", violations)
	}
	return nil
}

// SnapshotTo writes a consistent, self-contained copy of the database to path with VACUUM INTO: one file, no
// -wal or -shm (the copy is one read transaction, so the data is one moment). It runs on its own short-lived
// connection, opened read-only at the file level but without query_only (VACUUM INTO only reads the source),
// so on the WAL database the copy is a reader and writes made by others go on while it runs. path is created
// here with mode 0600 and must not exist; the caller owns the directory around it.
func (db *DB) SnapshotTo(ctx context.Context, path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is built by the caller from its own data directory
	if err != nil {
		return fmt.Errorf("store: snapshot: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("store: snapshot: %w", err)
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	src, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: db.path, RawQuery: q.Encode()}).String())
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("store: snapshot: %w", err)
	}
	defer func() { _ = src.Close() }()
	src.SetMaxOpenConns(1)
	if _, err := src.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("store: snapshot: %w", err)
	}
	return nil
}

// Compact rewrites the database file without its free pages and truncates the write-ahead log, so rows that were
// deleted are no longer in the bytes on disk (the factory reset). It is VACUUM on the writer connection, outside
// a transaction, so it waits for the writer like any write. A reader that is still open holds the truncate back: the log
// is then shortened at its next checkpoint, and that is not an error.
func (db *DB) Compact(ctx context.Context) error {
	if _, err := db.w.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("store: compact: %w", err)
	}
	if _, err := db.w.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("store: compact: %w", err)
	}
	return nil
}

// Size is the space the database takes on disk: the main file and the write-ahead log. A VACUUM INTO copy is
// never bigger than this.
func (db *DB) Size() (int64, error) {
	var total int64
	for _, name := range []string{db.path, db.path + "-wal"} {
		info, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("store: size: %w", err)
		}
		total += info.Size()
	}
	return total, nil
}

var migrationTableRE = regexp.MustCompile(`^core_migration_[a-z][a-z0-9_]{0,40}$`)

// SchemaVersions reports the highest applied migration of every module as "module=version,..." sorted by
// module, in the grammar of the backup manifest (docs/specs/host-api.md 6.11): the module is the part of the
// goose table name after core_migration_ (a module id has hyphens, the table has underscores).
func (db *DB) SchemaVersions(ctx context.Context) (string, error) { return SchemaVersionsOf(ctx, db.r) }

// SchemaVersionsOf is SchemaVersions of any database handle: a backup a person uploaded is read with it before it is
// restored, so a backup made by a newer Vedette is refused with words instead of a core that does not start.
func SchemaVersionsOf(ctx context.Context, q *sql.DB) (string, error) {
	rows, err := q.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type = 'table' AND name GLOB 'core_migration_*' ORDER BY name")
	if err != nil {
		return "", fmt.Errorf("store: list migration tables: %w", err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			_ = rows.Close()
			return "", fmt.Errorf("store: list migration tables: %w", err)
		}
		tables = append(tables, n)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return "", fmt.Errorf("store: list migration tables: %w", err)
	}
	var pairs []string
	for _, t := range tables {
		if !migrationTableRE.MatchString(t) {
			continue // not a goose table of ours
		}
		var v sql.NullInt64
		// t matched migrationTableRE: lower-case letters, digits and underscores, safe to quote as an identifier.
		if err := q.QueryRowContext(ctx, `SELECT max(version_id) FROM "`+t+`" WHERE is_applied`).Scan(&v); err != nil {
			return "", fmt.Errorf("store: read %s: %w", t, err)
		}
		if v.Valid && v.Int64 > 0 {
			pairs = append(pairs, fmt.Sprintf("%s=%d", strings.TrimPrefix(t, "core_migration_"), v.Int64))
		}
	}
	return strings.Join(pairs, ","), nil
}

// SchemaObjectsOf reports the triggers, views and virtual tables of a database, "type name" -> its SQL with runs of white space
// made one space. They are the objects that run code of the file's own when the database is used: a backup a person uploads must
// have exactly the ones this software's migrations make.
func SchemaObjectsOf(ctx context.Context, q *sql.DB) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT type, name, coalesce(sql, '') FROM sqlite_master WHERE type IN ('trigger', 'view') OR (type = 'table' AND sql LIKE 'CREATE VIRTUAL%')`)
	if err != nil {
		return nil, fmt.Errorf("store: list schema objects: %w", err)
	}
	out := map[string]string{}
	for rows.Next() {
		var typ, name, text string
		if err := rows.Scan(&typ, &name, &text); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("store: list schema objects: %w", err)
		}
		out[typ+" "+name] = strings.Join(strings.Fields(text), " ")
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("store: list schema objects: %w", err)
	}
	return out, nil
}

var moduleRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ErrMigration is wrapped by migration failures caused by bad input (module id, Down sections).
var ErrMigration = errors.New("store: invalid migration")

// Migrate applies the pending migrations of one module. The version table is
// core_migration_<module>. Migrations are forward-only: a file with a Down section is refused.
// Running it again changes nothing.
func Migrate(ctx context.Context, db *DB, module string, fsys fs.FS) error {
	return migrate(ctx, db, module, fsys, -1)
}

// MigrateTo is Migrate up to version (inclusive): the schema a module had at that version. A backup a person uploads is compared
// with the schema objects this software's migrations make at the backup's own versions.
func MigrateTo(ctx context.Context, db *DB, module string, fsys fs.FS, version int64) error {
	return migrate(ctx, db, module, fsys, version)
}

func migrate(ctx context.Context, db *DB, module string, fsys fs.FS, upTo int64) error {
	if !moduleRE.MatchString(module) {
		return fmt.Errorf("%w: module id %q must match %s", ErrMigration, module, moduleRE)
	}
	if err := rejectDown(fsys); err != nil {
		return err
	}
	table := "core_migration_" + strings.ReplaceAll(module, "-", "_")
	p, err := goose.NewProvider(goose.DialectSQLite3, db.w, fsys, goose.WithTableName(table))
	if err != nil {
		return fmt.Errorf("store: migrate %s: %w", module, err)
	}
	var results []*goose.MigrationResult
	if upTo < 0 {
		results, err = p.Up(ctx)
	} else {
		results, err = p.UpTo(ctx, upTo)
	}
	for _, r := range results {
		db.log.InfoContext(ctx, "migration applied", "module", module, "version", r.Source.Version,
			"file", r.Source.Path, "duration", r.Duration.Round(time.Millisecond))
	}
	if err != nil {
		return fmt.Errorf("store: migrate %s: %w", module, err)
	}
	return nil
}

func rejectDown(fsys fs.FS) error {
	return fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("store: scan migrations: %w", err)
		}
		if d.IsDir() || !strings.HasSuffix(name, ".sql") {
			return nil
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("store: scan migrations: %w", err)
		}
		if downRE.Match(b) {
			return fmt.Errorf("%w: %s has a Down section (forward-only, DATA_MODEL section 6)", ErrMigration, name)
		}
		return nil
	})
}

var downRE = regexp.MustCompile(`(?mi)^\s*--\s*\+goose\s+down\b`)

var idEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

var idPrefixRE = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)

// NewID returns "<prefix>-<26 lowercase base32 chars>" from 16 random bytes; it matches ^[\w.-]{1,96}$.
// prefix must match ^[a-z][a-z0-9]{0,31}$; anything else is a programming error and panics.
func NewID(prefix string) string {
	if !idPrefixRE.MatchString(prefix) {
		panic("store: NewID: invalid prefix " + prefix)
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	return prefix + "-" + strings.ToLower(idEncoding.EncodeToString(b))
}

// FormatTS formats t as UTC ISO-8601 with milliseconds and a Z suffix (DATA_MODEL section 1).
func FormatTS(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// Extended SQLite result codes for a violated UNIQUE constraint and PRIMARY KEY.
const (
	sqliteConstraintPrimaryKey = 1555
	sqliteConstraintUnique     = 2067
)

// IsUniqueViolation reports whether err is the driver's error for a UNIQUE or PRIMARY KEY constraint
// (two writers inserting the same key), so callers can answer 409 instead of 500.
func IsUniqueViolation(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	return se.Code() == sqliteConstraintUnique || se.Code() == sqliteConstraintPrimaryKey
}

// SQLite primary result codes of a write that may succeed when tried again: the database busy or locked, the disk full, an I/O error,
// no memory.
const (
	sqliteBusy   = 5
	sqliteLocked = 6
	sqliteNoMem  = 7
	sqliteIOErr  = 10
	sqliteFull   = 13
)

// IsTransient reports whether err may go away when the same work is tried again: a deadline or a cancellation, the writer busy or
// frozen, or SQLite's busy, locked, full, I/O or out-of-memory errors. Any other error (bad data, a missing row, a bug) comes back.
func IsTransient(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, ErrBusy) || errors.Is(err, ErrFrozen) {
		return true
	}
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code() & 0xff {
	case sqliteBusy, sqliteLocked, sqliteNoMem, sqliteIOErr, sqliteFull:
		return true
	}
	return false
}

// ModuleSince is when the module's tables were first made in this database: the time of its first migration (goose's own stamp,
// kept by a backup and its restore). A reader of a history (a trend of the last days) starts there, not before the module kept
// anything. Zero when the module has no migration table.
func (db *DB) ModuleSince(ctx context.Context, module string) (time.Time, error) {
	t := "core_migration_" + strings.ReplaceAll(module, "-", "_")
	if !migrationTableRE.MatchString(t) {
		return time.Time{}, fmt.Errorf("store: module since: bad module %q", module)
	}
	var has int
	if err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&has); err != nil {
		return time.Time{}, fmt.Errorf("store: module since: %w", err)
	}
	if has == 0 {
		return time.Time{}, nil
	}
	var s sql.NullString
	// t matched migrationTableRE: lower-case letters, digits and underscores, safe to quote as an identifier.
	if err := db.r.QueryRowContext(ctx, `SELECT strftime('%Y-%m-%dT%H:%M:%SZ', min(tstamp)) FROM "`+t+`"`).Scan(&s); err != nil {
		return time.Time{}, fmt.Errorf("store: module since: %w", err)
	}
	if !s.Valid || s.String == "" {
		return time.Time{}, nil
	}
	at, err := time.Parse(time.RFC3339, s.String)
	if err != nil {
		return time.Time{}, fmt.Errorf("store: module since: %w", err)
	}
	return at, nil
}
