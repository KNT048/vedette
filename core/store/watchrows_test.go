package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

// watchSchema is the schema of the WatchRows tests: a rowid table keyed by text, a WITHOUT ROWID one whose key is not its first
// column, a child that goes with its parent, a table with a second unique column (INSERT OR REPLACE), and tables nobody watches.
var watchSchema = []string{
	`CREATE TABLE cve (id TEXT PRIMARY KEY, score REAL, note TEXT)`,
	`CREATE TABLE kv (v INTEGER, k TEXT NOT NULL PRIMARY KEY) WITHOUT ROWID`,
	`CREATE TABLE ref (id INTEGER PRIMARY KEY, cve_id TEXT NOT NULL REFERENCES cve (id) ON DELETE CASCADE, url TEXT)`,
	`CREATE TABLE pkg (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, cve TEXT)`,
	`CREATE TABLE setting (name TEXT PRIMARY KEY, value TEXT)`,
	`CREATE TABLE other (id INTEGER PRIMARY KEY, x TEXT)`,
}

// openWatched opens a database with watchSchema.
func openWatched(t *testing.T) *DB {
	t.Helper()
	db, err := Open(t.Context(), filepath.Join(t.TempDir(), "w.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	run(t, db, watchSchema...)
	return db
}

// run executes stmts in one Write.
func run(t *testing.T, db *DB, stmts ...string) {
	t.Helper()
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		for _, s := range stmts {
			if _, err := tx.ExecContext(t.Context(), s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// recorder keeps the reports a watcher got.
type recorder struct {
	mu  sync.Mutex
	got []RowChanges
}

func (r *recorder) add(c RowChanges) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, c)
}

// take returns the reports so far, values sorted, and forgets them.
func (r *recorder) take() []RowChanges {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.got
	r.got = nil
	for _, c := range out {
		for t, vals := range c.Keys {
			if vals != nil {
				c.Keys[t] = slices.Sorted(slices.Values(vals))
			}
		}
	}
	return out
}

// watch registers a watcher of watch on db and makes the first Write after it, whose report is always All.
func watch(t *testing.T, db *DB, watch map[string]string) *recorder {
	t.Helper()
	r := &recorder{}
	db.WatchRows(watch, r.add)
	run(t, db, `INSERT INTO other (x) VALUES ('first')`)
	if got := r.take(); !reflect.DeepEqual(got, []RowChanges{{All: true}}) {
		t.Fatalf("first report after WatchRows: %+v, want All", got)
	}
	return r
}

func expect(t *testing.T, r *recorder, step string, want ...RowChanges) {
	t.Helper()
	if got := r.take(); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: reports %+v, want %+v", step, got, want)
	}
}

func keys(kv ...any) RowChanges {
	c := RowChanges{Keys: map[string][]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		vals, _ := kv[i+1].([]string)
		c.Keys[kv[i].(string)] = vals
	}
	return c
}

var all = RowChanges{All: true}

func TestWatchRowsInsertUpdateDelete(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"cve": "id"})

	run(t, db, `INSERT INTO cve (id, score) VALUES ('CVE-1', 1), ('CVE-2', 2)`)
	expect(t, r, "insert", keys("cve", []string{"CVE-1", "CVE-2"}))
	run(t, db, `UPDATE cve SET score = 5 WHERE id = 'CVE-1'`, `UPDATE cve SET note = 'n' WHERE id = 'CVE-1'`)
	expect(t, r, "update twice, one row", keys("cve", []string{"CVE-1"}))
	run(t, db, `UPDATE cve SET id = 'CVE-3' WHERE id = 'CVE-2'`)
	expect(t, r, "key changed: old and new", keys("cve", []string{"CVE-2", "CVE-3"}))
	run(t, db, `DELETE FROM cve WHERE id = 'CVE-1'`)
	expect(t, r, "delete", keys("cve", []string{"CVE-1"}))
	run(t, db, `DELETE FROM cve`)
	expect(t, r, "delete without WHERE", keys("cve", []string{"CVE-3"}))
	run(t, db, `INSERT INTO other (x) VALUES ('y')`, `UPDATE setting SET value = 'v'`)
	expect(t, r, "tables not watched")
}

// The key is the second column of a WITHOUT ROWID table; an upsert that updates is one update.
func TestWatchRowsWithoutRowid(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"kv": "k"})
	const upsert = `INSERT INTO kv (k, v) VALUES ('a', 1), ('b', 2) ON CONFLICT (k) DO UPDATE SET v = excluded.v + 10`
	run(t, db, upsert)
	expect(t, r, "insert", keys("kv", []string{"a", "b"}))
	run(t, db, upsert)
	expect(t, r, "upsert that updates", keys("kv", []string{"a", "b"}))
	run(t, db, `UPDATE kv SET k = 'c' WHERE k = 'a'`)
	expect(t, r, "key changed", keys("kv", []string{"a", "c"}))
	run(t, db, `INSERT OR REPLACE INTO kv (k, v) VALUES ('b', 99)`)
	expect(t, r, "replace", keys("kv", []string{"b"}))
	run(t, db, `DELETE FROM kv WHERE k = 'b'`)
	expect(t, r, "delete", keys("kv", []string{"b"}))
}

// Rows deleted by ON DELETE CASCADE are reported; two watchers of the same table by different columns each get their own key, an
// integer key in decimal; names are matched without regard to case and reported as the watcher wrote them.
func TestWatchRowsCascadeAndSeveralWatchers(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	byID := &recorder{}
	db.WatchRows(map[string]string{"REF": "ID"}, byID.add)
	byCVE := watch(t, db, map[string]string{"cve": "id", "ref": "cve_id"})
	expect(t, byID, "first", all)
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-1'), ('CVE-2')`,
		`INSERT INTO ref (id, cve_id, url) VALUES (7, 'CVE-1', 'u'), (8, 'CVE-1', 'v'), (9, 'CVE-2', 'w')`)
	expect(t, byCVE, "insert", keys("cve", []string{"CVE-1", "CVE-2"}, "ref", []string{"CVE-1", "CVE-2"}))
	expect(t, byID, "insert", keys("REF", []string{"7", "8", "9"}))

	run(t, db, `DELETE FROM cve WHERE id = 'CVE-1'`)
	expect(t, byCVE, "cascade", keys("cve", []string{"CVE-1"}, "ref", []string{"CVE-1"}))
	expect(t, byID, "cascade", keys("REF", []string{"7", "8"}))
}

// INSERT OR REPLACE deletes the row it conflicts with on another unique column: that row's key is reported too.
func TestWatchRowsInsertOrReplace(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	run(t, db, `INSERT INTO pkg (id, name, cve) VALUES (1, 'openssl', 'CVE-1')`)
	r := watch(t, db, map[string]string{"pkg": "cve"})
	run(t, db, `INSERT OR REPLACE INTO pkg (id, name, cve) VALUES (2, 'openssl', 'CVE-2')`)
	expect(t, r, "replace", keys("pkg", []string{"CVE-1", "CVE-2"}))
	run(t, db, `INSERT INTO pkg (id, name, cve) VALUES (3, 'zlib', NULL)`)
	expect(t, r, "a NULL key is skipped")
	run(t, db, `UPDATE pkg SET cve = 'CVE-3' WHERE id = 3`)
	expect(t, r, "NULL to a value", keys("pkg", []string{"CVE-3"}))
}

func TestWatchRowsWholeTable(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"setting": "", "cve": "id"})
	run(t, db, `INSERT INTO setting (name, value) VALUES ('a', '1')`)
	expect(t, r, "whole table", keys("setting", nil)) // present, with no values
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-1')`, `DELETE FROM setting`)
	expect(t, r, "both", keys("setting", nil, "cve", []string{"CVE-1"}))
}

// A Write that rolls back, by an error, a panic or runtime.Goexit, reports nothing and leaves nothing for the next one.
func TestWatchRowsRollbackReportsNothing(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"cve": "id"})
	insert := func(id string) func(tx *sql.Tx) error {
		return func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `INSERT INTO cve (id) VALUES (?)`, id)
			return err
		}
	}
	boom := errors.New("boom")
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		if err := insert("by-error")(tx); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("Write = %v", err)
	}
	func() {
		defer func() {
			if p := recover(); p != "panic" {
				t.Fatalf("recovered %v", p)
			}
		}()
		_ = db.Write(t.Context(), func(tx *sql.Tx) error {
			if err := insert("by-panic")(tx); err != nil {
				return err
			}
			panic("panic")
		})
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = db.Write(context.Background(), func(tx *sql.Tx) error {
			if err := insert("by-goexit")(tx); err != nil {
				return err
			}
			runtime.Goexit()
			return nil
		})
	}()
	<-done
	expect(t, r, "rolled back")
	run(t, db, `INSERT INTO cve (id) VALUES ('kept')`)
	expect(t, r, "next write", keys("cve", []string{"kept"}))

	// A savepoint rolled back within a committed Write: its rows are still listed (more than changed, never less).
	run(t, db, `SAVEPOINT s`, `INSERT INTO cve (id) VALUES ('undone')`, `ROLLBACK TO s`, `RELEASE s`, `INSERT INTO cve (id) VALUES ('done')`)
	expect(t, r, "savepoint", keys("cve", []string{"done", "undone"}))
}

func TestWatchRowsReportsInOrder(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"cve": "id"})
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-1')`)
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-2')`)
	expect(t, r, "two writes", keys("cve", []string{"CVE-1"}), keys("cve", []string{"CVE-2"}))
}

// The report comes after the commit (a reader already sees the rows) and before the Write's AfterCommit functions run.
func TestWatchRowsReportBeforeAfterCommit(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	var order []string
	var seen int
	db.WatchRows(map[string]string{"cve": "id"}, func(c RowChanges) {
		if c.All {
			return
		}
		order = append(order, "report")
		if err := db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM cve WHERE id = 'CVE-1'`).Scan(&seen); err != nil {
			t.Error(err)
		}
	})
	run(t, db, `INSERT INTO other (x) VALUES ('first')`)
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		db.AfterCommit(tx, func() { order = append(order, "after commit") })
		_, err := tx.ExecContext(t.Context(), `INSERT INTO cve (id) VALUES ('CVE-1')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"report", "after commit"}; !reflect.DeepEqual(order, want) {
		t.Errorf("order %v, want %v", order, want)
	}
	if seen != 1 {
		t.Errorf("a reader in the report saw %d rows, want 1", seen)
	}
}

// A change made on the writer outside a Write, by another connection to the file, or a schema change makes the next report All;
// a checkpoint changes nothing.
func TestWatchRowsChangesOutsideWriteMakeAll(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"cve": "id"})
	insert := func(id string) { run(t, db, `INSERT INTO cve (id) VALUES ('`+id+`')`) }

	if _, err := db.w.ExecContext(ctx, `INSERT INTO other (x) VALUES ('outside')`); err != nil {
		t.Fatal(err)
	}
	insert("a")
	expect(t, r, "statement on the writer pool", all)
	insert("b")
	expect(t, r, "then", keys("cve", []string{"b"}))

	if _, err := db.w.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	insert("c")
	expect(t, r, "checkpoint", keys("cve", []string{"c"}))

	other, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: db.path, RawQuery: "_pragma=busy_timeout(5000)"}).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if _, err := other.ExecContext(ctx, `INSERT INTO cve (id) VALUES ('elsewhere')`); err != nil {
		t.Fatal(err)
	}
	insert("d")
	expect(t, r, "another connection", all)
	insert("e")
	expect(t, r, "then", keys("cve", []string{"e"}))

	run(t, db, `ALTER TABLE cve ADD COLUMN extra TEXT`)
	expect(t, r, "schema change", all)
	insert("f")
	expect(t, r, "after it", keys("cve", []string{"f"}))
	run(t, db, `CREATE INDEX cve_note ON cve (note)`, `INSERT INTO cve (id) VALUES ('g')`)
	expect(t, r, "schema change with a row", all)

	if err := Migrate(ctx, db, "watch", fstest.MapFS{"0001_x.sql": {Data: []byte("-- +goose Up\nCREATE TABLE later (id TEXT PRIMARY KEY);\n")}}); err != nil {
		t.Fatal(err)
	}
	insert("h")
	expect(t, r, "migration", all)

	if err := db.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	insert("i")
	expect(t, r, "compact", all)
	insert("j")
	expect(t, r, "then", keys("cve", []string{"j"}))
}

// database/sql may close the writer connection and open another: the hook is set on the new one, and what was done on it before is
// not known.
func TestWatchRowsNewWriterConnection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"cve": "id"})
	replace := func() {
		db.w.SetMaxIdleConns(0) // closes the idle writer connection
		db.w.SetMaxIdleConns(2)
	}
	replace()
	run(t, db, `INSERT INTO cve (id) VALUES ('a')`)
	expect(t, r, "new connection", all)
	run(t, db, `INSERT INTO cve (id) VALUES ('b')`)
	expect(t, r, "then", keys("cve", []string{"b"}))

	replace()
	if _, err := db.w.ExecContext(ctx, `INSERT INTO cve (id) VALUES ('no hook yet')`); err != nil {
		t.Fatal(err)
	}
	run(t, db, `INSERT INTO cve (id) VALUES ('c')`)
	expect(t, r, "a change on a new connection before any Write", all)
	run(t, db, `INSERT INTO cve (id) VALUES ('d')`)
	expect(t, r, "then", keys("cve", []string{"d"}))
}

// A watched table may not exist yet, and a key column may not exist: nothing breaks, and the rows that cannot be named are All.
func TestWatchRowsTableOrColumnMissing(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"later": "id", "cve": "nope"})
	run(t, db, `INSERT INTO other (x) VALUES ('y')`)
	expect(t, r, "nothing watched changed")
	run(t, db, `CREATE TABLE later (id TEXT PRIMARY KEY)`, `INSERT INTO later (id) VALUES ('a')`)
	expect(t, r, "created and filled in one Write", all)
	run(t, db, `INSERT INTO later (id) VALUES ('b')`)
	expect(t, r, "then", keys("later", []string{"b"}))
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-1')`)
	expect(t, r, "a key column that does not exist", all)
}

// The driver reads every column up to the key, and SQLite cannot give the hook a VIRTUAL generated column: a key after one is All.
// A STORED one is read like any column.
func TestWatchRowsGeneratedColumns(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	run(t, db, `CREATE TABLE gv (a TEXT, b TEXT GENERATED ALWAYS AS (upper(a)) VIRTUAL, k TEXT PRIMARY KEY)`,
		`CREATE TABLE gs (a TEXT, b TEXT GENERATED ALWAYS AS (upper(a)) STORED, k TEXT PRIMARY KEY)`)
	r := watch(t, db, map[string]string{"gv": "k", "gs": "k"})
	run(t, db, `INSERT INTO gs (a, k) VALUES ('x', 'S1')`)
	expect(t, r, "stored", keys("gs", []string{"S1"}))
	run(t, db, `INSERT INTO gv (a, k) VALUES ('x', 'V1')`)
	expect(t, r, "virtual", all)
}

// Commit answered an error (here the context ended after fn returned): whether it committed is not known, so the report is All.
func TestWatchRowsCommitErrorIsAll(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	r := watch(t, db, map[string]string{"cve": "id"})
	ctx, cancel := context.WithCancel(t.Context())
	err := db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO cve (id) VALUES ('CVE-1')`); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "commit") {
		t.Fatalf("Write = %v, want a commit error", err)
	}
	expect(t, r, "commit error", all)
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-2')`)
	expect(t, r, "then", all) // the schema the failed Write saw is forgotten
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-3')`)
	expect(t, r, "then", keys("cve", []string{"CVE-3"}))
}

// A watcher added while a Write runs gets All from it; one that panics does not keep the others from their report, and the
// AfterCommit functions still run.
func TestWatchRowsWatcherAddedMidWriteAndPanic(t *testing.T) {
	t.Parallel()
	db := openWatched(t)
	first := watch(t, db, map[string]string{"cve": "id"})
	late := &recorder{}
	run(t, db, `INSERT INTO cve (id) VALUES ('CVE-1')`)
	expect(t, first, "before", keys("cve", []string{"CVE-1"}))
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		db.WatchRows(map[string]string{"cve": "id"}, late.add)
		_, err := tx.ExecContext(t.Context(), `INSERT INTO cve (id) VALUES ('CVE-2')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, first, "mid-write", keys("cve", []string{"CVE-2"}))
	expect(t, late, "mid-write", all)

	db.WatchRows(map[string]string{"cve": "id"}, func(RowChanges) { panic("watcher") })
	last := &recorder{}
	db.WatchRows(map[string]string{"cve": "id"}, last.add)
	ran := false
	func() {
		defer func() {
			if p := recover(); p != "watcher" {
				t.Fatalf("recovered %v", p)
			}
		}()
		_ = db.Write(t.Context(), func(tx *sql.Tx) error {
			db.AfterCommit(tx, func() { ran = true })
			_, err := tx.ExecContext(t.Context(), `INSERT INTO cve (id) VALUES ('CVE-3')`)
			return err
		})
	}()
	expect(t, first, "panic", keys("cve", []string{"CVE-3"}))
	expect(t, last, "after the one that panicked", keys("cve", []string{"CVE-3"}))
	if !ran {
		t.Error("the AfterCommit function did not run")
	}
}
