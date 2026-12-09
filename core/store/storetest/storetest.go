// Package storetest holds helpers for module tests: a real SQLite database in a temp dir
// and the migration rules of docs/DATA_MODEL.md section 6.
package storetest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// New opens a database in t.TempDir(), closed when the test ends.
func New(t testing.TB) *store.DB {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "test.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("storetest: open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("storetest: close: %v", err)
		}
	})
	return db
}

// Migration is one module's migrations, applied under its module id.
type Migration struct {
	Module string
	FS     fs.FS
}

// AssertMigrationsUsePrefix checks by effect that a module's migrations touch only objects with its
// table prefix (DATA_MODEL section 1 and section 6 rule 3). It opens a database, applies base (for
// example core's migrations, in order), snapshots sqlite_master and a checksum of every table's
// rows, applies the module's own migrations, and then requires:
//   - every new or changed sqlite_master row has the prefix in both name and tbl_name (goose's own
//     core_migration_<module> table and SQLite internals are ignored; so is any row that
//     disappears, which is reported as a removal),
//   - every table that existed before has the same rows afterwards (no DML into other modules' tables),
//   - at least one object was created.
//
// Statement text is never parsed, so comments, string literals, virtual tables and trigger bodies
// cannot hide anything.
func AssertMigrationsUsePrefix(t testing.TB, module string, fsys fs.FS, prefix string, base ...Migration) {
	t.Helper()
	db := New(t)
	ctx := t.Context()
	for _, m := range base {
		if err := store.Migrate(ctx, db, m.Module, m.FS); err != nil { // migrates on purpose: the test snapshots the database around each step
			t.Fatalf("storetest: migrate base %s: %v", m.Module, err)
		}
	}
	beforeObjs, beforeSums := snapshot(t, db)
	if err := store.Migrate(ctx, db, module, fsys); err != nil { // migrates on purpose: the rows before and after this step are compared
		t.Fatalf("storetest: migrate %s: %v", module, err)
	}
	afterObjs, afterSums := snapshot(t, db)

	versionTable := "core_migration_" + strings.ReplaceAll(module, "-", "_")
	created := 0
	for key, after := range afterObjs {
		if after.name == versionTable || strings.HasPrefix(after.name, "sqlite_") {
			continue
		}
		before, existed := beforeObjs[key]
		if existed && before == after {
			continue
		}
		created++
		if !strings.HasPrefix(after.name, prefix) || !strings.HasPrefix(after.tblName, prefix) {
			t.Errorf("migrations of %s: %s %q (on table %q) is outside prefix %q", module, after.typ, after.name, after.tblName, prefix)
		}
	}
	for key, before := range beforeObjs {
		if _, ok := afterObjs[key]; !ok {
			t.Errorf("migrations of %s removed %s %q", module, before.typ, before.name)
		}
	}
	for table, sum := range beforeSums {
		if afterSums[table] != sum {
			t.Errorf("migrations of %s changed the rows of table %q", module, table)
		}
	}
	if created == 0 {
		t.Fatalf("storetest: migrations of %s created nothing (prefix %q)", module, prefix)
	}
	AssertAddedColumnsUnconstrained(t, module, fsys)
}

// releasedConstrainedColumns are migration files already in a published release that add a column with CHECK or REFERENCES.
// A released file is never edited (the release history check), so they stay; no file joins this list.
var releasedConstrainedColumns = map[string]bool{
	"inventory/0002_inventory_catalogue.sql": true,
	"notify/0002_notify_notice_unsent.sql":   true,
}

var (
	// sqlToken is a quoted string or name (kept whole), a comment (dropped) or a semicolon (ends a statement).
	sqlToken     = regexp.MustCompile("'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`(?:[^`]|``)*`|\\[[^\\]]*\\]|--[^\n]*|(?s:/\\*.*?\\*/)|;")
	alterAdd     = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+\S+\s+ADD\b`)
	constraintKW = regexp.MustCompile(`(?i)\b(CHECK|REFERENCES)\b`)
)

// statements cuts SQL text at the semicolons outside quotes and drops its comments (a space stays), so a semicolon or "--"
// inside a string does not hide the rest of a statement.
func statements(sql string) []string {
	var out []string
	var cur strings.Builder
	last := 0
	for _, m := range sqlToken.FindAllStringIndex(sql, -1) {
		cur.WriteString(sql[last:m[0]])
		switch tok := sql[m[0]:m[1]]; {
		case tok == ";":
			out = append(out, cur.String())
			cur.Reset()
		case strings.HasPrefix(tok, "--"), strings.HasPrefix(tok, "/*"):
			cur.WriteByte(' ')
		default:
			cur.WriteString(tok)
		}
		last = m[1]
	}
	cur.WriteString(sql[last:])
	return append(out, cur.String())
}

// head is the start of a statement on one line, for a failure message.
func head(stmt string) string {
	s := strings.Join(strings.Fields(stmt), " ")
	if r := []rune(s); len(r) > 80 {
		return string(r[:80]) + "..."
	}
	return s
}

// AssertAddedColumnsUnconstrained refuses a column added to an existing table (ALTER TABLE ... ADD COLUMN) with a CHECK or a
// REFERENCES constraint (docs/DATA_MODEL.md section 6, rule 10). The previous release keeps writing that table after a rollback
// without knowing the new column, and a constraint on it can refuse those writes, so the release builder must then declare
// rollback.safe=false and a rollback restores the database from the copy taken before the update. A new table may carry any
// constraint. It reads the statement text (comments removed) and fails closed: the word CHECK or REFERENCES anywhere in the
// statement counts.
func AssertAddedColumnsUnconstrained(t testing.TB, module string, fsys fs.FS) {
	t.Helper()
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		t.Fatalf("storetest: list migrations of %s: %v", module, err)
	}
	for _, name := range names {
		if releasedConstrainedColumns[module+"/"+name] {
			continue
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Fatalf("storetest: read %s/%s: %v", module, name, err)
		}
		for _, stmt := range statements(string(b)) {
			if !alterAdd.MatchString(stmt) {
				continue
			}
			if m := constraintKW.FindString(stmt); m != "" {
				t.Errorf("migration %s/%s: %q adds a column with %s, which makes every release that carries it unsafe to roll back "+
					"(rollback.safe=false: a rollback restores the database and loses what was written since the update). Add the "+
					"column plain (a type, NULL or a DEFAULT) and validate its values in Go where the module writes it; put the "+
					"constraint on a new table instead when it must be in SQL", module, name, head(stmt), strings.ToUpper(m))
			}
		}
	}
}

type object struct{ typ, name, tblName, sql string }

// snapshot returns every sqlite_master row (keyed by type and name) and a checksum of every
// non-internal table's rows.
func snapshot(t testing.TB, db *store.DB) (map[string]object, map[string]string) {
	t.Helper()
	ctx := t.Context()
	rows, err := db.Reader().QueryContext(ctx, "SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_master")
	if err != nil {
		t.Fatalf("storetest: read sqlite_master: %v", err)
	}
	objs := map[string]object{}
	var tables []string
	for rows.Next() {
		var o object
		if err := rows.Scan(&o.typ, &o.name, &o.tblName, &o.sql); err != nil {
			_ = rows.Close()
			t.Fatalf("storetest: scan sqlite_master: %v", err)
		}
		objs[o.typ+"|"+o.name] = o
		if o.typ == "table" && !strings.HasPrefix(o.name, "sqlite_") {
			tables = append(tables, o.name)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		t.Fatalf("storetest: read sqlite_master: %v", err)
	}
	sums := map[string]string{}
	for _, tbl := range tables {
		sums[tbl] = checksum(t, db, tbl)
	}
	return objs, sums
}

// checksum is the row count plus a hash over all rows (order-independent, type-tagged values).
func checksum(t testing.TB, db *store.DB, table string) string {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), `SELECT * FROM "`+strings.ReplaceAll(table, `"`, `""`)+`"`)
	if err != nil {
		t.Fatalf("storetest: read %s: %v", table, err)
	}
	cols, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		t.Fatalf("storetest: columns of %s: %v", table, err)
	}
	var lines []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			_ = rows.Close()
			t.Fatalf("storetest: scan %s: %v", table, err)
		}
		var b strings.Builder
		for _, v := range vals {
			switch x := v.(type) {
			case []byte:
				fmt.Fprintf(&b, "b:%x;", x)
			default:
				fmt.Fprintf(&b, "%T:%v;", x, x)
			}
		}
		lines = append(lines, b.String())
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		t.Fatalf("storetest: read %s: %v", table, err)
	}
	slices.Sort(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return fmt.Sprintf("%d:%x", len(lines), h)
}

// NewMigrated is New plus the migrations (copied from a per-process template, see Migrated) of one module read from dir (a path relative to the
// test's working directory, e.g. "../../modules/core/migrations/sqlite"). Library packages under
// core/ cannot import modules/, so their tests load the SQL files from disk instead.
func NewMigrated(t testing.TB, module, dir string) *store.DB {
	t.Helper()
	return Migrated(t, Migration{Module: module, FS: os.DirFS(dir)})
}

// Migrated is New plus migs applied in order, from a copy: the migrations run once per test process for each list (keyed by module
// and file contents) into a file whose bytes are kept, and each call writes those bytes to its own t.TempDir() database. Under -race
// two modules' migrations are about a fifth of a short module test's time, paid by hundreds of tests (the pattern of
// cmd/vedette/tpldb_test.go). The database is in the state store.Migrate of each one leaves; nothing is shared between tests.
func Migrated(t testing.TB, migs ...Migration) *store.DB {
	t.Helper()
	return Prepared(t, "", nil, migs...)
}

// Prepared is Migrated plus one more step on the migrated database, run once per test process for each (name, migs) pair: it is
// for state every test of a package starts from (rows a service seeds at start). name says which step this is and must be the same
// for the same step in every test; prepare receives the database before it is closed into the template and must give the same
// state whichever test runs it. A test that needs a different state uses Migrated.
func Prepared(t testing.TB, name string, prepare func(context.Context, *store.DB) error, migs ...Migration) *store.DB {
	t.Helper()
	b, err := template(t, migs, name, prepare)
	if err != nil {
		t.Fatalf("storetest: migrate: %v", err)
	}
	p := filepath.Join(t.TempDir(), "test.db")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("storetest: write: %v", err)
	}
	db, err := store.Open(t.Context(), p, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("storetest: open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("storetest: close: %v", err)
		}
	})
	return db
}

type migrated struct {
	once sync.Once
	b    []byte
	err  error
}

var (
	templatesMu sync.Mutex
	templates   = map[string]*migrated{}
)

// template returns the bytes of a closed database that migs were applied to, building it on the first call for that list.
func template(t testing.TB, migs []Migration, name string, prepare func(context.Context, *store.DB) error) ([]byte, error) {
	key, err := templateKey(migs)
	if err != nil {
		return nil, err
	}
	key += "\n" + name
	templatesMu.Lock()
	m := templates[key]
	if m == nil {
		m = &migrated{}
		templates[key] = m
	}
	templatesMu.Unlock()
	m.once.Do(func() { m.b, m.err = buildTemplate(t, migs, prepare) })
	if m.err == nil && len(m.b) == 0 {
		return nil, errors.New("the template database was not built (an earlier build panicked)")
	}
	return m.b, m.err
}

// templateKey names a list by its modules and the names and contents of their files: one module id can have two sets of
// migrations (logs: config and volume).
func templateKey(migs []Migration) (string, error) {
	h := sha256.New()
	for _, m := range migs {
		_, _ = fmt.Fprintf(h, "module %q\n", m.Module)
		err := fs.WalkDir(m.FS, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := fs.ReadFile(m.FS, path)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(h, "file %q %d\n", path, len(b))
			_, _ = h.Write(b)
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("read %s migrations: %w", m.Module, err)
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func buildTemplate(t testing.TB, migs []Migration, prepare func(context.Context, *store.DB) error) ([]byte, error) {
	ctx := t.Context() // alive for the whole build: it runs inside the calling test (sync.Once), before the test can end
	dir, err := os.MkdirTemp("", "vedette-storetest-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	p := filepath.Join(dir, "template.db")
	db, err := store.Open(ctx, p, slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, err
	}
	for _, m := range migs {
		if err := store.Migrate(ctx, db, m.Module, m.FS); err != nil { // migrates on purpose: this builds the per-process template
			_ = db.Close()
			return nil, fmt.Errorf("%s: %w", m.Module, err)
		}
	}
	if prepare != nil {
		if err := prepare(ctx, db); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("prepare: %w", err)
		}
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	for _, ext := range []string{"-wal", "-shm"} { // a closed WAL database has none; a copy without them would silently lose pages
		if _, err := os.Stat(p + ext); err == nil {
			return nil, fmt.Errorf("the template database left %s behind", ext)
		}
	}
	return os.ReadFile(p) //nolint:gosec // p is in the directory this function just made
}
