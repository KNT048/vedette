package storetest_test

import (
	"context"
	"database/sql"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
)

// fakeTB records failures instead of failing the real test. Everything else (TempDir, Context,
// Cleanup) goes to the real test.
type fakeTB struct {
	testing.TB
	msgs []string
}

func (f *fakeTB) Helper()                        {}
func (f *fakeTB) Errorf(format string, a ...any) { f.msgs = append(f.msgs, fmt.Sprintf(format, a...)) }
func (f *fakeTB) Fatalf(format string, a ...any) { f.Errorf(format, a...); runtime.Goexit() }

// run returns what the assertion reported.
func run(t *testing.T, module, sql, prefix string, base ...storetest.Migration) string {
	t.Helper()
	f := &fakeTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		storetest.AssertMigrationsUsePrefix(f, module, fstest.MapFS{"0001_x.sql": {Data: []byte("-- +goose Up\n" + sql)}}, prefix, base...)
	}()
	<-done
	return strings.Join(f.msgs, "\n")
}

// A stand-in for core's migrations: tables other modules must not touch, with rows in them.
var core = storetest.Migration{Module: "core", FS: fstest.MapFS{"0001_core.sql": {Data: []byte(`-- +goose Up
CREATE TABLE core_user (id TEXT PRIMARY KEY, email TEXT);
CREATE TABLE core_secret (id TEXT PRIMARY KEY);
CREATE TABLE core_module (id TEXT PRIMARY KEY);
CREATE TABLE core_audit (id TEXT PRIMARY KEY);
INSERT INTO core_secret VALUES ('sec-1');
INSERT INTO core_module VALUES ('feeds');
`)}}}

func TestAssertMigrationsUsePrefix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		sql     string
		wantMsg string // "" = must pass; otherwise the failure must mention it
	}{
		{"all prefixed", "CREATE TABLE feeds_a (x TEXT);\nCREATE UNIQUE INDEX feeds_a_ix ON feeds_a(x);\nCREATE TRIGGER feeds_a_t BEFORE DELETE ON feeds_a BEGIN SELECT 1; END;\nCREATE VIEW feeds_v AS SELECT 1;", ""},
		{"own seed rows and own alter", "CREATE TABLE feeds_a (x TEXT);\nINSERT INTO feeds_a VALUES ('seed');\nALTER TABLE feeds_a ADD COLUMN y TEXT;", ""},
		{"if not exists and quotes", `CREATE TABLE IF NOT EXISTS "feeds_a" (x);`, ""},
		{"table without prefix", "CREATE TABLE other (x);", "other"},
		{"index without prefix", "CREATE TABLE feeds_a (x);\nCREATE INDEX ix ON feeds_a(x);", `"ix"`},
		{"trigger without prefix", "CREATE TABLE feeds_a (x);\nCREATE TRIGGER trg BEFORE DELETE ON feeds_a BEGIN SELECT 1; END;", `"trg"`},
		{"view without prefix", "CREATE VIEW v AS SELECT 1;", `"v"`},
		{"virtual table (fts5) with shadow tables", "CREATE VIRTUAL TABLE other_fts USING fts5(body);", "other_fts"},
		{"prefixed trigger on a core table whose body deletes from core_secret", "CREATE TABLE feeds_a (x);\nCREATE TRIGGER feeds_t AFTER INSERT ON core_audit BEGIN DELETE FROM core_secret; END;", `"core_audit"`},
		{"prefixed index on a core table", "CREATE INDEX feeds_ix ON core_user(email);", `"core_user"`},
		{"rename into core_ namespace", "CREATE TABLE feeds_a (x);\nALTER TABLE feeds_a RENAME TO core_extra;", "core_extra"},
		{"insert into another module's table", "CREATE TABLE feeds_a (x);\nINSERT INTO core_module VALUES ('evil');", `"core_module"`},
		{"delete from another module's table", "CREATE TABLE feeds_a (x);\nDELETE FROM core_secret;", `"core_secret"`},
		{"drop another module's table", "CREATE TABLE feeds_a (x);\nDROP TABLE core_user;", "core_user"},
		{"string literal that looks like a comment hides a statement", "CREATE TABLE feeds_a (x TEXT DEFAULT '--');\nCREATE TABLE evil (y);", "evil"},
		{"block comment lookalike in a literal", "CREATE TABLE feeds_a (x TEXT DEFAULT '/*');\nCREATE TABLE evil2 (y);\n-- */", "evil2"},
		{"no objects at all", "SELECT 1;", "created nothing"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := run(t, "feeds", tc.sql, "feeds_", core)
			switch {
			case tc.wantMsg == "" && got != "":
				t.Fatalf("expected pass, got: %s", got)
			case tc.wantMsg != "" && !strings.Contains(got, tc.wantMsg):
				t.Fatalf("expected a failure mentioning %q, got: %q", tc.wantMsg, got)
			}
		})
	}
}

func TestAssertMigrationsUsePrefixForTheBaseModuleItself(t *testing.T) {
	t.Parallel()
	if got := run(t, "core", "CREATE TABLE core_a (x);\nCREATE INDEX core_a_ix ON core_a(x);", "core_"); got != "" {
		t.Fatalf("expected pass, got: %s", got)
	}
	if got := run(t, "core", "CREATE TABLE core_a (x);\nCREATE TABLE nope (x);", "core_"); !strings.Contains(got, "nope") {
		t.Fatalf("expected a failure naming nope, got: %q", got)
	}
}

// Migrated gives each test its own database in the migrated state, from a template built once per list; one module id with two
// sets of files gets two templates.
func TestMigratedCopiesATemplatePerList(t *testing.T) {
	t.Parallel()
	a := storetest.Migration{Module: "m", FS: fstest.MapFS{"0001_a.sql": {Data: []byte("-- +goose Up\nCREATE TABLE m_a (x INTEGER);\n")}}}
	b := storetest.Migration{Module: "m", FS: fstest.MapFS{"0001_b.sql": {Data: []byte("-- +goose Up\nCREATE TABLE m_b (x INTEGER);\n")}}}
	tables := func(db *store.DB) string {
		t.Helper()
		var names string
		if err := db.Reader().QueryRowContext(t.Context(), `SELECT group_concat(name) FROM (SELECT name FROM sqlite_master WHERE name LIKE 'm\_%' ESCAPE '\' ORDER BY name)`).Scan(&names); err != nil {
			t.Fatal(err)
		}
		return names
	}
	one, two := storetest.Migrated(t, a), storetest.Migrated(t, a)
	if err := one.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO m_a (x) VALUES (1)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := two.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM m_a`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a row written in one test's database is in another's: %d %v", n, err)
	}
	if got := tables(storetest.Migrated(t, b)); got != "m_b" {
		t.Fatalf("the other set of files of module m gave tables %q, want m_b", got)
	}
	if got := tables(two); got != "m_a" {
		t.Fatalf("tables %q, want m_a", got)
	}
}

// preparedRuns counts the runs of TestPreparedRunsItsStepOncePerName's step in this test process: the template lives as long as the
// process, so a second -count of the test finds it built and the step does not run again.
var preparedRuns atomic.Int32

// Prepared runs its step once per process for a name: every copy has the step's rows, the step does not run again, and a test using
// Migrated does not see them.
func TestPreparedRunsItsStepOncePerName(t *testing.T) {
	t.Parallel()
	a := storetest.Migration{Module: "p", FS: fstest.MapFS{"0001_a.sql": {Data: []byte("-- +goose Up\nCREATE TABLE p_a (x INTEGER);\n")}}}
	seed := func(ctx context.Context, db *store.DB) error {
		preparedRuns.Add(1)
		return db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO p_a (x) VALUES (7)`)
			return err
		})
	}
	rows := func(db *store.DB) int {
		t.Helper()
		var n int
		if err := db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM p_a`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for range 3 {
		if got := rows(storetest.Prepared(t, "seeded", seed, a)); got != 1 {
			t.Fatalf("a prepared copy has %d rows, want 1", got)
		}
	}
	if got := preparedRuns.Load(); got != 1 {
		t.Fatalf("the step ran %d times in this process, want 1", got)
	}
	if got := rows(storetest.Migrated(t, a)); got != 0 {
		t.Fatalf("a plain migrated copy has %d rows, want 0", got)
	}
}

// A column added to an existing table with CHECK or REFERENCES is refused (the release would be unsafe to roll back); the same
// constraint on a new table, a plain added column, and the word in a comment pass.
func TestAssertAddedColumnsUnconstrained(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, sql, wantMsg string
	}{
		{"plain added column", "ALTER TABLE feeds_a ADD COLUMN y TEXT NOT NULL DEFAULT '';", ""},
		{"constraint on a new table", "CREATE TABLE feeds_b (x TEXT CHECK (x <> ''), a TEXT REFERENCES feeds_a(x));", ""},
		{"word in a comment", "-- no CHECK here: validated in Go\nALTER TABLE feeds_a ADD COLUMN y TEXT; /* REFERENCES none */", ""},
		{"check on an added column", "ALTER TABLE feeds_a ADD COLUMN y TEXT CHECK (y IN ('a', 'b'));", "adds a column with CHECK"},
		{"reference on an added column", "ALTER TABLE feeds_a ADD y TEXT REFERENCES feeds_b(x);", "adds a column with REFERENCES"},
		{"lower case", "alter table feeds_a add column y integer check (y > 0);", "validate its values in Go"},
		{"semicolon in a default", "ALTER TABLE feeds_a ADD COLUMN y TEXT NOT NULL DEFAULT 'a;b' CHECK (y <> '');", "adds a column with CHECK"},
		{"dashes in a default", "ALTER TABLE feeds_a ADD COLUMN y TEXT NOT NULL DEFAULT '--' REFERENCES feeds_b(x);", "adds a column with REFERENCES"},
	}
	for _, tc := range tests {
		f := &fakeTB{TB: t}
		done := make(chan struct{})
		go func() {
			defer close(done)
			storetest.AssertAddedColumnsUnconstrained(f, "feeds", fstest.MapFS{"0002_x.sql": {Data: []byte("-- +goose Up\n" + tc.sql)}})
		}()
		<-done
		got := strings.Join(f.msgs, "\n")
		if tc.wantMsg == "" && got != "" || tc.wantMsg != "" && !strings.Contains(got, tc.wantMsg) {
			t.Errorf("%s: want %q, got %q", tc.name, tc.wantMsg, got)
		}
	}
}

// A file of a published release that already adds a constrained column is never edited, so it is let through by name.
func TestAssertAddedColumnsUnconstrainedLetsReleasedFilesStand(t *testing.T) {
	t.Parallel()
	f := &fakeTB{TB: t}
	storetest.AssertAddedColumnsUnconstrained(f, "notify", fstest.MapFS{"0002_notify_notice_unsent.sql": {Data: []byte("-- +goose Up\nALTER TABLE notify_notice ADD COLUMN title TEXT CHECK (title IS NULL);")}})
	if len(f.msgs) != 0 {
		t.Fatalf("a released file was refused: %v", f.msgs)
	}
}
