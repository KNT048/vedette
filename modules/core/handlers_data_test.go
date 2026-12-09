package core_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/auth"
	"github.com/knt048/vedette/core/auth/authtest"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/core"
)

// testModule is a module of the test box with what the real ones have: a parent and a child table (a foreign key and an
// AUTOINCREMENT counter), a seed row a fresh install has, an append-only log with a delete trigger, and columns that look like
// secrets (one that must stay out of the export) or hold bytes.
var testModule = fstest.MapFS{"0001_tm.sql": &fstest.MapFile{Data: []byte(`-- +goose Up
CREATE TABLE tm_parent (id TEXT NOT NULL PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE tm_child (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_id  TEXT NOT NULL REFERENCES tm_parent (id),
    note       TEXT,
    api_secret TEXT,
    token_hash TEXT,
    blobby     BLOB,
    last4      TEXT,
    secret_last4 TEXT
);
CREATE TABLE tm_seed (id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1), v TEXT NOT NULL);
INSERT INTO tm_seed (id, v) VALUES (1, 'fresh');
CREATE TABLE tm_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, line TEXT NOT NULL);
-- +goose StatementBegin
CREATE TRIGGER tm_log_no_delete BEFORE DELETE ON tm_log
BEGIN
    SELECT RAISE(ABORT, 'tm_log is append-only');
END;
-- +goose StatementEnd
`)}}

type dataWorld struct {
	*world
	dir      string
	key      string // the encryption key file the purge replaces
	restarts chan struct{}
	host     *fakeHost
	wipeSeen chan map[string]int // BeforeWipe hook: the row counts it saw (nil channel value = hook not called)
	hookErr  error               // what the BeforeWipe hook returns
	gate     *core.PurgeGate     // shared with the handlers; shut while a purge runs
	gateSeen []bool              // whether the gate was shut when each hook ran
	osBusy   bool
}

// fakeHost is vedette-host for the purge: the runs it reports and what backup.purge answers, and how often it was called.
type fakeHost struct {
	runs     []api.Run
	listErr  error
	purgeErr error
	purged   int
	calls    int
	// what the purge sent with the host run
	requestID, actor string
	onPurge          func() // runs inside BackupPurge, to look at the box at that moment
}

func (f *fakeHost) ListRuns(context.Context, int) ([]api.Run, error) { return f.runs, f.listErr }
func (f *fakeHost) BackupPurge(_ context.Context, requestID, actor string) (int, error) {
	f.calls++
	f.requestID, f.actor = requestID, actor
	if f.onPurge != nil {
		f.onPurge()
	}
	return f.purged, f.purgeErr
}

// newDataWorld is a box with a data directory, a key file, the schema of core and of the test module, a fake host and hooks, and a
// restart hook that behaves like a new process: it thaws the database (the purge froze it at its commit) and signals.
func newDataWorld(t *testing.T) *dataWorld { return newDataWorldIn(t, t.TempDir(), true) }

// newDataWorldIn is newDataWorld in a directory the test prepared; withHost false is a box without a helper.
func newDataWorldIn(t *testing.T, dir string, withHost bool, tune ...func(*core.HandlersConfig)) *dataWorld {
	t.Helper()
	dw := &dataWorld{dir: dir, key: filepath.Join(dir, "vedette.key"), restarts: make(chan struct{}, 4), wipeSeen: make(chan map[string]int, 4), gate: &core.PurgeGate{}}
	if withHost {
		dw.host = &fakeHost{}
	}
	if err := os.WriteFile(dw.key, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	var w *world
	w = newWorldWith(t, func(hc *core.HandlersConfig) {
		hc.DataDir = dir
		hc.DataFiles = []string{"logs.db"}
		hc.KeyPath = dw.key
		hc.Schema = []core.SchemaSet{{Module: "core", FS: core.Migrations}, {Module: "tm", FS: testModule}}
		hc.Restart = func() { w.env.DB.Unfreeze(); dw.restarts <- struct{}{} }
		if dw.host != nil {
			hc.Host = dw.host
		}
		hc.OSBusy = func(context.Context) bool { return dw.osBusy }
		hc.Gate = dw.gate
		hc.KeepRows = []core.KeepRow{{Table: "tm_parent", Column: "id", Value: "keep"}}
		for _, f := range tune {
			f(hc)
		}
		hc.BeforeWipe = func(context.Context) error {
			dw.gateSeen = append(dw.gateSeen, dw.gate.Active())
			dw.wipeSeen <- w.tableCounts() //nolint:contextcheck // a test helper that reads with the test's own context
			return dw.hookErr
		}
	})
	dw.world = w
	// migrates on purpose: adds a test-only module to a database the environment already has
	if err := store.Migrate(t.Context(), w.env.DB, "tm", testModule); err != nil {
		t.Fatal(err)
	}
	return dw
}

// purgeBody is a purge request with the right name and the administrator's password.
func purgeBody() map[string]any {
	return map[string]any{"confirm": "Acme Co", "password": authtest.Password}
}

func (w *world) exec(q string, args ...any) {
	w.t.Helper()
	err := w.env.DB.Write(w.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(w.t.Context(), q, args...)
		return err
	})
	if err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
}

// tableCounts counts the rows of every data table, found in sqlite_master and not from a list.
func (w *world) tableCounts() map[string]int {
	w.t.Helper()
	rows, err := w.env.DB.Reader().QueryContext(w.t.Context(), `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' AND name NOT GLOB 'core_migration_*'`)
	if err != nil {
		w.t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			w.t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := rows.Close(); err != nil {
		w.t.Fatal(err)
	}
	out := map[string]int{}
	for _, n := range names {
		out[n] = w.env.Count(w.t, `SELECT count(*) FROM "`+n+`"`)
	}
	return out
}

// plant puts data in the test module and the files next to the database, and returns the paths that a purge must remove and
// the ones it must keep.
func (w *dataWorld) plant() (gone, kept []string) {
	w.t.Helper()
	w.exec(`INSERT INTO tm_parent (id, name) VALUES ('p1', 'parent')`)
	w.exec(`INSERT INTO tm_parent (id, name) VALUES ('keep', 'a row that describes what the purge leaves')`)
	w.exec(`INSERT INTO tm_child (parent_id, note, api_secret, token_hash, blobby, last4, secret_last4) VALUES ('p1', 'child note', 'PLANT-api-secret-0001', 'PLANT-token-hash-0002', x'deadbeef', 'abcd', 'wxyz')`)
	w.exec(`INSERT INTO tm_log (line) VALUES ('one'), ('two')`)
	w.exec(`UPDATE tm_seed SET v = 'changed'`)
	if err := w.env.DB.Write(w.t.Context(), func(tx *sql.Tx) error {
		_, _, err := w.env.Secrets.Seal(w.t.Context(), tx, "test_plant", []byte("planted secret"), true)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	for _, n := range []string{"logs.db", "logs.db-wal", "logs.db-shm", "logs.db-journal"} {
		gone = append(gone, w.file(n, "log line"))
	}
	gone = append(gone, w.file("snapshots/0123456789abcdef0123456789abcdef/vedette.db", "old copy"), w.file("snapshots/0123456789abcdef0123456789abcdef.meta", "{}"))
	// Old data the helper's backup purge does not know: the purge deletes these itself, by exact name, files and directories only.
	w.file(".vedette-restore-abc123/vedette.db", "half a restored database")
	gone = append(gone, filepath.Join(w.dir, ".vedette-restore-abc123"), w.file(".vedette-restore-key", "half a key"),
		w.file("vedette.db.rollback", "old db"), w.file("vedette.key.rollback", "old key"), w.file("vedette.db.quarantine-20261110", "q"), w.file("tmp-notes.quarantine-1", "q"))
	// Names that look alike but are not on the list stay, and so does a symbolic link with a listed name (it is neither followed nor moved).
	w.file("outside-target", "must survive")
	if err := os.Symlink(filepath.Join(w.dir, "outside-target"), filepath.Join(w.dir, ".vedette-restore-link")); err != nil {
		w.t.Fatal(err)
	}
	kept = append(kept, filepath.Join(w.dir, "outside-target"), filepath.Join(w.dir, ".vedette-restore-link"), w.file("vedette.db.rollback.keep", "x"), w.file("quarantine-notes.txt", "x"), w.file("vedette.key.quarantine", "x"))
	kept = append(kept, w.file("vedette.key", "key"), w.file("vedette-selfsigned.crt", "cert"), w.file("vedette-selfsigned.key", "certkey"), w.file("other-module.db", "x"))
	return gone, kept
}

func (w *dataWorld) file(rel, content string) string {
	w.t.Helper()
	p := filepath.Join(w.dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return p
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// POST /core/data/purge with the right name: every table is back to what a fresh install has (counted from sqlite_master, the
// seed row of the module is back, the rest is empty), the logs file and the snapshots are gone, the key and the certificate
// are not, the session is over, setup is open again with its one-time code, the audit chain starts again with one row and
// verifies, the modules are at their defaults, and the process is asked to restart.
func TestContract_INV14_PurgeBringsBackAFreshInstall(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	wantOK(t, admin.patch("/modules/exposure", map[string]any{"enabled": true}), 200)
	if !w.reg.Enabled("exposure") {
		t.Fatal("exposure should be on before the purge")
	}
	gone, kept := w.plant()
	before := w.tableCounts()
	for _, n := range []string{"core_user", "core_session", "core_audit", "core_org", "core_secret", "tm_child", "tm_log"} {
		if before[n] == 0 {
			t.Fatalf("test setup: table %s is empty before the purge", n)
		}
	}
	nTriggers := w.env.Count(t, `SELECT count(*) FROM sqlite_master WHERE type = 'trigger'`)

	keyBefore, _ := os.ReadFile(w.key)
	w.host.purged = 3
	r := admin.post("/core/data/purge", purgeBody())
	wantOK(t, r, 200)
	removed, _ := r.JSON["removed"].(map[string]any)
	if r.JSON["ok"] != true || removed["core_user"] != float64(1) || removed["tm_child"] != float64(1) || removed["tm_log"] != float64(2) {
		t.Fatalf("purge = %s", r.Raw)
	}
	// A row that is kept was not removed, and the rows that went are all counted: p1 went, the kept row did not.
	if removed["tm_parent"] != float64(1) {
		t.Errorf("removed[tm_parent] = %v, want 1 (p1; the kept row is not counted)", removed["tm_parent"])
	}
	if kept, _ := r.JSON["kept"].([]any); kept == nil || len(kept) != 0 || w.host.calls != 1 {
		t.Errorf("a box with a helper deleted its backups and keeps nothing back: kept = %v, backup.purge calls = %d", r.JSON["kept"], w.host.calls)
	}
	if len(w.gateSeen) != 1 || !w.gateSeen[0] || !w.gate.Active() { // N4: shut for the whole purge, and for good after a success
		t.Errorf("gate while the hook ran: %v, after the purge: %v", w.gateSeen, w.gate.Active())
	}
	var keepName string // the row KeepRow names survived the wipe, the others did not
	if err := w.env.DB.Reader().QueryRowContext(t.Context(), `SELECT name FROM tm_parent WHERE id = 'keep'`).Scan(&keepName); err != nil || keepName == "" {
		t.Errorf("the kept row is gone: %q %v", keepName, err)
	}
	if n := w.env.Count(t, `SELECT count(*) FROM tm_parent WHERE id = 'p1'`); n != 0 {
		t.Error("a row that is not kept survived")
	}
	if !strings.Contains(w.logs.String(), "data purge requested") || !strings.Contains(w.logs.String(), "email=admin@acme.example") {
		t.Errorf("the journal line of the purge does not name the administrator: %s", w.logs.String())
	}
	if w.host.requestID == "" || !strings.HasPrefix(w.host.actor, "admin@acme.example") {
		t.Errorf("backup.purge is a host run: it needs a request id and the actor, got %q %q", w.host.requestID, w.host.actor)
	}
	// BeforeWipe ran before anything was deleted: it saw the users.
	if seen := <-w.wipeSeen; seen["core_user"] != 1 || seen["tm_child"] != 1 {
		t.Errorf("BeforeWipe saw %v: it must run before the wipe", seen)
	}
	// Nothing can write between the commit and the restart.
	if err := w.env.DB.Write(t.Context(), func(*sql.Tx) error { return nil }); !errors.Is(err, store.ErrFrozen) {
		t.Errorf("a write after the purge = %v, want ErrFrozen", err)
	}
	select { // the restart hook plays the new process: it thaws the database
	case <-w.restarts:
	case <-time.After(5 * time.Second):
		t.Fatal("the process was not asked to restart")
	}
	// H1 (a): the key is a new one, same mode, nothing staged left.
	if keyAfter, _ := os.ReadFile(w.key); len(keyAfter) != 32 || string(keyAfter) == string(keyBefore) {
		t.Errorf("the key file was not replaced")
	}
	if info, err := os.Stat(w.key); err != nil || info.Mode().Perm() != 0o600 || exists(w.key+".new") {
		t.Errorf("key file after the purge: %v %v", info, err)
	}
	if !exists(filepath.Join(w.dir, "purge-compact-pending")) {
		t.Error("no marker for the compaction at the next start")
	}
	if entries, _ := os.ReadDir(filepath.Join(w.dir, "tmp")); len(entries) != 0 {
		t.Errorf("the trash and the scratch database were not removed: %d entries in tmp", len(entries))
	}
	if _, has := removed["tm_seed"]; has || removed["core_migration_core"] != nil {
		t.Fatalf("removed lists a seed or a migration table: %s", r.Raw)
	}

	// Every table: the fresh state.
	want := map[string]int{
		"core_audit": 1, "core_chain_head": 1, // the purge's own row and its chain head; no setup code: the next start makes it
		"tm_seed": 1, "tm_parent": 1, // the row KeepRow keeps
		"core_module": 0, // set below: one row per module of the build
	}
	want["core_module"] = len(w.reg.List())
	for n, c := range w.tableCounts() {
		if c != want[n] {
			t.Errorf("table %s has %d rows after the purge, want %d", n, c, want[n])
		}
	}
	var v string
	if err := w.env.DB.Reader().QueryRowContext(t.Context(), `SELECT v FROM tm_seed`).Scan(&v); err != nil || v != "fresh" {
		t.Errorf("tm_seed = %q, %v: the seed row of a fresh install is not back", v, err)
	}
	if n := w.env.Count(t, `SELECT count(*) FROM sqlite_master WHERE type = 'trigger'`); n != nTriggers {
		t.Errorf("triggers: %d after the purge, %d before", n, nTriggers)
	}
	if err := w.env.DB.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), `DELETE FROM core_audit`); return err }); err == nil {
		t.Error("core_audit can be deleted from after the purge: its trigger was not restored")
	}
	if n := w.env.Count(t, `SELECT count(*) FROM core_audit WHERE action = 'data.purge' AND user = 'system' AND seq = 1`); n != 1 {
		t.Error("the audit log is not one data.purge row with seq 1")
	}
	if n := w.env.Count(t, `SELECT count(*) FROM core_audit WHERE detail LIKE '%@%' OR target LIKE '%admin%'`); n != 0 {
		t.Error("the purge row names a person")
	}
	if res, err := audit.Verify(t.Context(), w.env.DB.Reader()); err != nil || !res.OK || res.Count != 1 {
		t.Errorf("audit chain after the purge = %+v, %v", res, err)
	}

	// Files.
	for _, p := range gone {
		if exists(p) {
			t.Errorf("%s survived the purge", p)
		}
	}
	if exists(filepath.Join(w.dir, "snapshots")) {
		t.Error("snapshots/ survived the purge")
	}
	for _, p := range kept {
		if !exists(p) {
			t.Errorf("%s was removed by the purge", p)
		}
	}

	// The session is over and setup is open again.
	if admin.signedIn() {
		t.Error("the purge left the session cookie")
	}
	wantStatus(t, admin.get("/me"), 401, "unauthenticated")
	if s := w.client().get("/setup"); s.JSON["complete"] != false || s.JSON["org"] != "" {
		t.Errorf("GET /setup = %s", s.Raw)
	}
	if w.reg.Enabled("exposure") {
		t.Error("the module cache still says exposure is on")
	}
	if n := w.env.Count(t, `SELECT count(*) FROM core_module WHERE enabled`); n < 1 {
		t.Error("core is not on after the purge")
	}

	// The one-time code is in the log and a first-run setup works on the purged box.
	code, err := w.h.EnsureSetupCode(t.Context())
	if err != nil || code == "" { // main prints it at every start; core does not (the purge writes nothing after its commit)
		t.Fatalf("setup code after the purge = %q, %v", code, err)
	}
	fresh := w.client()
	wantOK(t, fresh.post("/core/setup", setupBody(code)), 200)
	wantOK(t, fresh.get("/me"), 200)
}

// A wrong or empty name changes nothing: not a row, not a file; and not even the scratch directory is left.
func TestContract_INV14_WrongNameDeletesNothing(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	gone, kept := w.plant()
	before := w.tableCounts()
	for _, name := range []string{"acme co", "Acme Co ", "Acme", "", "Acme Co\u200b"} {
		wantStatus(t, admin.post("/core/data/purge", map[string]any{"confirm": name, "password": authtest.Password}), 400, "confirm_mismatch")
	}
	wantStatus(t, admin.post("/core/data/purge", map[string]any{}), 400, "invalid") // no field at all: the server's own check
	after := w.tableCounts()
	for n, c := range before {
		if after[n] != c {
			t.Errorf("table %s: %d rows before, %d after a refused purge", n, c, after[n])
		}
	}
	for _, p := range append(gone, kept...) {
		if !exists(p) {
			t.Errorf("%s was removed by a refused purge", p)
		}
	}
	wantOK(t, admin.get("/me"), 200)
	if entries, _ := os.ReadDir(filepath.Join(w.dir, "tmp")); len(entries) != 0 {
		t.Errorf("a refused purge left %d entries in tmp", len(entries))
	}
	if w.host.calls != 0 || len(w.wipeSeen) != 0 {
		t.Error("a purge refused for its name already called the helper or the honeypot hook")
	}
	select {
	case <-w.restarts:
		t.Error("a refused purge asked for a restart")
	case <-time.After(700 * time.Millisecond):
	}
}

// The files are moved into the trash before the commit and moved back when it does not happen. Here the step after the moves
// fails (the compaction marker cannot be written because a directory has its name): every row, every file and the key are as they
// were, the database is not frozen, and the trash and the staged key are gone.
func TestContract_INV14_FailureAfterTheMovesPutsEverythingBack(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	gone, kept := w.plant()
	if err := os.Mkdir(filepath.Join(w.dir, "purge-compact-pending"), 0o700); err != nil {
		t.Fatal(err)
	}
	before := w.tableCounts()
	keyBefore, _ := os.ReadFile(w.key)
	r := admin.post("/core/data/purge", purgeBody())
	if r.Code != 500 {
		t.Fatalf("purge = %d %s, want 500", r.Code, r.Raw)
	}
	for n, c := range w.tableCounts() {
		if before[n] != c {
			t.Errorf("table %s: %d rows before, %d after a failed purge", n, before[n], c)
		}
	}
	for _, p := range append(gone, kept...) {
		if !exists(p) {
			t.Errorf("%s was not put back after the failed purge", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(w.dir, "snapshots", "0123456789abcdef0123456789abcdef", "vedette.db")); string(b) != "old copy" {
		t.Errorf("a snapshot came back changed: %q", b)
	}
	if keyAfter, _ := os.ReadFile(w.key); string(keyAfter) != string(keyBefore) || exists(w.key+".new") {
		t.Error("the key changed or a staged key is left after a failed purge")
	}
	if entries, _ := os.ReadDir(filepath.Join(w.dir, "tmp")); len(entries) != 0 {
		t.Errorf("a failed purge left %d entries in tmp", len(entries))
	}
	wantOK(t, admin.get("/me"), 200)
	w.exec(`UPDATE tm_seed SET v = 'still writable'`) // not frozen
	if res, err := audit.Verify(t.Context(), w.env.DB.Reader()); err != nil || !res.OK {
		t.Errorf("audit chain after a failed purge = %+v, %v", res, err)
	}
}

// H1 (b): the helper's backups go first, and anything wrong there stops the purge with nothing deleted. A helper that does not answer
// is 502 host_unreachable; one that is busy (409 busy, from the call or from a run in progress); an update of core itself (M2) too.
// A refusal by the hook that turns the honeypot off stops it as well. No helper: the backups are not touched and kept says so.
func TestContract_INV14_RefusalsBeforeTheWipeDeleteNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		setup  func(*dataWorld)
		status int
		code   string
	}{
		{"helper socket file is missing (vedette-host restarting)", func(w *dataWorld) { w.host.listErr = fmt.Errorf("%w: %w", hostclient.ErrUnreachable, fs.ErrNotExist) }, 502, "host_unreachable"},
		{"helper socket file is missing at the purge call", func(w *dataWorld) { w.host.purgeErr = fmt.Errorf("%w: %w", hostclient.ErrUnreachable, fs.ErrNotExist) }, 502, "host_unreachable"},
		{"helper does not answer", func(w *dataWorld) { w.host.purgeErr = fmt.Errorf("%w: down", hostclient.ErrUnreachable) }, 502, "host_unreachable"},
		{"helper refuses the listing", func(w *dataWorld) { w.host.listErr = fmt.Errorf("%w: down", hostclient.ErrUnreachable) }, 502, "host_unreachable"},
		{"update journal pending", func(w *dataWorld) { w.host.purgeErr = &hostclient.Error{Status: 412, Code: "transition_pending"} }, 412, "transition_pending"},
		{"helper says busy", func(w *dataWorld) { w.host.purgeErr = &hostclient.Error{Status: 409, Code: api.CodeBusy} }, 409, "busy"},
		{"a helper run is going", func(w *dataWorld) { w.host.runs = []api.Run{{RunID: "rn_1", Status: api.StatusRunning}} }, 409, "busy"},
		{"core's own update is going", func(w *dataWorld) { w.osBusy = true }, 409, "busy"},
		{"the honeypot hook refuses", func(w *dataWorld) { w.hookErr = errors.New("host said no") }, 500, "internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newDataWorld(t)
			admin := w.setupAdmin()
			gone, kept := w.plant()
			tc.setup(w)
			before := w.tableCounts()
			keyBefore, _ := os.ReadFile(w.key)
			wantStatus(t, admin.post("/core/data/purge", purgeBody()), tc.status, tc.code)
			for n, c := range w.tableCounts() {
				if before[n] != c {
					t.Errorf("table %s: %d rows before, %d after a refused purge", n, before[n], c)
				}
			}
			for _, p := range append(gone, kept...) {
				if !exists(p) {
					t.Errorf("%s was removed by a refused purge", p)
				}
			}
			if keyAfter, _ := os.ReadFile(w.key); string(keyAfter) != string(keyBefore) {
				t.Error("the key was replaced by a refused purge")
			}
			wantOK(t, admin.get("/me"), 200)
			w.exec(`UPDATE tm_seed SET v = 'writable'`)
			if w.gate.Active() {
				t.Error("the gate stayed shut after a refused purge")
			}
			// N3: the local prep (the hook) comes before the helper's deletion, so a refusal by the helper happens after it; a refusal
			// before the prep (core's own update running) or by the hook itself never reaches the helper.
			switch tc.name {
			case "core's own update is going":
				if len(w.wipeSeen) != 0 || w.host.calls != 0 {
					t.Error("the hook or the helper ran although the purge was refused at the door")
				}
			case "the honeypot hook refuses":
				if w.host.calls != 0 {
					t.Error("the helper deleted its backups although the local prep failed")
				}
			default:
				if len(w.wipeSeen) != 1 {
					t.Error("the local prep did not run before the helper was asked")
				}
			}
			if exists(w.key+".new") || exists(filepath.Join(w.dir, "tmp", "purge-trash-")) {
				t.Error("the staged key was not put away")
			}
			if entries, _ := os.ReadDir(filepath.Join(w.dir, "tmp")); len(entries) != 0 {
				t.Errorf("a refused purge left %d entries in tmp", len(entries))
			}
		})
	}
}

// No helper (a container-only install, or a development box): the backups are not touched, there are none to touch, and the answer says
// so in kept so that the page can show it.
func TestContract_INV14_NoHelperIsSaidInKept(t *testing.T) {
	t.Parallel()
	w := newDataWorldIn(t, t.TempDir(), false)
	admin := w.setupAdmin()
	r := admin.post("/core/data/purge", purgeBody())
	wantOK(t, r, 200)
	if kept, _ := r.JSON["kept"].([]any); len(kept) != 1 || kept[0] != "host_backups" {
		t.Fatalf("kept = %v", r.JSON["kept"])
	}
	<-w.restarts
}

// H2: the current password is needed, wrong ones are counted against the re-auth limiter (429 after the limit), and a user with
// two-step sign-in needs a fresh code. Nothing is deleted by any refusal.
func TestContract_INV14_NeedsThePasswordAndTheTwoStepCode(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	w.plant()
	before := w.tableCounts()
	body := purgeBody()
	delete(body, "password")
	wantStatus(t, admin.post("/core/data/purge", body), 400, "invalid")
	limited := false
	for i := range 15 { // the limiter of the sign-in counts them: sooner or later the answer is 429
		r := admin.post("/core/data/purge", map[string]any{"confirm": "Acme Co", "password": "wrong"})
		if r.Code == 429 {
			limited = i >= 3 && r.code() == "rate_limited"
			break
		}
		wantStatus(t, r, 400, "wrong_password")
	}
	if !limited {
		t.Fatal("wrong passwords were never limited")
	}
	if r := admin.post("/core/data/purge", map[string]any{"confirm": "Acme Co", "password": authtest.Password}); r.Code != 429 || r.code() != "rate_limited" {
		t.Fatalf("when the limit is reached even the right password is %d %s, want 429 rate_limited", r.Code, r.Raw)
	}
	if n := w.env.Count(t, `SELECT count(*) FROM core_audit WHERE action = 'auth.reauth_failed'`); n < 4 {
		t.Errorf("wrong passwords left %d audit rows", n)
	}
	for n, c := range w.tableCounts() {
		if n != "core_audit" && before[n] != c {
			t.Errorf("table %s changed by refused purges: %d -> %d", n, before[n], c)
		}
	}

	// Two-step on (a second box, so that the password limiter above does not get in the way).
	w2 := newDataWorld(t)
	admin2 := w2.setupAdmin()
	started := admin2.post("/core/account/2fa/start", map[string]any{"password": authtest.Password})
	wantOK(t, started, 200)
	key := decodeBase32(t, started.str("secret"))
	wantOK(t, admin2.post("/core/account/2fa/confirm", map[string]any{"code": auth.TOTPCode(key, auth.TOTPStep(w2.env.Clock.Now()))}), 200)
	w2.env.Clock.Advance(time.Minute) // a code for a later step: the one that confirmed the enrolment is used up
	wantStatus(t, admin2.post("/core/data/purge", purgeBody()), 400, "code_required")
	bad := purgeBody()
	bad["code"] = authtest.WrongTOTP(key, w2.env.Clock.Now())
	if r := admin2.post("/core/data/purge", bad); r.Code != 400 || r.code() == "" {
		t.Fatalf("wrong code = %d %s", r.Code, r.Raw)
	}
	if w2.env.Count(t, `SELECT count(*) FROM core_user`) != 1 {
		t.Fatal("a refused purge deleted the user")
	}
	good := purgeBody()
	good["code"] = auth.TOTPCode(key, auth.TOTPStep(w2.env.Clock.Now()))
	wantOK(t, admin2.post("/core/data/purge", good), 200)
	<-w2.restarts
	if w2.env.Count(t, `SELECT count(*) FROM core_user`) != 0 {
		t.Error("the purge with the right password and code did not delete the users")
	}
}

// N3: the helper's backups are deleted LAST, after every local step that can fail has been prepared (the hook, the scratch database, the
// staged key, the trash), because that deletion cannot be undone. When the helper is asked, all of that already exists.
func TestContract_INV14_TheHelperIsAskedLast(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	w.plant()
	var sawHook, sawKey, sawTrash, sawOldData bool
	w.host.onPurge = func() {
		sawHook = len(w.wipeSeen) == 1
		sawKey = exists(w.key + ".new")
		entries, _ := os.ReadDir(filepath.Join(w.dir, "tmp"))
		for _, e := range entries {
			sawTrash = sawTrash || strings.HasPrefix(e.Name(), "purge-trash-")
		}
		sawOldData = w.env.Count(t, `SELECT count(*) FROM core_user`) == 1 && exists(filepath.Join(w.dir, "logs.db")) // nothing local is deleted yet
	}
	wantOK(t, admin.post("/core/data/purge", purgeBody()), 200)
	<-w.restarts
	if !sawHook || !sawKey || !sawTrash || !sawOldData {
		t.Errorf("when the helper was asked: hook ran %v, staged key %v, trash %v, data still there %v", sawHook, sawKey, sawTrash, sawOldData)
	}
}

// N3: a failure after the helper deleted its backups says so (500 backups_already_deleted, not "nothing was deleted"), and leaves the
// data on the box as it was, files and key included, so the purge can be tried again.
func TestContract_INV14_FailureAfterTheHelperSaysTheBackupsAreGone(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	gone, kept := w.plant()
	if err := os.Mkdir(filepath.Join(w.dir, "purge-compact-pending"), 0o700); err != nil { // makes the step after the helper fail
		t.Fatal(err)
	}
	before := w.tableCounts()
	keyBefore, _ := os.ReadFile(w.key)
	r := admin.post("/core/data/purge", purgeBody())
	if r.Code != 500 || r.code() != "backups_already_deleted" || strings.Contains(r.Raw, "Nothing was deleted") {
		t.Fatalf("purge = %d %s, want 500 backups_already_deleted", r.Code, r.Raw)
	}
	if w.host.calls != 1 {
		t.Errorf("the helper was asked %d times", w.host.calls)
	}
	for n, c := range w.tableCounts() {
		if before[n] != c {
			t.Errorf("table %s: %d rows before, %d after", n, before[n], c)
		}
	}
	for _, p := range append(gone, kept...) {
		if !exists(p) {
			t.Errorf("%s was not put back", p)
		}
	}
	if keyAfter, _ := os.ReadFile(w.key); string(keyAfter) != string(keyBefore) {
		t.Error("the key changed")
	}
	if w.gate.Active() {
		t.Error("the gate stayed shut")
	}
	wantOK(t, admin.get("/me"), 200)
}

// logs.db has a writer of its own (modules/logs): the purge freezes it under its own write lock before the file moves, so a write in
// flight finishes first and no ingest lands afterwards, in the moved file or in the one the next start makes. A live handle with a
// writer hammering it: after the purge the writer only gets ErrFrozen, the file and its sidecars are gone, and the file the next start
// makes holds no table, so no lines.
func TestContract_INV14_APurgeFreezesLogsDBAndLeavesNoLines(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logsPath := filepath.Join(dir, "logs.db")
	logsDB, err := store.Open(t.Context(), logsPath, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logsDB.Close() })
	insert := func(ctx context.Context) error {
		return logsDB.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO lines (line) VALUES ('a received line')`)
			return err
		})
	}
	if err := logsDB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `CREATE TABLE lines (id INTEGER PRIMARY KEY, line TEXT)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w := newDataWorldIn(t, dir, true, func(hc *core.HandlersConfig) { hc.AlsoFreeze = []*store.DB{logsDB} })
	admin := w.setupAdmin()
	ended := make(chan error, 1)
	var accepted atomic.Int64
	go func() { // the ingest: a write after write, until it is refused
		for {
			if err := insert(context.Background()); err != nil {
				ended <- err
				return
			}
			accepted.Add(1)
		}
	}()
	for accepted.Load() < 5 { // the writer is in flight
		runtime.Gosched()
	}
	wantOK(t, admin.post("/core/data/purge", purgeBody()), 200)
	select {
	case err := <-ended:
		if !errors.Is(err, store.ErrFrozen) {
			t.Errorf("the ingest ended with %v, want ErrFrozen", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the ingest was never refused: logs.db was not frozen")
	}
	<-w.restarts
	if err := insert(t.Context()); !errors.Is(err, store.ErrFrozen) {
		t.Errorf("a write after the purge = %v, want ErrFrozen", err)
	}
	for _, suf := range []string{"", "-wal", "-shm", "-journal"} {
		if exists(logsPath + suf) {
			t.Errorf("logs.db%s survived the purge", suf)
		}
	}
	// The next start: the old handle is gone, the file is made again, and it holds nothing.
	if err := logsDB.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := store.Open(t.Context(), logsPath, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fresh.Close() })
	var tables int
	if err := fresh.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*'`).Scan(&tables); err != nil || tables != 0 {
		t.Errorf("the fresh logs.db has %d tables (%v): lines survived the purge", tables, err)
	}
}

// A purge that fails thaws logs.db and puts its file back: the lines are there and the ingest goes on.
func TestContract_INV14_AFailedPurgeThawsLogsDB(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logsPath := filepath.Join(dir, "logs.db")
	logsDB, err := store.Open(t.Context(), logsPath, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logsDB.Close() })
	if err := logsDB.Write(t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `CREATE TABLE lines (id INTEGER PRIMARY KEY, line TEXT)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO lines (line) VALUES ('one'), ('two')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w := newDataWorldIn(t, dir, true, func(hc *core.HandlersConfig) { hc.AlsoFreeze = []*store.DB{logsDB} })
	admin := w.setupAdmin()
	if err := os.Mkdir(filepath.Join(dir, "purge-compact-pending"), 0o700); err != nil { // makes the step after the moves fail
		t.Fatal(err)
	}
	if r := admin.post("/core/data/purge", purgeBody()); r.Code != 500 {
		t.Fatalf("purge = %d %s, want 500", r.Code, r.Raw)
	}
	if !exists(logsPath) {
		t.Fatal("logs.db was not put back")
	}
	if err := logsDB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO lines (line) VALUES ('three')`)
		return err
	}); err != nil {
		t.Errorf("the ingest after a failed purge = %v: logs.db was not thawed", err)
	}
	var n int
	if err := logsDB.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM lines`).Scan(&n); err != nil || n != 3 {
		t.Errorf("lines = %d, %v, want 3", n, err)
	}
}

// A box configured without a helper but with a honeypot says in kept that the honeypot's raw log stays.
func TestContract_INV14_KeptSaysTheHoneypotLogStays(t *testing.T) {
	t.Parallel()
	w := newDataWorldIn(t, t.TempDir(), false, func(hc *core.HandlersConfig) { hc.AlsoKept = []string{"honeypot_log"} })
	admin := w.setupAdmin()
	r := admin.post("/core/data/purge", purgeBody())
	wantOK(t, r, 200)
	if kept, _ := r.JSON["kept"].([]any); len(kept) != 2 || kept[0] != "host_backups" || kept[1] != "honeypot_log" {
		t.Fatalf("kept = %v", r.JSON["kept"])
	}
	<-w.restarts
}

// L1, the other direction: while host work holds the gate (a request that has passed it and is still calling the helper), a purge does not
// start: 409 busy, nothing deleted, the helper not asked; when the work is done the purge goes through. Host work cannot slip in after the
// purge's busy check, because the purge holds the write side from then on.
func TestContract_INV14_PurgeWaitsForHostWorkToFinish(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	w.plant()
	before := w.tableCounts()
	leave, ok := w.gate.Enter() // a host call in progress
	if !ok {
		t.Fatal("the gate was shut")
	}
	wantStatus(t, admin.post("/core/data/purge", purgeBody()), 409, "busy")
	if w.host.calls != 0 || len(w.wipeSeen) != 0 {
		t.Error("a purge refused for running host work already called the helper or the hook")
	}
	for n, c := range w.tableCounts() {
		if before[n] != c {
			t.Errorf("table %s changed by a refused purge", n)
		}
	}
	leave()
	wantOK(t, admin.post("/core/data/purge", purgeBody()), 200)
	<-w.restarts
	if _, ok := w.gate.Enter(); ok {
		t.Error("host work could start after the purge: the gate is open")
	}
}

// N4: while a purge runs, core's own endpoints that start host work answer 409 busy and leave no audit row: here an OS check and the
// backup download, with the gate shut by hand; they work again when it is open.
func TestContract_INV14_HostWorkIsRefusedWhilePurging(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{})
	e.checked()
	rows := func() int { return e.env.Count(t, `SELECT count(*) FROM core_audit`) }
	if !e.purgeGate.TryBegin() {
		t.Fatal("the gate was shut already")
	}
	if e.purgeGate.TryBegin() {
		t.Error("a second purge could shut the gate again")
	}
	before := rows()
	wantStatus(t, e.admin.post("/core/updates/os/check", nil), 409, "busy")
	wantStatus(t, e.admin.get("/core/data/backup"), 409, "busy")
	if rows() != before {
		t.Error("a refused request left an audit row")
	}
	e.purgeGate.End()
	if r := e.admin.post("/core/updates/os/check", nil); r.Code >= 400 {
		t.Errorf("the check after the gate opened = %d %s", r.Code, r.Raw)
	}
}

// Leftovers of an interrupted purge (the trash, a scratch database, a staged key) are swept when the box starts.
func TestData_StartSweepsWhatAPurgeLeft(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, p := range []string{"tmp/purge-trash-aaaa/000-logs.db", "tmp/purge-fresh-bbbb/fresh.db", "vedette.key.new", "tmp/logs-export/keep-me"} {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	newDataWorldIn(t, dir, true)
	for _, p := range []string{"tmp/purge-trash-aaaa", "tmp/purge-fresh-bbbb", "vedette.key.new"} {
		if exists(filepath.Join(dir, p)) {
			t.Errorf("%s survived the start", p)
		}
	}
	if !exists(filepath.Join(dir, "tmp/logs-export/keep-me")) || !exists(filepath.Join(dir, "vedette.key")) {
		t.Error("the sweep removed something that is not a purge leftover")
	}
}

// The compaction a purge asked for is done at the next start, and when it fails the marker stays so the next start tries again.
func TestData_CompactionIsRetriedUntilItWorks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	marker := filepath.Join(dir, "purge-compact-pending")
	db := storetest.New(t)
	if err := core.CompactIfPending(t.Context(), db, dir); err != nil || exists(marker) {
		t.Fatalf("without a marker: %v", err)
	}
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	closed := storetest.New(t)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := core.CompactIfPending(t.Context(), closed, dir); err == nil || !exists(marker) {
		t.Fatalf("a failed compaction must keep the marker: %v", err)
	}
	if err := core.CompactIfPending(t.Context(), db, dir); err != nil || exists(marker) {
		t.Fatalf("the retry: %v, marker still there: %v", err, exists(marker))
	}
}

// Only an administrator may export or purge; the refusal changes nothing.
func TestData_ExportAndPurgeAreAdminOnly(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	w.setupAdmin()
	before := w.tableCounts()
	for _, role := range []string{"viewer", "operator"} {
		c, _ := w.signIn(role+"@acme.example", role)
		wantStatus(t, c.get("/core/data/export"), 403, "forbidden")
		wantStatus(t, c.post("/core/data/purge", map[string]any{"confirm": "Acme Co"}), 403, "forbidden")
	}
	after := w.tableCounts()
	if after["core_user"] != before["core_user"]+2 || after["core_org"] != 1 {
		t.Errorf("counts changed by a refused purge: %v -> %v", before, after)
	}
	wantStatus(t, w.client().get("/core/data/export"), 401, "unauthenticated")
}

// The data file list is names, never paths.
func TestData_FileNamesAreCheckedAtStart(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"../x.db", "a/b.db", "/etc/passwd", "", "Logs.db", "vedette.db", "vedette.key", "snapshots", "tmp", ".hidden", "a b"} {
		if err := core.CheckDataFilesForTest([]string{bad}); err == nil {
			t.Errorf("data file %q accepted", bad)
		}
	}
	if err := core.CheckDataFilesForTest([]string{"logs.db", "other-module.db"}); err != nil {
		t.Errorf("plain names refused: %v", err)
	}
}

// exportOf downloads the export and decodes it.
func exportOf(t *testing.T, c *client) (reply, map[string]any) {
	t.Helper()
	r := c.get("/core/data/export")
	wantOK(t, r, 200)
	var doc map[string]any
	if err := json.Unmarshal([]byte(r.Raw), &doc); err != nil {
		t.Fatalf("the export is not JSON: %v\n%.300s", err, r.Raw)
	}
	return r, doc
}

// GET /core/data/export: a dated attachment that is never cached, written for the administrator in core_audit, with the data
// of the box and no secret in it. Secrets are planted in every table and column that holds one; the file is searched for each.
func TestContract_INV28_ExportHoldsNoSecretMaterial(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	admin := w.setupAdmin()
	w.plant()
	user, _ := w.signIn("ann@acme.example", "viewer")
	// Secret-bearing rows of core: a secret, a TOTP seed, an email code, a connection's secret.
	var sealed string
	err := w.env.DB.Write(t.Context(), func(tx *sql.Tx) error {
		id, _, err := w.env.Secrets.Seal(t.Context(), tx, "test_export", []byte("PLANT-plaintext-secret-0003"), true)
		sealed = id
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var userID string
	if err := w.env.DB.Reader().QueryRowContext(t.Context(), `SELECT id FROM core_user WHERE email = 'ann@acme.example'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	w.exec(`INSERT INTO core_user_totp (user_id, secret_id, confirmed, last_step, created_at) VALUES (?, ?, 1, 5, '2026-11-09T08:00:00.000Z')`, userID, sealed)
	w.exec(`INSERT INTO core_email_code (user_id, code_hash, expires_at, tries, sent_at) VALUES (?, ?, '2026-11-09T09:00:00.000Z', 0, '2026-11-09T08:00:00.000Z')`, userID, strings.Repeat("c0de", 16))

	r, doc := exportOf(t, admin)
	if cd := r.Header.Get("Content-Disposition"); cd != "attachment; filename=vedette-export-2026-11-09.json" {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", r.Header.Get("Cache-Control"))
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/json" { // L3: the generated file encoder says octet-stream
		t.Errorf("Content-Type = %q", ct)
	}
	if doc["format"] != "vedette-export/1" || doc["org"] != "Acme Co" || doc["truncated"] != false || doc["exported_at"] == nil {
		t.Errorf("export head = %v", doc)
	}
	tables, _ := doc["tables"].(map[string]any)
	if rows, _ := tables["core_user"].([]any); len(rows) != 2 {
		t.Errorf("core_user rows in the export = %v", tables["core_user"])
	}
	if rows, _ := tables["tm_child"].([]any); len(rows) != 1 {
		t.Fatalf("tm_child rows in the export = %v", tables["tm_child"])
	} else if row := rows[0].(map[string]any); row["note"] != "child note" || row["last4"] != "abcd" || row["secret_last4"] != "wxyz" || len(row) != 5 {
		t.Errorf("tm_child row = %v (id, parent_id, note, last4 and secret_last4 only)", row)
	}
	if rows, _ := tables["core_audit"].([]any); len(rows) == 0 || rows[0].(map[string]any)["hash"] == nil {
		t.Errorf("the audit log, with its hashes, is not in the export")
	}

	// Nothing secret: whole tables and columns that are left out are searched for in the file.
	for _, name := range []string{"core_secret", "core_session", "core_user_totp", "core_email_code", "core_email_code_send", "core_sensor_cert"} {
		if _, has := tables[name]; has {
			t.Errorf("table %s is in the export", name)
		}
	}
	for _, key := range []string{`"password_hash"`, `"token_hash"`, `"csrf_hash"`, `"code_hash"`, `"secret_id"`, `"api_secret"`, `"ciphertext"`, `"nonce"`, `"blobby"`} {
		if strings.Contains(r.Raw, key) {
			t.Errorf("the export has the column %s", key)
		}
	}
	secrets := []string{authtest.Password, "PLANT-api-secret-0001", "PLANT-token-hash-0002", "PLANT-plaintext-secret-0003", strings.Repeat("c0de", 16), "deadbeef"}
	for _, ck := range []string{auth.CookieSession, auth.CookieCSRF} {
		secrets = append(secrets, user.cookie(ck).Value, admin.cookie(ck).Value)
	}
	// Every value of a column or table the policy leaves out, read from the database itself.
	for _, q := range []string{
		`SELECT password_hash FROM core_user`, `SELECT token_hash FROM core_session`, `SELECT csrf_hash FROM core_session`,
		`SELECT code_hash FROM core_email_code`, `SELECT id FROM core_secret`, `SELECT hex(ciphertext) FROM core_secret`, `SELECT hex(nonce) FROM core_secret`,
		`SELECT api_secret FROM tm_child`, `SELECT token_hash FROM tm_child`,
	} {
		rows, err := w.env.DB.Reader().QueryContext(t.Context(), q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		n := 0
		for rows.Next() {
			var s sql.NullString
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			if len(s.String) >= 8 {
				secrets = append(secrets, s.String)
				n++
			}
		}
		_ = rows.Close()
		if n == 0 {
			t.Errorf("nothing planted for %q", q)
		}
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(r.Raw, s) {
			t.Errorf("the export contains the secret %.12q...", s)
		}
	}
	if n := w.env.Count(t, `SELECT count(*) FROM core_audit WHERE action = 'data.export' AND user = 'admin@acme.example'`); n != 1 {
		t.Errorf("data.export audit rows = %d, want 1 with the administrator's name", n)
	}
	exportOf(t, admin) // the slot was given back: a second export works
}

// The export is written row by row and stops at its cap: over it the file ends early with truncated:true and the table it
// stopped in, is still valid JSON and never longer than the cap.
func TestContract_INV28_ExportStopsAtItsCap(t *testing.T) {
	t.Parallel()
	w := newDataWorld(t)
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(w.logs.String())
		}
	})
	admin := w.setupAdmin()
	w.exec(`INSERT INTO tm_parent (id, name) VALUES ('p1', 'parent')`)
	err := w.env.DB.Write(t.Context(), func(tx *sql.Tx) error {
		for i := range 5000 {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO tm_child (parent_id, note) VALUES ('p1', ?)`, fmt.Sprintf("row %d %s", i, strings.Repeat("x", 100))); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, full := exportOf(t, admin)
	if full["truncated"] != false || len(full["tables"].(map[string]any)["tm_child"].([]any)) != 5000 {
		t.Fatalf("the uncapped export is not whole")
	}
	for _, limit := range []int64{600 << 10, 20 << 10, 1 << 10} {
		w.h.SetExportCapForTest(limit)
		r, doc := exportOf(t, admin)
		if int64(len(r.Raw)) > limit {
			t.Errorf("cap %d: the file is %d bytes", limit, len(r.Raw))
		}
		if doc["truncated"] != true || doc["truncated_in"] == nil {
			t.Errorf("cap %d: truncated = %v, truncated_in = %v", limit, doc["truncated"], doc["truncated_in"])
		}
	}
}
