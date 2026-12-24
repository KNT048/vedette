package audit_test

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/chain"
	"github.com/knt048/vedette/core/chain/chainhead"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

var at = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func originDB(t *testing.T) (*store.DB, *audit.Log) {
	t.Helper()
	return storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}), audit.New(func() time.Time { return at })
}

func add(t *testing.T, ctx context.Context, db *store.DB, l *audit.Log, user, action string) {
	t.Helper()
	err := db.Write(t.Context(), func(tx *sql.Tx) error {
		return l.Append(ctx, tx, audit.Entry{User: user, Action: action, Target: "x"})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func from(t *testing.T, ip string, via audit.Via) context.Context {
	t.Helper()
	return audit.WithOrigin(t.Context(), audit.Origin{IP: netip.MustParseAddr(ip), Via: via, Session: "ses-1"})
}

func column(t *testing.T, db *store.DB, q string) string {
	t.Helper()
	var s string
	if err := db.Reader().QueryRowContext(t.Context(), q).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func verify(t *testing.T, db *store.DB) chain.Result {
	t.Helper()
	res, err := audit.Verify(t.Context(), db.Reader())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func exec(t *testing.T, db *store.DB, q string) {
	t.Helper()
	err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), q)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A row written before the origin columns (its hash made over the columns there were then) verifies beside new ones, and an address
// removed or changed afterwards does not.
func TestOldRowsVerifyAndAStrippedAddressDoesNot(t *testing.T) {
	t.Parallel()
	db, l := originDB(t)
	old := map[string]any{"id": "au-old", "ts": "2026-11-09T12:00:00.000Z", "user": "ann@acme.example", "action": "auth.login", "target": "x", "detail": nil}
	hash, err := chain.HashCanonical(chain.Genesis, old)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `INSERT INTO core_audit (id, prev_hash, hash, ts, user, action, target) VALUES ('au-old', '`+chain.Genesis+`', '`+hash+
		`', '2026-11-09T12:00:00.000Z', 'ann@acme.example', 'auth.login', 'x')`)
	if err := db.Write(t.Context(), func(tx *sql.Tx) error { return chainhead.Advance(t.Context(), tx, "core_audit", hash, at) }); err != nil {
		t.Fatal(err)
	}
	add(t, from(t, "192.0.2.5", audit.ViaWeb), db, l, "ann@acme.example", "auth.login")
	add(t, t.Context(), db, l, "system", "audit.pruned")
	if res := verify(t, db); !res.OK || res.Count != 3 {
		t.Fatalf("verify = %+v", res)
	}
	if got := column(t, db, `SELECT via || ' ' || COALESCE(ip, '-') FROM core_audit WHERE user = 'system'`); got != "system -" {
		t.Fatalf("the box's own line = %q", got)
	}
	exec(t, db, `DROP TRIGGER core_audit_no_update`)
	exec(t, db, `UPDATE core_audit SET ip = NULL WHERE ip IS NOT NULL`)
	if res := verify(t, db); res.OK || res.BrokenAt != 2 {
		t.Fatalf("a stripped address verifies: %+v", res)
	}
}

func TestRefusalsAreFolded(t *testing.T) {
	t.Parallel()
	db, l := originDB(t)
	r := audit.NewRefusals(db, l, nil)
	for range 250 {
		r.Refused(from(t, "192.0.2.5", audit.ViaWeb), "ann@acme.example", "core_post_core_data_purge")
	}
	if got := column(t, db, `SELECT group_concat(COALESCE(detail, '-'), ',') FROM core_audit`); got != "-,10 times this hour,100 times this hour" {
		t.Fatalf("lines = %q", got)
	}
}

func run(t *testing.T, w *audit.Watch, name string) []health.Problem {
	t.Helper()
	for _, c := range w.HealthChecks() {
		if c.Name == name {
			p, known, err := c.Run(t.Context())
			if err != nil || !known {
				t.Fatalf("%s: known %v, %v", name, known, err)
			}
			return slices.DeleteFunc(p, func(x health.Problem) bool { return x.Unknown }) // held open, not told
		}
	}
	t.Fatalf("no check %s", name)
	return nil
}

func TestChecks(t *testing.T) {
	t.Parallel()
	db, l := originDB(t)
	r := health.NewRegistry()
	now := at
	w := audit.NewWatch(db, func() time.Time { return now })
	for _, c := range w.HealthChecks() {
		if err := r.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	// An ordinary day: a few mistyped passwords, a first sign-in, SSO refusals, an empty log at start.
	for range 4 {
		add(t, from(t, "192.0.2.9", audit.ViaWeb), db, l, "ann@acme.example", "auth.login_failed")
	}
	add(t, from(t, "192.0.2.9", audit.ViaWeb), db, l, "ann@acme.example", "auth.login")
	job := w.Job()
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"core/audit_chain", "core/signin_failures", "core/signin_new_address"} {
		if p := run(t, w, name); len(p) != 0 {
			t.Fatalf("%s on an ordinary day: %v", name, p)
		}
	}
	for range audit.FailuresLimit {
		add(t, from(t, "192.0.2.66", audit.ViaWeb), db, l, "unknown", "auth.login_failed")
	}
	add(t, from(t, "192.0.2.10", audit.ViaWeb), db, l, "ann@acme.example", "auth.login")
	if p := run(t, w, "core/signin_failures"); len(p) != 1 || p[0].ObjectID != "192.0.2.66" {
		t.Fatalf("failures = %v", p)
	}
	if p := run(t, w, "core/signin_new_address"); len(p) != 1 || !strings.Contains(p[0].Detail, "192.0.2.10") {
		t.Fatalf("new address = %v", p)
	}
	now = at.Add(time.Hour)
	if p := append(run(t, w, "core/signin_failures"), run(t, w, "core/signin_new_address")...); len(p) != 0 {
		t.Fatalf("an hour later: %v", p)
	}
	exec(t, db, `DROP TRIGGER core_audit_no_update`)
	exec(t, db, `UPDATE core_audit SET target = 'edited' WHERE seq = 2`)
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p := run(t, w, "core/audit_chain"); len(p) != 1 || !strings.Contains(p[0].Detail, "line 2") {
		t.Fatalf("chain = %v", p)
	}
}
