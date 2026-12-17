package inventory_test

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/inventory"
)

// TestMigration0015KeepsEveryRow: a database at 0014 with texts and readings of every kind of the suggestions migrates to 0015 with the
// same rows, accepts what 0015 adds (the scan role, the family field) and still refuses what 0014 refused.
func TestMigration0015KeepsEveryRow(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	if err := store.MigrateTo(ctx, db, "inventory", inventory.Migrations, 14); err != nil {
		t.Fatal(err)
	}
	ts := "2026-12-01T09:00:00.000Z"
	hash := func(i int) string { return fmt.Sprintf("%064x", i) }
	kinds := []struct{ kind, role string }{{"sysdescr", "snmp"}, {"sysobjid", "snmp"}, {"lldp", "passive"}, {"cdp", "passive"}, {"mdns", "passive"}}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_asset (id, kind, origin, first_seen, last_seen) VALUES ('a1', 'unknown', 'discovered', ?1, ?1)`, ts); err != nil {
			return fmt.Errorf("asset: %w", err)
		}
		for i, k := range kinds {
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_says (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen) VALUES ('a1', ?, ?, ?, '', ?, ?, ?)`,
				k.kind, hash(i), k.role, "text "+k.kind, ts, ts); err != nil {
				return fmt.Errorf("says: %w", err)
			}
			for _, f := range []string{"vendor", "model", "os", "hint"} {
				if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES ('a1', ?, ?, ?, '', 'fp:1', 0.9, ?, ?)`,
					k.kind, f, f+" of "+k.kind, ts, ts); err != nil {
					return fmt.Errorf("recog: %w", err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at) VALUES ('a1', 'dhcp60', 'vendor', 'Acme', 'aa:bb:cc:dd:ee:ff', 'fp:2', 0.6, ?1, ?1)`, ts); err != nil {
			return err
		}
		for _, f := range []string{"vendor", "model", "os", "hint"} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_dismissed (asset_id, field, value, dismissed_at, dismissed_by) VALUES ('a1', ?, 'v', ?, 'op@example.test')`, f, ts); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('enabled', 'true', ?1, 'op@example.test')`, ts)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dump := func() map[string]string {
		out := map[string]string{}
		for name, q := range map[string]string{
			"says":      `SELECT asset_id||'|'||kind||'|'||text_hash||'|'||role||'|'||mac||'|'||text||'|'||first_seen||'|'||last_seen FROM inv_says ORDER BY 1`,
			"recog":     `SELECT asset_id||'|'||kind||'|'||field||'|'||value||'|'||mac||'|'||fp||'|'||certainty||'|'||text_at||'|'||derived_at FROM inv_recog ORDER BY 1`,
			"dismissed": `SELECT asset_id||'|'||field||'|'||value||'|'||dismissed_at||'|'||dismissed_by FROM inv_recog_dismissed ORDER BY 1`,
			"state":     `SELECT key||'|'||value FROM inv_recog_state ORDER BY 1`,
		} {
			rows, err := db.Reader().QueryContext(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			for rows.Next() {
				var l string
				if err := rows.Scan(&l); err != nil {
					t.Fatal(err)
				}
				lines = append(lines, l)
			}
			_ = rows.Close()
			out[name] = strings.Join(lines, "\n")
		}
		return out
	}
	before := dump()
	// 0014 refuses what 0015 adds
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO inv_says (asset_id, kind, text_hash, role, text, first_seen, last_seen) VALUES ('a1', 'httpserver', ?, 'scan', 'x', ?2, ?2)`, hash(90), ts)
		return err
	}); err == nil {
		t.Fatal("0014 accepted the scan role")
	}
	// migrates on purpose: the test holds a database at 0014 with rows of every kind and checks what 0015 does to them
	if err := store.Migrate(ctx, db, "inventory", inventory.Migrations); err != nil {
		t.Fatal(err)
	}
	after := dump()
	for k := range before {
		if before[k] != after[k] || before[k] == "" {
			t.Errorf("%s changed or was empty:\n%s\n---\n%s", k, before[k], after[k])
		}
	}
	insert := func(q string, args ...any) error {
		return db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err })
	}
	if err := insert(`INSERT INTO inv_says (asset_id, kind, text_hash, role, text, first_seen, last_seen) VALUES ('a1', 'httpserver', ?, 'scan', 'x', ?2, ?2)`, hash(91), ts); err != nil {
		t.Errorf("the scan role: %v", err)
	}
	if err := insert(`INSERT INTO inv_recog (asset_id, kind, field, value, fp, certainty, text_at, derived_at) VALUES ('a1', 'sysobjid', 'family', 'FortiGate', 'oid:x', 0.9, ?1, ?1)`, ts); err != nil {
		t.Errorf("the family field: %v", err)
	}
	if err := insert(`INSERT INTO inv_recog_dismissed (asset_id, field, value, dismissed_at, dismissed_by) VALUES ('a1', 'family', 'FortiGate', ?, 'op@example.test')`, ts); err != nil {
		t.Errorf("a dismissed family: %v", err)
	}
	for name, q := range map[string]string{
		"a role not on the list":  `INSERT INTO inv_says (asset_id, kind, text_hash, role, text, first_seen, last_seen) VALUES ('a1', 'httpserver', '` + hash(92) + `', 'cloud', 'x', ?1, ?1)`,
		"a field not on the list": `INSERT INTO inv_recog (asset_id, kind, field, value, fp, certainty, text_at, derived_at) VALUES ('a1', 'sysobjid', 'serial', 'x', 'f', 0.9, ?1, ?1)`,
		"a kind with a symbol":    `INSERT INTO inv_says (asset_id, kind, text_hash, role, text, first_seen, last_seen) VALUES ('a1', 'http-server', '` + hash(93) + `', 'scan', 'x', ?1, ?1)`,
	} {
		if err := insert(q, ts); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// the tables cascade with the device as before
	if err := insert(`DELETE FROM inv_asset WHERE id = 'a1'`); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"inv_says", "inv_recog", "inv_recog_dismissed"} {
		var n int
		if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM `+tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s keeps %d rows of a deleted device (%v)", tbl, n, err)
		}
	}
}
