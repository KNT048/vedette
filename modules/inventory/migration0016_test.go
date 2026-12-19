package inventory_test

import (
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/inventory"
)

// TestMigration0016AddsThreeTablesOnly: a database at 0015 with a device, an observation, texts, readings and a dismissed suggestion
// migrates to 0016 with every object and row it had, and exactly three new tables; their checks refuse what is no value of theirs,
// and a deleted device takes its applied values and rejections, never the counted answers of people.
func TestMigration0016AddsThreeTablesOnly(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	if err := store.MigrateTo(ctx, db, "inventory", inventory.Migrations, 15); err != nil {
		t.Fatal(err)
	}
	const ts = "2026-12-01T09:00:00.000Z"
	write := func(q string, args ...any) error {
		return db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err })
	}
	for _, q := range []string{
		`INSERT INTO inv_asset (id, kind, origin, first_seen, last_seen) VALUES ('a1', 'unknown', 'discovered', ?1, ?1)`,
		`INSERT INTO inv_observation (id, asset_id, field, value, source, confidence, seen_at) VALUES ('o1', 'a1', 'vendor', 'Brother', 'passive', 0.4, ?1)`,
		`INSERT INTO inv_says (asset_id, kind, text_hash, role, text, first_seen, last_seen) VALUES ('a1', 'sysdescr', '` + strings.Repeat("a", 64) + `', 'snmp', 'Brother NC-8300w', ?1, ?1)`,
		`INSERT INTO inv_recog (asset_id, kind, field, value, fp, certainty, text_at, derived_at) VALUES ('a1', 'sysdescr', 'vendor', 'Brother', 'fp1', 0.9, ?1, ?1)`,
		`INSERT INTO inv_recog_dismissed (asset_id, field, value, dismissed_at, dismissed_by) VALUES ('a1', 'vendor', 'Brother Industries, Ltd.', ?1, 'op@example.test')`,
		`INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('enabled', 'false', ?1, 'op@example.test')`,
	} {
		if err := write(q, ts); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	read := func(q string) []string {
		rows, err := db.Reader().QueryContext(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	objects := `SELECT type||' '||name||' '||ifnull(sql,'') FROM sqlite_master WHERE name LIKE 'inv\_%' ESCAPE '\' AND name <> 'inv_recog_state' ORDER BY name`
	data := `SELECT 'asset '||id||kind FROM inv_asset UNION ALL SELECT 'obs '||id||value FROM inv_observation UNION ALL SELECT 'says '||text FROM inv_says
		UNION ALL SELECT 'recog '||value||fp FROM inv_recog UNION ALL SELECT 'dismissed '||value||dismissed_by FROM inv_recog_dismissed
		UNION ALL SELECT 'state '||key||value||updated_by FROM inv_recog_state ORDER BY 1`
	beforeObjects, beforeData := read(objects), read(data)
	// migrates on purpose: the test holds a database at 0015 and checks what 0016 does to it (and only it: a later migration rebuilds
	// inv_observation and adds a column to inv_asset)
	if err := store.MigrateTo(ctx, db, "inventory", inventory.Migrations, 16); err != nil {
		t.Fatal(err)
	}
	afterObjects := read(objects)
	var added []string
	for _, o := range afterObjects {
		if !slices.Contains(beforeObjects, o) {
			added = append(added, strings.Fields(o)[1])
		}
	}
	for _, o := range beforeObjects {
		if !slices.Contains(afterObjects, o) {
			t.Errorf("an object changed or went: %s", o)
		}
	}
	if !slices.Equal(added, []string{"inv_identity_applied", "inv_identity_rejected", "inv_identity_tally"}) {
		t.Errorf("added %v", added)
	}
	if after := read(data); !slices.Equal(after, beforeData) {
		t.Errorf("rows changed:\n%v\n%v", beforeData, after)
	}
	for name, q := range map[string]string{
		"a field not on the list":    `INSERT INTO inv_identity_applied (asset_id, field, source, value, value_key, evidence, certainty, heard_at, applied_at) VALUES ('a1', 'serial', 'recog', 'x', 'x', 'e', 0.5, ?1, ?1)`,
		"a source not on the list":   `INSERT INTO inv_identity_applied (asset_id, field, source, value, value_key, evidence, certainty, heard_at, applied_at) VALUES ('a1', 'vendor', 'snmp', 'x', 'x', 'e', 0.5, ?1, ?1)`,
		"a certainty above 1":        `INSERT INTO inv_identity_applied (asset_id, field, source, value, value_key, evidence, certainty, heard_at, applied_at) VALUES ('a1', 'vendor', 'recog', 'x', 'x', 'e', 1.5, ?1, ?1)`,
		"an empty key":               `INSERT INTO inv_identity_rejected (asset_id, field, source, value_key, rejected_at, rejected_by) VALUES ('a1', 'vendor', 'recog', '', ?1, 'op')`,
		"a time that is no time":     `INSERT INTO inv_identity_tally (source, field, asset_id, value_key, applied_at) VALUES ('recog', 'vendor', 'a1', 'x', 'yesterday')`,
		"a family in the tally":      `INSERT INTO inv_identity_tally (source, field, asset_id, value_key, applied_at) VALUES ('recog', 'family', 'a1', 'x', ?1)`,
		"a state key that is none":   `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('bogus', 'off', ?1, 'op')`,
		"a device that is not there": `INSERT INTO inv_identity_rejected (asset_id, field, source, value_key, rejected_at, rejected_by) VALUES ('nope', 'vendor', 'recog', 'x', ?1, 'op')`,
	} {
		if err := write(q, ts); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, q := range []string{
		`INSERT INTO inv_identity_applied (asset_id, field, source, value, value_key, evidence, certainty, heard_at, applied_at) VALUES ('a1', 'vendor', 'recog', 'Brother', 'brother', 'sysdescr:fp1', 0.9, ?1, ?1)`,
		`INSERT INTO inv_identity_rejected (asset_id, field, source, value_key, rejected_at, rejected_by) VALUES ('a1', 'family', 'ai', 'fortigate', ?1, 'op@example.test')`,
		`INSERT INTO inv_identity_tally (source, field, asset_id, value_key, applied_at) VALUES ('recog', 'vendor', 'a1', 'brother', ?1)`,
		`INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('applied:ai', 'off', ?1, 'op@example.test')`,
	} {
		if err := write(q, ts); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
	if err := write(`DELETE FROM inv_asset WHERE id = 'a1'`); err != nil {
		t.Fatal(err)
	}
	if got := read(`SELECT 'applied' FROM inv_identity_applied UNION ALL SELECT 'rejected' FROM inv_identity_rejected UNION ALL SELECT 'tally' FROM inv_identity_tally`); !slices.Equal(got, []string{"tally"}) {
		t.Errorf("after the delete: %v", got)
	}
}
