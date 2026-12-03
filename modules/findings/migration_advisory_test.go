package findings

import (
	"database/sql"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/inventory"
)

// Migration 14 drops the box's own advisory readings, so each CVE is read again with the reading that keeps to what a page says of that
// CVE; the AI's checks (a person's rejection with them) and the structured ones stay.
func TestMigration14_DropsTheAdvisoryReadingsToReadThemAgain(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	for _, m := range []storetest.Migration{{Module: "core", FS: core.Migrations}, {Module: "inventory", FS: inventory.Migrations}} {
		if err := store.Migrate(ctx, db, m.Module, m.FS); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MigrateTo(ctx, db, "findings", Migrations, 13); err != nil {
		t.Fatal(err)
	}
	row := func(key, by, verdict, model, rejected string) string {
		k := key
		for len(k) < 64 {
			k += "0"
		}
		m, r, ra := "NULL", "NULL", "NULL"
		if model != "" {
			m = "'" + model + "'"
		}
		if rejected != "" {
			r, ra = "'"+rejected+"'", "'2026-11-02T00:00:00.000Z'"
		}
		return `('` + k + `', 'CVE-2021-41773', 'apache|http_server', '2.4', '2.4.62', '` + k + `', '` + by + `', '` + verdict + `', ` +
			map[bool]string{true: "'likely'", false: "NULL"}[by == "ai"] + `, 'reason', 'system', '2026-11-01T00:00:00.000Z', ` + m + `, ` + r + `, ` + ra + `)`
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO fnd_possible_check (check_key, cve, product_key, line, version, evidence_hash, decided_by, verdict,
			confidence, reason, checked_by, checked_at, model, rejected_by, rejected_at) VALUES `+
			row("a1", "advisory", "affected", "", "")+`, `+row("a2", "advisory", "not_affected", "", "")+`, `+
			row("b1", "ai", "affected", "model", "")+`, `+row("b2", "ai", "not_affected", "model", "ana@example.com")+`, `+
			row("c1", "structured", "unsure", "", ""))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, db, "findings", Migrations); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := db.Reader().QueryRowContext(ctx, `SELECT group_concat(substr(check_key, 1, 2), ',') FROM (SELECT check_key FROM fnd_possible_check ORDER BY check_key)`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != "b1,b2,c1" {
		t.Errorf("checks left %q, want b1,b2,c1 (the AI's, a rejected one with them, and the structured one)", left)
	}
}
