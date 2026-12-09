package findings

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/inventory"
)

// Migration 14 drops the box's own advisory readings of "affected" from a page's text, so each CVE is read again with the reading that
// keeps to what a page says of that CVE; a CSAF document's reading, a "not affected", the AI's checks (a person's rejection with them)
// and the structured ones stay.
func TestMigration14_DropsTheAdvisoryReadingsToReadThemAgain(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	for _, m := range []storetest.Migration{{Module: "core", FS: core.Migrations}, {Module: "inventory", FS: inventory.Migrations}} {
		// migrates on purpose: the test is about this migration on pre-filled data
		if err := store.Migrate(ctx, db, m.Module, m.FS); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MigrateTo(ctx, db, "findings", Migrations, 13); err != nil {
		t.Fatal(err)
	}
	rows := []struct{ key, by, verdict, model, rejected, quote string }{
		{"a1", "advisory", "affected", "", "", "This issue affects Apache HTTP Server: from 2.4.30 through 2.4.70."},
		{"a2", "advisory", "not_affected", "", "", "fixed: Example Server 3.2.5"},
		{"a3", "advisory", "affected", "", "", "known_affected: Example Server 3.2.1"},
		{"a4", "advisory", "affected", "", "", "affected: cpe:2.3:a:example:server:3.2.1:*:*:*:*:*:*:*"},
		{"b1", "ai", "affected", "model", "", ""}, {"b2", "ai", "not_affected", "model", "ana@example.com", ""}, {"c1", "structured", "unsure", "", "", ""},
	}
	nullable := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		for _, r := range rows {
			k := r.key + strings.Repeat("0", 64-len(r.key))
			var confidence, rejectedAt any
			if r.by == "ai" {
				confidence = "likely"
			}
			if r.rejected != "" {
				rejectedAt = "2026-11-02T00:00:00.000Z"
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_possible_check (check_key, cve, product_key, line, version, evidence_hash, decided_by,
				verdict, confidence, reason, quote, checked_by, checked_at, model, rejected_by, rejected_at)
				VALUES (?, 'CVE-2021-41773', 'apache|http_server', '2.4', '2.4.62', ?, ?, ?, ?, 'reason', ?, 'system', '2026-11-01T00:00:00.000Z', ?, ?, ?)`,
				k, k, r.by, r.verdict, confidence, r.quote, nullable(r.model), nullable(r.rejected), rejectedAt); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test is about this migration on pre-filled data
	if err := store.Migrate(ctx, db, "findings", Migrations); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := db.Reader().QueryRowContext(ctx, `SELECT group_concat(substr(check_key, 1, 2), ',') FROM (SELECT check_key FROM fnd_possible_check ORDER BY check_key)`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != "a2,a3,a4,b1,b2,c1" {
		t.Errorf("checks left %q, want a2,a3,a4,b1,b2,c1 (a document's and a not affected, the AI's, a rejected one with them, the structured one)", left)
	}
}
