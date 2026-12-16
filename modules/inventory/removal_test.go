package inventory_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/inventory"
)

// Migration 0011 drops the removal tables from a box that holds removal rows: every device stays as it was, and the machines the
// rows kept out are simply unknown again (they come back under To review when a sensor sees them).
func TestMigrationRemovalDropKeepsTheStoredDevices(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	// migrates on purpose: the test is about this migration on pre-filled data
	if err := store.Migrate(ctx, db, "core", core.Migrations); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, db, "inventory", inventory.Migrations, 10); err != nil {
		t.Fatal(err)
	}
	const ts = "2026-11-27T09:00:00.000Z"
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO inv_asset (id, ip, mac, kind, origin, approved, approved_at, fragile, first_seen, last_seen)
				VALUES ('a-added', '10.0.10.1', '3c:22:fb:00:00:01', 'unknown', 'manual', 1, '` + ts + `', 0, '` + ts + `', '` + ts + `')`,
			`INSERT INTO inv_removed (id, name, ip, agent, removed_by, removed_at) VALUES ('rm-1', 'old', '10.0.10.9', 'none', 'it@acme.example', '` + ts + `')`,
			`INSERT INTO inv_removed_id (removed_id, kind, value) VALUES ('rm-1', 'mac', '3c:22:fb:00:00:09')`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test is about this migration on pre-filled data
	if err := store.Migrate(ctx, db, "inventory", inventory.Migrations); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"inv_removed", "inv_removed_id"} {
		var n int
		if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = ?`, tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s after the upgrade: %d, %v; want the table gone", tbl, n, err)
		}
	}
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	svc, err := inventory.New(inventory.Config{DB: db, Audit: audit.New(nil), Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := svc.Device(ctx, "a-added"); err != nil || d.State != inventory.DeviceAdded {
		t.Errorf("the stored device after the upgrade: %+v, %v", d, err)
	}
}
