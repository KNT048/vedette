package findings

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/findings/findingstest"
	"github.com/knt048/vedette/modules/inventory"
)

// Migration 0018 starts a device that already has a finding as checked at its last change, so an upgraded box does not show every device
// as checking for the minutes the first pass takes; a device with none has no row (it is matched by the pass, and shows as checking).
func TestMigrationDeviceCheckBackfill(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	for _, m := range []storetest.Migration{{Module: "core", FS: core.Migrations}, {Module: "inventory", FS: inventory.Migrations}} {
		// migrates on purpose: the test is about this migration on pre-filled data
		if err := store.Migrate(ctx, db, m.Module, m.FS); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MigrateTo(ctx, db, "findings", Migrations, 17); err != nil {
		t.Fatal(err)
	}
	findingstest.ParentRows(t, db)
	at := time.Now().UTC().AddDate(0, 0, -3).Format(tsLayout)
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO fnd_finding (id, asset_id, cve, software_id, detected, basis, verified, range_origin,
			fix_kind, fix_key, state, urgency, urgency_at, first_seen, last_seen, updated_at)
			VALUES ('f-1', 'a-1', 'CVE-2026-91001', 's-ssh', 1, 'banner_version', 'no', 'nvd', 'unknown', 'openbsd|openssh|unknown|', 'open', 2, ?1, ?1, ?1, ?1)`, at)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test is about this migration on pre-filled data
	if err := store.Migrate(ctx, db, "findings", Migrations); err != nil {
		t.Fatal(err)
	}
	var checked string
	var readable int
	if err := db.Reader().QueryRowContext(ctx, `SELECT checked_at, readable FROM fnd_device_check WHERE device_id = 'a-1'`).Scan(&checked, &readable); err != nil {
		t.Fatalf("a device with a finding has no check row: %v", err)
	}
	if checked != at || readable != 1 {
		t.Fatalf("row = %q %d, want the finding's last change and readable", checked, readable)
	}
	var n int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM fnd_device_check`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d rows (%v), want one: a device with no finding or question has none", n, err)
	}
}
