package sensoractive_test

import (
	"database/sql"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// TestMigration0003KeepsTheProbeLog: sa_probe is rebuilt for a shape CHECK that is a pattern; every row, its id and its run are kept,
// the AUTOINCREMENT counter goes on from the old one (a deleted last id is never given again), both indexes are there, the new shape
// and every old one are taken and a shape out of the pattern is not.
func TestMigration0003KeepsTheProbeLog(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations})
	if err := db.Write(ctx, func(tx *sql.Tx) error { // the inventory's device table, as sa_upnp and sa_ask reference it
		_, err := tx.ExecContext(ctx, `CREATE TABLE inv_asset (id TEXT NOT NULL PRIMARY KEY)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, db, "sensor-active", sa.Migrations, 2); err != nil {
		t.Fatal(err)
	}
	const at = "2026-12-19T10:00:00.000Z"
	write := func(q string, args ...any) error {
		return db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, q, args...)
			return err
		})
	}
	if err := write(`INSERT INTO core_run (id, module, kind, lane, title, trigger, requested_by, status, queued_at, updated_at)
		VALUES ('r1', 'sensor-active', 'lan_sweep', 'scan', 'Scan the LAN', 'schedule', 'system', 'done', ?1, ?1)`, at); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		run   any
		shape string
	}{{"r1", "sweep"}, {nil, "upnp"}, {nil, "gentle"}} {
		if err := write(`INSERT INTO sa_probe (time, run_id, shape, rate, hosts, flags, targets, result) VALUES (?1, ?2, ?3, 1, 1, 'x', '192.0.2.1', 'ok')`, at, r.run, r.shape); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(`DELETE FROM sa_probe WHERE id = 3`); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, db, "sensor-active", sa.Migrations, 3); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sa_probe WHERE (id = 1 AND run_id = 'r1' AND shape = 'sweep') OR (id = 2 AND run_id IS NULL AND shape = 'upnp')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows: %d %v", n, err)
	}
	for _, name := range []string{"sa_probe_time_ix", "sa_probe_run_ix", "sa_ask"} {
		if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = ?`, name).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s: %d %v", name, n, err)
		}
	}
	if err := write(`INSERT INTO sa_probe (time, run_id, shape, rate, hosts, flags, targets, result) VALUES (?1, NULL, 'ipp', 1, 1, 'POST ipp port 631', '192.0.2.1', 'ok')`, at); err != nil {
		t.Fatal(err)
	}
	var id int
	if err := db.Reader().QueryRowContext(ctx, `SELECT max(id) FROM sa_probe`).Scan(&id); err != nil || id != 4 {
		t.Fatalf("the next id is %d (%v), want 4: the counter went back", id, err)
	}
	if err := write(`INSERT INTO sa_probe (time, run_id, shape, rate, hosts, flags, targets, result) VALUES (?1, NULL, 'Bad-Shape', 1, 1, 'x', '192.0.2.1', 'ok')`, at); err == nil {
		t.Fatal("a shape out of the pattern was taken")
	}
}
