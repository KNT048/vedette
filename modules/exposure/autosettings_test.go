package exposure

import (
	"database/sql"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// The migration gives every target that existed the checks its automatic scans ran: no risky group, OpenVAS as its deep-scan settings
// said (on without a row), no confirmation, by the system.
func TestMigrations_ScheduleSettingsKeepWhatScheduledScansDid(t *testing.T) {
	t.Parallel()
	db := storetest.New(t)
	ctx := t.Context()
	// migrates on purpose: the test is about migration 0006 on rows written before it
	if err := store.Migrate(ctx, db, "core", core.Migrations); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, db, "exposure", Migrations, 5); err != nil {
		t.Fatal(err)
	}
	ts := "2026-11-09T10:00:00.000Z"
	for _, q := range []string{
		`INSERT INTO exp_target (id, kind, value, origin, token, created_at) VALUES ('a', 'ip', '8.8.8.8', 'box', '', '` + ts + `')`,
		`INSERT INTO exp_target (id, kind, value, origin, token, created_at) VALUES ('b', 'ip', '8.8.4.4', 'box', '', '` + ts + `')`,
		`INSERT INTO exp_target (id, kind, value, origin, token, created_at) VALUES ('c', 'ip', '9.9.9.9', 'box', '', '` + ts + `')`,
		`INSERT INTO exp_deep_setting (target_id, dos, logins, web_active, data_change, openvas, updated_at, updated_by) VALUES ('b', 1, 1, 1, 1, 0, '` + ts + `', 'admin')`,
		`INSERT INTO exp_deep_setting (target_id, dos, logins, web_active, data_change, openvas, updated_at, updated_by) VALUES ('c', 0, 1, 1, 1, 1, '` + ts + `', 'admin')`,
	} {
		if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// migrates on purpose: applies migration 0006 over those rows
	if err := store.Migrate(ctx, db, "exposure", Migrations); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"a": 1, "b": 0, "c": 1}
	rows, err := db.Reader().QueryContext(ctx, `SELECT target_id, dos + logins + web_active + data_change, openvas, risk_ack_version IS NULL, updated_by, updated_at GLOB '????-??-??T??:??:??.???Z' FROM exp_schedule_setting`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var id, by string
		var risky, openvas int
		var noAck, tsOK bool
		if err := rows.Scan(&id, &risky, &openvas, &noAck, &by, &tsOK); err != nil {
			t.Fatal(err)
		}
		n++
		if risky != 0 || openvas != want[id] || !noAck || by != "system" || !tsOK {
			t.Errorf("%s: risky %d, OpenVAS %d, no confirmation %v, by %s, time %v", id, risky, openvas, noAck, by, tsOK)
		}
	}
	if err := rows.Err(); err != nil || n != 3 {
		t.Fatalf("%d rows, %v", n, err)
	}
	var col int // the set a run keeps from when it was queued
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('exp_scan') WHERE name = 'auto' AND "notnull" = 0`).Scan(&col); err != nil || col != 1 {
		t.Fatalf("exp_scan.auto: %d %v", col, err)
	}
	for _, bad := range []string{
		`INSERT INTO exp_schedule_setting (target_id, dos, logins, web_active, data_change, openvas, risk_ack_version, updated_at, updated_by) VALUES ('a', 0, 0, 0, 0, 0, 'v', '` + ts + `', 'x')`,
		`UPDATE exp_schedule_setting SET dos = 2 WHERE target_id = 'a'`,
		`INSERT INTO exp_schedule_setting (target_id, logins, web_active, data_change, openvas, updated_at, updated_by) VALUES ('z', 0, 0, 0, 0, '` + ts + `', 'x')`,
	} {
		if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, bad); return err }); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}
