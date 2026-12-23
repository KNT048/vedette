package inventory

import (
	"database/sql"
	"testing"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// A join rule keeps the kept row's own network scan setting: it never includes a device by itself (a wrong bind would send scans to
// another machine), and it says so in the audit log when it drops the other row's "on". A person's merge carries the other row's
// "on" (and a person's merge clears the doubt the kept row's address was in). Off on either row wins in both.
func TestAJoinRuleNeverIncludesADevice(t *testing.T) {
	t.Parallel()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "inventory", FS: Migrations})
	svc, err := New(Config{DB: db, Audit: audit.New(nil)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const at = "2026-11-09T10:00:00.000Z"
	for _, c := range []struct {
		name             string
		into, from, want string
		actor            string
		audited          bool
	}{
		{"a rule drops the other row's on", "", "on", "", systemActor, true},
		{"a rule keeps the kept row's on", "on", "", "on", systemActor, false},
		{"a person's merge carries on", "", "on", "on", "admin@acme.example", false},
		{"off wins a person's merge", "on", "off", "off", "admin@acme.example", false},
		{"off wins a rule", "off", "on", "off", systemActor, true},
		{"the other row's off wins a rule", "", "off", "off", systemActor, false},
	} {
		var got string
		var rows, before int
		err := db.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM inv_asset`); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM core_audit WHERE action = 'inventory.set_source' AND detail LIKE '%joined by a rule%'`).Scan(&before); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_asset (id, kind, origin, approved, first_seen, last_seen, scan_source) VALUES
				('a-into', 'server', 'manual', 1, ?1, ?1, NULLIF(?2, '')), ('a-from', 'server', 'discovered', 0, ?1, ?1, NULLIF(?3, ''))`, at, c.into, c.from); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_hand_seen (asset_id, mac, first_seen, last_seen) VALUES ('a-into', 'aa:bb:cc:dd:00:01', ?1, ?1)`, at); err != nil {
				return err
			}
			if _, err := svc.joinAs(ctx, tx, &outbox{}, "a-from", "a-into", "test", joinMachine, c.actor, false); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, `SELECT coalesce(scan_source, '') FROM inv_asset WHERE id = 'a-into'`).Scan(&got); err != nil {
				return err
			}
			var seen int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM inv_hand_seen WHERE asset_id = 'a-into'`).Scan(&seen); err != nil {
				return err
			}
			if person := c.actor != systemActor; (seen == 0) != person {
				t.Errorf("%s: %d sightings left at the kept row's address", c.name, seen)
			}
			return tx.QueryRowContext(ctx, `SELECT count(*) FROM core_audit WHERE action = 'inventory.set_source' AND detail LIKE '%joined by a rule%'`).Scan(&rows)
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want || (rows-before == 1) != (c.audited && c.from == SourceOn && c.want != SourceOn) {
			t.Errorf("%s: network scan %q (want %q), %d audit rows", c.name, got, c.want, rows-before)
		}
	}
}

// The mark of an address only an agent's report put there (ip_agent_at) goes with the address when two rows become one, by a rule or
// by a person: without it the kept device, added, would be scanned at an address nothing else confirmed.
func TestAJoinKeepsTheAgentAddressMark(t *testing.T) {
	t.Parallel()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "inventory", FS: Migrations})
	svc, err := New(Config{DB: db, Audit: audit.New(nil)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const seen, later = "2026-11-09T10:00:00.000Z", "2026-11-09T11:00:00.000Z"
	for _, c := range []struct {
		name               string
		intoMark, fromMark any
		keep               bool
		marked             bool
	}{
		{"a rule moves a marked address", nil, later, false, true},
		{"a rule moves a confirmed address over a marked one", seen, nil, false, false},
		{"a person's merge moves a marked address", nil, later, true, true},
		{"a person's merge moves a confirmed address over a marked one", seen, nil, true, false},
	} {
		err := db.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM inv_asset`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_asset (id, ip, mac, ip_confirmed_at, ip_agent_at, kind, origin, approved, first_seen, last_seen) VALUES
				('a-into', '192.168.30.20', 'aa:bb:cc:dd:00:01', ?1, ?3, 'pc', 'discovered', 1, ?1, ?1),
				('a-from', '192.168.99.24', 'aa:bb:cc:dd:00:02', ?2, ?4, 'pc', 'discovered', 1, ?1, ?2)`, seen, later, c.intoMark, c.fromMark); err != nil {
				return err
			}
			if _, err := svc.joinAs(ctx, tx, &outbox{}, "a-from", "a-into", "test", joinMachine, systemActor, c.keep); err != nil {
				return err
			}
			var ip string
			var marked bool
			if err := tx.QueryRowContext(ctx, `SELECT ip, ip_agent_at IS NOT NULL FROM inv_asset WHERE id = 'a-into'`).Scan(&ip, &marked); err != nil {
				return err
			}
			if ip != "192.168.99.24" || marked != c.marked {
				t.Errorf("%s: at %s, marked %v; want 192.168.99.24, %v", c.name, ip, marked, c.marked)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}
