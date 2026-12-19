package inventory_test

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/inventory"
)

// TestMigration0017MarksTheStatementsAndDemotesTheGuesses: a database at 0016 with the self-statement readings an earlier scan wrote
// migrates to 0017 with every statement carrying the stated mark, once per line, source and address (of an unmarked and a marked reading
// of one line the newer stays, whichever it is), the source's own instance moved with it, every marked ESXi statement without a CPE (a
// build the table did not list) demoted to nmap's guess (the newer of it and an existing guess staying), and every other reading as it
// was.
func TestMigration0017MarksTheStatementsAndDemotesTheGuesses(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	if err := store.MigrateTo(ctx, db, "inventory", inventory.Migrations, 16); err != nil {
		t.Fatal(err)
	}
	const (
		older = "2026-12-01T09:00:00.000Z"
		newer = "2026-12-02T09:00:00.000Z"
		esxi  = "VMware ESXi 8.0 Update 3 (build 24022510)"
		esxiC = "cpe:2.3:o:vmware:esxi:8.0:update_3:*:*:*:*:*:*"
		ilo   = "HPE iLO 4 firmware"
		iloC  = "cpe:2.3:o:hp:integrated_lights-out_4_firmware:2.77:*:*:*:*:*:*:*"
		guess = "VMware ESXi 8.0.3 (build 99999999)"
	)
	type reading struct{ line, source, instance, display, cpe, seen, addr string }
	in := []reading{
		{"s-ilo-a", "nmap", "", ilo, iloC, newer, ""},           // the unmarked one is newer: it stays, with the mark
		{"s-ilo-a", "nmap", "stated", ilo, iloC, older, ""},     // goes
		{"s-esxi-b", "nmap", "", esxi, esxiC, older, ""},        // the marked one is newer: the unmarked goes
		{"s-esxi-b", "nmap", "stated", esxi, esxiC, newer, ""},  // stays
		{"s-esxi-c", "nmap", "", esxi, esxiC, older, ""},        // alone: gets the mark
		{"s-esxi-c", "nmap", "", esxi, esxiC, older, "addr-2"},  // another address: its own reading, marked
		{"s-guess-d", "nmap", "stated", guess, "", newer, ""},   // a marked guess: nmap's guess now
		{"s-guess-e", "nmap", "stated", guess, "", newer, ""},   // a marked guess beside an older guess: it stays, as the guess
		{"s-guess-e", "nmap", "os_guess", guess, "", older, ""}, // goes
		{"s-http-f", "nmap", "", "Acme httpd 2.4", "", older, ""},
		{"s-esxi-g", "nmap", "", esxi, "", older, ""},         // no CPE: not a statement the scan marked, stays as it is
		{"s-esxi-h", "agent", "", esxi, esxiC, older, ""},     // another source: as it is
		{"s-ilo-i", "nmap", "port-443", ilo, iloC, older, ""}, // another instance: as it is
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_asset (id, kind, origin, first_seen, last_seen) VALUES ('a1', 'unknown', 'discovered', ?1, ?1)`, older); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_asset_address (id, asset_id, ip, source, first_seen, last_seen) VALUES ('addr-2', 'a1', '192.0.2.9', 'nmap', ?1, ?1)`, older); err != nil {
			return err
		}
		lines := map[string]bool{}
		for _, r := range in {
			if !lines[r.line] {
				lines[r.line] = true
				if _, err := tx.ExecContext(ctx, `INSERT INTO inv_software (id, asset_id, product_key, line, display, vendor, product, source, confidence, seen_at,
					first_seen, last_seen) VALUES (?1, 'a1', ?1, '', ?2, 'v', 'p', ?3, 0.9, ?4, ?4, ?4)`, r.line, r.display, r.source, older); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_software_reading (software_id, source, instance, display, version, cpe, confidence, first_seen, seen_at,
				addr_id, item_vendor, item_product, item_instance) VALUES (?, ?, ?, ?, '8.0', nullif(?, ''), 0.9, ?, ?, ?, 'v', 'p', ?)`,
				r.line, r.source, r.instance, r.display, r.cpe, older, r.seen, r.addr, r.instance); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test holds a database at 0016 and checks what 0017 does to it
	if err := store.Migrate(ctx, db, "inventory", inventory.Migrations); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Reader().QueryContext(ctx, `SELECT software_id||' '||source||' '||instance||' '||ifnull(item_instance, '-')||' '||seen_at||' '||addr_id
		FROM inv_software_reading ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"s-esxi-b nmap stated stated " + newer + " ",
		"s-esxi-c nmap stated stated " + older + " ",
		"s-esxi-c nmap stated stated " + older + " addr-2",
		"s-esxi-g nmap   " + older + " ",
		"s-esxi-h agent   " + older + " ",
		"s-guess-d nmap os_guess os_guess " + newer + " ",
		"s-guess-e nmap os_guess os_guess " + newer + " ",
		"s-http-f nmap   " + older + " ",
		"s-ilo-a nmap stated stated " + newer + " ",
		"s-ilo-i nmap port-443 port-443 " + older + " ",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("readings after 0017:\n got %q\nwant %q", got, want)
	}
}
