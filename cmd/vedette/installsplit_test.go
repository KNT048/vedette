package main

import (
	"database/sql"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// Two builds of one product and train that an earlier build stored on one software line (the second read as a reading told apart by
// its release) become two lines at the next start, and the findings follow the builds through the real wiring: the finding the line
// had stays, with its id, on the build it was found on, the other build gets its own finding when it is exposed too, and nothing is
// resolved by the split.
func TestWiringABuildSplitOffItsLineIsMatchedOnItsOwn(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	s.kev("CVE-2026-3001", "acme", "acme-db")
	hint := observe.AssetHint{IP: netip.MustParseAddr("100.66.254.20"), Agent: "osquery:node-20"}
	if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.Kind, Value: "server", Source: observe.Agent, Confidence: 0.9}}); err != nil {
		t.Fatal(err)
	}
	row := func(version, pkg string) observe.Software {
		return observe.Software{Display: "acme-db", Vendor: "acme", Product: "acme-db", Version: version, Confidence: 0.95, Packaged: true, PkgVersion: pkg, PkgSource: "acme-db"}
	}
	if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Osquery, nil, []observe.Software{row("2.0.1", "2.0.1-1"), row("2.1.0", "2.1.0-1acme1")}); err != nil {
		t.Fatal(err)
	}
	var dev, line, finding, matched string
	if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT f.asset_id, f.software_id, f.id, ifnull(f.matched_version, '') FROM fnd_finding f
		WHERE f.cve = 'CVE-2026-3001' AND f.state = 'open'`).Scan(&dev, &line, &finding, &matched); err != nil {
		t.Fatalf("the test needs the finding of the line both builds share: %v", err)
	}
	if n := s.count(`SELECT count(*) FROM inv_software WHERE asset_id = ? AND product = 'acme-db'`, dev); n != 1 {
		t.Fatalf("the test needs one line of both builds, got %d", n)
	}
	// what the agent said about who built each package, stored by a build that still kept both on one line
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for pkg, meta := range map[string]string{"2.0.1-1": `{"origin":"distribution"}`, "2.1.0-1acme1": `{"origin":"vendor","repo_host":"pkg.acme.example"}`} {
			if _, err := tx.ExecContext(ctx, `UPDATE inv_software_reading SET pkg_meta = ? WHERE software_id = ? AND pkg_version = ?`, meta, line, pkg); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.d.Inventory.ReidentifyLines(ctx); err != nil { // the start job
		t.Fatal(err)
	}
	if n := s.count(`SELECT count(*) FROM inv_software WHERE asset_id = ? AND product = 'acme-db' AND state = 'present'`, dev); n != 2 {
		t.Fatalf("%d lines of acme-db after the start, want one per build", n)
	}
	var on, state string
	if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT ifnull(software_id, ''), state FROM fnd_finding WHERE id = ?`, finding).Scan(&on, &state); err != nil {
		t.Fatalf("the line's finding is gone: %v", err)
	}
	if state != "open" || s.count(`SELECT count(*) FROM inv_software_reading WHERE software_id = ? AND ? IN (version, pkg_version)`, on, matched) != 1 {
		t.Errorf("the line's finding (matched at %s) is %s on line %s, want open on the build it was found on", matched, state, on)
	}
	if n := s.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = ? AND cve = 'CVE-2026-3001' AND state = 'open' AND software_id <> ?`, dev, on); n != 1 {
		t.Errorf("the other build has %d open findings of the CVE, want its own one", n)
	}
	if n := s.count(`SELECT count(*) FROM fnd_finding WHERE state <> 'open'`); n != 0 {
		t.Errorf("%d findings were resolved by the split", n)
	}
}
