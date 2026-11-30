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

// A build whose origin its agent no longer states (upgraded from a downloaded .deb, its repository removed) is upgraded on its own line:
// the line and its finding stay, the other build's line keeps its release, and once the origin is stated again nothing moves.
func TestWiringAnUpgradedBuildOfNoStatedOriginKeepsItsLineAndFinding(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	s.kev("CVE-2026-3002", "acme", "acme-db")
	hint := observe.AssetHint{IP: netip.MustParseAddr("100.66.254.21"), Agent: "osquery:node-21"}
	if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.Kind, Value: "server", Source: observe.Agent, Confidence: 0.9}}); err != nil {
		t.Fatal(err)
	}
	row := func(version, pkg, meta string) observe.Software {
		sw := observe.Software{Display: "acme-db", Vendor: "acme", Product: "acme-db", Version: version, Confidence: 0.95, Packaged: true, PkgVersion: pkg, PkgSource: "acme-db"}
		switch meta {
		case "distro":
			sw.Meta = observe.PkgMeta{Origin: observe.OriginDistribution, Archive: "Debian"}
		case "repo":
			sw.Meta = observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Acme", Repo: "pkg.acme.example"}
		}
		return sw
	}
	list := func(rows ...observe.Software) {
		t.Helper()
		if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Osquery, nil, rows); err != nil {
			t.Fatal(err)
		}
	}
	list(row("2.0.1", "2.0.1-1", "distro")) // the distribution's line is the older one
	list(row("2.0.1", "2.0.1-1", "distro"), row("2.1.0", "2.1.0-1acme1", "repo"))
	var dev, vendorLine, distroLine, finding string
	if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT asset_id, id FROM inv_software WHERE install = 'repo:pkg.acme.example'`).Scan(&dev, &vendorLine); err != nil {
		t.Fatalf("the test needs the vendor build's line: %v", err)
	}
	if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT id FROM inv_software WHERE asset_id = ? AND install = 'distro'`, dev).Scan(&distroLine); err != nil {
		t.Fatalf("the test needs the distribution build's line: %v", err)
	}
	if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT id FROM fnd_finding WHERE software_id = ? AND cve = 'CVE-2026-3002' AND state = 'open'`, vendorLine).Scan(&finding); err != nil {
		t.Fatalf("the test needs the vendor build's finding: %v", err)
	}

	list(row("2.0.1", "2.0.1-1", "distro"), row("2.1.5", "2.1.5-1acme1", ""))
	check := func(when string) {
		t.Helper()
		var state, version string
		if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT state, ifnull(pkg_version, '') FROM inv_software WHERE id = ?`, vendorLine).Scan(&state, &version); err != nil ||
			state != "present" || version != "2.1.5-1acme1" {
			t.Errorf("%s: the vendor build's line is %s at %s (%v), want present at 2.1.5-1acme1", when, state, version, err)
		}
		if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT ifnull(pkg_version, '') FROM inv_software WHERE id = ?`, distroLine).Scan(&version); err != nil || version != "2.0.1-1" {
			t.Errorf("%s: the distribution build's line shows %s (%v), want 2.0.1-1", when, version, err)
		}
		var on string
		if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT ifnull(software_id, ''), state FROM fnd_finding WHERE id = ?`, finding).Scan(&on, &state); err != nil ||
			on != vendorLine || state != "open" {
			t.Errorf("%s: the vendor build's finding is %s on %s (%v), want open on %s", when, state, on, err, vendorLine)
		}
		var closed int
		if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM fnd_finding WHERE state <> 'open'`).Scan(&closed); err != nil || closed != 0 {
			t.Errorf("%s: %d findings closed (%v)", when, closed, err)
		}
	}
	check("upgraded with no stated origin")
	list(row("2.0.1", "2.0.1-1", "distro"), row("2.1.5", "2.1.5-1acme1", "repo"))
	check("the origin stated again")
	if n := s.count(`SELECT count(*) FROM inv_software_event WHERE software_id IN (?, ?) AND kind IN ('removed', 'reappeared')`, vendorLine, distroLine); n != 0 {
		t.Errorf("%d removed or reappeared rows in the two lines' history: neither build ever left", n)
	}
}
