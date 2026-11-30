package inventory

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

// A build keeps its line across lists by what it is (the package or program its agent names), not by its release: a build whose
// origin the agent no longer states (a package upgraded from a downloaded .deb, a repository removed from the sources) is upgraded on
// its own line, never on another build's line, and the line it leaves is never removed for it.

// acmeAs is acmeDB under another package name of the same product (its exploited-list name says which product it is).
func acmeAs(name, version, pkg string, m observe.PkgMeta) observe.Software {
	sw := acmeDB(version, pkg, m)
	sw.Product, sw.Display, sw.PkgSource, sw.KevKeys = name, name, name, []string{"acme|acme-db"}
	return sw
}

func TestInstalls_AnUpgradedBuildOfNoStatedOriginKeepsItsLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name        string
		distro, ven func(version, pkg string, m observe.PkgMeta) observe.Software
	}{
		{"one package name", acmeDB, acmeDB}, // the builds are told apart by their lines alone
		{"two package names", func(v, p string, m observe.PkgMeta) observe.Software { return acmeAs("acme-db", v, p, m) },
			func(v, p string, m observe.PkgMeta) observe.Software { return acmeAs("acme-db-server", v, p, m) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newInstallRig(t)
			const ip = "192.0.2.40"
			r.list(ip, observe.Osquery, c.distro("2.0.1", "2.0.1-1", distroBuild)) // the distribution's line is the older one
			r.b.now = r.b.now.Add(time.Hour)
			dev := r.list(ip, observe.Osquery, c.distro("2.0.1", "2.0.1-1", distroBuild), c.ven("2.1.0", "2.1.0-1acme1", acmeRepo))
			first := r.acme(dev)
			distro, repo := first["distro"], first["repo:pkg.acme.example"]
			if len(first) != 2 {
				t.Fatalf("the test needs one line per build, got %+v", first)
			}
			r.b.now = r.b.now.Add(time.Hour)
			r.list(ip, observe.Osquery, c.distro("2.0.1", "2.0.1-1", distroBuild), c.ven("2.1.5", "2.1.5-1acme1", observe.PkgMeta{}))
			got := r.acme(dev)
			if got["distro"].id != distro.id || got["distro"].pkg != "2.0.1-1" || len(got["distro"].readings) != 1 {
				t.Errorf("the distribution's build after the other's upgrade: %+v, want line %s alone at 2.0.1-1", got["distro"], distro.id)
			}
			if got["repo:pkg.acme.example"].id != repo.id || got["repo:pkg.acme.example"].pkg != "2.1.5-1acme1" {
				t.Errorf("the vendor's build upgraded with no stated origin: %+v, want line %s present at 2.1.5-1acme1", got["repo:pkg.acme.example"], repo.id)
			}
			r.b.now = r.b.now.Add(time.Hour)
			r.list(ip, observe.Osquery, c.distro("2.0.1", "2.0.1-1", distroBuild), c.ven("2.1.5", "2.1.5-1acme1", acmeRepo))
			again := r.acme(dev)
			if again["distro"].id != distro.id || again["repo:pkg.acme.example"].id != repo.id || again["repo:pkg.acme.example"].pkg != "2.1.5-1acme1" {
				t.Errorf("once the origin is stated again: %+v", again)
			}
			for _, l := range []string{distro.id, repo.id} {
				if ev := r.events(l); slices.Contains(ev, "removed") || slices.Contains(ev, "reappeared") {
					t.Errorf("line %s history %v: neither build ever left", l, ev)
				}
			}
			r.b.checks()
		})
	}
}

// A package whose origin is not stated and a copy of the product outside any package are two installations: two lines, the package
// keeping the line it had, on a device that had it and on one that did not.
func TestInstalls_APackageOfNoStatedOriginAndAProgramAreTwoLines(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	program := observe.Software{Display: "acme-db", Vendor: "acme", Product: "acme-db", Version: "2.3.0", Confidence: 0.9}
	dev := r.list("192.0.2.41", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}))
	had := r.acme(dev)["package:acme-db"].id
	r.b.now = r.b.now.Add(time.Hour)
	r.list("192.0.2.41", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}), program)
	got := r.acme(dev)
	if len(got) != 2 || got["package:acme-db"].id != had || got["package:acme-db"].pkg != "2.0.1-1" || got["upstream"].version != "2.3.0" {
		t.Errorf("a device that had the package: %+v, want the package on line %s and the program on its own", got, had)
	}
	fresh := r.list("192.0.2.42", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}), program)
	if got := r.acme(fresh); len(got) != 2 || got["package:acme-db"].pkg != "2.0.1-1" || got["upstream"].version != "2.3.0" {
		t.Errorf("a new device: %+v, want two lines", got)
	}
	r.b.checks()
}

// An agent's list that comes before the start pass (the pass runs in the background after an update) lands on lines told apart first:
// the stored line's builds are split by what they store, the lifecycle hears the build that moved, and the upgraded build stays on the
// line its findings are on.
func TestInstalls_AListBeforeTheStartPassLandsOnSplitLines(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev, line := r.merged("192.0.2.43")
	r.b.now = r.b.now.Add(time.Hour)
	r.list("192.0.2.43", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild), acmeDB("2.1.5", "2.1.5-1acme1", acmeRepo))
	got := r.acme(dev)
	repo, distro := got["repo:pkg.acme.example"], got["distro"]
	if len(got) != 2 || repo.id != line || repo.pkg != "2.1.5-1acme1" || distro.id == line || distro.pkg != "2.0.1-1" {
		t.Fatalf("after the list %+v, want the vendor's build upgraded on line %s and the distribution's on its own", got, line)
	}
	if len(r.splits) != 1 || r.splits[0].From != line || r.splits[0].Into != distro.id {
		t.Errorf("the lifecycle was told %+v, want the distribution's build moving from %s to %s", r.splits, line, distro.id)
	}
	r.b.checks()
}

// A line of no installation whose readings are of one another line already is goes into that line at the start, and a later start
// writes nothing.
func TestInstalls_ALineOfNoInstallationJoinsTheLineOfItsReadings(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.44", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild), acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	repo := r.acme(dev)["repo:pkg.acme.example"].id
	at := store.FormatTS(r.b.now)
	r.exec(`INSERT INTO inv_software (id, asset_id, product_key, line, display, vendor, product, source, confidence, seen_at, first_seen, last_seen)
		SELECT 's-stray', asset_id, product_key, line, display, vendor, product, 'wazuh', 0.9, ?1, ?1, ?1 FROM inv_software WHERE id = ?2`, at, repo)
	r.exec(`INSERT INTO inv_software_reading (software_id, source, display, version, pkg_version, pkg_source, packaged, confidence, first_seen, seen_at, pkg_meta)
		VALUES ('s-stray', 'wazuh', 'acme-db', '2.1.0', '2.1.0-1acme1', 'acme-db', 1, 0.9, ?1, ?1, ?2)`, at, metaJSON(acmeRepo))
	r.start(nil, "")
	got := r.acme(dev)
	if len(got) != 2 || got["repo:pkg.acme.example"].id != repo || !slices.ContainsFunc(got["repo:pkg.acme.example"].readings, func(s string) bool { return strings.HasPrefix(s, "wazuh ") }) {
		t.Errorf("after the start %+v, want the stray line's reading on line %s", got, repo)
	}
	if n := r.b.count(`SELECT count(*) FROM inv_software WHERE id = 's-stray' AND state <> 'removed'`); n != 0 {
		t.Errorf("the stray line is still there")
	}
	writes := r.b.count(`SELECT count(*) FROM inv_software_event`) + r.b.count(`SELECT count(*) FROM core_audit`)
	r.start(nil, "")
	if n := r.b.count(`SELECT count(*) FROM inv_software_event`) + r.b.count(`SELECT count(*) FROM core_audit`); n != writes {
		t.Errorf("a second start wrote %d rows", n-writes)
	}
	r.b.checks()
}

// A person's version on another train of a line an agent reads names no installation: the person's line of that train is one of no
// installation, never one an agent did not read.
func TestInstalls_APersonsEntryClaimsNoInstallation(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.45", observe.Osquery, javaItem(t, "Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)"))
	var line, install string
	if err := r.b.db.Reader().QueryRowContext(t.Context(), `SELECT id, install FROM inv_software WHERE asset_id = ? AND product_key = 'oracle|java se' AND line = '21'`, dev).
		Scan(&line, &install); err != nil || install == "" {
		t.Fatalf("the test needs the agent's Java 21 line of an installation: %q %v", install, err)
	}
	v := "17.0.12"
	if err := r.svc.EditSoftware(t.Context(), "it@acme.example", dev, line, SoftwareEdit{Version: &v, Confirm: true}); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := r.b.db.Reader().QueryRowContext(t.Context(), `SELECT install FROM inv_software WHERE asset_id = ? AND product_key = 'oracle|java se' AND line = '17'`, dev).
		Scan(&got); err != nil || got != "" {
		t.Errorf("the person's Java 17 line: installation %q (%v), want none", got, err)
	}
}
