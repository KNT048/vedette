package main

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/feeds"
)

// A database server installed from its vendor's own apt repository is named by no catalogue: its line keeps the package name
// mongodb-org-server, and no CVE record writes that name (CVE-2025-14847's record names vendor "MongoDB Inc." and product "MongoDB
// Server", with no package name, CPE or purl). End to end on the binary's wiring, its package metadata identifies it: the maintainer
// address's domain (mongodb.com) is a contact domain of the CNA "mongodb" in the CVE Program's CNA list, whose own record names the
// product "server" that the package name spells, and the word left ("org") is a label of the vendor's homepage and repository domain.
// The exploited CVE then opens on 7.0.14 (below the 7.0 line's fix 7.0.28) and 8.0.15 (below 8.0.17), and not on 8.0.17, the 8.0
// line's fixed release; the same package reported as the distribution's own build gets no identity from the same metadata.
func TestMetadataIdentity_AVendorRepositoryDatabaseServerIsMatched(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	// CVE-2025-14847 (exploited): 7.0 before 7.0.28, 8.0 before 8.0.17; CVE-2025-14345: 7.0 before 7.0.26, 8.0 before 8.0.16. Both
	// records are the vendor CNA's, each citing the vendor's issue tracker (jira.mongodb.org), as the CVE Program publishes them.
	const cve, other = "CVE-2025-14847", "CVE-2025-14345"
	cnas, err := os.ReadFile("../../modules/feeds/testdata/identity/cnas.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(cnas) }))
	t.Cleanup(srv.Close)
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, id := range []string{cve, other} {
			raw, err := os.ReadFile("../../modules/feeds/testdata/identity/" + id + ".json") //nolint:gosec // one of the two fixed CVE ids above
			if err != nil {
				return err
			}
			rec, err := feeds.ParseCVERecord(raw, id)
			if err != nil {
				return err
			}
			if err := seedNVD(ctx, tx, id, time.Now().AddDate(0, -1, 0), 8.7); err != nil {
				return err
			}
			if err := storeRecordRanges(ctx, tx, id, rec.Assigner, rec.Ranges); err != nil {
				return err
			}
			for _, r := range rec.Refs {
				if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_ref (cve, url, source) VALUES (?, ?, 'cna')`, id, r.URL); err != nil {
					return err
				}
			}
		}
		// NVD's configuration of the CVE (mongodb:mongodb, its own name for the product)
		for _, r := range [][3]string{{"cpe:2.3:a:mongodb:mongodb:*:*:*:*:*:*:*:*", "3.6.0", "4.4.30"}, {"cpe:2.3:a:mongodb:mongodb:*:*:*:*:*:*:*:*", "5.0.0", "5.0.32"},
			{"cpe:2.3:a:mongodb:mongodb:*:*:*:*:-:*:*:*", "6.0.0", "6.0.27"}, {"cpe:2.3:a:mongodb:mongodb:*:*:*:*:-:*:*:*", "7.0.0", "7.0.28"},
			{"cpe:2.3:a:mongodb:mongodb:*:*:*:*:-:*:*:*", "8.0.0", "8.0.17"}, {"cpe:2.3:a:mongodb:mongodb:*:*:*:*:-:*:*:*", "8.2.0", "8.2.3"}} {
			if err := seedRange(ctx, tx, cve, r[0], r[1], "", "", r[2]); err != nil {
				return err
			}
		}
		return seedKEVRow(ctx, tx, cve, "MongoDB", "MongoDB and MongoDB Server", "MongoDB and MongoDB Server Improper Handling of Length Parameter Inconsistency Vulnerability",
			time.Now().AddDate(0, -1, 0), false, false)
	}); err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET url = ?, enabled = 1, rev = rev + 1 WHERE id = 'cve-cna-list'`, srv.URL+"/CNAsList.json")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := fs.Fetch(ctx, "cve-cna-list"); err != nil { // the list's pull fills the identity index (feeds INV-42)
		t.Fatal(err)
	}

	// the deb control fields and apt origin of the vendor's package, as the agent and the package reporter send them
	vendorMeta := observe.PkgMeta{Origin: observe.OriginVendor, Archive: "mongodb", Repo: "repo.mongodb.org",
		Maint: observe.MailDomain("MongoDB Packaging <packaging@mongodb.com>"), Home: observe.URLHost("http://www.mongodb.org")}
	spoofed := vendorMeta
	spoofed.Origin, spoofed.Archive, spoofed.Repo = observe.OriginDistribution, "Ubuntu", "archive.ubuntu.com"
	hosts := []struct {
		ip, version string
		meta        observe.PkgMeta
		want        bool
	}{
		{"192.0.2.51", "7.0.14", vendorMeta, true},
		{"192.0.2.52", "8.0.15", vendorMeta, true},
		{"192.0.2.53", "8.0.17", vendorMeta, false}, // the 8.0 line's fixed release
		{"192.0.2.54", "7.0.14", spoofed, false},    // the distribution's build: its metadata identifies nothing
	}
	for i, h := range hosts {
		hint := observe.AssetHint{IP: netip.MustParseAddr(h.ip), Agent: "osquery:mongo-" + string(rune('a'+i))}
		if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.OS, Value: "Ubuntu 24.04.3 LTS", Source: observe.Agent, Confidence: 0.95}}); err != nil {
			t.Fatal(err)
		}
		if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Osquery, nil, []observe.Software{{Display: "mongodb-org-server", Vendor: "mongodb-org-server",
			Product: "mongodb-org-server", Version: h.version, Confidence: 0.95, Packaged: true, PkgVersion: h.version, PkgSource: "mongodb-org", Meta: h.meta}}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.d.Inventory.ApproveEnrolled(ctx, hint, "", "test", false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.d.Findings.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		var open, rest, asked int
		if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT
	(SELECT count(*) FROM fnd_finding f JOIN inv_asset a ON a.id = f.asset_id WHERE a.ip = ?1 AND f.cve IN (?2, ?3) AND f.state = 'open'
		AND json_extract(f.evidence, '$.identity.method') = 'metadata'),
	(SELECT count(*) FROM fnd_finding f JOIN inv_asset a ON a.id = f.asset_id WHERE a.ip = ?1 AND (f.state <> 'open' OR f.cve NOT IN (?2, ?3))),
	(SELECT count(*) FROM fnd_question q JOIN inv_asset a ON a.id = q.asset_id WHERE a.ip = ?1)`, h.ip, cve, other).Scan(&open, &rest, &asked); err != nil {
			t.Fatal(err)
		}
		if got := open == 2; got != h.want || open%2 != 0 || rest != 0 || asked != 0 {
			t.Errorf("%s %s (%s): %d open findings of the two CVEs from the metadata identity, %d others, %d questions; want both open %v and nothing else",
				h.ip, h.version, h.meta.Origin, open, rest, asked, h.want)
		}
	}
	cov, _, err := s.d.Findings.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range cov.Decided {
		if d.NotAffected != 0 {
			t.Errorf("coverage: %d pairs decided not affected by %s: a metadata identity never proves not affected", d.NotAffected, d.By)
		}
	}
}
