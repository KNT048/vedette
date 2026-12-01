package feeds

import (
	"database/sql"
	"maps"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// The distributions' word on an exploited CVE reaches its entry whichever exploited list the entry comes from: the match pass reads one
// entry per CVE of the CISA list and of VulnCheck KEV (KevVulns), and each entry carries the distributions' rows (DistroFixes,
// KevDistroFixesOf, DistroFixesOf) for exactly that set, the same set its ranges are read for (KevAffected). A CVE only VulnCheck lists
// whose entry carried no distribution row left the distribution's own package with no pair at all: the distribution's fixed release,
// its "affected, no fix yet" and its "not affected" for that release were never read. Turning a distribution feed on or off re-matches
// the same set.
func TestDistroFixes_ReadForEveryExploitedListTheMatcherReads(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := store.FormatTS(epoch0)
	write(t, db, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2026-93001", "CVE-2026-93002", "CVE-2026-93003", "CVE-2026-93004"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, modified, nvd_status, nvd_at, updated_at) VALUES (?, ?, ?, 'Analyzed', ?, ?)`,
				c, now, now, now, now); err != nil {
				return err
			}
		}
		for _, k := range [][3]string{
			{"CVE-2026-93001", "cisa", "cisa-kev"},           // the CISA list
			{"CVE-2026-93002", "vulncheck", "vulncheck-kev"}, // VulnCheck KEV only
			{"CVE-2026-93004", "cisa", "cisa-kev"},           // both lists
			{"CVE-2026-93004", "vulncheck", "vulncheck-kev"},
		} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at)
VALUES (?, ?, ?, 'Acme', 'Widget Server', 'x', '2026-01-02', ?)`, k[0], k[1], k[2], now); err != nil {
				return err
			}
		}
		// CVE-2026-93003 is on no exploited list: the catalogue's reader (DistroFixesFor) gives its rows, never the lists' readers
		for _, r := range [][5]string{
			{"debian-tracker", "CVE-2026-93001", "fixed", "2.4-1+deb13u1", ""},
			{"debian-tracker", "CVE-2026-93002", "fixed", "2.4-1+deb13u2", ""},
			{"ubuntu-osv", "CVE-2026-93002", "open", "", ""},
			{"debian-tracker", "CVE-2026-93003", "fixed", "2.4-1+deb13u3", ""},
			{"debian-tracker", "CVE-2026-93004", "open", "", "unimportant"},
		} {
			rel := "13"
			distro := "debian"
			if r[0] == "ubuntu-osv" {
				distro, rel = "ubuntu", "24.04"
			}
			var fixed any
			if r[3] != "" {
				fixed = r[3]
			}
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version, reason) VALUES (?, ?, ?, 'acme-widget', ?, ?, ?, ?)`,
				r[0], distro, rel, r[1], r[2], fixed, r[4]); err != nil {
				return err
			}
		}
		return nil
	})
	listed, err := s.KevVulns(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, v := range listed {
		want = append(want, v.CVE)
	}
	slices.Sort(want)
	if !slices.Equal(want, []string{"CVE-2026-93001", "CVE-2026-93002", "CVE-2026-93004"}) {
		t.Fatalf("the exploited lists' entries: %v", want)
	}
	all, err := s.DistroFixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(all)); !slices.Equal(got, want) {
		t.Errorf("DistroFixes reads %v, the entries are %v", got, want)
	}
	if n := len(all["CVE-2026-93002"]); n != 2 {
		t.Errorf("VulnCheck's CVE carries %d rows, want 2 (Debian's fix, Ubuntu's no fix yet)", n)
	}
	some, err := s.KevDistroFixesOf(t.Context(), []string{"CVE-2026-93001", "CVE-2026-93002", "CVE-2026-93003", "CVE-2026-93004"})
	if err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(some)); !slices.Equal(got, want) {
		t.Errorf("KevDistroFixesOf reads %v, the entries are %v", got, want)
	}
	if one, err := s.DistroFixesOf(t.Context(), "CVE-2026-93002"); err != nil || len(one) != 2 {
		t.Errorf("DistroFixesOf the VulnCheck CVE: %+v %v", one, err)
	}
	// turning debian-tracker on or off re-matches the exploited CVEs it states anything about, VulnCheck's too
	var rematch []string
	write(t, db, func(tx *sql.Tx) error {
		rematch, err = distroCVEs(t.Context(), tx, debianTrackerFeedID)
		return err
	})
	if !slices.Equal(rematch, want) {
		t.Errorf("the switch re-matches %v, want %v", rematch, want)
	}
}
