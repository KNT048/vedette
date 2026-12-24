package feeds

import (
	"bytes"
	"database/sql"
	"slices"
	"testing"
)

// Every status a distribution states for a device's package brings its CVE to the match pass: fixed, not affected, affected with no
// fix yet (open, with or without a reason) and being triaged. A CVE only the distribution lists for the package is a pair all the
// same; a row of another package, another release or a feed that is off brings nothing.
func TestDistroCVEs_EveryStatedStatusReachesTheMatchPass(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	row := func(cve, status, fixed, reason string) DistroFix {
		return DistroFix{Distro: DistroUbuntu, Release: "26.04", Package: "acme-widget", CVE: cve, Status: status, Fixed: fixed, Reason: reason}
	}
	write(t, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 1 WHERE id IN (?, ?, ?)`, ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID); err != nil {
			return err
		}
		if _, _, err := applyDistro(t.Context(), tx, ubuntuOSVFeedID, []DistroFix{
			row("CVE-2026-90001", DistroFixed, "2.3.4-1ubuntu1", ""),
			row("CVE-2026-90002", DistroNotAffected, "", ""),
			row("CVE-2026-90003", DistroOpen, "", ""),
			row("CVE-2026-90004", DistroOpen, "", DistroReasonNegligible),
			{Distro: DistroUbuntu, Release: "24.04", Package: "acme-widget", CVE: "CVE-2026-90010", Status: DistroOpen}, // another release
			{Distro: DistroUbuntu, Release: "26.04", Package: "acme-gadget", CVE: "CVE-2026-90011", Status: DistroOpen}, // another package
		}); err != nil {
			return err
		}
		if err := catalogued(t, tx, "CVE-2026-90001", "CVE-2026-90002", "CVE-2026-90003", "CVE-2026-90004", "CVE-2026-90005", "CVE-2026-90006",
			"CVE-2026-90010", "CVE-2026-90011", "CVE-2026-90012"); err != nil {
			return err
		}
		if _, _, err := applyDistro(t.Context(), tx, ubuntuVEXFeedID, []DistroFix{row("CVE-2026-90005", DistroTriage, "", ""),
			{Distro: DistroUbuntu, Release: "26.04", Package: "acme-gadget", CVE: "CVE-2026-90012", Status: DistroTriage}}); err != nil {
			return err
		}
		_, _, err := applyDistro(t.Context(), tx, debianTrackerFeedID, []DistroFix{{Distro: DistroDebian, Release: "13", Package: "acme-widget",
			CVE: "CVE-2026-90006", Status: DistroOpen, Reason: DistroReasonUnimportant}})
		return err
	})
	got, err := s.DistroCVEs(t.Context(), []DistroPackage{{Distro: DistroUbuntu, Release: "26.04", Package: "acme-widget"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CVE-2026-90001", "CVE-2026-90002", "CVE-2026-90003", "CVE-2026-90004", "CVE-2026-90005"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// release "" asks for every release of the distribution, the triage table included
	got, err = s.DistroCVEs(t.Context(), []DistroPackage{{Distro: DistroUbuntu, Package: "acme-gadget"}, {Distro: DistroDebian, Release: "13", Package: "acme-widget"}})
	if err != nil || !slices.Equal(got, []string{"CVE-2026-90006", "CVE-2026-90011", "CVE-2026-90012"}) {
		t.Fatalf("every release: %v %v", got, err)
	}
	// a feed that is off says nothing
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 0 WHERE id = ?`, ubuntuVEXFeedID)
		return err
	})
	if got, err = s.DistroCVEs(t.Context(), []DistroPackage{{Distro: DistroUbuntu, Release: "26.04", Package: "acme-widget"}}); err != nil || slices.Contains(got, "CVE-2026-90005") {
		t.Fatalf("a feed that is off: %v %v", got, err)
	}
}

// Ubuntu's OSV record carries its own priority of the CVE; a package of a release with no fixed event of a CVE Ubuntu rates negligible
// is kept with the reason negligible (its lowest priority, as Debian's unimportant), and a fixed release keeps none.
func TestParseUbuntuOSV_NegligibleIsTheReasonOfAPackageWithNoFix(t *testing.T) {
	t.Parallel()
	rec := func(id, priority string) string {
		return `{"id":"UBUNTU-` + id + `","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L"},{"type":"Ubuntu","score":"` + priority + `"}],
"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"acme-widget"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"acme-widget"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.1.0-1ubuntu0.1"}]}]}]}`
	}
	data := xzTar(t,
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-90021.json", rec("CVE-2026-90021", DistroReasonNegligible)},
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-90022.json", rec("CVE-2026-90022", "low")})
	res, err := ParseUbuntuOSV(bytes.NewReader(data), DistroWant{KEV: map[string]bool{"CVE-2026-90021": true, "CVE-2026-90022": true}})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, r := range res.Rows {
		reasons[r.CVE+"/"+r.Release+"/"+r.Status] = r.Reason
	}
	want := map[string]string{"CVE-2026-90021/26.04/open": DistroReasonNegligible, "CVE-2026-90021/24.04/fixed": "",
		"CVE-2026-90022/26.04/open": "", "CVE-2026-90022/24.04/fixed": ""}
	if len(reasons) != len(want) {
		t.Fatalf("rows %+v", res.Rows)
	}
	for k, w := range want {
		if r, ok := reasons[k]; !ok || r != w {
			t.Errorf("%s: reason %q (kept %v), want %q", k, r, ok, w)
		}
	}
	if !slices.Contains(DistroReasons, DistroReasonNegligible) {
		t.Fatal("negligible is not a reason the store keeps")
	}
}

// catalogued puts cves in the catalogue: the reach reads the distributions' rows of catalogue CVEs alone.
func catalogued(t *testing.T, tx *sql.Tx, cves ...string) error {
	t.Helper()
	for _, c := range cves {
		if _, err := tx.ExecContext(t.Context(), `INSERT OR IGNORE INTO feeds_cve (cve, published, modified, nvd_status, updated_at) VALUES (?1, ?2, ?2, 'Analyzed', ?2)`,
			c, "2026-01-02T00:00:00.000Z"); err != nil {
			return err
		}
	}
	return nil
}
