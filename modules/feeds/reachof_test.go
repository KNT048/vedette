package feeds

import (
	"database/sql"
	"slices"
	"testing"
)

// A reader that keeps what a set of products and packages reaches reads the CVEs a write changed again through RangeCVEsOf and
// DistroCVEsOf (cmd/vedette's kept match reach): for any CVEs, each answers what the whole read (RangeCVEs, SchemeCVEs, DistroCVEs)
// answers of them, whatever the products (in any case), the packages (of one release or of every one) and the feeds switched on.
func TestReachOf_IsTheWholeReadOfTheseCVEs(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	cves := []string{"CVE-2026-91001", "CVE-2026-91002", "CVE-2026-91003", "CVE-2026-91004", "CVE-2026-91005", "CVE-2026-91006", "CVE-2026-91007",
		"CVE-2026-91008", "CVE-2026-91009"} // 91009: in no table
	write(t, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 1 WHERE id IN (?, ?, ?)`, ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID); err != nil {
			return err
		}
		for _, cve := range cves[:8] {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve (cve, modified, record_at, assigner, updated_at) VALUES (?, '2026-10-13T08:00:00.000Z',
'2026-10-20T00:00:00.000Z', 'acme', '2026-11-01T00:00:00.000Z')`, cve); err != nil {
				return err
			}
		}
		for _, r := range [][5]string{
			{"CVE-2026-91001", "nvd", "a", "acme", "widget"},
			{"CVE-2026-91002", "cna", "", "acme", "widget"}, // a CVE record's row: no CPE
			{"CVE-2026-91002", "nvd", "a", "globex", "gadget"},
			{"CVE-2026-91003", "adp", "a", "globex", "gadget"},
			{"CVE-2026-91004", "nvd", "o", "initech", "tps"},
			{"CVE-2026-91004", "cna", "o", "initech", "tps"},
		} {
			cpe := ""
			if r[2] != "" {
				cpe = "cpe:2.3:" + r[2] + ":" + r[3] + ":" + r[4] + ":*:*:*:*:*:*:*:*"
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES (?, ?, ?, ?, ?, ?, '', '', '', '2.0')`, r[0], r[1], r[2], r[3], r[4], cpe); err != nil {
				return err
			}
		}
		row := func(cve, release, status string) DistroFix {
			f := DistroFix{Distro: DistroUbuntu, Release: release, Package: "acme-widget", CVE: cve, Status: status}
			if status == DistroFixed {
				f.Fixed = "2.0-1ubuntu1"
			}
			return f
		}
		if _, _, err := applyDistro(ctx, tx, ubuntuOSVFeedID, []DistroFix{row("CVE-2026-91001", "26.04", DistroFixed), row("CVE-2026-91005", "26.04", DistroOpen),
			row("CVE-2026-91006", "24.04", DistroNotAffected)}); err != nil {
			return err
		}
		if _, _, err := applyDistro(ctx, tx, ubuntuVEXFeedID, []DistroFix{row("CVE-2026-91008", "26.04", DistroTriage)}); err != nil {
			return err
		}
		_, _, err := applyDistro(ctx, tx, debianTrackerFeedID, []DistroFix{{Distro: DistroDebian, Release: "13", Package: "acme-widget", CVE: "CVE-2026-91007",
			Status: DistroOpen}})
		return err
	})
	keySets := [][]ProductKey{nil, {{"acme", "widget"}}, {{"Acme", "Widget"}}, {{"globex", "gadget"}},
		{{"acme", "widget"}, {"globex", "gadget"}, {"initech", "tps"}, {"umbrella", "nothing"}}}
	pkgSets := [][]DistroPackage{nil, {{DistroUbuntu, "26.04", "acme-widget"}}, {{DistroUbuntu, "", "acme-widget"}},
		{{DistroDebian, "13", "acme-widget"}, {DistroUbuntu, "24.04", "acme-widget"}, {DistroUbuntu, "26.04", "other"}}}
	cut := func(all, only []string) []string {
		var out []string
		for _, c := range all {
			if slices.Contains(only, c) {
				out = append(out, c)
			}
		}
		return out
	}
	check := func(step string) {
		t.Helper()
		for bits := range 1 << len(cves) { // every set of the CVEs
			var only []string
			for i, c := range cves {
				if bits&(1<<i) != 0 {
					only = append(only, c)
				}
			}
			for _, keys := range keySets {
				named, err := s.RangeCVEs(ctx, keys)
				if err != nil {
					t.Fatal(err)
				}
				scheme, err := s.SchemeCVEs(ctx, keys)
				if err != nil {
					t.Fatal(err)
				}
				gotNamed, gotScheme, err := s.RangeCVEsOf(ctx, keys, only)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(gotNamed, cut(named, only)) || !slices.Equal(gotScheme, cut(scheme, only)) {
					t.Fatalf("%s: products %v, CVEs %v: RangeCVEsOf gave %v and %v, the whole reads %v and %v", step, keys, only, gotNamed, gotScheme,
						cut(named, only), cut(scheme, only))
				}
			}
			for _, pkgs := range pkgSets {
				all, err := s.DistroCVEs(ctx, pkgs)
				if err != nil {
					t.Fatal(err)
				}
				got, err := s.DistroCVEsOf(ctx, pkgs, only)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(got, cut(all, only)) {
					t.Fatalf("%s: packages %v, CVEs %v: DistroCVEsOf gave %v, the whole read %v", step, pkgs, only, got, cut(all, only))
				}
			}
		}
	}
	check("every feed on")
	named, _ := s.RangeCVEs(ctx, keySets[4]) // the sets compared above are not all empty
	scheme, _ := s.SchemeCVEs(ctx, keySets[4])
	distro, _ := s.DistroCVEs(ctx, pkgSets[2])
	if !slices.Equal(named, cves[:4]) || !slices.Equal(scheme, cves[1:4]) || !slices.Equal(distro, []string{"CVE-2026-91001", "CVE-2026-91005", "CVE-2026-91006", "CVE-2026-91008"}) {
		t.Fatalf("the fixtures reach %v, %v and %v", named, scheme, distro)
	}
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 0 WHERE id = ?`, ubuntuVEXFeedID)
		return err
	})
	check("a feed off")
}

// RangeProductsLive keeps of the given products those RangeProducts lists now: a record's product (no CPE) and a CPE's of the same
// names are told apart, and one whose last range went is not live although the other kind's ranges of its names stay.
func TestRangeProductsLive_AreTheProductsRangeProductsListsNow(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	write(t, db, func(tx *sql.Tx) error {
		for _, cve := range []string{"CVE-2026-91101", "CVE-2026-91102"} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve (cve, modified, record_at, assigner, updated_at) VALUES (?, '2026-10-13T08:00:00.000Z',
'2026-10-20T00:00:00.000Z', 'acme', '2026-11-01T00:00:00.000Z')`, cve); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl) VALUES
('CVE-2026-91101', 'nvd', 'a', 'acme', 'widget', 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', '', '', '', '2.0'),
('CVE-2026-91102', 'cna', '', 'acme', 'widget', '', '', '', '', '2.0'),
('CVE-2026-91102', 'cna', '', 'globex', 'gadget', '', '', '', '', '2.0')`)
		return err
	})
	ask := []RangeProduct{{"acme", "widget", false}, {"acme", "widget", true}, {"globex", "gadget", false}, {"globex", "gadget", true}, {"umbrella", "none", true}}
	check := func(step string) {
		t.Helper()
		all, err := s.RangeProducts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var want []RangeProduct
		for _, p := range ask {
			if slices.Contains(all, p) {
				want = append(want, p)
			}
		}
		got, err := s.RangeProductsLive(ctx, ask)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: live %v, RangeProducts lists %v of them", step, got, want)
		}
	}
	check("both kinds of acme widget")
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve_range WHERE cve = 'CVE-2026-91102' AND vendor = 'acme'`)
		return err
	})
	check("the record's range of acme widget gone")
	if got, _ := s.RangeProductsLive(ctx, ask); slices.Contains(got, RangeProduct{"acme", "widget", true}) || !slices.Contains(got, RangeProduct{"acme", "widget", false}) {
		t.Errorf("live %v: want acme widget's CPE product alone", got)
	}
}
