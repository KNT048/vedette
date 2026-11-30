package main

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// The match set carries what the closing gate reads for a release line first released after the fix: the release lines of the
// products an entry's rows name (one slice per product, shared by the entries that name it) and the fixes its sources state with
// the bound of their time; an entry whose rows name no dated product carries neither.
func TestMatchSet_CarriesReleaseLinesAndFixBounds(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	pub := time.Now().AddDate(0, -1, 0)
	const widget = "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*"
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2026-100758", "CVE-2026-100759", "CVE-2026-100760"} {
			if err := seedNVD(ctx, tx, c, pub, 5); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET modified = '2026-10-13T08:00:00.000Z' WHERE cve = ?`, c); err != nil {
				return err
			}
		}
		for _, r := range []struct{ cve, cpe, start, end string }{
			{"CVE-2026-100758", widget, "153.0", "153.4.0"}, {"CVE-2026-100758", widget, "154.0", "157.0.0"},
			{"CVE-2026-100759", widget, "140.0", "140.17.0"},
			{"CVE-2026-100760", "cpe:2.3:a:example:mail_gateway:*:*:*:*:*:*:*:*", "17.0", "17.2.3"},
		} {
			if err := seedRange(ctx, tx, r.cve, r.cpe, r.start, "", "", r.end); err != nil {
				return err
			}
		}
		for _, q := range []string{
			`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('acme', 'widget_server', '160', 'endoflife-date', '2026-11-10')`,
			`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('acme', 'widget_server', '157', 'endoflife-date', '2026-08-18')`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	host := findings.Asset{ID: "dev", Name: "app01", Software: []findings.Software{
		{ID: "w", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Version: "160.0.1", Source: "agent"},
		{ID: "m", Display: "Example Mail Gateway", Vendor: "Example", Product: "Mail Gateway", Version: "17.5.1", Source: "agent"},
	}}
	set, err := findingsFeeds{st: fs.Store()}.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{host}, nil))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]findings.Vuln{}
	for _, v := range set {
		by[v.CVE] = v
	}
	bound := time.Date(2026, 10, 13, 8, 0, 0, 0, time.UTC)
	fixes := map[string][]string{"CVE-2026-100758": {"153.4.0", "157.0.0"}, "CVE-2026-100759": {"140.17.0"}}
	for _, cve := range []string{"CVE-2026-100758", "CVE-2026-100759"} {
		v, ok := by[cve]
		if !ok {
			t.Fatalf("%s is not in the match set", cve)
		}
		if len(v.Releases) != 1 || len(v.Releases[0].Lines) != 2 || v.Releases[0].Product != (findings.ProductRef{Vendor: "acme", Product: "widget_server"}) {
			t.Errorf("%s: release lines %+v", cve, v.Releases)
		}
		if len(v.FixBounds) != 1 || !v.FixBounds[0].At.Equal(bound) || v.FixBounds[0].Origin != findings.RangeNVD || !slices.Equal(v.FixBounds[0].Fixes, fixes[cve]) {
			t.Errorf("%s: fix bounds %+v", cve, v.FixBounds)
		}
	}
	if a, b := by["CVE-2026-100758"].Releases, by["CVE-2026-100759"].Releases; len(a) == 1 && len(b) == 1 && &a[0].Lines[0] != &b[0].Lines[0] {
		t.Error("each entry has its own copy of the product's release lines")
	}
	if v := by["CVE-2026-100760"]; len(v.Releases)+len(v.FixBounds) != 0 {
		t.Errorf("an entry naming no dated product: %+v %+v", v.Releases, v.FixBounds)
	}
}
