package main

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// An entry whose product had a release line first released after the CVE carries how far every row of the CVE reaches.
func TestMatchSet_CarriesProductEndsForALaterLine(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	pub := time.Now().AddDate(-2, 0, 0)
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for cve, line := range map[string]string{"CVE-2026-100910": "widget_server", "CVE-2026-100911": "mail_gateway"} {
			if err := seedNVD(ctx, tx, cve, pub, 5); err != nil {
				return err
			}
			if err := seedRange(ctx, tx, cve, "cpe:2.3:a:acme:"+line+":*:*:*:*:*:*:*:*", "1.0", "", "", "1.4"); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES
('acme', 'widget_server', '2', 'endoflife-date', ?), ('acme', 'mail_gateway', '1', 'endoflife-date', '2001-01-01')`,
			pub.AddDate(1, 0, 0).Format(time.DateOnly))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	host := findings.Asset{ID: "dev", Name: "app01", Software: []findings.Software{
		{ID: "w", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Version: "2.0.1", Source: "agent"},
		{ID: "m", Display: "Acme Mail Gateway", Vendor: "Acme", Product: "Mail Gateway", Version: "1.5", Source: "agent"},
	}}
	set, err := findingsFeeds{st: fs.Store()}.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{host}, nil))
	if err != nil {
		t.Fatal(err)
	}
	ends := map[string]int{}
	for _, v := range set {
		ends[v.CVE] = len(v.Ends)
	}
	if ends["CVE-2026-100910"] != 1 || ends["CVE-2026-100911"] != 0 {
		t.Errorf("product ends per entry: %v", ends)
	}
}
