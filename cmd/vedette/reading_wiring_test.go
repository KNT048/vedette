package main

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/findings"
)

// A CVE that has nothing but a model's reading of its record reaches the match set of a device that runs the product, on an exploited
// list or not, and the reading travels apart from the affected entries.
func TestMatchSet_CarriesReadings(t *testing.T) {
	t.Parallel()
	const plain, listed = "CVE-2026-991200", "CVE-2026-991201"
	s := newStack(t)
	ctx := t.Context()
	now := store.FormatTS(time.Now().UTC())
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, c := range []string{plain, listed} {
			for _, q := range []string{
				`INSERT INTO feeds_cve (cve, published, record_at, updated_at) VALUES (?1, ?2, ?2, ?2)`,
				`INSERT INTO feeds_reading (cve, model, day) VALUES (?1, 'claude-haiku', '2026-12-28')`,
				`INSERT INTO feeds_reading_range (cve, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES (?1, '', 'quill', 'agentflow', '', '2.0', '', '', '4.0')`,
			} {
				if _, err := tx.ExecContext(ctx, q, c, now); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, description, required_action, links, date_added, ransomware, updated_at)
VALUES (?, 'cisa', 'cisa-kev', 'Quill', 'Agent Flow', 'n', 'd', 'a', '[]', ?, 0, ?)`, listed, time.Now().Format(time.DateOnly), now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Seed(context.WithoutCancel(ctx)); err != nil {
		t.Fatal(err)
	}
	host := findings.Asset{ID: "dev", Name: "dev01", Software: []findings.Software{{ID: "flow", Display: "Agent Flow", Vendor: "Quill", Product: "Agent Flow",
		Version: "3.1", Source: "agent"}}}
	for name, feed := range map[string]findingsFeeds{"kept": {st: fs.Store(), cache: &vulnCache{}}, "read": {st: fs.Store()}} {
		set, err := feed.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{host}, nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range set {
			if v.Read == nil || v.Read.Model != "claude-haiku" || len(v.Affected) != 0 || v.RangesFrom != "" {
				t.Errorf("%s: %s: %+v, affected %v from %q", name, v.CVE, v.Read, v.Affected, v.RangesFrom)
			}
		}
		if res := findings.MatchAsset(host, set, nil, time.Now()); len(res.New) != 2 {
			t.Errorf("%s: %d entries, findings %+v", name, len(set), res.New)
		}
	}
}
