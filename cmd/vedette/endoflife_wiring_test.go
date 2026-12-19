package main

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// The end of life an exploited entry states reaches the match through the wiring: CISA's required action, or the CVE record's
// unsupported-when-assigned tag, makes an every-version CVE a finding on a router line without a version, with the replacement as its
// fix; an entry that states neither stays the line's question.
func TestWiringEndOfLifeOpensAFindingOnAVersionlessLine(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	added := time.Now().AddDate(0, -2, 0)
	const said, tagged, plain = "CVE-2099-40001", "CVE-2099-40002", "CVE-2099-40003"
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, c := range []string{said, tagged, plain} {
			if err := seedKEVRow(ctx, tx, c, "Acme", "RT-100 Router", "Acme RT-100 Router flaw", added, false, false); err != nil {
				return err
			}
			if err := seedNVD(ctx, tx, c, added, 9.8); err != nil {
				return err
			}
			if err := seedRange(ctx, tx, c, "cpe:2.3:a:acme:rt-100_router:*:*:*:*:*:*:*:*", "", "", "", ""); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_kev SET required_action = ? WHERE cve = ?`,
			"The impacted product is end-of-life and should be disconnected if still in use.", said); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_kev SET required_action = ? WHERE cve <> ?`,
			"Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.", said); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET description = ? WHERE cve = ?`,
			"** UNSUPPORTED WHEN ASSIGNED ** A command injection in the Acme RT-100 router.", tagged)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	router := findings.Asset{ID: "r1", Name: "router01", Software: []findings.Software{{ID: "fw", Display: "RT-100 Router", Vendor: "Acme", Product: "RT-100 Router",
		KevKeys: []string{"acme|rt-100 router"}}}}
	set, err := findingsFeeds{st: fs.Store()}.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{router}, nil))
	if err != nil {
		t.Fatal(err)
	}
	unsupported := map[string]bool{}
	for _, v := range set {
		unsupported[v.CVE] = v.Unsupported
	}
	if !unsupported[tagged] || unsupported[said] || unsupported[plain] {
		t.Fatalf("unsupported-when-assigned tags read: %v", unsupported)
	}
	res := findings.MatchAsset(router, set, nil, time.Now())
	opened := map[string]bool{}
	for _, m := range res.New {
		opened[m.CVE] = true
	}
	if !opened[said] || !opened[tagged] || opened[plain] || len(res.New) != 2 {
		t.Fatalf("new %+v, unchecked %+v: want the two end-of-life CVEs only", res.New, res.Unchecked)
	}
	for _, v := range set {
		if fx := findings.FixOf(router, router.Software[0], v); (fx.Kind == findings.FixEndOfLife) != (v.CVE != plain) {
			t.Errorf("%s: fix %+v", v.CVE, fx)
		}
	}
}
