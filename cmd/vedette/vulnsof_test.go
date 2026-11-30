package main

import (
	"database/sql"
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// A read of a few listed CVEs alone gives each the entry the whole list's read gives (its ranges, the record stamp, the publication
// day, the vendor's own rows), and none for a CVE that is not listed: the fix blocks' releases and a CVE's page read those, not
// the whole list.
func TestWiringTheEntriesOfAFewListedCVEsAreTheWholeListsEntries(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	listed := []string{"CVE-2026-92001", "CVE-2026-92002", "CVE-2026-92003"}
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for i, c := range listed {
			if err := seedKEVRow(ctx, tx, c, "acme", "router_os", "Acme RouterOS flaw", time.Now().AddDate(0, 0, -3-i), false, false); err != nil {
				return err
			}
			if err := seedNVD(ctx, tx, c, time.Now().AddDate(0, -1-i, 0), 9.8); err != nil {
				return err
			}
		}
		if err := seedRange(ctx, tx, listed[0], "cpe:2.3:o:acme:router_os:*:*:*:*:*:*:*:*", "", "", "", "5.4.0"); err != nil {
			return err
		}
		return seedVendorRow(ctx, tx, listed[1], "acme", "router_os", "6.0", "6.2")
	})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	feed := findingsFeeds{st: fs.Store()}
	all, err := feed.readVulns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	whole := map[string]findings.Vuln{}
	for _, v := range all {
		whole[v.CVE] = v
	}
	few, err := feed.readVulnsOf(ctx, []string{listed[0], listed[1], "CVE-2026-92999"})
	if err != nil {
		t.Fatal(err)
	}
	if len(few) != 2 {
		t.Fatalf("a read of two listed CVEs and one that is not: %d entries, want 2", len(few))
	}
	for _, v := range few {
		if !reflect.DeepEqual(v, whole[v.CVE]) {
			t.Errorf("%s read alone:\n%+v\nin the whole list:\n%+v", v.CVE, v, whole[v.CVE])
		}
	}
	if len(whole[listed[0]].Affected) == 0 || whole[listed[0]].Published.IsZero() || whole[listed[0]].Stamp == "" {
		t.Fatal("the fixture's ranges did not reach the entries: the comparison would prove nothing")
	}
	none, err := feed.readVulnsOf(ctx, []string{})
	if err != nil || len(none) != 0 {
		t.Fatalf("a read of no CVEs: %d entries, %v, want none", len(none), err)
	}
}
