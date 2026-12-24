package main

import (
	"database/sql"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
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
	const vulncheck = "CVE-2026-92004"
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
		if err := seedVendorRow(ctx, tx, listed[1], "acme", "router_os", "6.0", "6.2"); err != nil {
			return err
		}
		now := store.FormatTS(time.Now().UTC())
		for _, q := range []struct {
			sql  string
			args []any
		}{
			// listed[2]: the CVE record's own generic rows alone (no NVD ranges): its ranges come from cve.org
			{`INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, default_status)
VALUES (?, 'cna', '', 'acme', 'routeros', '', '1.0', '', '', '2.0', 'unaffected')`, []any{listed[2]}},
			// listed[0]: a distribution's word on its package
			{`INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version) VALUES ('ubuntu-osv', 'ubuntu', '24.04', 'routeros', ?, 'fixed', '5.4.0-1')`, []any{listed[0]}},
			// a CVE on VulnCheck's list alone
			{`INSERT INTO feeds_cve (cve, updated_at) VALUES (?, ?) ON CONFLICT(cve) DO NOTHING`, []any{vulncheck, now}},
			{`INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, ransomware, updated_at) VALUES (?, 'vulncheck', 'vulncheck-kev', 'acme', 'router_os', 'Acme RouterOS flaw', ?, 0, ?)`,
				[]any{vulncheck, time.Now().AddDate(0, 0, -1).Format(time.DateOnly), now}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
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
	feed := findingsFeeds{st: fs.Store()}
	all, err := feed.readVulns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	whole := map[string]findings.Vuln{}
	for _, v := range all {
		whole[v.CVE] = v
	}
	// every kind of entry, one CVE asked twice far apart (in two chunks of a read), one that is not listed
	asked := []string{listed[0], listed[1], listed[2], vulncheck, "CVE-2026-92999"}
	for i := range 450 {
		asked = append(asked, fmt.Sprintf("CVE-2025-%05d", 10000+i))
	}
	asked = append(asked, listed[0])
	few, err := feed.readVulnsOf(ctx, asked)
	if err != nil {
		t.Fatal(err)
	}
	if len(few) != 4 {
		t.Fatalf("a read of four listed CVEs (one asked twice) among others: %d entries, want 4", len(few))
	}
	for _, v := range few {
		if !reflect.DeepEqual(v, whole[v.CVE]) {
			t.Errorf("%s read alone:\n%+v\nin the whole list:\n%+v", v.CVE, v, whole[v.CVE])
		}
	}
	if len(whole[listed[0]].Affected) == 0 || whole[listed[0]].Published.IsZero() || whole[listed[0]].Stamp == "" || len(whole[listed[0]].Distro) == 0 ||
		whole[listed[2]].RangesFrom == "" || whole[vulncheck].CVE == "" {
		t.Fatalf("the fixture did not reach the entries (ranges, distribution, record ranges, VulnCheck): the comparison would prove nothing\n%+v\n%+v",
			whole[listed[0]], whole[listed[2]])
	}
	// the possible CVEs' and the platform questions' reads say what the whole list says of the same CVEs
	isListed, err := feed.Listed(ctx, asked)
	if err != nil {
		t.Fatal(err)
	}
	distro, err := feed.ListedDistro(ctx, asked)
	if err != nil {
		t.Fatal(err)
	}
	wantListed, wantDistro := map[string]bool{}, map[string][]findings.DistroFix{}
	for _, cve := range asked {
		if v, ok := whole[cve]; ok {
			wantListed[cve] = true
			if len(v.Distro) > 0 {
				wantDistro[cve] = v.Distro
			}
		}
	}
	if !reflect.DeepEqual(isListed, wantListed) {
		t.Errorf("Listed %v, want %v", isListed, wantListed)
	}
	if !reflect.DeepEqual(distro, wantDistro) {
		t.Errorf("ListedDistro %+v, want %+v", distro, wantDistro)
	}
	for _, cves := range [][]string{{}, {"CVE-2026-92999"}} { // none, and one on no list
		if none, err := feed.readVulnsOf(ctx, cves); err != nil || len(none) != 0 {
			t.Fatalf("a read of %v: %d entries, %v, want none", cves, len(none), err)
		}
	}
}
