package main

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/versionscheme"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// The mark feeds leaves on a product's vendor rows when it left an affected entry of the record out (feeds.UnreadNotation) reaches the
// match as an unread row of the product's scheme: its other rows are not the vendor's whole word.
func TestWithSchemed_ALeftOutEntryIsAnUnreadRow(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	const cve = "CVE-2099-21001"
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, cve, time.Now().AddDate(0, -1, 0), 8); err != nil {
			return err
		}
		for _, r := range [][3]string{{"21.4", "21.4R3-S5", "vendor:semver"}, {"", "", feeds.UnreadNotation}} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl,
end_excl, version_type, default_status, platforms) VALUES (?, 'cna', '', 'juniper', 'junosos', '', ?, '', '', ?, ?, 'unknown', '[]')`, cve, r[0], r[1], r[2]); err != nil {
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
	vulns := []findings.Vuln{{CVE: cve}}
	if err := (findingsFeeds{st: fs.Store()}).withSchemed(ctx, vulns); err != nil {
		t.Fatal(err)
	}
	read, unread := 0, 0
	for _, r := range vulns[0].Schemed {
		if r.Unread {
			unread++
		} else {
			read++
		}
	}
	if read != 1 || unread != 1 {
		t.Fatalf("schemed rows %+v: want one read and one unread", vulns[0].Schemed)
	}
	for _, r := range vulns[0].Schemed {
		if r.Unread && r.UnreadLine != nil {
			t.Errorf("the mark states no version, so no line: %+v", r.UnreadLine)
		}
	}
}

// An unread row closed on both sides, whose bounds all read and name one release line, is about that line (VMware's "7.0" through "7.0");
// a bound that does not read, two lines, or a side left open (CVE JSON 5's "0" lessThan "8.0": every release before 8.0) leave it
// unknown, and an unknown row holds every version.
func TestUnreadLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		scheme, start, endIncl, endExcl, want string
	}{
		{"vmware-esxi", "7.0", "7.0", "", "7.0"},
		{"juniper-junos", "22.2", "", "22.2*", ""},
		{"juniper-junos", "21.4", "", "22.2R1", ""},
		{"juniper-junos", "", "", "", ""},
		// a side left open reaches every earlier (or later) line: never narrowed to the line of its other bound
		{"vmware-esxi", "", "", "8.0", ""},
		{"vmware-esxi", "", "8.0", "", ""},
		{"vmware-esxi", "0", "8.0", "", ""},
		{"vmware-esxi", "*", "", "8.0", ""},
		{"vmware-esxi", "7.0", "", "", ""},
	} {
		s, _ := versionscheme.Lookup(c.scheme)
		got := unreadLine(s, feeds.Range{StartIncl: c.start, EndIncl: c.endIncl, EndExcl: c.endExcl})
		if (got == nil) != (c.want == "") || got != nil && got.Train != c.want {
			t.Errorf("%s %q..%q%q: %+v, want %q", c.scheme, c.start, c.endIncl, c.endExcl, got, c.want)
		}
	}
}
