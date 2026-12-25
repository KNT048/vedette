package main

import (
	"database/sql"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/productid"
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

// With NVD's change history read, the match set's fix bound is the day NVD first stated the fixes, not its last modification of the
// record: the closing gate can then prove a release line first released between the two. A CVE whose history the box has not read
// keeps the last modification.
func TestMatchSet_FixBoundFromNVDHistory(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	pub := time.Now().AddDate(0, -1, 0)
	const widget = "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*"
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2021-100758", "CVE-2021-100759"} {
			if err := seedNVD(ctx, tx, c, pub, 5); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET modified = '2026-08-06T05:16:35.427Z' WHERE cve = ?`, c); err != nil {
				return err
			}
			if err := seedRange(ctx, tx, c, widget, "13.10.0", "", "", "13.10.3"); err != nil {
				return err
			}
		}
		for _, q := range []string{
			`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('acme', 'widget_server', '14.0', 'endoflife-date', '2021-06-22')`,
			`INSERT INTO feeds_fix_history (cve, vendor, product, fix, stated_at) VALUES ('CVE-2021-100758', 'acme', 'widget_server', '13.10.3', '2021-04-30T19:37:16.103Z')`,
			`INSERT INTO feeds_fix_history_read (cve, read_at, fixes, covers) VALUES ('CVE-2021-100758', '2026-11-01T00:00:00.000Z', 'acme|widget_server|13.10.3', '2026-08-06T05:16:35.427Z')`,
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
		{ID: "w", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Version: "14.0.5", Source: "agent"},
	}}
	set, err := findingsFeeds{st: fs.Store()}.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{host}, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]time.Time{
		"CVE-2021-100758": time.Date(2021, 4, 30, 19, 37, 16, 103_000_000, time.UTC),
		"CVE-2021-100759": time.Date(2026, 8, 6, 5, 16, 35, 427_000_000, time.UTC),
	}
	seen := 0
	for _, v := range set {
		w, ok := want[v.CVE]
		if !ok {
			continue
		}
		seen++
		if len(v.FixBounds) != 1 || !v.FixBounds[0].At.Equal(w) || v.FixBounds[0].Origin != findings.RangeNVD {
			t.Errorf("%s: fix bounds %+v, want %s", v.CVE, v.FixBounds, w)
		}
	}
	if seen != len(want) {
		t.Errorf("%d of the CVEs in the match set", seen)
	}
}

// The release lines an entry carries depend on the products its rows name alone, never on the other entries read with it: a product
// the catalogue spells two ways (apple ipad_os and ipados, one normalised name) gets the lines the table holds under either spelling,
// whichever spelling the first entry of the batch names.
func TestWithReleases_LinesDoNotDependOnTheBatch(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES
('apple', 'ipados', '17', 'endoflife-date', '2023-09-18'), ('apple', 'ipados', '18', 'endoflife-date', '2024-09-16')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	f := findingsFeeds{st: fs.Store()}
	entry := func(cve, cpe string) findings.Vuln {
		return findings.Vuln{CVE: cve, Affected: []findings.Affected{{CPE: cpe}}}
	}
	underscore := entry("CVE-2026-100801", "cpe:2.3:o:apple:ipad_os:*:*:*:*:*:*:*:*")
	joined := entry("CVE-2026-100802", "cpe:2.3:o:apple:ipados:*:*:*:*:*:*:*:*")
	other := entry("CVE-2026-100803", "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*")
	linesOf := func(batch ...findings.Vuln) map[string][]findings.ProductReleases {
		t.Helper()
		vs := slices.Clone(batch)
		if err := f.withReleases(ctx, vs); err != nil {
			t.Fatal(err)
		}
		out := map[string][]findings.ProductReleases{}
		for _, v := range vs {
			out[v.CVE] = v.Releases
		}
		return out
	}
	want := linesOf(joined)["CVE-2026-100802"]
	if len(want) != 1 || len(want[0].Lines) != 2 {
		t.Fatalf("the table's own spelling: %+v, want its two lines", want)
	}
	for _, batch := range [][]findings.Vuln{{underscore}, {underscore, joined}, {joined, underscore}, {other, underscore}, {underscore, other, joined}} {
		got := linesOf(batch...)
		for _, v := range batch {
			if v.CVE == other.CVE {
				if len(got[v.CVE]) != 0 {
					t.Errorf("batch %v: %s names no dated product but carries %+v", cvesOf(batch), v.CVE, got[v.CVE])
				}
				continue
			}
			if !reflect.DeepEqual(got[v.CVE], want) {
				t.Errorf("batch %v: %s carries %+v, want %+v", cvesOf(batch), v.CVE, got[v.CVE], want)
			}
		}
	}
}

// A product the catalogue names by two NVD names of one maker, or ships on another's release lines, takes those lines: its rows carry
// them under their own name and under the dated one, which a device may run. A sibling of another maker never does, and a line
// change of the dated name builds the entry again.
func TestWithReleases_SiblingNamesShareReleaseLines(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_release_line (vendor, product, line, source_id, released, eol) VALUES
('microsoft', '.net', '6.0', 'endoflife-date', '2021-11-08', '2024-11-12'), ('oracle', 'virtualbox', '7.0', 'endoflife-date', '2022-10-10', NULL),
('oracle', 'jre', '21', 'endoflife-date', '2023-09-19', NULL)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	// NVD writes ASP.NET Core two ways: the spelling the catalogue does not hold comes first in the batch and takes nothing from the other
	cpes := []string{"cpe:2.3:a:microsoft:aspnetcore:*:*:*:*:*:*:*:*", "cpe:2.3:a:microsoft:.net_core:*:*:*:*:*:*:*:*", "cpe:2.3:a:microsoft:asp.net_core:*:*:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:vm_virtualbox:*:*:*:*:*:*:*:*", "cpe:2.3:a:azul:zulu:*:*:*:*:*:*:*:*"}
	var vs []findings.Vuln
	for i, c := range cpes {
		vs = append(vs, findings.Vuln{CVE: fmt.Sprintf("CVE-2026-10090%d", i), Affected: []findings.Affected{{CPE: c}}})
	}
	if err := (findingsFeeds{st: fs.Store()}).withReleases(ctx, vs); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"aspnetcore", "net"}, {"netcore", "net"}, {"aspnetcore", "net"}, {"vmvirtualbox", "virtualbox"}, nil}
	for i, v := range vs {
		var got []string
		for _, r := range v.Releases {
			got = append(got, productid.Norm(r.Product.Product))
		}
		if !slices.Equal(got, want[i]) {
			t.Errorf("%s: lines of %v, want %v", cpes[i], got, want[i])
		}
	}
	if len(vs[1].Releases) > 0 && vs[1].Releases[0].Lines[0].EOL.IsZero() {
		t.Errorf("the end day is not carried: %+v", vs[1].Releases[0].Lines)
	}
	for i, v := range vs { // read alone, an entry carries what it carries read with the others, whichever of them comes first
		for _, batch := range [][]findings.Vuln{{v}, {vs[2], vs[0], v}, {vs[1], vs[2], vs[0], v}} {
			batch = slices.Clone(batch)
			if err := (findingsFeeds{st: fs.Store()}).withReleases(ctx, batch); err != nil {
				t.Fatal(err)
			}
			if got := batch[len(batch)-1].Releases; !reflect.DeepEqual(got, v.Releases) {
				t.Errorf("%s read with %d others: %+v, want %+v", cpes[i], len(batch)-1, got, v.Releases)
			}
		}
	}
	for _, i := range []int{0, 2} {
		if got := releaseProducts(&vs[i]); !slices.Contains(got, productid.Norm(".net")) {
			t.Errorf("a change of .NET's lines does not build the entry of %s again: %v", cpes[i], got)
		}
	}
}
