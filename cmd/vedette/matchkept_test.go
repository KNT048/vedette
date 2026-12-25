package main

import (
	"context"
	"database/sql"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// keptCatalogue seeds an exploited-list entry of Acme RouterOS and two catalogue CVEs, one of RouterOS and one of Globex Switch
// Manager, and returns a router and a switch that run them.
func keptCatalogue(t *testing.T, s *stack) (router, switcher findings.Asset) {
	t.Helper()
	seedListed(t, s, "CVE-2026-93001")
	ctx := t.Context()
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, r := range []struct{ cve, cpe, end string }{
			{"CVE-2026-93002", "cpe:2.3:o:acme:router_os:*:*:*:*:*:*:*:*", "5.4.0"},
			{"CVE-2026-93003", "cpe:2.3:a:globex:switch_manager:*:*:*:*:*:*:*:*", "2.0.0"},
		} {
			if err := seedNVD(ctx, tx, r.cve, time.Now().AddDate(0, -2, 0), 7.5); err != nil {
				return err
			}
			if err := seedRange(ctx, tx, r.cve, r.cpe, "", "", "", r.end); err != nil {
				return err
			}
		}
		return seedRange(ctx, tx, "CVE-2026-93001", "cpe:2.3:o:acme:router_os:*:*:*:*:*:*:*:*", "", "", "", "5.5.0")
	})
	if err != nil {
		t.Fatal(err)
	}
	router = findings.Asset{ID: "a-router", Software: []findings.Software{{ID: "s-1", Display: "Router OS", Vendor: "acme", Product: "router_os", Version: "5.3.0",
		CPE: "cpe:2.3:o:acme:router_os:5.3.0:*:*:*:*:*:*:*", Source: "agent"}}}
	switcher = findings.Asset{ID: "a-switch", Software: []findings.Software{{ID: "s-2", Display: "Switch Manager", Vendor: "globex", Product: "switch_manager",
		Version: "1.0.0", CPE: "cpe:2.3:a:globex:switch_manager:1.0.0:*:*:*:*:*:*:*", Source: "agent"}}}
	return router, switcher
}

// readSet is f's match set of scope, sorted by CVE, with every list's CPEs parsed (a list read without a cache is parsed by the matcher
// when it reads it, a kept one before it is shared).
func readSet(ctx context.Context, t *testing.T, f findingsFeeds, scope findings.MatchScope) []findings.Vuln {
	t.Helper()
	vs, err := f.MatchSet(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	vs = slices.Clone(vs)
	findings.ParseCPEs(vs)
	slices.SortStableFunc(vs, func(a, b findings.Vuln) int { return strings.Compare(a.CVE, b.CVE) })
	return vs
}

func cvesOf(vs []findings.Vuln) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.CVE
	}
	return out
}

// A device's match set put together from the kept entries is the set read from the catalogue for it alone, for the first device that
// asks, for the next one (whose entries are kept already), and for the same device again.
func TestWiringKeptMatchSetIsTheCataloguesSet(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	router, switcher := keptCatalogue(t, s)
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	kept := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	plain := findingsFeeds{st: fs.Store()}
	for _, c := range []struct {
		name  string
		scope findings.MatchScope
	}{
		{"the router", findings.NewMatchScope([]findings.Asset{router}, nil)},
		{"the switch", findings.NewMatchScope([]findings.Asset{switcher}, nil)},
		{"the router again", findings.NewMatchScope([]findings.Asset{router}, nil)},
		{"the router holding a finding of the switch's CVE", findings.NewMatchScope([]findings.Asset{router}, []string{"CVE-2026-93003"})},
		{"both", findings.NewMatchScope([]findings.Asset{router, switcher}, nil)},
	} {
		want := readSet(t.Context(), t, plain, c.scope)
		got := readSet(t.Context(), t, kept, c.scope)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the kept set %v differs from the catalogue's %v", c.name, cvesOf(got), cvesOf(want))
		}
	}
	if got := cvesOf(readSet(t.Context(), t, kept, findings.NewMatchScope([]findings.Asset{switcher}, nil))); !slices.Contains(got, "CVE-2026-93003") || slices.Contains(got, "CVE-2026-93002") {
		t.Errorf("the switch's set is %v, want its own catalogue CVE and not the router's", got)
	}
}

// Every committed write is followed at the next set: a changed CVE's entry is built again, every other kept entry is not, the exploited
// lists' part takes the new entries of its changed CVEs (a row changed, a CVE added to or taken off a list), a write of a product's
// release lines builds again only the entries whose rows name it (by its normalised name, whatever the vendor), and a change of what
// every entry reads (a feed switched, the CNA list, release lines of more products than feeds' journal keeps) builds everything again.
// Each set equals the one read from the catalogue without a cache.
func TestWiringKeptMatchEntriesFollowEveryWrite(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	router, switcher := keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var built []string // the CVEs whose entries were built, "list" for a build of the exploited lists' part
	c := &vulnCache{}
	c.testBuilt = func(cves []string) {
		mu.Lock()
		defer mu.Unlock()
		if cves == nil {
			built = append(built, "list")
		}
		built = append(built, cves...)
	}
	kept := findingsFeeds{st: fs.Store(), cache: c}
	plain := findingsFeeds{st: fs.Store()}
	both := findings.NewMatchScope([]findings.Asset{router, switcher}, nil)
	step := func(name string, write func(tx *sql.Tx) error, wantBuilt []string) {
		t.Helper()
		if write != nil {
			if err := s.d.DB.Write(ctx, write); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		mu.Lock()
		built = nil
		mu.Unlock()
		for _, scope := range []findings.MatchScope{findings.NewMatchScope([]findings.Asset{router}, nil), both} {
			if got, want := readSet(ctx, t, kept, scope), readSet(ctx, t, plain, scope); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: the kept set %v differs from the catalogue's %v", name, cvesOf(got), cvesOf(want))
			}
		}
		mu.Lock()
		defer mu.Unlock()
		slices.Sort(built)
		if wantBuilt != nil && !slices.Equal(built, wantBuilt) {
			t.Errorf("%s: built %v, want %v", name, built, wantBuilt)
		}
	}
	exec := func(q string, args ...any) func(tx *sql.Tx) error {
		return func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }
	}
	step("the first sets", nil, []string{"CVE-2026-93002", "CVE-2026-93003", "list"})
	step("nothing written", nil, []string{})
	step("a write no CVE's entry reads", exec(`UPDATE feeds_source SET last_fetch = ? WHERE id = 'chrome-releases'`, store.FormatTS(time.Now())), []string{})
	step("a row of the switch's CVE", func(tx *sql.Tx) error {
		return seedRange(ctx, tx, "CVE-2026-93003", "cpe:2.3:a:globex:switch_manager:*:*:*:*:*:*:*:*", "3.0.0", "", "", "3.1.0")
	}, []string{"CVE-2026-93003"})
	step("a row of the listed CVE", func(tx *sql.Tx) error {
		return seedRange(ctx, tx, "CVE-2026-93001", "cpe:2.3:o:acme:router_os:*:*:*:*:*:*:*:*", "6.0.0", "", "", "6.1.0")
	}, []string{"list"})
	now := store.FormatTS(time.Now())
	step("a public-exploit index names the switch's CVE", exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies, url)
VALUES ('CVE-2026-93003', 'public_exploit', 'exploit-db', ?, ?, ?, 1, 'https://example.test/1')`, now, now, now), []string{"CVE-2026-93003"})
	step("one signal's address changed", exec(`UPDATE feeds_signal SET url = 'https://example.test/2', last_seen = ? WHERE cve = 'CVE-2026-93003' AND source = 'exploit-db'`, now),
		[]string{"CVE-2026-93003"})
	step("the signal dropped from the index", exec(`DELETE FROM feeds_signal WHERE cve = 'CVE-2026-93003' AND source = 'exploit-db'`), []string{"CVE-2026-93003"})
	step("a catalogue CVE put on a list", func(tx *sql.Tx) error {
		return seedKEVRow(ctx, tx, "CVE-2026-93002", "acme", "router_os", "Acme RouterOS flaw", time.Now().AddDate(0, 0, -1), false, false)
	}, []string{"list"})
	step("EPSS of every CVE written again", exec(`INSERT INTO feeds_epss (cve, epss, percentile, gen) VALUES ('CVE-2026-93001', 0.61, 0.9, 7),
('CVE-2026-93002', 0.02, 0.4, 7), ('CVE-2026-93003', 0.55, 0.8, 7)
ON CONFLICT(cve) DO UPDATE SET epss = excluded.epss, percentile = excluded.percentile, gen = excluded.gen`), []string{}) // read per set
	step("a CVE taken off the list", exec(`DELETE FROM feeds_kev WHERE cve = 'CVE-2026-93002'`), []string{"CVE-2026-93002", "list"})
	line := func(vendor, product, line, day string) func(tx *sql.Tx) error {
		return exec(`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES (?, ?, ?, 'endoflife-date', ?)
ON CONFLICT (vendor, product, line, source_id) DO UPDATE SET released = excluded.released`, vendor, product, line, day)
	}
	step("a release line of the switch's product", line("globex", "switch_manager", "2", "2025-03-01"), []string{"CVE-2026-93003"})
	step("a release line of the router's product, which the listed CVE names too", line("acme", "router_os", "5", "2025-06-01"),
		[]string{"CVE-2026-93002", "list"})
	step("a release line of a product no entry names", line("initech", "tps_reports", "1", "2025-01-01"), []string{})
	step("the switch's product spelt another way", line("globex", "switch-manager", "3", "2026-01-01"), []string{"CVE-2026-93003"})
	step("a product of the same name by another vendor", line("initech", "router_os", "9", "2026-01-01"), []string{"CVE-2026-93002", "list"})
	step("a release line moved", exec(`UPDATE feeds_release_line SET released = '2025-05-01' WHERE product = 'router_os' AND vendor = 'acme'`),
		[]string{"CVE-2026-93002", "list"})
	step("a release line dropped", exec(`DELETE FROM feeds_release_line WHERE product = 'switch_manager'`), []string{"CVE-2026-93003"})
	step("release lines of more products than the journal keeps", exec(`INSERT INTO feeds_release_line (vendor, product, line, source_id, released)
SELECT 'bulk', 'p' || i, '1', 'endoflife-date', '2025-01-01' FROM (WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50001) SELECT i FROM n)`),
		[]string{"CVE-2026-93002", "CVE-2026-93003", "list"})
	step("a feed switched off", exec(`UPDATE feeds_source SET enabled = 0 WHERE id = 'ubuntu-osv'`), []string{"CVE-2026-93002", "CVE-2026-93003", "list"})
	step("the CNA list", exec(`INSERT INTO feeds_cna (source_id, short_name, organization, may_be_vendor) VALUES ('cve-cna-list', 'globex', 'Globex', 1)`),
		[]string{"CVE-2026-93002", "CVE-2026-93003", "list"})
}

// The CNA list read or not is part of what an entry reads (its freshness against the newest pull of any feed): an entry built while the
// list had grown stale is not kept once the list is fresh again, though the feeds' settings are then as they were when the state began.
func TestWiringKeptMatchEntriesFollowTheCNAListGoingStaleAndBack(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	_, switcher := keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q); return err }); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`UPDATE feeds_cve SET assigner = 'gx-psirt' WHERE cve = 'CVE-2026-93003'`)
	exec(`INSERT INTO feeds_cna (source_id, short_name, organization, may_be_vendor) VALUES ('cve-cna-list', 'gx-psirt', 'Globex', 1)`)
	exec(`UPDATE feeds_source SET enabled = 1, last_success = '2026-12-01T00:00:00.000Z', last_fetch = '2026-12-01T00:00:00.000Z' WHERE id = 'cve-cna-list'`)
	exec(`UPDATE feeds_source SET last_fetch = '2026-12-01T00:00:00.000Z' WHERE id <> 'cve-cna-list'`)
	scope := findings.NewMatchScope([]findings.Asset{switcher}, nil)
	c := &vulnCache{}
	kept := findingsFeeds{st: fs.Store(), cache: c}
	plain := findingsFeeds{st: fs.Store()}
	if _, err := kept.keptState(ctx); err != nil { // the state begins with the list fresh
		t.Fatal(err)
	}
	var once sync.Once
	c.testBuilt = func(cves []string) {
		if slices.Contains(cves, "CVE-2026-93003") {
			once.Do(func() { exec(`UPDATE feeds_source SET last_fetch = '2027-02-01T00:00:00.000Z' WHERE id = 'cisa-kev'`) }) // stale while it is built
		}
	}
	readSet(ctx, t, kept, scope)
	exec(`UPDATE feeds_source SET last_success = '2027-02-01T00:00:00.000Z' WHERE id = 'cve-cna-list'`) // fresh again
	if got, want := readSet(ctx, t, kept, scope), readSet(ctx, t, plain, scope); !reflect.DeepEqual(got, want) {
		t.Errorf("the kept set differs from the catalogue's after the CNA list went stale and back:\n got %+v\nwant %+v", got, want)
	}
}

// The exploited lists' part made from an earlier state is the part read whole: an entry spliced in after its row changed is the entry
// the whole list's read gives, in the list's order.
func TestWiringKeptMatchListSpliceIsTheListReadWhole(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	router, _ := keptCatalogue(t, s)
	seedListed(t, s, "CVE-2026-93010", "CVE-2026-93011", "CVE-2026-93012")
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	kept := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	g, err := kept.keptState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kept.keptList(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		return seedRange(ctx, tx, "CVE-2026-93011", "cpe:2.3:o:acme:router_os:*:*:*:*:*:*:*:*", "", "", "", "5.9.0")
	}); err != nil {
		t.Fatal(err)
	}
	g2, err := kept.keptState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if g2 == g || g2.baseList == nil {
		t.Fatal("the write did not make a state that follows the first one")
	}
	spliced, err := kept.keptList(ctx, g2)
	if err != nil {
		t.Fatal(err)
	}
	whole, err := (findingsFeeds{st: fs.Store(), cache: &vulnCache{}}).keptList(ctx, &matchKept{cves: map[string]*keptEntry{}, names: &keptNames{m: map[string]string{}}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spliced.vulns, whole.vulns) {
		t.Errorf("the spliced list %v differs from the list read whole %v", cvesOf(spliced.vulns), cvesOf(whole.vulns))
	}
	_ = router
}

// dropFeedsTables drops every table of feeds but those of keep.
func dropFeedsTables(t *testing.T, s *stack, keep []string) {
	t.Helper()
	ctx := t.Context()
	rows, err := s.d.DB.Reader().QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'feeds\_%' ESCAPE '\'`)
	if err != nil {
		t.Fatal(err)
	}
	var drop []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(keep, n) {
			drop = append(drop, n)
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	for len(drop) > 0 { // a table another one references goes after it
		var left []string
		for _, n := range drop {
			if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, `DROP TABLE `+n); return err }); err != nil {
				left = append(left, n)
			}
		}
		if len(left) == len(drop) {
			t.Fatalf("could not drop %v", left)
		}
		drop = left
	}
}

// The kept entries read no feeds table but those feeds watches for them (feeds.MatchTables) and feeds_source (MatchChange.Global): with
// every other one gone, the exploited lists' part, the products, the catalogue entries and a scope's reach (read whole, and from an
// earlier state's after a write) are still built. A read of an unwatched table would keep an entry older than its data. Some stay all the same: feeds_epss_hist and feeds_epss_baseline (the exploited lists' query
// reads them for the 7-day EPSS change, which match entries drop), feeds_epss (EPSS, read again for every set: the entries' readers
// read it too, and keptMatchSet puts the set's own on every entry) and feeds_nvd_cursor (the distributions' state, read again for every
// set: readVulnsOf reads it too, and keptMatchSet puts the set's own on every entry).
func TestWiringKeptMatchEntriesReadOnlyWatchedTables(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	keep := map[string]bool{"feeds_source": true, "feeds_epss": true, "feeds_epss_hist": true, "feeds_epss_baseline": true, "feeds_nvd_cursor": true}
	for _, n := range feeds.MatchTables() {
		keep[n] = true
	}
	dropFeedsTables(t, s, slices.Collect(maps.Keys(keep)))
	kept := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	g, err := kept.keptState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kept.keptList(ctx, g); err != nil {
		t.Errorf("the exploited lists' part: %v", err)
	}
	if _, err := kept.keptProducts(ctx, g); err != nil {
		t.Errorf("the products: %v", err)
	}
	if _, err := kept.keptEntries(ctx, g, []string{"CVE-2026-93002", "CVE-2026-93003"}); err != nil {
		t.Errorf("the catalogue entries: %v", err)
	}
	keys := []feeds.ProductKey{{Vendor: "acme", Product: "router_os"}}
	pkgs := []feeds.DistroPackage{{Distro: "ubuntu", Release: "24.04", Package: "acme-widget"}}
	if _, _, err := kept.keptReach(ctx, g, keys, pkgs); err != nil {
		t.Errorf("the reach: %v", err)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status) VALUES ('ubuntu-osv', 'ubuntu', '24.04',
'acme-widget', 'CVE-2026-93002', 'open')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if g, err = kept.keptState(ctx); err != nil {
		t.Fatal(err)
	}
	if _, more, err := kept.keptReach(ctx, g, keys, pkgs); err != nil || !more["CVE-2026-93002"] {
		t.Errorf("the reach after a write: %v %v", more, err)
	}
}

// A state keeps at most reachKeep reaches: past it, the one a set asked for least recently goes.
func TestWiringKeptReachDropsTheLeastAsked(t *testing.T) {
	t.Parallel()
	g := &matchKept{reach: map[[32]byte]*reachSlot{{1}: {used: 7}, {2}: {used: 3}, {3}: {used: 9}}}
	g.dropLeastAsked()
	if _, ok := g.reach[[32]byte{2}]; ok || len(g.reach) != 2 {
		t.Errorf("left %d reaches, the least asked one among them: %v", len(g.reach), ok)
	}
}

// Matches that ask at once share one build: the exploited lists' entries are built once, each catalogue entry once, and every
// match gets the same set.
func TestWiringKeptMatchEntriesAreBuiltOnceForMatchesAtOnce(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	router, _ := keptCatalogue(t, s)
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	const n = 6
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	awaits, lists := 0, 0
	built := map[string]int{}
	c := &vulnCache{}
	c.testAwait = func([]string) {
		mu.Lock()
		awaits++
		cond.Broadcast()
		mu.Unlock()
	}
	c.testBuilt = func(cves []string) {
		mu.Lock()
		defer mu.Unlock()
		if cves == nil {
			lists++
			for awaits < n-1 { // every other match waits for this build of the list
				cond.Wait()
			}
			return
		}
		for _, cve := range cves {
			built[cve]++
		}
		for awaits < 2*(n-1) { // and for this build of the entries
			cond.Wait()
		}
	}
	kept := findingsFeeds{st: fs.Store(), cache: c}
	scope := findings.NewMatchScope([]findings.Asset{router}, nil)
	sets := make([][]findings.Vuln, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { sets[i], errs[i] = kept.MatchSet(t.Context(), scope) })
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if !reflect.DeepEqual(sets[i], sets[0]) {
			t.Errorf("match %d got %v, match 0 %v", i, cvesOf(sets[i]), cvesOf(sets[0]))
		}
	}
	if lists != 1 {
		t.Errorf("the exploited lists' entries were built %d times, want once", lists)
	}
	if want := map[string]int{"CVE-2026-93002": 1}; !reflect.DeepEqual(built, want) {
		t.Errorf("the catalogue entries were built %v, want %v", built, want)
	}
}

// An entry a write replaced is let go: one that shared an array with the entries built beside it stayed in memory as long as any of them,
// so the kept entries of a box grew with every pull until all were built again, twice a day.
func TestWiringAReplacedKeptMatchEntryIsLetGo(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	router, switcher := keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	c := &vulnCache{}
	kept := findingsFeeds{st: fs.Store(), cache: c}
	scope := findings.NewMatchScope([]findings.Asset{router, switcher}, nil)
	readSet(ctx, t, kept, scope) // one build makes both devices' entries
	entry := func(cve string) weak.Pointer[findings.Vuln] {
		t.Helper()
		c.mu.Lock()
		defer c.mu.Unlock()
		e := c.match.cves[cve]
		if e == nil || e.v == nil {
			t.Fatalf("no kept entry of %s", cve)
		}
		return weak.Make(e.v)
	}
	replaced, stays := entry("CVE-2026-93002"), entry("CVE-2026-93003")
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		return seedRange(ctx, tx, "CVE-2026-93002", "cpe:2.3:o:acme:router_os:*:*:*:*:*:*:*:*", "", "", "", "5.4.9")
	}); err != nil {
		t.Fatal(err)
	}
	readSet(ctx, t, kept, scope)
	if entry("CVE-2026-93002") == replaced || entry("CVE-2026-93003") != stays {
		t.Fatal("the write did not replace the entry of its CVE alone")
	}
	runtime.GC()
	if replaced.Value() != nil {
		t.Error("the replaced entry is still in memory, held by the entry built beside it")
	}
	if stays.Value() == nil {
		t.Error("the entry of the CVE that did not change is gone")
	}
	runtime.KeepAlive(c)
}

// The entries a match is building are not built again by one that begins after a feed's next page (a large device's take longer than a
// pull takes to write it), nor lost to the next match when a page of the UI reads pinned entries meanwhile; those of a build that went
// wrong are built again, and so are those that name a product whose release lines were written meanwhile.
func TestWiringKeptMatchEntriesUnderWayOutliveAWrite(t *testing.T) {
	t.Parallel()
	const page = `UPDATE feeds_cve SET description = 'x' WHERE cve = 'CVE-2026-93003'`
	const itsLine = `INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('acme', 'router_os', '5', 'endoflife-date', '2025-06-01')`
	for _, c := range []struct {
		name, write string
		fails, own  bool // the build under way goes wrong; the next match builds its own
	}{
		{"a page of a pull", page, false, false},
		{"a page of a pull, and the build goes wrong", page, true, false},
		{"release lines of what it names", itsLine, false, true}, // the build may have read them before the write
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := newStack(t)
			router, _ := keptCatalogue(t, s)
			fs, err := feedsService(*s.d)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			scope := findings.NewMatchScope([]findings.Asset{router}, nil)
			cache := &vulnCache{}
			kept := findingsFeeds{st: fs.Store(), cache: cache}
			var mu sync.Mutex
			built := map[string]int{}
			waits := make(chan struct{}, 4) // a match waits for entries another one builds
			cache.testAwait = func(cves []string) {
				if cves != nil {
					waits <- struct{}{}
				}
			}
			type answer struct {
				vs  []findings.Vuln
				err error
			}
			second := make(chan answer, 1)
			cache.testBuilt = func(cves []string) {
				if cves == nil {
					return
				}
				mu.Lock()
				for _, cve := range cves {
					built[cve]++
				}
				first := built["CVE-2026-93002"] == 1 && len(cves) == 1 && cves[0] == "CVE-2026-93002"
				mu.Unlock()
				if !first {
					return
				}
				if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, c.write); return err }); err != nil {
					t.Error(err)
				}
				cache.mu.Lock()
				state := cache.match
				cache.mu.Unlock()
				if _, err := kept.MatchSet(ctx, findings.NewMatchScope(nil, []string{"CVE-2026-93003"})); err != nil { // a page of the UI
					t.Error(err)
				}
				cache.mu.Lock()
				if cache.match != state {
					t.Error("a pinned read moved the matches' state")
				}
				cache.mu.Unlock()
				go func() {
					vs, err := kept.MatchSet(ctx, scope)
					second <- answer{vs, err}
				}()
				select { // the next match, in a state of its own
				case <-waits:
					if c.own {
						t.Error("the next match waits for a build that may be older than the write")
					}
				case got := <-second:
					if !c.own {
						t.Error("the next match built again what this one is building")
					}
					second <- got
				}
				if c.fails {
					panic("the build goes wrong")
				}
			}
			var first []findings.Vuln
			panicked := func() (did bool) {
				defer func() { did = recover() != nil }()
				first, err = kept.MatchSet(ctx, scope)
				return false
			}()
			if panicked != c.fails || err != nil {
				t.Fatalf("the first match: panicked %v, %v", panicked, err)
			}
			got := <-second
			if got.err != nil {
				t.Fatal(got.err)
			}
			want := readSet(ctx, t, findingsFeeds{st: fs.Store()}, scope)
			slices.SortStableFunc(got.vs, func(a, b findings.Vuln) int { return strings.Compare(a.CVE, b.CVE) })
			if findings.ParseCPEs(got.vs); !reflect.DeepEqual(got.vs, want) {
				t.Errorf("the next match got %+v, want %+v", got.vs, want)
			}
			if first != nil && !slices.Equal(cvesOf(first), cvesOf(want)) {
				t.Errorf("the first match got %v, want %v", cvesOf(first), cvesOf(want))
			}
			n := 1
			if c.fails || c.own {
				n = 2
			}
			mu.Lock()
			defer mu.Unlock()
			if built["CVE-2026-93002"] != n {
				t.Errorf("built %v, want CVE-2026-93002 %d times", built, n)
			}
		})
	}
}

// The warm-reads job drops the kept entries once nobody asked for them in matchKeepIdle.
func TestWiringKeptMatchEntriesOfAQuietBoxAreDropped(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	router, _ := keptCatalogue(t, s)
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	c := &vulnCache{now: func() time.Time { return now }}
	kept := findingsFeeds{st: fs.Store(), cache: c}
	readSet(t.Context(), t, kept, findings.NewMatchScope([]findings.Asset{router}, nil))
	c.dropIdleMatch(now.Add(matchKeepIdle - time.Second))
	if c.match == nil {
		t.Fatal("entries asked for within matchKeepIdle were dropped")
	}
	c.dropIdleMatch(now.Add(matchKeepIdle))
	if c.match != nil {
		t.Fatal("entries nobody asked for in matchKeepIdle are still kept")
	}
}

// A match waiting for another's build that ended without an answer (a failure, a panic) builds the entries itself, as a reader of the
// exploited list does: one build gone wrong fails its own match alone.
func TestWiringKeptMatchWaiterBuildsAgainAfterAFailedBuild(t *testing.T) {
	t.Parallel()
	for _, failList := range []bool{true, false} {
		name := "the entries"
		if failList {
			name = "the exploited lists' entries"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newStack(t)
			router, _ := keptCatalogue(t, s)
			fs, err := feedsService(*s.d)
			if err != nil {
				t.Fatal(err)
			}
			want := readSet(t.Context(), t, findingsFeeds{st: fs.Store()}, findings.NewMatchScope([]findings.Asset{router}, nil))
			waiting := make(chan struct{}, 4)
			var mu sync.Mutex
			builds := 0
			c := &vulnCache{}
			c.testAwait = func(cves []string) {
				if (cves == nil) == failList {
					waiting <- struct{}{}
				}
			}
			c.testBuilt = func(cves []string) {
				if (cves == nil) != failList {
					return
				}
				mu.Lock()
				builds++
				first := builds == 1
				mu.Unlock()
				if first {
					<-waiting // the other match waits for this very build
					panic("the build goes wrong")
				}
			}
			kept := findingsFeeds{st: fs.Store(), cache: c}
			scope := findings.NewMatchScope([]findings.Asset{router}, nil)
			var got [2][]findings.Vuln
			var errs [2]error
			var panicked [2]bool
			var wg sync.WaitGroup
			for i := range 2 {
				wg.Go(func() {
					defer func() { panicked[i] = recover() != nil }()
					got[i], errs[i] = kept.MatchSet(t.Context(), scope)
				})
			}
			wg.Wait()
			if panicked[0] == panicked[1] {
				t.Fatalf("panicked %v: want the failed build's own match alone", panicked)
			}
			waiter := 0
			if panicked[0] {
				waiter = 1
			}
			if errs[waiter] != nil {
				t.Fatalf("the waiting match failed with its builder: %v", errs[waiter])
			}
			vs := slices.Clone(got[waiter])
			findings.ParseCPEs(vs)
			slices.SortStableFunc(vs, func(a, b findings.Vuln) int { return strings.Compare(a.CVE, b.CVE) })
			if !reflect.DeepEqual(vs, want) {
				t.Errorf("the waiting match got %v, want %v", cvesOf(vs), cvesOf(want))
			}
			if builds != 2 {
				t.Errorf("%d builds, want the failed one and the waiter's own", builds)
			}
		})
	}
}

// One vulnCache per database: findings' port, exposure's matcher and the warm-reads job share it (vulnCacheOf), so the idle drop and
// every stamp move reach all the kept data and no reader builds again what another keeps. A cache made anywhere else would be missed.
func TestWiringOneVulnCachePerDatabase(t *testing.T) {
	t.Parallel()
	src := os.DirFS(".")
	files, err := fs.Glob(src, "*.go")
	if err != nil {
		t.Fatal(err)
	}
	made := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := fs.ReadFile(src, f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "vulnCache{") {
				made++
				if !strings.Contains(line, "vulnCaches.LoadOrStore(db, &vulnCache{})") {
					t.Errorf("%s:%d makes a vulnCache outside vulnCacheOf: %s", f, i+1, strings.TrimSpace(line))
				}
			}
		}
	}
	if made != 1 {
		t.Errorf("%d places make a vulnCache, want vulnCacheOf alone", made)
	}
	s := newStack(t)
	if s.d.FindingsFeeds == nil || s.d.FindingsFeeds.cache != vulnCacheOf(s.d.DB) {
		t.Error("findings' port does not read the database's vulnCache")
	}
}

// A scope's reach (the CVEs its products and packages reach) is kept as the entries are: after every write, the reach of each scope in
// the newest state, made from the earlier state's with the changed CVEs read again, is the reach read from the catalogue now. The
// writes: a CVE's record alone (the same reach, shared), a range that starts or stops naming a product of a scope, a vendor's own row,
// a distribution's fix and triage rows (of one release and of every release), rows deleted, two writes with a set of another scope
// between them, a CPE's range of the names a record's range of a device's line carries and then the record's last such range gone (the
// kept products still list the record's product, which reaches nothing once gone), a CVE gone with its rows, a line source's word (read
// for every set), a product the catalogue names for the first time (another reach) and a feed switched off (every reach read again).
func TestWiringKeptReachFollowsEveryWrite(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	router, switcher := keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	kept := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	plain := findingsFeeds{st: fs.Store()}
	node := findings.Asset{ID: "a-node", Software: []findings.Software{{ID: "s-3", Display: "Node.js", Vendor: "Node.js", Product: "Node.js", Version: "22.19.0",
		Source: "agent"}}}
	// a line a CVE record names by its own words (the record's product key) and NVD by others: only a range of the record's names reaches it
	gateway := findings.Asset{ID: "a-gateway", Software: []findings.Software{{ID: "s-4", Display: "Gateway Manager", Vendor: "Initrode Corporation",
		Product: "Gateway Manager", Version: "3.1", Source: "agent"}}}
	rk := feeds.RecordProductKey("Initrode Corporation", "Gateway Manager")
	gw := findings.NewMatchScope([]findings.Asset{gateway}, nil)
	if !gw.Keep(rk.Vendor, rk.Product, true) { // a CPE of the same names is the product too (the line's loose name)
		t.Fatalf("the gateway does not keep %v as a record's names", rk)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, "CVE-2026-93050", time.Now().AddDate(0, -1, 0), 7.2); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES ('CVE-2026-93050', 'cna', '', ?, ?, '', '3.0', '', '', '3.2')`, rk.Vendor, rk.Product)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pkgs := []findings.DistroPackage{{Distro: "ubuntu", Release: "24.04", Package: "acme-widget"}, {Distro: "debian", Package: "acme-widget"}}
	withPkgs := findings.NewMatchScope([]findings.Asset{switcher}, nil)
	withPkgs.Packages = pkgs
	every := findings.NewMatchScope([]findings.Asset{router, switcher, node, gateway}, []string{"CVE-2026-93003"})
	every.Packages = pkgs
	scopes := []struct {
		name  string
		scope findings.MatchScope
	}{
		{"the router", findings.NewMatchScope([]findings.Asset{router}, nil)},
		{"the switch with packages", withPkgs},
		{"the node host", findings.NewMatchScope([]findings.Asset{node}, nil)},
		{"the gateway", gw},
		{"every device", every},
	}
	type reach struct{ named, more, line []string }
	read := func(f findingsFeeds, scope findings.MatchScope, g *matchKept) (reach, map[string]bool) {
		t.Helper()
		named, more, line, err := f.reachedCVEs(ctx, scope, g)
		if err != nil {
			t.Fatal(err)
		}
		if len(named) == 0 {
			named = nil
		}
		return reach{named, slices.Sorted(maps.Keys(more)), line}, more
	}
	shared := map[string]map[string]bool{} // each scope's kept more of the last step
	exec := func(q string, args ...any) {
		t.Helper()
		if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// step compares every scope's kept reach with the catalogue's; follows: the state moved and makes the reaches from the earlier
	// state's (else it is the same state, or a new one with none); same: no reach moved, each is the earlier state's.
	var prev *matchKept
	step := func(name string, follows, same bool) {
		t.Helper()
		g, err := kept.keptState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		c := kept.cache
		c.mu.Lock()
		bases := 0
		for _, sl := range g.reach {
			if sl.base != nil && sl.r == nil {
				bases++
			}
		}
		c.mu.Unlock()
		if follows && (g == prev || bases == 0) {
			t.Errorf("%s: %d of %d reaches made from an earlier state's, want a state that follows", name, bases, len(g.reach))
		}
		if !follows && g != prev && len(g.reach) > 0 {
			t.Errorf("%s: a state that follows with %d reaches, want the same state or a new one", name, len(g.reach))
		}
		prev = g
		for _, sc := range scopes {
			got, more := read(kept, sc.scope, g)
			want, _ := read(plain, sc.scope, nil)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s, %s: the kept reach %+v differs from the catalogue's %+v", name, sc.name, got, want)
			}
			if same && reflect.ValueOf(more).UnsafePointer() != reflect.ValueOf(shared[sc.name]).UnsafePointer() {
				t.Errorf("%s, %s: a reach no write moved was made again", name, sc.name)
			}
			shared[sc.name] = more
		}
	}
	now := store.FormatTS(time.Now())
	// the distributions' rows below are of CVEs the catalogue holds: a row of one it lacks reaches nothing
	for _, c := range []string{"CVE-2026-93030", "CVE-2026-93031", "CVE-2026-93032", "CVE-2026-93033", "CVE-2026-93034"} {
		exec(`INSERT OR IGNORE INTO feeds_cve (cve, published, modified, nvd_status, updated_at) VALUES (?1, ?2, ?2, 'Analyzed', ?2)`, c, now)
	}
	step("the first reaches", false, false)
	step("nothing written", false, true)
	exec(`UPDATE feeds_cve SET description = 'a new description', record_at = ? WHERE cve = 'CVE-2026-93002'`, now)
	step("a reached CVE's record", true, true)
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, "CVE-2026-93020", time.Now().AddDate(0, -1, 0), 8.1); err != nil {
			return err
		}
		return seedRange(ctx, tx, "CVE-2026-93020", "cpe:2.3:o:acme:router_os:*:*:*:*:*:*:*:*", "", "", "", "5.6.0")
	}); err != nil {
		t.Fatal(err)
	}
	step("a range names the router's product", true, false)
	exec(`INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES ('CVE-2026-93003', 'cna', '', 'acme', 'router_os', '', '5.0', '', '', '5.5')`)
	step("a vendor's own row of the router's product", true, false)
	exec(`DELETE FROM feeds_cve_range WHERE cve = 'CVE-2026-93002'`)
	step("a range removed", true, false)
	exec(`INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version) VALUES ('ubuntu-osv', 'ubuntu', '24.04', 'acme-widget',
'CVE-2026-93030', 'fixed', '1.2-1ubuntu1')`)
	step("a distribution's fix", true, false)
	exec(`INSERT INTO feeds_distro_triage (source_id, distro, release, package, cve) VALUES ('ubuntu-vex', 'ubuntu', '24.04', 'acme-widget', 'CVE-2026-93031')`)
	step("a distribution's triage row", true, false)
	exec(`INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status) VALUES ('debian-tracker', 'debian', '13', 'acme-widget', 'CVE-2026-93032',
'open')`)
	step("a distribution's row the packages of every release reach", true, false)
	exec(`INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status) VALUES ('ubuntu-osv', 'ubuntu', '22.04', 'acme-widget', 'CVE-2026-93033',
'open')`)
	step("a distribution's row of another release", true, true)
	exec(`DELETE FROM feeds_distro_fix WHERE cve = 'CVE-2026-93030'`)
	step("a distribution's row deleted", true, false)
	exec(`DELETE FROM feeds_distro_triage WHERE cve = 'CVE-2026-93031'`)
	g, err := kept.keptState(ctx) // a set of the router alone: the other reaches are made two states on
	if err != nil {
		t.Fatal(err)
	}
	read(kept, scopes[0].scope, g)
	exec(`INSERT INTO feeds_distro_triage (source_id, distro, release, package, cve) VALUES ('ubuntu-vex', 'ubuntu', '24.04', 'acme-widget', 'CVE-2026-93034')`)
	step("two writes with a set of another scope between them", true, false)
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, "CVE-2026-93051", time.Now().AddDate(0, -1, 0), 6.5); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES ('CVE-2026-93051', 'nvd', 'a', ?, ?, ?, '', '', '', '4.0')`, rk.Vendor, rk.Product,
			"cpe:2.3:a:"+strings.ReplaceAll(rk.Vendor, " ", "_")+":"+strings.ReplaceAll(rk.Product, " ", "_")+":*:*:*:*:*:*:*:*")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	step("a CPE's range of the names of a record's range", true, false)
	if got, _ := read(plain, gw, nil); !slices.Equal(got.named, []string{"CVE-2026-93050", "CVE-2026-93051"}) {
		t.Errorf("the gateway reaches %v, want both CVEs through the record's names", got.named)
	}
	exec(`DELETE FROM feeds_cve_range WHERE cve = 'CVE-2026-93050'`)
	step("the record's last range of those names gone", true, false)
	exec(`DELETE FROM feeds_cve WHERE cve = 'CVE-2026-93003'`)
	exec(`INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES ('CVE-2026-93040', '2026-10-14T00:00:00.000Z', 'Analyzed', '2026-11-01T00:00:00.000Z')`) // a line source's CVE is compared once the catalogue holds it
	step("a CVE gone with its rows", true, false)
	exec(`INSERT INTO feeds_line_cve (source_id, product, cve, stated_at, ref) VALUES ('nodejs-security-wg', 'node.js|node.js', 'CVE-2026-93040', ?, '')`,
		time.Now().Format(time.DateOnly))
	step("a line source's word", false, true) // a table no write names: the same state, its CVEs read for every set
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, "CVE-2026-93041", time.Now().AddDate(0, -1, 0), 7.5); err != nil {
			return err
		}
		return seedRange(ctx, tx, "CVE-2026-93041", "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "", "", "", "22.20.0")
	}); err != nil {
		t.Fatal(err)
	}
	step("a product the catalogue names for the first time", true, false)
	exec(`UPDATE feeds_source SET enabled = 0 WHERE id = 'ubuntu-vex'`)
	step("a feed switched off", false, false)
	if got, _ := read(plain, scopes[1].scope, nil); !slices.Contains(got.more, "CVE-2026-93032") || slices.Contains(got.more, "CVE-2026-93034") {
		t.Errorf("the switch's packages reach %v, want Debian's row and no row of the feed switched off", got.more)
	}
	if got, _ := read(plain, scopes[2].scope, nil); !slices.Contains(got.named, "CVE-2026-93041") || !slices.Contains(got.line, "CVE-2026-93040") {
		t.Errorf("the node host reaches %+v, want the new range's CVE and the line source's", got)
	}
}
