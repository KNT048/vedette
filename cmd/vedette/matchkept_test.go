package main

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
// lists' part takes the new entries of its changed CVEs (a row changed, a CVE added to or taken off a list), and a change of what every
// entry reads (a feed switched, the CNA list) builds everything again. Each set equals the one read from the catalogue without a cache.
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
	step("a catalogue CVE put on a list", func(tx *sql.Tx) error {
		return seedKEVRow(ctx, tx, "CVE-2026-93002", "acme", "router_os", "Acme RouterOS flaw", time.Now().AddDate(0, 0, -1), false, false)
	}, []string{"list"})
	step("a CVE taken off the list", exec(`DELETE FROM feeds_kev WHERE cve = 'CVE-2026-93002'`), []string{"CVE-2026-93002", "list"})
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

// The kept entries read no feeds table but those feeds watches for them (feeds.MatchTables) and feeds_source (MatchChange.Global): with
// every other one gone, the exploited lists' part, the products and the catalogue entries are still built. A read of an unwatched table
// would keep an entry older than its data. Some stay all the same: feeds_epss_hist and feeds_epss_baseline (the exploited lists' query
// reads them for the 7-day EPSS change, which match entries drop) and feeds_nvd_cursor (the distributions' state, read again for every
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
	keep := map[string]bool{"feeds_source": true, "feeds_epss_hist": true, "feeds_epss_baseline": true, "feeds_nvd_cursor": true}
	for _, n := range feeds.MatchTables() {
		keep[n] = true
	}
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
		if !keep[n] {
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
