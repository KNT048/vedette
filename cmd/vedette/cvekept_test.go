package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// answersOf is everything a kept page reads of the catalogue about each of cves, by CVE: its entry, whether it is on an exploited list,
// signalled or tagged unsupported, and its record. The distributions' state an entry carries is left out (Changed tells its moves apart).
func answersOf(ctx context.Context, t *testing.T, f findingsFeeds, c possibleChecker, cves []string) map[string][]any {
	t.Helper()
	out := map[string][]any{}
	add := func(cve string, v any) { out[cve] = append(out[cve], v) }
	vs, err := f.MatchSet(ctx, findings.NewMatchScope(nil, cves))
	if err != nil {
		t.Fatal(err)
	}
	findings.ParseCPEs(vs)
	for _, cve := range cves {
		var e findings.Vuln
		if i := slices.IndexFunc(vs, func(v findings.Vuln) bool { return v.CVE == cve }); i >= 0 {
			e = vs[i]
		}
		add(cve, e)
	}
	for _, ask := range []func(context.Context, []string) (map[string]bool, error){f.Listed, f.Exploited, f.Unsupported} {
		got, err := ask(ctx, cves)
		if err != nil {
			t.Fatal(err)
		}
		for _, cve := range cves {
			add(cve, got[cve])
		}
	}
	recs, err := c.Records(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	for _, cve := range cves {
		add(cve, recs[cve])
	}
	return out
}

// After every kind of write the kept entries and records are the catalogue's, and Changed names every CVE about which an answer moved,
// or all: what a page keeps of the others is still right. A write that concerns no kept answer names none of them.
func TestWiringKeptAnswersFollowEveryWrite(t *testing.T) {
	t.Parallel()
	t.Run("read from the catalogue", func(t *testing.T) { t.Parallel(); keptAnswersFollow(t, false) })
	t.Run("from the entries the match sets keep", func(t *testing.T) { t.Parallel(); keptAnswersFollow(t, true) })
}

// keptAnswersFollow: matched says the devices are matched between the writes, so a kept state of their entries is there at each write.
func keptAnswersFollow(t *testing.T, matched bool) {
	s := newStack(t)
	router, switcher := keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	kept, plain := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}, findingsFeeds{st: fs.Store()}
	keptRecords, plainRecords := possibleChecker{feeds: fs.Store(), records: &recordCache{}}, possibleChecker{feeds: fs.Store()}
	const listed, routerCVE, switchCVE, absent = "CVE-2026-93001", "CVE-2026-93002", "CVE-2026-93003", "CVE-2026-93999"
	cves := []string{listed, routerCVE, switchCVE, absent}
	exec := func(q string, args ...any) func(tx *sql.Tx) error {
		return func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }
	}
	match := func() {
		if matched {
			readSet(ctx, t, kept, findings.NewMatchScope([]findings.Asset{router, switcher}, nil))
		}
	}
	match()
	answersOf(ctx, t, kept, keptRecords, cves)
	at, all, _, err := kept.Changed(ctx, "")
	if err != nil || !all {
		t.Fatalf("with no position: all %v, %v", all, err)
	}
	was := answersOf(ctx, t, plain, plainRecords, cves)
	now := store.FormatTS(time.Now())
	const every = "every CVE"
	for _, w := range []struct {
		name  string
		write func(tx *sql.Tx) error
		want  []string // what Changed names of cves; every: all
	}{
		{"nothing", nil, nil},
		{"a page of a pull that names no CVE the box asks about", func(tx *sql.Tx) error { return seedNVD(ctx, tx, "CVE-2026-94001", time.Now(), 5) }, nil},
		{"a pull's time", exec(`UPDATE feeds_source SET last_fetch = ? WHERE id = 'nvd-recent'`, now), nil},
		{"a range of a CVE", func(tx *sql.Tx) error {
			return seedRange(ctx, tx, switchCVE, "cpe:2.3:a:globex:switch_manager:*:*:*:*:*:*:*:*", "3.0.0", "", "", "3.1.0")
		}, []string{switchCVE}},
		{"a CVE the catalogue did not hold", func(tx *sql.Tx) error { return seedNVD(ctx, tx, absent, time.Now().AddDate(0, -1, 0), 9) }, []string{absent}},
		{"a record's text", exec(`UPDATE feeds_cve SET description = '** UNSUPPORTED WHEN ASSIGNED ** A flaw.', record_at = ? WHERE cve = ?`, now, routerCVE), []string{routerCVE}},
		{"a public exploit", exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies, url)
VALUES (?, 'public_exploit', 'exploit-db', ?, ?, ?, 1, 'https://example.test/1')`, switchCVE, now, now, now), []string{switchCVE}},
		{"a CVE put on a list", func(tx *sql.Tx) error {
			return seedKEVRow(ctx, tx, routerCVE, "acme", "router_os", "Acme RouterOS flaw", time.Now().AddDate(0, 0, -1), false, false)
		}, []string{routerCVE}},
		{"a CVE taken off the list", exec(`DELETE FROM feeds_kev WHERE cve = ?`, routerCVE), []string{routerCVE}},
		{"the scores", exec(`INSERT INTO feeds_epss (cve, epss, percentile, gen) VALUES (?, 0.61, 0.9, 7)`, listed), []string{every}},
		{"a line source's word", exec(`INSERT INTO feeds_line_cve (source_id, product, cve, stated_at) VALUES ('nodejs-security-wg', 'node.js|node.js', ?, '2026-11-01')`, switchCVE), []string{every}},
		{"a line source's good pull: its word is no longer stale", exec(`UPDATE feeds_source SET last_success = ? WHERE id = 'nodejs-security-wg'`, now), []string{every}},
		{"its next good pull", exec(`UPDATE feeds_source SET last_success = ?, last_fetch = ? WHERE id = 'nodejs-security-wg'`, now, now), nil},
		{"a release line of a product", exec(`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('globex', 'switch_manager', '2', 'endoflife-date', '2025-03-01')`), []string{every}},
		{"a feed switched off", exec(`UPDATE feeds_source SET enabled = 0 WHERE id = 'exploit-db'`), []string{every}},
		{"a CNA list, with the switch's maker", func(tx *sql.Tx) error {
			for _, q := range []string{`UPDATE feeds_cve SET assigner = 'gx-psirt' WHERE cve = '` + switchCVE + `'`,
				`INSERT INTO feeds_cna (source_id, short_name, organization, may_be_vendor) VALUES ('cve-cna-list', 'gx-psirt', 'Globex', 1)`,
				`UPDATE feeds_source SET enabled = 1, last_success = '` + now + `', last_fetch = '` + now + `' WHERE id = 'cve-cna-list'`} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return err
				}
			}
			return nil
		}, []string{every}},
		{"the CNA list switched off", exec(`UPDATE feeds_source SET enabled = 0 WHERE id = 'cve-cna-list'`), []string{every}},
		{"the reporting window", exec(`INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('feeds.cve_window', '{"every_age":true}', ?, 'ana@example.com')`, now), []string{every}},
		{"another setting", exec(`INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('test.other', '1', ?, 'ana@example.com')`, now), nil},
	} {
		if w.write != nil {
			if err := s.d.DB.Write(ctx, w.write); err != nil {
				t.Fatalf("%s: %v", w.name, err)
			}
		}
		want := answersOf(ctx, t, plain, plainRecords, cves)
		if got := answersOf(ctx, t, kept, keptRecords, cves); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the kept answers\n%+v\ndiffer from the catalogue's\n%+v", w.name, got, want)
		}
		next, all, moved, err := kept.Changed(ctx, at)
		if err != nil {
			t.Fatalf("%s: %v", w.name, err)
		}
		for _, cve := range cves {
			if !reflect.DeepEqual(was[cve], want[cve]) && !all && !slices.Contains(moved, cve) {
				t.Errorf("%s: an answer about %s moved, and Changed names %v only", w.name, cve, moved)
			}
		}
		moved = slices.DeleteFunc(slices.Clone(moved), func(cve string) bool { return !slices.Contains(cves, cve) })
		if all {
			moved = []string{every}
		}
		if !slices.Equal(moved, w.want) {
			t.Errorf("%s: Changed names %v, want %v (%q, then %q)", w.name, moved, w.want, at, next)
		}
		if _, all, left, err := kept.Changed(ctx, next); err != nil || all || len(left) != 0 {
			t.Errorf("%s: asked again, Changed still names %v (all %v), %v", w.name, left, all, err)
		}
		at, was = next, want
		match()
	}
	if matched { // the entries did come from the match sets' (this test would prove nothing of them otherwise)
		got, rest, err := kept.keptPinned(ctx, []string{listed, routerCVE, switchCVE})
		if err != nil || len(got) != 3 || len(rest) != 0 {
			t.Errorf("the match sets' kept entries gave %d of 3 entries, %v to read (%v)", len(got), rest, err)
		}
	}
}

// Which distributions' feeds are on or loading decides how a package's ranges are read (findings): a change of it is a change of every
// answer, and the feeds module off answers nothing at all.
func TestWiringChangedFollowsTheDistributionsFeeds(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	now := time.Now()
	f := findingsFeeds{st: fs.Store(), cache: &vulnCache{now: func() time.Time { return now }}, on: func() bool { return on }}
	at, _, _, err := f.Changed(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	step := func(name string, want bool) {
		t.Helper()
		next, all, _, err := f.Changed(ctx, at)
		if err != nil || all != want {
			t.Errorf("%s: every answer may have changed: %v (%v), want %v", name, all, err, want)
		}
		at = next
	}
	step("nothing", false)
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error { // debian-tracker's first good pull: no longer loading
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET last_success = ?, last_fetch = ? WHERE id = 'debian-tracker'`, store.FormatTS(now), store.FormatTS(now))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	step("the first good pull of a distribution's feed", true)
	step("nothing since", false)
	on = false
	step("the module switched off", true)
	step("still off", false)
	on = true
	step("on again", true)
}

// An answer read before a write of its CVE is not kept for the readers after the write; the others read with it are.
func TestCVEKept_AnAnswerOlderThanAWriteIsNotKept(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	st, now := fs.Store(), time.Now()
	write := func(cve string) {
		t.Helper()
		if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error { return seedNVD(ctx, tx, cve, now, 5) }); err != nil {
			t.Fatal(err)
		}
	}
	const a, b = "CVE-2026-95001", "CVE-2026-95002"
	keptOf := func(c *cveKept[string]) []string {
		have, _ := c.get(ctx, []string{a, b})
		return slices.Sorted(func(yield func(string) bool) {
			for cve := range have {
				if !yield(cve) {
					return
				}
			}
		})
	}
	var c cveKept[string]
	at, err := c.follow(ctx, st, now)
	if err != nil {
		t.Fatal(err)
	}
	write(a) // while the answers are read
	if err := c.put(ctx, st, at, map[string]string{a: "old", b: "right"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.follow(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if got := keptOf(&c); !slices.Equal(got, []string{b}) {
		t.Errorf("kept %v, want %s alone", got, b)
	}
	// another reader follows a write before the answers read ahead of it are put in
	if at, err = c.follow(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	write(b)
	if _, err := c.follow(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if err := c.put(ctx, st, at, map[string]string{a: "right", b: "old"}); err != nil {
		t.Fatal(err)
	}
	if got := keptOf(&c); !slices.Equal(got, []string{a}) {
		t.Errorf("after another reader moved on: kept %v, want %s alone", got, a)
	}
	// a renewal during which a CVE is written leaves that one to the next reader
	if err := c.renew(ctx, st, now.Add(time.Minute), func(_ context.Context, cves []string) (map[string]string, error) {
		write(a)
		return map[string]string{a: "old"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := keptOf(&c); len(got) != 0 {
		t.Errorf("after a renewal a write overtook: kept %v, want nothing", got)
	}
	// a change of what every answer reads leaves nothing read before it
	if at, err = c.follow(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 0 WHERE id = 'exploit-db'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.put(ctx, st, at, map[string]string{a: "old", b: "old"}); err != nil {
		t.Fatal(err)
	}
	if got := keptOf(&c); len(got) != 0 {
		t.Errorf("after a feed was switched: kept %v, want nothing", got)
	}
	failed := errors.New("no")
	if err := c.renew(ctx, st, now, func(context.Context, []string) (map[string]string, error) { return nil, failed }); err != nil && !errors.Is(err, failed) {
		t.Errorf("a renewal that could not read: %v", err)
	}
}

// What another reader follows at the last moment, once the journal was read for the answers being put in and before they are, is not
// undone: the answers are of before it, and nothing would tell of it again.
func TestCVEKept_AWriteAtTheLastMomentIsNotUndone(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-95001"
	for name, write := range map[string]string{
		"the CVE's record": `UPDATE feeds_cve SET description = 'x' WHERE cve = '` + cve + `'`,
		"a feed switched":  `UPDATE feeds_source SET enabled = 0 WHERE id = 'exploit-db'`,
		"the scores":       `INSERT INTO feeds_epss (cve, epss, percentile, gen) VALUES ('` + cve + `', 0.61, 0.9, 7)`,
	} {
		for _, renewed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, a renewal %v", name, renewed), func(t *testing.T) {
				t.Parallel()
				s := newStack(t)
				ctx, now := t.Context(), time.Now()
				fs, err := feedsService(*s.d)
				if err != nil {
					t.Fatal(err)
				}
				exec := func(fn func(tx *sql.Tx) error) {
					if err := s.d.DB.Write(ctx, fn); err != nil {
						t.Fatal(err)
					}
				}
				exec(func(tx *sql.Tx) error { return seedNVD(ctx, tx, cve, now, 5) })
				var c cveKept[string]
				st, old := fs.Store(), map[string]string{cve: "old"}
				at, err := c.follow(ctx, st, now)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.put(ctx, st, at, old); err != nil {
					t.Fatal(err)
				}
				if have, _ := c.get(ctx, []string{cve}); len(have) != 1 { // read by somebody, so renewed
					t.Fatal("the answer is not kept")
				}
				c.testAfter = func() {
					c.testAfter = nil
					exec(func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, write); return err })
					if _, err := c.follow(ctx, st, now); err != nil {
						t.Error(err)
					}
				}
				if renewed {
					err = c.renew(ctx, st, now, func(context.Context, []string) (map[string]string, error) { return old, nil })
				} else {
					err = c.put(ctx, st, at, old)
				}
				if err != nil {
					t.Fatal(err)
				}
				if have, _ := c.get(ctx, []string{cve}); len(have) != 0 || c.testAfter != nil {
					t.Errorf("%v is kept after the write", have)
				}
			})
		}
	}
}

// Readers and pulls at the same time: once the writes stop, what is kept is the catalogue's.
func TestWiringKeptAnswersUnderConcurrentWrites(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	kept, plain := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}, findingsFeeds{st: fs.Store()}
	records, plainRecords := possibleChecker{feeds: fs.Store(), records: &recordCache{}}, possibleChecker{feeds: fs.Store()}
	cves := []string{"CVE-2026-93001", "CVE-2026-93002", "CVE-2026-93003"}
	var stop atomic.Bool
	done := make(chan error, 3)
	for range cap(done) {
		go func() {
			for !stop.Load() {
				if _, err := kept.MatchSet(ctx, findings.NewMatchScope(nil, cves)); err != nil {
					done <- err
					return
				}
				if _, err := records.Records(ctx, cves); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for i := range 40 {
		cve, end := cves[i%len(cves)], "9."+string(rune('0'+i%10))+".0"
		if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET description = ? WHERE cve = ?`, "A flaw before "+end, cve); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET end_excl = ? WHERE cve = ?`, end, cve)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	for range cap(done) {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if got, want := answersOf(ctx, t, kept, records, cves), answersOf(ctx, t, plain, plainRecords, cves); !reflect.DeepEqual(got, want) {
		t.Errorf("once the writes stopped the kept answers\n%+v\ndiffer from the catalogue's\n%+v", got, want)
	}
}

// What a kept page reads of the feeds comes from the tables whose writes feeds' journal follows (feeds MatchTables, SetTables) and
// feeds_source: with every other table gone each read still answers. A read of another table would keep an answer older than its data.
func TestWiringKeptAnswersReadOnlyWatchedTables(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	keptCatalogue(t, s)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	// feeds_epss_hist and feeds_epss_baseline: the lists' query reads the 7-day change, which no entry carries; feeds_nvd_cursor and
	// feeds_distro_listed: the distributions' state, read anew once any write moved PullStamp (distroNow)
	watched := slices.Concat(feeds.MatchTables(), feeds.SetTables(), []string{"feeds_source", "feeds_epss_hist", "feeds_epss_baseline", "feeds_nvd_cursor", "feeds_distro_listed"})
	dropFeedsTables(t, s, watched)
	cves := []string{"CVE-2026-93001", "CVE-2026-93002", "CVE-2026-93003"}
	f := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	answersOf(ctx, t, f, possibleChecker{feeds: fs.Store(), records: &recordCache{}}, cves)
	if _, _, _, err := f.Changed(ctx, ""); err != nil {
		t.Error(err)
	}
}
