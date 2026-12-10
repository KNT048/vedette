//go:build perf

package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/findings"
)

// TestPerfMatchUnderPulls rematches devices of a copy of a filled box database (VEDETTE_PERF_DB, copied first) the way a box lives: a
// day of feeds writes, compressed into rounds, and matches between them. Each round makes a record pull's write (the description,
// record time and references of 300 catalogue CVEs, as the hourly CVE record pull rewrites them) and, as their feeds do: every 3rd
// round a fix-history write of 50 CVEs; every 6th a public-exploit source's signals rewritten (last_seen); every 12th one
// distribution's rows deleted and inserted again; at round 24 EPSS rewritten and the release lines deleted and inserted again. After
// each write VEDETTE_PERF_DEVICES (default: the two devices with the most software) are matched (OnMatchChanged) VEDETTE_PERF_MATCHES
// times each. Logs, per device, p50/p95/max of the whole match and, with VEDETTE_PERF_STEPS=1, of its steps; and each write's time.
// The first match of each device (a fresh process: every entry is built) is reported apart. Measurement only.
func TestPerfMatchUnderPulls(t *testing.T) {
	src := os.Getenv("VEDETTE_PERF_DB")
	if src == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	path := filepath.Join(t.TempDir(), "pulls.db")
	copyFile(t, src, path)
	ctx := context.Background()
	steps := &stepLog{byDevice: map[string][]map[string]time.Duration{}}
	log := slog.New(steps)
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := migrateAll(ctx, db, wiredModules()); err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	aud := audit.New(nil)
	reg, err := modreg.New(ctx, modreg.Config{DB: db, Audit: aud, Manifests: modules.Manifests, Version: version, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	d := deps{Log: log, DB: db, Reg: reg, Secrets: sec, Audit: aud, Clock: time.Now, Bus: newTestBus(t, db, log)}
	d.Inventory = newInventory(&d)
	fs, err := feedsService(d)
	if err != nil {
		t.Fatal(err)
	}
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	svc, err := findings.NewService(findings.ServiceConfig{DB: db, Audit: aud, Inventory: findingsInventory{d.Inventory}, Feeds: feed, Log: log, Clock: time.Now, SafeCheck: safeCheckFor})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetChecker(possibleChecker{feeds: fs.Store(), reg: reg, records: &recordCache{}})
	devices := strings.Fields(os.Getenv("VEDETTE_PERF_DEVICES"))
	if len(devices) == 0 { // the two devices with the most software, through inventory (only inventory reads its tables)
		inv := findingsInventory{d.Inventory}
		ids, err := inv.AssetIDs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		size := map[string]int{}
		for _, id := range ids {
			if a, ok, err := inv.MatchInput(ctx, id); err == nil && ok {
				size[id] = len(a.Software)
			}
		}
		slices.SortFunc(ids, func(x, y string) int { return cmp.Or(size[y]-size[x], strings.Compare(x, y)) })
		devices = ids[:min(2, len(ids))]
	}
	matches := 3
	if n, err := fmt.Sscan(os.Getenv("VEDETTE_PERF_MATCHES"), &matches); n != 1 || err != nil || matches < 1 {
		matches = 3
	}
	rnd := rand.New(rand.NewPCG(1, 2)) // the same CVEs every run
	catalogue := queryStrings(t, db, `SELECT cve FROM feeds_cve ORDER BY cve`)
	fixed := queryStrings(t, db, `SELECT DISTINCT cve FROM feeds_fix_history ORDER BY cve`)
	pick := func(from []string, n int) []string {
		out := make([]string, 0, n)
		for range n {
			out = append(out, from[rnd.IntN(len(from))])
		}
		return out
	}
	in := func(cves []string) string { return `('` + strings.Join(cves, `', '`) + `')` }
	write := func(name string, stmts ...string) time.Duration {
		t0 := time.Now()
		if err := db.Write(ctx, func(tx *sql.Tx) error {
			for _, q := range stmts {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("%s: %w", q, err)
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return time.Since(t0)
	}
	rewrite := func(table, where string) []string { // delete the rows and insert them again, as a pull that writes a whole source does
		return []string{`DROP TABLE IF EXISTS temp.again`, `CREATE TEMP TABLE again AS SELECT * FROM ` + table + ` WHERE ` + where,
			`DELETE FROM ` + table + ` WHERE ` + where, `INSERT INTO ` + table + ` SELECT * FROM temp.again`, `DROP TABLE temp.again`}
	}
	writes := map[string][]time.Duration{}
	match := func(round int) {
		for _, id := range devices {
			for range matches {
				steps.device(id)
				t0 := time.Now()
				if _, err := svc.OnMatchChanged(ctx, id); err != nil {
					t.Fatalf("round %d, %s: %v", round, id, err)
				}
				steps.done(id, time.Since(t0), round == 0)
			}
		}
	}
	match(0)
	for round := 1; round <= 24; round++ {
		now := store.FormatTS(time.Now())
		cves := pick(catalogue, 300)
		writes["record pull"] = append(writes["record pull"], write("record pull",
			`UPDATE feeds_cve SET record_at = '`+now+`', description = description WHERE cve IN `+in(cves),
			`UPDATE feeds_cve_ref SET tags = tags WHERE cve IN `+in(cves),
			`UPDATE feeds_source SET last_fetch = '`+now+`' WHERE id = 'cve-org'`))
		if round%3 == 0 && len(fixed) > 0 {
			writes["fix history"] = append(writes["fix history"], write("fix history", rewrite("feeds_fix_history", `cve IN `+in(pick(fixed, 50)))...))
		}
		if round%6 == 0 {
			writes["public exploits"] = append(writes["public exploits"], write("public exploits", `UPDATE feeds_signal SET last_seen = '`+now+`' WHERE source = 'exploit-db'`))
		}
		if round%12 == 0 {
			writes["distribution"] = append(writes["distribution"], write("distribution", rewrite("feeds_distro_fix", `source_id = 'ubuntu-osv'`)...))
		}
		if round == 24 {
			writes["epss"] = append(writes["epss"], write("epss", `UPDATE feeds_epss SET gen = gen`))
			writes["release lines"] = append(writes["release lines"], write("release lines", rewrite("feeds_release_line", `1 = 1`)...))
		}
		match(round)
	}
	for _, id := range devices {
		t.Logf("%s: %s", id, steps.report(id))
	}
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range writes {
			if !yield(k) {
				return
			}
		}
	}) {
		t.Logf("write %s: %s", k, quantiles(writes[k]))
	}
}

// stepLog reads the steps of each match from findings' slow-match line (VEDETTE_PERF_STEPS lowers its threshold to 0 in perf builds).
type stepLog struct {
	mu       sync.Mutex
	cur      string
	byDevice map[string][]map[string]time.Duration
	totals   map[string][]time.Duration
	first    map[string]time.Duration
}

var stepRE = regexp.MustCompile(`(\w+)=(\S+)`)

func (l *stepLog) device(id string) { l.mu.Lock(); l.cur = id; l.mu.Unlock() }

func (l *stepLog) done(id string, took time.Duration, first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.totals == nil {
		l.totals, l.first = map[string][]time.Duration{}, map[string]time.Duration{}
	}
	if first {
		if _, ok := l.first[id]; !ok {
			l.first[id] = took
			if n := len(l.byDevice[id]); n > 0 {
				l.byDevice[id] = l.byDevice[id][:n-1]
			}
			return
		}
	}
	l.totals[id] = append(l.totals[id], took)
}

func (l *stepLog) report(id string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := fmt.Sprintf("first %v; matches %s", l.first[id].Round(time.Millisecond), quantiles(l.totals[id]))
	per := map[string][]time.Duration{}
	for _, st := range l.byDevice[id] {
		for k, v := range st {
			per[k] = append(per[k], v)
		}
	}
	for _, k := range []string{"catalogue", "match", "writer_wait", "write"} {
		if len(per[k]) > 0 {
			out += fmt.Sprintf("; %s %s", k, quantiles(per[k]))
		}
	}
	return out
}

func quantiles(ds []time.Duration) string {
	if len(ds) == 0 {
		return "none"
	}
	s := slices.Clone(ds)
	slices.Sort(s)
	q := func(p float64) time.Duration { return s[min(len(s)-1, int(p*float64(len(s))))].Round(time.Millisecond) }
	return fmt.Sprintf("n=%d p50=%v p95=%v max=%v", len(s), q(0.5), q(0.95), s[len(s)-1].Round(time.Millisecond))
}

func (l *stepLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *stepLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *stepLog) WithGroup(string) slog.Handler            { return l }
func (l *stepLog) Handle(_ context.Context, r slog.Record) error {
	if !strings.Contains(r.Message, "match was slow") {
		return nil
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key != "steps" {
			return true
		}
		st := map[string]time.Duration{}
		for _, m := range stepRE.FindAllStringSubmatch(a.Value.String(), -1) {
			if d, err := time.ParseDuration(m[2]); err == nil {
				st[m[1]] = d
			}
		}
		l.mu.Lock()
		l.byDevice[l.cur] = append(l.byDevice[l.cur], st)
		l.mu.Unlock()
		return false
	})
	return nil
}

// TestPerfKeptFollowsWrites proves on a copy of a filled box database (VEDETTE_PERF_DB, copied first) that the kept match entries
// follow every kind of write: the set of every device at once (what the pass reads), and of the devices with the most software one by
// one, put together from kept entries, equals the set read with no cache, after each write of a sweep that changes what entries hold
// (ranges, records, a CVE gone with its rows, exploited-list entries, signals, distribution rows, EPSS, fix history, the CNA list,
// release lines, a feed switched). Measurement only.
func TestPerfKeptFollowsWrites(t *testing.T) {
	src := os.Getenv("VEDETTE_PERF_DB")
	if src == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	path := filepath.Join(t.TempDir(), "sweep.db")
	copyFile(t, src, path)
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := migrateAll(ctx, db, wiredModules()); err != nil {
		t.Fatal(err)
	}
	reg, err := modreg.New(ctx, modreg.Config{DB: db, Audit: audit.New(nil), Manifests: modules.Manifests, Version: version, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	d := deps{Log: log, DB: db, Reg: reg, Secrets: sec, Audit: audit.New(nil), Clock: time.Now, Bus: newTestBus(t, db, log)}
	d.Inventory = newInventory(&d)
	fs, err := feedsService(d)
	if err != nil {
		t.Fatal(err)
	}
	inv := findingsInventory{d.Inventory}
	kept := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	plain := findingsFeeds{st: fs.Store()}
	ids, err := inv.AssetIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var all []findings.Asset
	for _, id := range ids {
		if a, ok, err := inv.MatchInput(ctx, id); err == nil && ok {
			all = append(all, a)
		}
	}
	slices.SortFunc(all, func(x, y findings.Asset) int {
		return cmp.Or(len(y.Software)-len(x.Software), strings.Compare(x.ID, y.ID))
	})
	pinned := queryStrings(t, db, `SELECT DISTINCT cve FROM fnd_finding ORDER BY cve`)
	scopes := map[string]findings.MatchScope{"every device": findings.NewMatchScope(all, pinned)}
	for _, a := range all[:min(3, len(all))] {
		scopes[a.ID] = findings.NewMatchScope([]findings.Asset{a}, queryStrings(t, db, `SELECT DISTINCT cve FROM fnd_finding WHERE asset_id = ? ORDER BY cve`, a.ID))
	}
	hashes := func(f findingsFeeds, scope findings.MatchScope) map[string]string {
		vs, err := f.MatchSet(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		out := make(map[string]string, len(vs))
		for _, v := range vs {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			out[v.CVE] = fmt.Sprintf("%x", sha256.Sum256(b))
		}
		return out
	}
	same := func(step string) {
		t.Helper()
		for name, scope := range scopes {
			t0 := time.Now()
			got := hashes(kept, scope)
			took := time.Since(t0)
			want := hashes(plain, scope)
			var diff []string
			for cve, h := range want {
				if got[cve] != h {
					diff = append(diff, cve)
				}
			}
			for cve := range got {
				if _, ok := want[cve]; !ok {
					diff = append(diff, cve+" (only kept)")
				}
			}
			slices.Sort(diff)
			if len(diff) > 0 {
				t.Errorf("%s, %s: %d of %d entries differ from the catalogue's, e.g. %v", step, name, len(diff), len(want), diff[:min(5, len(diff))])
			} else {
				t.Logf("%s, %s: %d entries the same (kept set in %v)", step, name, len(want), took.Round(time.Millisecond))
			}
		}
	}
	exec := func(step string, stmts ...string) {
		t.Helper()
		if err := db.Write(ctx, func(tx *sql.Tx) error {
			for _, q := range stmts {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("%s: %w", q, err)
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		same(step)
	}
	rnd := rand.New(rand.NewPCG(3, 4))
	reached := func(n int) string { // n CVEs of the largest device's set, as an SQL list
		vs, err := plain.MatchSet(ctx, scopes[all[0].ID])
		if err != nil {
			t.Fatal(err)
		}
		cves := make([]string, 0, n)
		for range n {
			cves = append(cves, vs[rnd.IntN(len(vs))].CVE)
		}
		return `('` + strings.Join(cves, `', '`) + `')`
	}
	now := store.FormatTS(time.Now())
	same("the first sets")
	exec("ranges end later", `UPDATE feeds_cve_range SET end_excl = '999.0' WHERE end_excl <> '' AND cve IN `+reached(60))
	exec("ranges removed", `DELETE FROM feeds_cve_range WHERE cve IN `+reached(20))
	exec("records rewritten", `UPDATE feeds_cve SET record_at = '`+now+`', description = description || ' and earlier' WHERE cve IN `+reached(80),
		`UPDATE feeds_cve_ref SET tags = tags WHERE cve IN `+reached(80))
	exec("CVEs gone with their rows", `DELETE FROM feeds_cve WHERE cve IN `+reached(5))
	exec("a catalogue CVE on a list", `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at)
SELECT c.cve, 'cisa', 'cisa-kev', 'microsoft', 'windows', 'test flaw', '2026-12-01', '`+now+`' FROM feeds_cve c WHERE c.cve IN `+reached(3)+` AND c.cve NOT IN (SELECT cve FROM feeds_kev)`)
	exec("a CVE off the lists", `DELETE FROM feeds_kev WHERE cve IN (SELECT cve FROM feeds_kev ORDER BY cve LIMIT 3)`)
	exec("exploited signals", `INSERT OR IGNORE INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies)
SELECT cve, 'exploited', 'msrc', '`+now+`', '`+now+`', '`+now+`', 1 FROM feeds_cve WHERE cve IN `+reached(30))
	exec("public exploits seen again", `UPDATE feeds_signal SET last_seen = '`+now+`' WHERE source = 'exploit-db'`)
	exec("a distribution rewritten", rewriteSQL("feeds_distro_fix", `source_id = 'ubuntu-osv'`)...)
	exec("distribution fixes changed", `UPDATE feeds_distro_fix SET fixed_version = fixed_version || '.1' WHERE fixed_version <> '' AND cve IN (SELECT cve FROM feeds_distro_fix WHERE fixed_version <> '' ORDER BY cve LIMIT 60)`)
	exec("EPSS moved", `UPDATE feeds_epss SET epss = min(1, epss + 0.01) WHERE cve IN `+reached(500))
	exec("fix history rewritten", rewriteSQL("feeds_fix_history", `cve IN (SELECT cve FROM feeds_fix_history ORDER BY cve LIMIT 40)`)...)
	exec("the CNA list", `UPDATE feeds_cna SET may_be_vendor = 1 - may_be_vendor WHERE short_name IN (SELECT short_name FROM feeds_cna ORDER BY short_name LIMIT 20)`)
	exec("release lines", `DELETE FROM feeds_release_line WHERE product IN (SELECT product FROM feeds_release_line ORDER BY product LIMIT 5)`)
	exec("a feed switched off", `UPDATE feeds_source SET enabled = 0 WHERE id = 'debian-tracker'`)
	exec("a pull's time only", `UPDATE feeds_source SET last_fetch = '`+now+`' WHERE id = 'cisa-kev'`)
}

// rewriteSQL deletes the rows of table where and inserts them again, as a pull that writes a whole source does.
func rewriteSQL(table, where string) []string {
	return []string{`DROP TABLE IF EXISTS temp.again`, `CREATE TEMP TABLE again AS SELECT * FROM ` + table + ` WHERE ` + where,
		`DELETE FROM ` + table + ` WHERE ` + where, `INSERT INTO ` + table + ` SELECT * FROM temp.again`, `DROP TABLE temp.again`}
}
