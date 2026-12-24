//go:build perf

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

// TestPerfReads times the main read routes of findings on a copy of a filled box database (VEDETTE_PERF_DB), wired the way the
// binary wires them, and writes a CPU profile of each to VEDETTE_PERF_OUT. Measurement only.
func TestPerfReads(t *testing.T) {
	path := os.Getenv("VEDETTE_PERF_DB")
	if path == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	out := os.Getenv("VEDETTE_PERF_OUT")
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateAll(ctx, db, wiredModules()); err != nil { // a copy taken before a newer build's migrations is brought up to it
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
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
	d.HostSocket = os.Getenv("VEDETTE_PERF_HOST") // on a box: the host helper's socket, so the box-only adapters are wired too
	d.Inventory = newInventory(&d)
	if d.HostSocket != "" {
		if d.Honeypot, err = newHoneypot(&d); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := feedsService(d)
	if err != nil {
		t.Fatal(err)
	}
	inv := findingsInventory{d.Inventory}
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	svc, err := findings.NewService(findings.ServiceConfig{DB: db, Audit: aud, Inventory: inv, Feeds: feed, Log: log, Clock: time.Now, SafeCheck: safeCheckFor})
	if err != nil {
		t.Fatal(err)
	}
	d.Findings = svc
	checker := possibleChecker{feeds: fs.Store(), reg: reg, records: &recordCache{}} // as the binary wires it (no AI: the records are read all the same)
	if os.Getenv("VEDETTE_PERF_NORECORDS") != "" {
		checker.records = nil
	}
	svc.SetChecker(checker)
	h := findings.NewFindingHandlers(t.Context(), svc, inv, feed, reg)
	if os.Getenv("VEDETTE_PERF_WARM") != "" { // the warm-reads job's first run, as at a start, before any route is asked
		t0 := time.Now()
		if err := (&readWarmer{}).run(ctx, feed, &checker, nil, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		t.Logf("warm-reads run: %d ms", time.Since(t0).Milliseconds())
	}
	routes := []struct {
		name string
		fn   func() (any, error)
	}{
		{"overview", func() (any, error) { return h.Overview(ctx) }},
		{"overview-again", func() (any, error) { // a new answer, as after a write: the handlers' kept answer is not reused
			return findings.NewFindingHandlers(t.Context(), svc, inv, feed, reg).Overview(ctx)
		}},
		{"devices", func() (any, error) {
			return svc.ByDevice(ctx, findings.ListFilter{}, findings.ParsePage("", "20"))
		}},
		{"devices-api", func() (any, error) { // the whole handler: the list, then its conversion to the API types
			return h.FindingsGetFindingsDevices(ctx, oas.FindingsGetFindingsDevicesParams{})
		}},
		{"fixes", func() (any, error) { return svc.ByFix(ctx, findings.ListFilter{}, findings.ParsePage("", "20")) }},
		{"fixes-api", func() (any, error) { return h.FindingsGetFindingsFixes(ctx, oas.FindingsGetFindingsFixesParams{}) }},
		{"findings-page", func() (any, error) { // what the Findings page asks at once: By device, Review, the nav's overview
			var wg sync.WaitGroup
			errs := make([]error, 3)
			wg.Go(func() { _, errs[0] = h.FindingsGetFindingsDevices(ctx, oas.FindingsGetFindingsDevicesParams{}) })
			wg.Go(func() { _, errs[1] = h.FindingsGetFindingsReview(ctx, oas.FindingsGetFindingsReviewParams{}) })
			wg.Go(func() { _, errs[2] = findings.NewFindingHandlers(t.Context(), svc, inv, feed, reg).Overview(ctx) })
			wg.Wait()
			return nil, errors.Join(errs...)
		}},
		{"review-api", func() (any, error) { return h.FindingsGetFindingsReview(ctx, oas.FindingsGetFindingsReviewParams{}) }},
		{"inventory", func() (any, error) {
			f, err := inventory.ParseDeviceSearch("", "", "", "", "", "", "", "")
			if err != nil {
				return nil, err
			}
			return d.Inventory.DevicesPage(ctx, f)
		}},
	}
	for _, id := range strings.Fields(os.Getenv("VEDETTE_PERF_ASSETS")) { // the match after one device's report (OnMatchChanged)
		routes = append(routes, struct {
			name string
			fn   func() (any, error)
		}{"match-" + id, func() (any, error) { return svc.OnMatchChanged(ctx, id) }})
	}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse
	}
	before := heap()
	defer func() { // what the kept entries and records hold once every route ran (the caches stay reachable through feed and checker)
		after := heap()
		feed.cache.pinned.mu.Lock()
		pinned := len(feed.cache.pinned.m)
		feed.cache.pinned.mu.Unlock()
		checker.records.mu.Lock()
		records := len(checker.records.m)
		checker.records.mu.Unlock()
		feed.cache.pinned.mu.Lock()
		feed.cache.pinned.m = nil
		feed.cache.pinned.mu.Unlock()
		checker.records.mu.Lock()
		checker.records.m = nil
		checker.records.mu.Unlock()
		dropped := heap()
		t.Logf("heap in use %d MB before, %d MB after (%d MB without the %d pinned entries and %d records kept)", before>>20, after>>20, dropped>>20, pinned, records)
	}()
	for _, r := range routes {
		if f := os.Getenv("VEDETTE_PERF_ONLY"); f != "" && !strings.HasPrefix(r.name, f) {
			continue
		}
		var prof *os.File
		if out != "" {
			if prof, err = os.Create(out + "/" + r.name + "-first.pprof"); err != nil {
				t.Fatal(err)
			}
			_ = pprof.StartCPUProfile(prof)
		}
		var ms []int64
		var size int
		runs := 3
		if strings.HasPrefix(r.name, "match-") {
			runs = 2
		}
		for i := range runs {
			if gap, _ := time.ParseDuration(os.Getenv("VEDETTE_PERF_GAP")); gap > 0 && i > 0 { // calls as far apart as a person's clicks
				time.Sleep(gap)
			}
			if os.Getenv("VEDETTE_PERF_PULL") != "" && i > 0 { // a pull of the exploited list between the calls: every stamp moves
				if err := db.Write(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET last_fetch = ? WHERE id = 'cisa-kev'`, store.FormatTS(time.Now().Add(time.Duration(i)*time.Second)))
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			if prof != nil && i == 1 { // the first call alone: the cold one, in a process that has not read anything yet
				pprof.StopCPUProfile()
				_ = prof.Close()
				if prof, err = os.Create(out + "/" + r.name + ".pprof"); err != nil {
					t.Fatal(err)
				}
				_ = pprof.StartCPUProfile(prof)
			}
			t0 := time.Now()
			v, err := r.fn()
			if err != nil {
				t.Fatalf("%s: %v", r.name, err)
			}
			b, _ := json.Marshal(v)
			ms = append(ms, time.Since(t0).Milliseconds())
			if i == 0 {
				size = len(b)
			}
		}
		if prof != nil {
			pprof.StopCPUProfile()
			_ = prof.Close()
		}
		t.Logf("%-10s ms=%v size=%dKB", r.name, ms, size/1024)
	}
}

// TestPerfKeptReads times what a person's Findings page waits for once the lists answer from kept answers (VEDETTE_PERF_DB, as
// TestPerfReads): the first start (the lists prepared in the background), a restart with kept answers, a pull nobody looked at
// (FeedsMoved), and normal use. Measurement only.
func TestPerfKeptReads(t *testing.T) {
	path := os.Getenv("VEDETTE_PERF_DB")
	if path == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateAll(ctx, db, wiredModules()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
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
	inv := findingsInventory{d.Inventory}
	// a new process: its own caches and handlers, over the same database (what a restart keeps is fnd_reads_kept)
	process := func() (*findings.FindingHandlers, findingsFeeds) {
		feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
		svc, err := findings.NewService(findings.ServiceConfig{DB: db, Audit: aud, Inventory: inv, Feeds: feed, Log: log, Clock: time.Now, SafeCheck: safeCheckFor})
		if err != nil {
			t.Fatal(err)
		}
		svc.SetChecker(possibleChecker{feeds: fs.Store(), reg: reg, records: &recordCache{}})
		return findings.NewFindingHandlers(t.Context(), svc, inv, feed, reg), feed
	}
	// what the Findings page asks at once (By device and the counts beside it, the review total, the nav's overview)
	page := func(h *findings.FindingHandlers) (time.Duration, bool, error) {
		t0 := time.Now()
		var wg sync.WaitGroup
		errs := make([]error, 4)
		var stale bool
		wg.Go(func() {
			out, err := h.FindingsGetFindingsDevices(ctx, oas.FindingsGetFindingsDevicesParams{})
			if err == nil {
				stale = out.Stale.Or(false)
			}
			errs[0] = err
		})
		wg.Go(func() {
			_, errs[1] = h.FindingsGetFindingsPossible(ctx, oas.FindingsGetFindingsPossibleParams{Limit: oas.NewOptString("1")})
		})
		wg.Go(func() {
			_, errs[2] = h.FindingsGetFindingsReview(ctx, oas.FindingsGetFindingsReviewParams{Limit: oas.NewOptString("1")})
		})
		wg.Go(func() { _, errs[3] = h.Overview(ctx) })
		wg.Wait()
		return time.Since(t0), stale, errors.Join(errs...)
	}
	// ready waits until the page answers current, and says how long that took
	ready := func(h *findings.FindingHandlers) time.Duration {
		t0 := time.Now()
		for {
			if _, stale, err := page(h); err == nil && !stale {
				return time.Since(t0)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM fnd_reads_kept`)
	h, feed := process()
	t0 := time.Now()
	if err := (&readWarmer{}).run(ctx, feed, nil, h, h.KeepDisplay); err != nil { // the job's start: reads the feeds, starts the kept lists
		t.Fatal(err)
	}
	_, _, err = page(h)
	t.Logf("first start: the page right away: %v (%v after the job's first run); lists ready after %v", err, time.Since(t0).Round(time.Millisecond), ready(h).Round(time.Millisecond))
	for i := range 3 {
		took, stale, err := page(h)
		t.Logf("normal use, call %d: %v stale=%v %v", i+1, took.Round(time.Millisecond), stale, err)
	}
	for { // a restart comes after the first process kept its answers on disk
		var n int
		if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM fnd_reads_kept`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= 6 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	h2, _ := process() // a restart: nothing in memory
	took, stale, err := page(h2)
	t.Logf("right after a restart: %v stale=%v %v; current after %v", took.Round(time.Millisecond), stale, err, ready(h2).Round(time.Millisecond))
	exec(`UPDATE feeds_source SET last_fetch = ? WHERE id = 'cisa-kev'`, store.FormatTS(time.Now()))
	t1 := time.Now()
	h2.FeedsMoved(ctx) // the warm-reads job after a pull nobody looked at
	for {
		if took, stale, err := page(h2); err != nil || !stale {
			t.Logf("after a pull nobody looked at: the page %v stale=%v %v, %v after the pull", took.Round(time.Millisecond), stale, err, time.Since(t1).Round(time.Millisecond))
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(20 * time.Second) // the background pass ends
	for i := range 2 {
		took, stale, err := page(h2)
		t.Logf("after the pull, call %d: %v stale=%v %v", i+1, took.Round(time.Millisecond), stale, err)
	}
}
