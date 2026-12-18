//go:build perf

package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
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

// TestPerfRematchNow times an administrator's "Rematch now" on a copy of a filled box database (VEDETTE_PERF_DB, copied first;
// VEDETTE_PERF_NOW as TestPerfRematchAll): the inventory's forced identification of every device, then the match pass with every
// stamp dropped, as the findings reconcile job runs it. Before it, the pass runs twice as on a box that has been up a while (the
// first matches every device, the second keeps the stamps), so the forced pass is measured against a warm box. While the forced pass
// runs, a probe asks for the database writer every 50 ms (the longest and the 99th percentile wait are what any other write waits:
// a box that freezes shows here) and the Go heap is sampled (peak in use). VEDETTE_PERF_CLONE=<n> first copies the devices with
// their observations, services and software (new ids, no address) until the inventory holds n devices. Measurement only.
func TestPerfRematchNow(t *testing.T) {
	src := os.Getenv("VEDETTE_PERF_DB")
	if src == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	path := filepath.Join(t.TempDir(), "rematch.db")
	copyFile(t, src, path)
	clock, err := perfClock(os.Getenv("VEDETTE_PERF_NOW"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := migrateAll(ctx, db, wiredModules()); err != nil {
		t.Fatal(err)
	}
	if n := os.Getenv("VEDETTE_PERF_CLONE"); n != "" {
		want, err := strconv.Atoi(n)
		if err != nil || want < 1 {
			t.Fatalf("VEDETTE_PERF_CLONE %q: want a device count", n)
		}
		t0 := time.Now()
		got := cloneDevices(t, db, want)
		t.Logf("cloned to %d devices in %v", got, time.Since(t0).Round(time.Millisecond))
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
	d := deps{Log: log, DB: db, Reg: reg, Secrets: sec, Audit: aud, Clock: clock, Bus: newTestBus(t, db, log)}
	d.Inventory = newInventory(&d)
	fs, err := feedsService(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.LearnWindowsReleases(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if err := d.Inventory.ReidentifyLines(ctx); err != nil { // the box's start: the catalogue pass of this build
		t.Fatal(err)
	}
	t.Logf("catalogue pass at start: %v", time.Since(t0).Round(time.Millisecond))
	var identify time.Duration
	var identified string
	cfg := findings.ServiceConfig{DB: db, Audit: aud, Inventory: findingsInventory{d.Inventory}, Feeds: findingsFeeds{st: fs.Store(), cache: &vulnCache{}},
		Log: log, Clock: clock, SafeCheck: safeCheckFor, Wake: func() {},
		Identify: func(ctx context.Context, actor string) error { // as wiring.go connects it
			t0 := time.Now()
			r, err := d.Inventory.ReidentifyAll(ctx, actor)
			identify, identified = time.Since(t0), fmt.Sprintf("%d devices read, %d changed, %d failed", r.Devices, r.Changed, r.Failed)
			return err
		}}
	svc, err := findings.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var run func(context.Context) error
	for _, j := range findings.Jobs(svc) {
		if j.Name == "reconcile" {
			run = j.Run
		}
	}
	// timed runs the job once and says how long it took, what another write waited for the writer meanwhile (a probe every 50 ms)
	// and the peak of the Go heap in use.
	timed := func(what string) time.Duration {
		runtime.GC()
		var base runtime.MemStats
		runtime.ReadMemStats(&base)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		var waits []time.Duration
		peak := base.HeapInuse
		wg.Go(func() {
			tick := time.NewTicker(50 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
				}
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapInuse)
				t0 := time.Now()
				if err := db.Write(ctx, func(*sql.Tx) error { return nil }); err != nil {
					t.Error(err)
					return
				}
				waits = append(waits, time.Since(t0))
			}
		})
		t0 := time.Now()
		err := run(ctx)
		took := time.Since(t0)
		close(stop)
		wg.Wait()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		slices.Sort(waits)
		var p99, longest time.Duration
		if len(waits) > 0 {
			p99, longest = waits[min(len(waits)-1, len(waits)*99/100)], waits[len(waits)-1]
		}
		t.Logf("%s: %v; writer wait p99 %v max %v (%d probes); Go heap in use %d MiB before, peak %d MiB", what, took.Round(time.Millisecond),
			p99.Round(time.Millisecond), longest.Round(time.Millisecond), len(waits), base.HeapInuse>>20, peak>>20)
		return took
	}
	ids, err := findingsInventory{d.Inventory}.AssetIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("devices: %d", len(ids))
	timed("first pass after start (every device matched)")
	if f := os.Getenv("VEDETTE_PERF_HOURLY_PROF"); f != "" { // the hourly pass alone, as a CPU profile
		pf, err := os.Create(f) //nolint:gosec // a measurement's own file
		if err != nil {
			t.Fatal(err)
		}
		if err := pprof.StartCPUProfile(pf); err != nil {
			t.Fatal(err)
		}
		timed("hourly pass (stamps kept)")
		pprof.StopCPUProfile()
		_ = pf.Close()
	} else {
		timed("hourly pass (stamps kept)")
	}
	if _, err := svc.RequestRematch(ctx, "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	total := timed("a person's rematch (identify every device, then match every device)")
	t.Logf("identify step: %v (%s); match step: %v", identify.Round(time.Millisecond), identified, (total - identify).Round(time.Millisecond))
	timed("hourly pass after it (stamps kept again)")
}

// cloneDevices copies the inventory's devices with their observations, services, software lines and readings until it holds want
// devices (a copy has a new id, no address, MAC or agent and is not the box); it returns how many it holds.
func cloneDevices(t *testing.T, db *store.DB, want int) int {
	t.Helper()
	ctx := t.Context()
	var have int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM inv_asset WHERE id NOT LIKE '%~%'`).Scan(&have); err != nil || have == 0 {
		t.Fatalf("devices: %d %v", have, err)
	}
	cols := func(table string) []string {
		return queryStrings(t, db, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	}
	copyRows := func(tx *sql.Tx, table, where string, set map[string]string) error {
		var exprs []string
		names := cols(table)
		for _, c := range names {
			if e, ok := set[c]; ok {
				exprs = append(exprs, e)
			} else {
				exprs = append(exprs, c)
			}
		}
		q := fmt.Sprintf(`INSERT INTO %s (%s) SELECT %s FROM %s WHERE %s`, table, strings.Join(names, ", "), strings.Join(exprs, ", "), table, where) //nolint:gosec // test tables
		_, err := tx.ExecContext(ctx, q)
		return err
	}
	total := have
	for k := 1; total < want; k++ {
		n := min(have, want-total)
		sfx := fmt.Sprintf("'~%d'", k)
		err := db.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS clone_src (id TEXT PRIMARY KEY)`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM clone_src`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO clone_src SELECT id FROM inv_asset WHERE id NOT LIKE '%~%' ORDER BY id LIMIT ?`, n); err != nil {
				return err
			}
			if err := copyRows(tx, "inv_asset", `id IN (SELECT id FROM clone_src)`, map[string]string{"id": "id || " + sfx, "ip": "NULL", "mac": "NULL",
				"agent_key": "NULL", "agent_ip": "NULL", "ip_mac": "NULL", "is_box": "0"}); err != nil {
				return fmt.Errorf("inv_asset: %w", err)
			}
			for _, table := range []string{"inv_observation", "inv_service", "inv_software"} {
				if err := copyRows(tx, table, `asset_id IN (SELECT id FROM clone_src)`, map[string]string{"id": "id || " + sfx, "asset_id": "asset_id || " + sfx}); err != nil {
					return fmt.Errorf("%s: %w", table, err)
				}
			}
			if err := copyRows(tx, "inv_software_reading", `software_id IN (SELECT id FROM inv_software WHERE asset_id IN (SELECT id FROM clone_src))`,
				map[string]string{"software_id": "software_id || " + sfx}); err != nil {
				return fmt.Errorf("inv_software_reading: %w", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
	return total
}
