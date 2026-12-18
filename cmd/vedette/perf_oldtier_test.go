//go:build perf

package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/findings"
)

// TestPerfFillOldTier fills the old tier of a copy of a box database with the real fill code (feeds Service.FillOldTierFromFiles) from
// local bulk files, so the match runs (TestPerfRematchNow, TestPerfRematchAll) can be measured on a copy that holds the older CVEs.
//
//	VEDETTE_PERF_DB           the copy to start from (copied first; never changed)
//	VEDETTE_PERF_OUT          where the filled copy is written (a new file)
//	VEDETTE_PERF_CVE_ARCHIVE  the CVE Program's daily file, YYYY-MM-DD_all_CVEs_at_midnight.zip.zip (a release asset of
//	                          CVEProject/cvelistV5, about 670 MB); "" leaves it out
//	VEDETTE_PERF_NVD_XZ, VEDETTE_PERF_NVD_META  NVD's copy: CVE-all.json.xz (about 120 MB) and CVE-all.meta of fkie-cad/nvd-json-data-feeds
//	                          (release assets); "" leaves it out
//	VEDETTE_PERF_NOW          as TestPerfRematchAll
//
// One match pass first reads what the devices run (Reach), as the box does after a start; the fill then admits the records of those
// products. The log says how many records each file gave and how long each read took. Measurement only.
func TestPerfFillOldTier(t *testing.T) {
	src, out := os.Getenv("VEDETTE_PERF_DB"), os.Getenv("VEDETTE_PERF_OUT")
	if src == "" || out == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database and VEDETTE_PERF_OUT to the file to write")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatalf("%s exists", out)
	}
	copyFile(t, src, out)
	clock, err := perfClock(os.Getenv("VEDETTE_PERF_NOW"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	db, err := store.Open(ctx, filepath.Clean(out), log)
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
	d := deps{Log: log, DB: db, Reg: reg, Secrets: sec, Audit: aud, Clock: clock, Bus: newTestBus(t, db, log)}
	d.Inventory = newInventory(&d)
	fs, err := feedsService(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.LearnWindowsReleases(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.Inventory.ReidentifyLines(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := findings.ServiceConfig{DB: db, Audit: aud, Inventory: findingsInventory{d.Inventory}, Feeds: findingsFeeds{st: fs.Store(), cache: &vulnCache{}},
		Log: log, Clock: clock, SafeCheck: safeCheckFor, Wake: func() {}, Reached: oldReachHoldOf(db).set}
	svc, err := findings.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	r, ok, err := oldReachHoldOf(db).read(ctx)
	if err != nil || !ok {
		t.Fatalf("the pass did not count every device: %v", err)
	}
	t.Logf("the devices run %d products; the pass reached %d CVEs", len(r.Products), len(r.CVEs))
	got, err := fs.FillOldTierFromFiles(ctx, os.Getenv("VEDETTE_PERF_CVE_ARCHIVE"), os.Getenv("VEDETTE_PERF_NVD_XZ"), os.Getenv("VEDETTE_PERF_NVD_META"), clock())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("CVE Program: %d records read in %v, tier %d; NVD copy: %d records in %v, tier %d", got.Records, got.RecordsTook.Round(1e9), got.RecordsKept, got.NVDRecords, got.NVDTook.Round(1e9), got.NVDKept)
}
