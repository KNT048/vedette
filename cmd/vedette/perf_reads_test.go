//go:build perf

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/events"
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
	d := deps{Log: log, DB: db, Reg: reg, Secrets: sec, Audit: aud, Clock: time.Now, Bus: events.NewBus(log)}
	d.Inventory = newInventory(&d)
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
	h := findings.NewFindingHandlers(svc, inv, feed, reg)
	routes := []struct {
		name string
		fn   func() (any, error)
	}{
		{"overview", func() (any, error) { return h.Overview(ctx) }},
		{"overview-again", func() (any, error) { // a new answer, as after a write: the handlers' kept answer is not reused
			return findings.NewFindingHandlers(svc, inv, feed, reg).Overview(ctx)
		}},
		{"devices", func() (any, error) {
			return svc.ByDevice(ctx, findings.ListFilter{}, findings.ParsePage("", "20"))
		}},
		{"fixes", func() (any, error) { return svc.ByFix(ctx, findings.ListFilter{}, findings.ParsePage("", "20")) }},
		{"inventory", func() (any, error) {
			f, err := inventory.ParseDeviceSearch("", "", "", "", "", "", "", "")
			if err != nil {
				return nil, err
			}
			return d.Inventory.DevicesPage(ctx, f)
		}},
	}
	for _, r := range routes {
		if f := os.Getenv("VEDETTE_PERF_ONLY"); f != "" && f != r.name {
			continue
		}
		var prof *os.File
		if out != "" {
			if prof, err = os.Create(out + "/" + r.name + ".pprof"); err != nil {
				t.Fatal(err)
			}
			_ = pprof.StartCPUProfile(prof)
		}
		var ms []int64
		var size int
		for i := range 3 {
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
