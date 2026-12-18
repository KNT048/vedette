//go:build perf

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/findings"
)

// TestPerfByFixLines reads the By fix list of a copy of a filled box database (VEDETTE_PERF_DB, copied first) and writes to
// VEDETTE_PERF_DUMP one line per (device, software line) that has a rest: its findings, the step's release, how many the step
// clears, how many are its rest and the rest's groups. Two builds are compared by diffing the files. Measurement only.
func TestPerfByFixLines(t *testing.T) {
	src, out := os.Getenv("VEDETTE_PERF_DB"), os.Getenv("VEDETTE_PERF_DUMP")
	if src == "" || out == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database and VEDETTE_PERF_DUMP to the file to write")
	}
	path := filepath.Join(t.TempDir(), "byfix.db")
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
	inv := findingsInventory{d.Inventory}
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	svc, err := findings.NewService(findings.ServiceConfig{DB: db, Audit: aud, Inventory: inv, Feeds: feed, Log: log, Clock: clock, SafeCheck: safeCheckFor})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for off := 0; ; off += findings.PageMax {
		cards, err := svc.ByFix(ctx, findings.ListFilter{}, findings.Page{Offset: off, Limit: findings.PageMax})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cards.Items {
			step := c.Fix.Key
			if c.Fix.Version != nil {
				step = *c.Fix.Version
			}
			for _, it := range c.Items {
				rest, groups := 0, []string{}
				for _, r := range it.Rest {
					rest += r.Findings
					name := "none"
					if r.Fix.Version != nil {
						name = *r.Fix.Version
					}
					groups = append(groups, fmt.Sprintf("%s:%d", name, r.Findings))
				}
				if rest == 0 {
					continue
				}
				sw := ""
				if it.Software != nil {
					sw = it.Software.ID
				}
				lines = append(lines, fmt.Sprintf("%s|%s|findings=%d|step=%s|cleared=%d|rest=%d|groups=%s", it.Device.ID, sw, it.Findings, step, it.Findings-rest, rest, strings.Join(groups, ",")))
			}
		}
		if off+findings.PageMax >= cards.Total {
			break
		}
	}
	slices.Sort(lines)
	if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d lines with a rest", len(lines))
}
