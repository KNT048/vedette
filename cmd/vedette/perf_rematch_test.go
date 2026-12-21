//go:build perf

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/findings"
)

// TestPerfRematchAll matches every device of a copy of a filled box database (VEDETTE_PERF_DB, copied first: the original is never
// written) the way an inventory change does (OnMatchChanged), times each match, and writes to VEDETTE_PERF_DUMP what the matches
// decided: each device's match set (a hash of every entry) and its findings and questions, in a stable order and without the times a
// write stamps. Two builds that decide alike write the same file. VEDETTE_PERF_PASSES runs the pass more than once (the later passes
// find the kept entries warm). VEDETTE_PERF_NOW (unix seconds) starts the clock at that moment, the time the copy was taken, so a
// match reads the copy as on that day (which reading is the latest, whether a feed is fresh) and a run on a later day decides the same.
// Before the match, the stored CVE records another reader read are read again with this build's (RereadStoredRecords), so a change of
// the reader shows in the dump, and the inventory's catalogue pass runs as at the box's start (ReidentifyLines), so a change of how a
// reading or a device's statement is identified shows too. Measurement only.
// perfClock is time.Now with no setting, else a clock that starts at the given unix second and runs on from there.
func perfClock(setting string) (func() time.Time, error) {
	if setting == "" {
		return time.Now, nil
	}
	sec, err := strconv.ParseInt(setting, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("VEDETTE_PERF_NOW %q: want unix seconds: %w", setting, err)
	}
	at, start := time.Unix(sec, 0), time.Now()
	return func() time.Time { return at.Add(time.Since(start)) }, nil
}

func TestPerfRematchAll(t *testing.T) {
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
	// as buildServices does before findings: the Windows releases the feed stored (newer than core/winrel's table) are known to the
	// match, or a device on such a release reads as an unknown build
	if err := fs.LearnWindowsReleases(ctx); err != nil {
		t.Fatal(err)
	}
	// as the pull does after a reader change: the stored CVE records read again with this build's reader from the copies the box keeps
	// (no download), so a build that reads records differently shows what that does to the findings; a copy whose records were all read
	// by this build's reader is left alone. The releases are learned first, as the box does at start, and again after, as after a pull.
	t0 := time.Now()
	reader, before, reread, skipped, err := fs.RereadStoredRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("re-read: reader=%s; %d stored records read again in %v; readers before: %v; feed off: %v",
		reader, reread, time.Since(t0).Round(time.Second), before, skipped)
	if err := fs.LearnWindowsReleases(ctx); err != nil {
		t.Fatal(err)
	}
	// as the job catalogue-reidentify does at the box's start: the stored lines identified, and the statements the devices made read
	// again, by this build's code (INV-58), so a build that identifies a reading or a statement differently shows it in the dump
	t0 = time.Now()
	if err := d.Inventory.ReidentifyLines(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("catalogue pass: %v", time.Since(t0).Round(time.Millisecond))
	inv := findingsInventory{d.Inventory}
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	svc, err := findings.NewService(findings.ServiceConfig{DB: db, Audit: aud, Inventory: inv, Feeds: feed, Log: log, Clock: clock, SafeCheck: safeCheckFor})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetChecker(possibleChecker{feeds: fs.Store(), reg: reg, records: &recordCache{}})
	ids, err := inv.AssetIDs(ctx) // inventory's devices (only inventory reads its tables)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	passes := 1
	if n, err := fmt.Sscan(os.Getenv("VEDETTE_PERF_PASSES"), &passes); n != 1 || err != nil || passes < 1 {
		passes = 1
	}
	for p := range passes {
		var total time.Duration
		var slow []string
		for _, id := range ids {
			t0 := time.Now()
			if _, err := svc.OnMatchChanged(ctx, id); err != nil && !strings.Contains(err.Error(), "unknown") {
				t.Fatalf("pass %d, %s: %v", p+1, id, err)
			}
			took := time.Since(t0)
			total += took
			slow = append(slow, fmt.Sprintf("%s=%dms", id, took.Milliseconds()))
		}
		t.Logf("pass %d: %d devices, %v; %s", p+1, len(ids), total.Round(time.Millisecond), strings.Join(slow, " "))
	}
	out := os.Getenv("VEDETTE_PERF_DUMP")
	if out == "" {
		return
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	w := bufio.NewWriter(f)
	for _, id := range ids { // each device's match set as the next match reads it
		a, ok, err := inv.MatchInput(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		pinned := queryStrings(t, db, `SELECT DISTINCT cve FROM fnd_finding WHERE asset_id = ? ORDER BY cve`, id)
		vulns, err := feed.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{a}, pinned))
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(vulns, func(x, y findings.Vuln) int { return strings.Compare(x.CVE, y.CVE) })
		h := sha256.New()
		for _, v := range vulns {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = h.Write(b)
			_, _ = h.Write([]byte{'\n'})
		}
		_, _ = fmt.Fprintf(w, "set %s %d %s\n", id, len(vulns), hex.EncodeToString(h.Sum(nil)))
	}
	// what the matches wrote, without the times a write stamps and without the ids of the rows they created (a new row's id is new)
	dumpRows(t, db, w, "finding", `SELECT asset_id, cve, ifnull(software_id, ''), detected, basis, verified, range_origin, ifnull(matched_version, ''),
fix_kind, ifnull(fix_version, ''), ifnull(fix_ref, ''), fix_key, fix_channel, ifnull(json_remove(evidence, '$.checked_at'), ''), state, ifnull(resolution, ''), ifnull(via, ''),
ifnull(resolved_by, ''), ifnull(from_version, ''), ifnull(to_version, ''), urgency FROM fnd_finding ORDER BY asset_id, cve, ifnull(software_id, '')`)
	dumpRows(t, db, w, "question", `SELECT asset_id, ifnull(software_id, ''), ifnull(cve, ''), kind, ifnull(detail, '') FROM fnd_question
ORDER BY asset_id, ifnull(software_id, ''), ifnull(cve, ''), kind, ifnull(detail, '')`)
	// the pair states the match pass stores (the matches above do not count the coverage): one pass after the rows above are dumped,
	// as the box's first pass after a start, which matches every device in full
	t0, passStart := time.Now(), clock().UTC().Truncate(time.Millisecond)
	if _, err := svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	cov, complete, err := svc.Coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var rows, devices int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*), count(DISTINCT asset_id) FROM fnd_verdict`).Scan(&rows, &devices); err != nil {
		t.Fatal(err)
	}
	t.Logf("match pass: %v; coverage of %d devices, %d pairs (complete %v); stored pair states: %d rows on %d devices",
		time.Since(t0).Round(time.Millisecond), cov.Devices, cov.Pairs, complete, rows, devices)
	// compared only with the coverage of this pass: one that missed a device records none, and the copy's own last pass is served
	switch {
	case !complete || cov.At.Before(passStart):
		t.Logf("the match pass did not count every device: its stored pair states are not compared with a coverage")
	case rows != cov.Pairs:
		t.Errorf("%d stored pair states, the pass counted %d pairs", rows, cov.Pairs)
	}
	dumpRows(t, db, w, "verdict", `SELECT asset_id, software_id, cve, decided_by, affected, cause, detail, gate, gate_cause, gate_by, exploited, no_fix, kernel
FROM fnd_verdict ORDER BY asset_id, software_id, cve`)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
}

func dumpRows(t *testing.T, db *store.DB, w io.Writer, kind, q string) {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	vals := make([]sql.NullString, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = v.String
		}
		_, _ = fmt.Fprintf(w, "%s %s\n", kind, strings.Join(parts, "\x1f"))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func queryStrings(t *testing.T, db *store.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}
