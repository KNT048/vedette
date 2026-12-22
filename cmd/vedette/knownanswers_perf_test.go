//go:build perf

package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/winrel"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/findings"
)

// TestPerfKnownAnswers scores the known answers (knownanswers_test.go) against the vulnerability data of a copy of a box database
// (VEDETTE_PERF_DB, copied first; VEDETTE_PERF_NOW as in TestPerfRematchAll), so a data source that changed what it says of a product
// shows, which the kept entries cannot. It only reports: the recorded answers are those of the kept entries. A case whose CVE the copy
// does not hold (older than its reporting window, on no exploited list) is counted, not scored.
// VEDETTE_WRITE_ENTRIES=1 writes the kept entries from the copy, then reports whether they answer as the copy's whole data does.
func TestPerfKnownAnswers(t *testing.T) {
	src := os.Getenv("VEDETTE_PERF_DB")
	if src == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	clock, err := perfClock(os.Getenv("VEDETTE_PERF_NOW"))
	if err != nil {
		t.Fatal(err)
	}
	now := clock().UTC().Truncate(time.Second)
	k := readAnswers(t)
	var cves []string
	for _, c := range k.Cases {
		cves = append(cves, c.CVE)
	}
	slices.Sort(cves)
	cves = slices.Compact(cves)

	ctx := t.Context()
	feed, learn := answerCopy(t, src, clock)
	pinned, err := feed.MatchSet(ctx, findings.NewMatchScope(nil, cves))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, v := range pinned {
		have[v.CVE] = true
	}
	all := len(k.Cases)
	k.Cases = slices.DeleteFunc(k.Cases, func(c answerCase) bool { return !have[c.CVE] })
	t.Logf("%d of %d cases have their CVE in the copy", len(k.Cases), all)
	assets := answerDevices(t, k, pinned) // its own box: only the vulnerability data is the copy's
	learn()                               // the new box read its own, none
	whole, err := feed.MatchSet(ctx, findings.NewMatchScope(assets, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := scoreAnswers(t, k, assets, whole, now)
	moved, unsafe := movedAnswers(k, got)
	for _, u := range unsafe {
		t.Errorf("an affected device is called safe: %s", u)
	}
	t.Logf("%d answers are not the recorded ones", len(moved))
	for _, m := range moved {
		t.Log(m)
	}
	if os.Getenv("VEDETTE_WRITE_ENTRIES") != "1" {
		return
	}
	if len(k.Cases) != all {
		t.Fatalf("the copy lacks the CVE of %d cases: the kept entries would lose them", all-len(k.Cases))
	}
	e := answerEntries{Taken: now, Updates: answerUpdates()}
	for _, v := range whole {
		if slices.Contains(cves, v.CVE) || slices.Contains(k.Context, v.CVE) {
			e.Vulns = append(e.Vulns, answerEntry(v))
		}
	}
	slices.SortFunc(e.Vulns, func(a, b findings.Vuln) int { return cmp.Compare(a.CVE, b.CVE) })
	writeAnswerEntries(t, e)
	kept := readAnswerEntries(t)
	findings.ParseCPEs(kept.Vulns)
	for i, g := range scoreAnswers(t, k, assets, kept.Vulns, now) {
		if g != got[i] {
			t.Errorf("%s: the kept entries say %q, the copy %q", k.Cases[i], g, got[i])
		}
	}
}

// answerCopy opens a copy of a box database and returns its catalogue as the matcher reads it, and the function that gives the process
// the Windows releases and monthly updates it holds.
func answerCopy(t *testing.T, src string, clock func() time.Time) (findingsFeeds, func()) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "answers.db")
	copyFile(t, src, path)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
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
	learn := func() {
		if err := fs.LearnWindowsReleases(context.WithoutCancel(ctx)); err != nil {
			t.Fatal(err)
		}
	}
	learn()
	return findingsFeeds{st: fs.Store(), cache: &vulnCache{}}, learn
}

// answerEntry is an entry without what no case reads or the repository may not hold: the Linux distributions' package data (no case is a
// distribution's package), VulnCheck's listing, EPSS scores, and the day of the last evidence, which on a box may be its own network's alert
// (the listing's or the publication's day takes its place).
func answerEntry(v findings.Vuln) findings.Vuln {
	v.Distro, v.DistroLoading, v.DistroKept, v.DistroFirstLoad, v.DistroOn, v.DistroFresh = nil, nil, nil, nil, nil, nil
	v.Stamp, v.EPSS = "", 0
	if v.Source == "vulncheck-kev" {
		v.Vendor, v.Product, v.Name, v.RequiredAction, v.DateAdded, v.Source = "", "", "", "", time.Time{}, ""
	}
	if v.EvidenceAt = v.DateAdded; v.EvidenceAt.IsZero() {
		v.EvidenceAt = v.Published
	}
	return v
}

// answerUpdates are the monthly updates of every Windows release the process knows.
func answerUpdates() []answerUpdate {
	var out []answerUpdate
	seen := map[answerUpdate]bool{}
	for _, r := range winrel.Releases() {
		for _, u := range winrel.Updates(r.Build, r.Server) {
			k := answerUpdate{Build: u.Build, Server: u.Server, Rev: u.Rev, Day: u.Day.UTC().Format(time.DateOnly)}
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

func writeAnswerEntries(t *testing.T, e answerEntries) {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entriesFile, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s written: %d entries, %d monthly updates, %d bytes", entriesFile, len(e.Vulns), len(e.Updates), b.Len())
}
