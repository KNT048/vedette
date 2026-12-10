//go:build perf

package feeds

import (
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// TestPerfWindowReads compares the window read per CVE (OutsideWindow, Kept) with the whole kept set it replaced, on a copy of a filled
// box database (VEDETTE_PERF_DB, copied first: the original is never written): every CVE of the catalogue and of the signals, in
// chunks, now and at the times that put the window's start on each source's first stored entry (at it and just after), a year and
// three years on, with every age reported and not. Then it times both readings for a 13k-CVE sample, a large device's match set, and
// for one CVE (a record read). Measurement only.
func TestPerfWindowReads(t *testing.T) {
	if os.Getenv("VEDETTE_PERF_DB") == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	src := filepath.Clean(os.Getenv("VEDETTE_PERF_DB"))
	path := filepath.Join(t.TempDir(), "window.db")
	copyPerfFile(t, src, path)
	if _, err := os.Stat(src + "-wal"); err == nil { //nolint:gosec // a path the person running the measure gives
		copyPerfFile(t, src+"-wal", path+"-wal")
	}
	ctx := t.Context()
	db, err := store.Open(ctx, path, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := NewStore(db)
	catalogue := perfStrings(t, db, `SELECT cve FROM feeds_cve ORDER BY cve`)
	all := perfStrings(t, db, `SELECT cve FROM feeds_cve UNION SELECT cve FROM feeds_signal ORDER BY 1`)
	now := time.Now().UTC()
	times := []time.Time{now, now.AddDate(1, 0, 0), now.AddDate(3, 0, 0)}
	for _, first := range perfStrings(t, db, `SELECT DISTINCT min(stored_at) FROM feeds_signal GROUP BY source ORDER BY 1`) {
		start, err := time.Parse("2006-01-02T15:04:05.000Z", first)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []time.Time{start, start.Add(time.Millisecond)} {
			at := c.AddDate(0, 0, windowDays)
			if w, err := s.Window(ctx, at); err != nil || !w.Cutoff.Equal(c) {
				t.Fatalf("window at %v: %+v %v", at, w, err)
			}
			times = append(times, at)
		}
	}
	t.Logf("%d catalogue CVEs, %d CVEs with the signals' own, %d times", len(catalogue), len(all), len(times))

	const chunk = 40_000
	for _, every := range []bool{false, true} {
		if err := db.Write(ctx, func(tx *sql.Tx) error { return saveWindow(ctx, tx, every, "perf@example.test", now) }); err != nil {
			t.Fatal(err)
		}
		ats := times
		if every {
			ats = times[:3] // the answer does not move with the time
		}
		for _, at := range ats {
			outside, kept := 0, 0
			for c := range slices.Chunk(all, chunk) {
				got, err := s.OutsideWindow(ctx, c, at)
				if err != nil {
					t.Fatal(err)
				}
				want, err := outsideByKeptSet(ctx, s, c, at)
				if err != nil {
					t.Fatal(err)
				}
				if !maps.Equal(got, want) {
					t.Fatalf("every age %v, at %s: outside differs: only per CVE %v, only by the kept set %v", every, store.FormatTS(at),
						setMinus(got, want), setMinus(want, got))
				}
				k, err := s.Kept(ctx, c, at)
				if err != nil {
					t.Fatal(err)
				}
				kw, err := keptByKeptSet(ctx, s, c, at)
				if err != nil {
					t.Fatal(err)
				}
				if !maps.Equal(k, kw) {
					t.Fatalf("every age %v, at %s: kept differs: only per CVE %v, only by the kept set %v", every, store.FormatTS(at),
						setMinus(k, kw), setMinus(kw, k))
				}
				outside, kept = outside+len(got), kept+len(k)
			}
			w, err := s.Window(ctx, at)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("every age %v, window from %s: %d outside, %d kept, the same both ways", every, store.FormatTS(w.Cutoff), outside, kept)
		}
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error { return saveWindow(ctx, tx, false, "perf@example.test", now) }); err != nil {
		t.Fatal(err)
	}

	// a large device's match set: every ninth catalogue CVE; and the catalogue's older CVEs first, the most the per-CVE reading reads
	w, err := s.Window(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	var ninth []string
	for i, c := range catalogue {
		if i%9 == 0 && len(ninth) < 13_000 {
			ninth = append(ninth, c)
		}
	}
	older := perfStrings(t, db, `SELECT cve FROM feeds_cve WHERE published < ? ORDER BY cve`, store.FormatTS(w.Cutoff))
	have := map[string]bool{}
	for _, c := range older {
		have[c] = true
	}
	for _, c := range ninth {
		if len(older) >= 13_000 {
			break
		}
		if !have[c] {
			older = append(older, c)
		}
	}
	ids, err := json.Marshal(ninth)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct{ name, sql string }{{"OutsideWindow", w.outsideSQL()}, {"Kept", w.keptAmongSQL()}} {
		t.Logf("%s plan:\n%s", q.name, perfPlan(t, db, q.sql, string(ids)))
	}
	for _, sample := range []struct {
		name string
		cves []string
	}{{"every ninth CVE", ninth}, {"the older CVEs first", older}, {"one older CVE", older[:1]}} {
		type reading struct {
			name string
			fn   func() (map[string]bool, error)
		}
		for _, r := range []reading{
			{"OutsideWindow, whole kept set", func() (map[string]bool, error) { return outsideByKeptSet(ctx, s, sample.cves, now) }},
			{"OutsideWindow, per CVE", func() (map[string]bool, error) { return s.OutsideWindow(ctx, sample.cves, now) }},
			{"Kept, whole kept set", func() (map[string]bool, error) { return keptByKeptSet(ctx, s, sample.cves, now) }},
			{"Kept, per CVE", func() (map[string]bool, error) { return s.Kept(ctx, sample.cves, now) }},
		} {
			var runs []time.Duration
			n := 0
			for i := range 8 {
				start := time.Now()
				got, err := r.fn()
				if err != nil {
					t.Fatal(err)
				}
				if i > 0 { // the first warms the cache
					runs = append(runs, time.Since(start))
				}
				n = len(got)
			}
			slices.Sort(runs)
			t.Logf("%s (%d CVEs): %s: min %v, median %v (%d in the answer)", sample.name, len(sample.cves), r.name,
				runs[0].Round(time.Millisecond/10), runs[len(runs)/2].Round(time.Millisecond/10), n)
		}
	}
}

func copyPerfFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(filepath.Clean(from)) //nolint:gosec // a path the person running the measure gives
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(filepath.Clean(to), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // the store opens only a file no one else may read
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

func perfStrings(t *testing.T, db *store.DB, q string, args ...any) []string {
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

// perfPlan is EXPLAIN QUERY PLAN of q, one step per line.
func perfPlan(t *testing.T, db *store.DB, q string, args ...any) string {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), `EXPLAIN QUERY PLAN `+q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	depth := map[int]int{}
	var b strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		depth[id] = depth[parent] + 1
		b.WriteString(strings.Repeat("  ", depth[id]) + detail + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
