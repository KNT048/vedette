//go:build perf

package store

import (
	"database/sql"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// TestPerfWatchRows logs what WatchRows costs the writer: 400,000 upserts into a WITHOUT ROWID table in one Write (new keys, then
// the same keys again), and one-row Writes, with nobody watching, with a watcher on another table only (what every other writer
// pays once one module watches) and with a watcher on the table itself. The cases run interleaved, the one-row Writes alternating
// between the three databases, so a machine busy with other work slows them alike; the minimum of the rounds is the least
// disturbed figure. Next to the wall time it logs the process's CPU time, which a busy machine disturbs less; run it with
// GOMAXPROCS=1 (SQLite runs on the writing goroutine anyway), or idle processors spinning for work add their own CPU time. It logs,
// it does not assert.
//
//	GOMAXPROCS=1 go test -tags perf ./core/store/ -run '^TestPerfWatchRows$' -v -count=1 -timeout 30m
func TestPerfWatchRows(t *testing.T) {
	const (
		rows   = 400_000
		small  = 2_000
		rounds = 5
	)
	cases := []struct {
		name  string
		watch map[string]string
	}{
		{"nobody watches", nil},
		{"watcher on another table", map[string]string{"other": "id"}},
		{"watcher on the table", map[string]string{"kv": "k"}},
	}
	key := func(i int) string { return fmt.Sprintf("CVE-%d-%05d", 2015+i%10, i) }
	upsert := func(db *DB, n int) cost {
		start, cpu := time.Now(), cpuTime()
		if err := db.Write(t.Context(), func(tx *sql.Tx) error {
			st, err := tx.PrepareContext(t.Context(), `INSERT INTO kv (k, v, note) VALUES (?, ?, 'x') ON CONFLICT (k) DO UPDATE SET v = excluded.v`)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			for i := range n {
				if _, err := st.ExecContext(t.Context(), key(i), i); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return cost{time.Since(start), cpuTime() - cpu}
	}
	type result struct{ insert, update, perWrite []cost }
	results := make([]result, len(cases))
	for round := range rounds {
		dbs := make([]*DB, len(cases))
		named := make([]int, len(cases))
		for i, c := range cases {
			db, err := Open(t.Context(), filepath.Join(t.TempDir(), fmt.Sprintf("perf%d.db", i)), slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Write(t.Context(), func(tx *sql.Tx) error {
				_, err := tx.ExecContext(t.Context(), `CREATE TABLE kv (k TEXT NOT NULL PRIMARY KEY, v INTEGER, note TEXT) WITHOUT ROWID;
CREATE TABLE other (id INTEGER PRIMARY KEY, x TEXT)`)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if c.watch != nil {
				db.WatchRows(c.watch, func(r RowChanges) {
					if !r.All {
						named[i] = len(r.Keys["kv"])
					}
				})
			}
			upsert(db, 1) // the first report is All
			dbs[i] = db
		}
		for j := range cases {
			i := (j + round) % len(cases) // a different order each round
			results[i].insert = append(results[i].insert, upsert(dbs[i], rows))
			if cases[i].watch["kv"] != "" && named[i] != rows {
				t.Errorf("%s: the report named %d keys, want %d", cases[i].name, named[i], rows)
			}
		}
		for j := range cases {
			i := (j + round) % len(cases)
			results[i].update = append(results[i].update, upsert(dbs[i], rows))
		}
		took := make([]cost, len(cases))
		for range small {
			for i, db := range dbs {
				c := upsert(db, 1)
				took[i].wall += c.wall
				took[i].cpu += c.cpu
			}
		}
		for i, db := range dbs {
			results[i].perWrite = append(results[i].perWrite, cost{took[i].wall / small, took[i].cpu / small})
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	lowest := func(cs []cost, cpu bool) time.Duration {
		return slices.Min(pick(cs, cpu))
	}
	median := func(cs []cost, cpu bool) time.Duration {
		d := slices.Sorted(slices.Values(pick(cs, cpu)))
		return d[len(d)/2]
	}
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1e3 }
	us := func(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e3 }
	base := results[0]
	for _, m := range []struct {
		label string
		cpu   bool
		of    func([]cost, bool) time.Duration
	}{{"wall min", false, lowest}, {"wall median", false, median}, {"cpu min", true, lowest}, {"cpu median", true, median}} {
		for i, c := range cases {
			r := results[i]
			t.Logf("%-11s %-25s insert %6.0fms %+6.1f%%  update %6.0fms %+6.1f%%  one-row Write %5.1fµs %+5.1fµs", m.label, c.name,
				ms(m.of(r.insert, m.cpu)), pct(m.of(r.insert, m.cpu), m.of(base.insert, m.cpu)),
				ms(m.of(r.update, m.cpu)), pct(m.of(r.update, m.cpu), m.of(base.update, m.cpu)),
				us(m.of(r.perWrite, m.cpu)), us(m.of(r.perWrite, m.cpu)-m.of(base.perWrite, m.cpu)))
		}
	}
}

// cost is what one Write took: wall time and the process's CPU time.
type cost struct{ wall, cpu time.Duration }

func pick(cs []cost, cpu bool) []time.Duration {
	out := make([]time.Duration, len(cs))
	for i, c := range cs {
		out[i] = c.wall
		if cpu {
			out[i] = c.cpu
		}
	}
	return out
}

// cpuTime is the CPU time the process used so far, user and system.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func pct(d, base time.Duration) float64 { return 100 * (float64(d) - float64(base)) / float64(base) }
