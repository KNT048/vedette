//go:build perf

package feeds

import (
	"database/sql"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// TestPerfSignalsAgainAsAnIndex proves on a copy of a filled box database (VEDETTE_PERF_DB, copied first: the original is never written)
// that pulling each public-exploit index again, as the rows the copy holds, names no CVE to the match journal, where the earlier
// stamp-everything write named every row. Measurement and proof only.
func TestPerfSignalsAgainAsAnIndex(t *testing.T) {
	src := os.Getenv("VEDETTE_PERF_DB")
	if src == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	path := filepath.Join(t.TempDir(), "signals.db")
	copyPerfFile(t, filepath.Clean(src), path)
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
	named := func(fn func(tx *sql.Tx) error) (int, time.Duration) {
		t.Helper()
		before, err := s.MatchChanges(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		if err := db.Write(ctx, fn); err != nil {
			t.Fatal(err)
		}
		d := time.Since(t0)
		ch, err := s.MatchChanges(ctx, before.Seq)
		if err != nil {
			t.Fatal(err)
		}
		if ch.All {
			return -1, d
		}
		return len(ch.CVEs), d
	}
	now := time.Now().UTC()
	for _, src := range []string{metasploitFeedID, exploitDBFeedID, pocGitHubFeedID, nucleiFeedID} {
		var rows int
		if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM feeds_signal WHERE source = ? AND kind = 'public_exploit'`, src).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows == 0 {
			t.Logf("%s: no rows held", src)
			continue
		}
		// what a pull wrote before: every row stamped
		oldN, oldT := named(func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE feeds_signal SET last_seen = ? WHERE source = ? AND kind = 'public_exploit'`, store.FormatTS(now), src)
			return err
		})
		var newN int
		var newT time.Duration
		if src == nucleiFeedID {
			newN, newT = named(func(tx *sql.Tx) error {
				h, err := readHeldSignals(ctx, tx, src)
				if err != nil {
					return err
				}
				var tm []Template
				for c, g := range h {
					tm = append(tm, Template{CVE: c, URL: g.url})
				}
				_, err = applyTemplates(ctx, tx, now.Add(time.Minute), tm)
				return err
			})
		} else {
			newN, newT = named(func(tx *sql.Tx) error {
				h, err := readHeldSignals(ctx, tx, src)
				if err != nil {
					return err
				}
				var sigs []publicSignal
				for c, g := range h {
					sigs = append(sigs, publicSignal{CVE: c, Date: g.firstSeen, URL: g.url, Detail: g.detail.String, Qualifies: g.qualifies, Rule: g.firstSeen})
				}
				return applyPublicSignals(ctx, tx, now.Add(time.Minute), src, sigs)
			})
		}
		t.Logf("%s: %d rows held; before: %d CVEs named, write %s; after: %d CVEs named, write %s", src, rows, oldN, oldT.Round(time.Millisecond), newN, newT.Round(time.Millisecond))
		if newN != 0 {
			t.Errorf("%s: the same rows again named %d CVEs", src, newN)
		}
	}
}
