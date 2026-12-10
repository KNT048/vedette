//go:build perf

package feeds

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// TestPerfMatchReads proves on a copy of a filled box database (VEDETTE_PERF_DB, copied first: the original is never written) that
// MatchReads and RecordStamps give every CVE of the catalogue exactly what the readers they replaced gave (compareMatchReads: the
// rows the match reads, the vendor's word on the unlisted versions, the rows a version scheme reads and the record stamp, in order),
// in chunks of VEDETTE_PERF_CHUNK CVEs (default 5000), and times both for the first 13,000 CVEs. Measurement and proof only.
func TestPerfMatchReads(t *testing.T) {
	if os.Getenv("VEDETTE_PERF_DB") == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database")
	}
	src := filepath.Clean(os.Getenv("VEDETTE_PERF_DB"))
	path := filepath.Join(t.TempDir(), "reads.db")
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
	all := perfStrings(t, db, `SELECT cve FROM feeds_cve UNION SELECT cve FROM feeds_cve_range ORDER BY 1`)
	chunk := 5000
	if v := os.Getenv("VEDETTE_PERF_CHUNK"); v != "" {
		if chunk, err = strconv.Atoi(v); err != nil || chunk < 1 {
			t.Fatalf("VEDETTE_PERF_CHUNK %q", v)
		}
	}
	var n matchReadCounts
	t0 := time.Now()
	for c := range slices.Chunk(all, chunk) {
		got := compareMatchReads(t, s, c)
		n.cves += got.cves
		n.ranges += got.ranges
		n.unlisted += got.unlisted
		n.lists += got.lists
		n.schemed += got.schemed
		n.stamps += got.stamps
		if t.Failed() {
			t.Fatalf("differences in the chunk from %s", c[0])
		}
	}
	t.Logf("every CVE the same (%s): %d CVEs, %d rows read for matching, %d unlisted names, %d list rows, %d scheme rows, %d stamps",
		time.Since(t0).Round(time.Millisecond), n.cves, n.ranges, n.unlisted, n.lists, n.schemed, n.stamps)

	sample := all[:min(13_000, len(all))]
	for pass := range 2 { // the first pass reads pages from the file, the second from the page cache
		t0 = time.Now()
		if _, err := s.MatchReads(ctx, sample); err != nil {
			t.Fatal(err)
		}
		one := time.Since(t0)
		t0 = time.Now()
		if _, err := s.refRangesOf(ctx, sample); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.refUnlistedUnaffected(ctx, sample); err != nil {
			t.Fatal(err)
		}
		if _, err := s.refSchemeRangesOf(ctx, sample); err != nil {
			t.Fatal(err)
		}
		if _, err := s.refRecordStamps(ctx, sample); err != nil {
			t.Fatal(err)
		}
		t.Logf("pass %d, %d CVEs: MatchReads %s, the four readers it replaced %s", pass+1, len(sample), one.Round(time.Millisecond),
			time.Since(t0).Round(time.Millisecond))
	}
}
