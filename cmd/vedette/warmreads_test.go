package main

import (
	"database/sql"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

func seedListed(t *testing.T, s *stack, cves ...string) {
	t.Helper()
	ctx := t.Context()
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, c := range cves {
			if err := seedKEVRow(ctx, tx, c, "acme", "router_os", "Acme RouterOS flaw", time.Now().AddDate(0, 0, -3), false, false); err != nil {
				return err
			}
			if err := seedNVD(ctx, tx, c, time.Now().AddDate(0, -1, 0), 9.8); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The warm-reads job reads the exploited list and what the lists add before anyone asks: at the start, again when a stamp moved,
// and once the kept entries expired; between those it reads nothing.
func TestWarmReads_TheListsRestOnDataReadBeforeAnyoneAsks(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91001")
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	feed := s.d.FindingsFeeds
	feed.cache.now = func() time.Time { return now }
	job := warmReadsJob(*s.d)
	kept := func() []findings.Vuln {
		feed.cache.mu.Lock()
		defer feed.cache.mu.Unlock()
		return feed.cache.vulns
	}
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := kept()
	if len(first) != 1 || first[0].CVE != "CVE-2026-91001" {
		t.Fatalf("after the first run the kept list is %v, want the one listed CVE", first)
	}
	feed.cache.mu.Lock()
	feed.cache.vulns = nil // what a reading would put back: nothing is due, so nothing is read
	feed.cache.mu.Unlock()
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept() != nil {
		t.Fatal("a run with no stamp moved and nothing expired read the list again")
	}
	seedListed(t, s, "CVE-2026-91002") // a pull of the list moves MatchStamp
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := kept(); len(got) != 2 {
		t.Fatalf("after the list changed the kept list has %d entries, want 2", len(got))
	}
	feed.cache.mu.Lock()
	feed.cache.vulns = nil
	feed.cache.mu.Unlock()
	now = now.Add(pinnedTTL)
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept() == nil {
		t.Fatal("after pinnedTTL the job did not read again")
	}
}

// Readers that ask for the list at once (Home and the Findings page after a start) share one reading: every one gets the list, the
// same one.
func TestWiringReadersAtOnceShareTheList(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91011", "CVE-2026-91012")
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	var wg sync.WaitGroup
	got := make([][]findings.Vuln, 8)
	errs := make([]error, 8)
	for i := range got {
		wg.Go(func() { got[i], errs[i] = feed.Vulns(t.Context()) })
	}
	wg.Wait()
	for i := range got {
		if errs[i] != nil || len(got[i]) != 2 {
			t.Fatalf("reader %d: %d entries, %v", i, len(got[i]), errs[i])
		}
		if &got[i][0] != &got[0][0] {
			t.Fatalf("reader %d got a list of its own: each read the list again", i)
		}
	}
	if !slices.ContainsFunc(got[0], func(v findings.Vuln) bool { return v.CVE == "CVE-2026-91012" }) {
		t.Fatal("the shared list misses an entry")
	}
}
