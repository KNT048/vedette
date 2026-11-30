package main

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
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

// listFeed is a findingsFeeds with a kept list whose reads are counted; the first read waits for release when hold is set.
type listFeed struct {
	findingsFeeds
	reads   atomic.Int32
	started chan struct{} // one value per read that started
	waiting chan struct{} // one value per reader that waits for a read
}

func newListFeed(t *testing.T, s *stack, hold chan struct{}) *listFeed {
	t.Helper()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	f := &listFeed{started: make(chan struct{}, 16), waiting: make(chan struct{}, 16)}
	c := &vulnCache{}
	c.testRead = func() {
		if f.reads.Add(1) == 1 && hold != nil {
			f.started <- struct{}{}
			<-hold
			return
		}
		f.started <- struct{}{}
	}
	c.testWait = func() { f.waiting <- struct{}{} }
	f.findingsFeeds = findingsFeeds{st: fs.Store(), cache: c}
	return f
}

// Readers that ask for the list while it is read wait for that read: one read for all of them, the same list for each.
func TestWiringReadersAtOnceShareOneRead(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91011", "CVE-2026-91012")
	hold := make(chan struct{})
	f := newListFeed(t, s, hold)
	var wg sync.WaitGroup
	got := make([][]findings.Vuln, 8)
	errs := make([]error, 8)
	wg.Go(func() { got[0], errs[0] = f.Vulns(t.Context()) })
	<-f.started // the first read is under way
	for i := 1; i < len(got); i++ {
		wg.Go(func() { got[i], errs[i] = f.Vulns(t.Context()) })
	}
	for range len(got) - 1 {
		<-f.waiting // every other reader waits for it
	}
	close(hold)
	wg.Wait()
	if n := f.reads.Load(); n != 1 {
		t.Fatalf("%d reads of the list for %d readers at once, want 1", n, len(got))
	}
	for i := range got {
		if errs[i] != nil || len(got[i]) != 2 || &got[i][0] != &got[0][0] {
			t.Fatalf("reader %d: %d entries, %v (or a list of its own)", i, len(got[i]), errs[i])
		}
	}
}

// When the list changes while it is read (the first pull after a start), the read of the newer list is kept even if the older read
// ends after it, and a later reader reads nothing again.
func TestWiringAListThatChangesDuringTheReadKeepsTheNewer(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91021")
	hold := make(chan struct{})
	f := newListFeed(t, s, hold)
	older := make(chan []findings.Vuln, 1)
	go func() { v, _ := f.Vulns(t.Context()); older <- v }()
	<-f.started
	seedListed(t, s, "CVE-2026-91022") // MatchStamp moves
	newer, err := f.Vulns(t.Context())
	if err != nil || len(newer) != 2 {
		t.Fatalf("the read of the newer list: %d entries, %v", len(newer), err)
	}
	close(hold)
	if v := <-older; len(v) == 0 || len(v) > 0 && len(newer) > 0 && &v[0] == &newer[0] {
		t.Fatal("the older read's own caller got no list of its own") // read under the older stamp: at least as new as it
	}
	again, err := f.Vulns(t.Context())
	if err != nil || len(again) != 2 || &again[0] != &newer[0] {
		t.Fatalf("after both reads: %d entries, %v, want the newer list kept", len(again), err)
	}
	if n := f.reads.Load(); n != 2 {
		t.Fatalf("%d reads, want 2 (one per list)", n)
	}
	f.cache.mu.Lock()
	reading := f.cache.reading
	f.cache.mu.Unlock()
	if reading != nil {
		t.Fatal("a read's mark was left behind")
	}
}

// The first reader leaving (its request cancelled) does not end the read the others wait for.
func TestWiringTheFirstReaderLeavingEndsNoRead(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91031")
	hold := make(chan struct{})
	f := newListFeed(t, s, hold)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { _, err := f.Vulns(ctx); first <- err }()
	<-f.started
	second := make(chan []findings.Vuln, 1)
	go func() { v, _ := f.Vulns(t.Context()); second <- v }()
	<-f.waiting
	cancel()
	close(hold)
	if err := <-first; err != nil {
		t.Fatalf("the first reader: %v (its read runs to the end)", err)
	}
	if v := <-second; len(v) != 1 {
		t.Fatalf("the waiting reader got %d entries, want the list", len(v))
	}
	if n := f.reads.Load(); n != 1 {
		t.Fatalf("%d reads, want 1", n)
	}
}

// The warm-reads job reads at the start; then only while someone uses findings, once the stamps moved and stood still for one check,
// and before the kept entries expire, which it reads again and puts in at once.
func TestWarmReads_ReadsWhileSomeoneUsesFindings(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91001")
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	feed := s.d.FindingsFeeds
	feed.cache.now = func() time.Time { return now }
	var reads atomic.Int32
	feed.cache.testRead = func() { reads.Add(1) }
	job := warmReadsJob(*s.d)
	run := func() {
		t.Helper()
		if err := job.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if reads.Load() != 1 {
		t.Fatalf("the start: %d reads of the list, want 1", reads.Load())
	}
	seedListed(t, s, "CVE-2026-91002") // a pull
	run()
	run()
	if reads.Load() != 1 {
		t.Fatalf("nobody using findings: %d reads, want none after the start", reads.Load())
	}
	if _, err := feed.MatchSet(t.Context(), findings.NewMatchScope(nil, []string{"CVE-2026-91001"})); err != nil { // a person's read
		t.Fatal(err)
	}
	base := reads.Load() // the person's read read the changed list itself
	seedListed(t, s, "CVE-2026-91003")
	run() // the stamps moved since the last check: a pull may still be writing
	if reads.Load() != base {
		t.Fatalf("right after the stamps moved: %d reads, want none yet", reads.Load()-base)
	}
	run() // they stood still for one check
	if reads.Load() != base+1 {
		t.Fatalf("once the stamps stood still: %d reads, want 1", reads.Load()-base)
	}
	feed.cache.mu.Lock()
	at := feed.cache.pinnedAt
	_, kept := feed.cache.pinned["CVE-2026-91001"]
	feed.cache.mu.Unlock()
	if !kept {
		t.Fatal("the entry a person read is not kept")
	}
	now = at.Add(pinnedTTL - warmAhead) // before the entries expire
	if _, err := feed.Vulns(t.Context()); err != nil {
		t.Fatal(err)
	}
	run()
	feed.cache.mu.Lock()
	v, kept := feed.cache.pinned["CVE-2026-91001"]
	renewed := feed.cache.pinnedAt
	feed.cache.mu.Unlock()
	if !kept || v == nil || !renewed.Equal(now) {
		t.Fatalf("before expiry: kept %v entry %v renewed at %v, want the entry read again at %v", kept, v != nil, renewed, now)
	}
}
