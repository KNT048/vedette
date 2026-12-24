package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/server"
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

// The warm-reads job reads at the start, and once the stamps moved and stood still for one check (a pull), whether or not anyone
// looks (the kept lists are computed again after it); before the kept entries expire (not after) only while a signed-in person reads
// findings (a match pass does not count), reading them again and putting them in at once; an entry nobody read since the last
// renewal leaves the kept set.
func TestWarmReads_ReadsAfterAPullAndBeforeExpiryWhileSomeoneLooks(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91001", "CVE-2026-91004")
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	feed := s.d.FindingsFeeds
	feed.cache.now = func() time.Time { return now }
	var reads atomic.Int32
	feed.cache.testRead = func() { reads.Add(1) }
	d := *s.d
	d.FindingHandlers = nil // the reads alone: the kept lists' background computations read too (modules/findings keptreads_test.go)
	job := warmReadsJob(d)
	run := func() {
		t.Helper()
		if err := job.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	person := server.WithPrincipal(t.Context(), server.Principal{ID: "u-1", Email: "it@acme.example", Role: routes.Viewer})
	pin := func(ctx context.Context, cves ...string) {
		t.Helper()
		if _, err := feed.MatchSet(ctx, findings.NewMatchScope(nil, cves)); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if reads.Load() != 1 {
		t.Fatalf("the start: %d reads of the list, want 1", reads.Load())
	}
	seedListed(t, s, "CVE-2026-91002") // a pull
	pin(t.Context(), "CVE-2026-91001") // a match pass's read: no person
	base := reads.Load()
	run() // the stamps moved since the last check: a pull may still be writing
	if reads.Load() != base {
		t.Fatalf("nobody looking, right after the stamps moved: %d reads, want none yet", reads.Load()-base)
	}
	run()
	if reads.Load() != base+1 {
		t.Fatalf("nobody looking, once the stamps stood still: %d reads, want 1", reads.Load()-base)
	}
	base = reads.Load()
	run()
	if reads.Load() != base {
		t.Fatalf("nothing moved: %d reads, want none", reads.Load()-base)
	}
	pin(person, "CVE-2026-91001", "CVE-2026-91004") // a person opens a list
	base = reads.Load()
	seedListed(t, s, "CVE-2026-91003")
	run() // the stamps moved since the last check: a pull may still be writing
	if reads.Load() != base {
		t.Fatalf("right after the stamps moved: %d reads, want none yet", reads.Load()-base)
	}
	run() // they stood still for one check
	if reads.Load() != base+1 {
		t.Fatalf("once the stamps stood still: %d reads, want 1", reads.Load()-base)
	}
	entries := func() (born time.Time, cves []string) {
		feed.cache.pinned.mu.Lock()
		defer feed.cache.pinned.mu.Unlock()
		for cve, v := range feed.cache.pinned.m {
			if v != nil {
				cves = append(cves, cve)
			}
		}
		slices.Sort(cves)
		return feed.cache.pinned.born, cves
	}
	at, cves := entries()
	if want := []string{"CVE-2026-91001", "CVE-2026-91004"}; !slices.Equal(cves, want) {
		t.Fatalf("after pulls that wrote other CVEs %v are kept, want %v still", cves, want)
	}
	now = at.Add(pinnedTTL - warmAhead) // before the entries expire
	run()
	if at, cves = entries(); !at.Equal(now) || len(cves) != 2 {
		t.Fatalf("before expiry: %v kept since %v, want both read again at %v", cves, at, now)
	}
	pin(person, "CVE-2026-91001") // read again; CVE-2026-91004 is not
	now = at.Add(pinnedTTL - warmAhead)
	run()
	if at, cves = entries(); !at.Equal(now) || !slices.Equal(cves, []string{"CVE-2026-91001"}) {
		t.Fatalf("at the next renewal: %v kept since %v, want the entry read since the last one, read again at %v", cves, at, now)
	}
	now = at.Add(pinnedTTL) // expired: left to the next person's read
	feed.cache.noteAsk(person)
	run()
	if again, _ := entries(); !again.Equal(at) {
		t.Fatalf("expired entries were renewed at %v", again)
	}
}

// A new box's pulls write for hours: what the pages share is computed at every check all the same, never only once they stop.
func TestWarmReads_ThePagesPartsAreKeptWhileAPullWrites(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	w, kept := &readWarmer{}, 0
	for i := range 4 {
		seedListed(t, s, fmt.Sprintf("CVE-2026-9105%d", i)) // the pull's next page: the stamps moved since the last check
		if err := w.run(t.Context(), *s.d.FindingsFeeds, nil, nil, func(context.Context) error { kept++; return nil }); err != nil {
			t.Fatal(err)
		}
		if kept != i+1 {
			t.Fatalf("after %d checks the pages' parts were computed %d times", i+1, kept)
		}
	}
}

// The service stopping ends the shared read: a shutdown does not wait for a read of the whole list.
func TestWiringTheServiceStoppingEndsTheRead(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	seedListed(t, s, "CVE-2026-91041")
	hold := make(chan struct{})
	f := newListFeed(t, s, hold)
	service, stop := context.WithCancel(t.Context())
	f.cache.base = service
	done := make(chan error, 1)
	go func() { _, err := f.Vulns(t.Context()); done <- err }()
	<-f.started
	stop()
	close(hold)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("a read when the service stopped: %v, want it cancelled", err)
	}
}

// A box right after its first start has no pulled feed yet: the warm-reads job has nothing to read and says nothing. The wiring
// seeds the built-in feeds, so the job finds their rows before any request or pull asked for them.
func TestWarmReads_FreshBoxBeforeAnyPullIsNotAnError(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	if err := warmReadsJob(*s.d).Run(t.Context()); err != nil {
		t.Fatalf("fresh box, no feed pulled: %v", err)
	}
}

// A person who reads only kept answers still counts as looking: every such read asks what changed in the feeds.
func TestWarmReads_AKeptAnswerCountsAsSomeoneLooking(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	feed := s.d.FindingsFeeds
	asked := func() bool {
		feed.cache.mu.Lock()
		defer feed.cache.mu.Unlock()
		return !feed.cache.askedAt.IsZero()
	}
	if at, _, _, err := feed.Changed(t.Context(), ""); err != nil || at == "" || asked() {
		t.Fatalf("a job's read: %v, counted as a person %v", err, asked())
	}
	person := server.WithPrincipal(t.Context(), server.Principal{ID: "u-1", Email: "it@acme.example", Role: routes.Viewer})
	if _, _, _, err := feed.Changed(person, ""); err != nil || !asked() {
		t.Fatalf("a person's read: %v, counted %v", err, asked())
	}
}
