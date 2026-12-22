package findings

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/api/oas"
)

// stampedFeeds is fakeFeeds with a stamp the test moves, as the binary's feeds have one: with it the display reads keep what they share.
type stampedFeeds struct {
	*fakeFeeds
	mu    sync.Mutex
	stamp string
	// exploited, when set, is asked before Exploited answers
	exploited func(ctx context.Context) error
	reads     int // MatchSet calls: a computation of the kept values reads the catalogue
}

func (f *stampedFeeds) Stamp(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stamp, nil
}

func (f *stampedFeeds) Exploited(ctx context.Context, cves []string) (map[string]bool, error) {
	f.mu.Lock()
	ask := f.exploited
	f.mu.Unlock()
	if ask != nil {
		if err := ask(ctx); err != nil {
			return nil, err
		}
	}
	return f.fakeFeeds.Exploited(ctx, cves)
}

func (f *stampedFeeds) askFirst(fn func(ctx context.Context) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exploited = fn
}

func (f *stampedFeeds) MatchSet(ctx context.Context, scope MatchScope) ([]Vuln, error) {
	vs, err := f.fakeFeeds.MatchSet(ctx, scope)
	return vs, errors.Join(err, ctx.Err())
}

func (f *stampedFeeds) move(to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stamp = to
}

func keptWorld(t *testing.T, devices []string, cves ...string) (*env, *stampedFeeds) {
	t.Helper()
	e, _ := coveredWorld(t, devices, cves...)
	f := &stampedFeeds{fakeFeeds: e.feeds, stamp: "pull-1"}
	f.onMatchSet = func() { f.reads++ }
	e.svc.cfg.Feeds = f
	return e, f
}

// The second page a person opens reads what the first one computed: the catalogue is not read again, and the answer is the same as a
// direct computation's.
func TestDisplayKept_TheNextReadSharesTheComputation(t *testing.T) {
	t.Parallel()
	e, f := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered, cveKEV)
	first, counts := possibleRows(t, e)
	was := f.reads
	again, countsAgain := possibleRows(t, e)
	if f.reads != was {
		t.Errorf("the second read of the possible CVEs read the catalogue %d times, want none", f.reads-was)
	}
	if !reflect.DeepEqual(first, again) || !reflect.DeepEqual(counts, countsAgain) {
		t.Errorf("the kept answer differs from the computed one")
	}
	for _, device := range []string{"", "pc-01", "pc-02"} {
		direct, err := e.svc.possibleItemsOf(t.Context(), device, false) // outside displayTx: never kept
		if err != nil {
			t.Fatal(err)
		}
		var kept []PossibleItem
		if err := e.svc.displayTx(t.Context(), func(ctx context.Context) (err error) {
			kept, err = e.svc.possibleItemsOf(ctx, device, false)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(kept) == 0 || !reflect.DeepEqual(direct, kept) {
			t.Errorf("device %q: %d kept items differ from the %d computed ones", device, len(kept), len(direct))
		}
	}
}

// A page of one device does not wait for the whole box when nothing is kept yet: it reads its device alone, and leaves nothing kept.
func TestDisplayKept_OneDeviceNeverComputesTheWholeBox(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
	if err := e.svc.displayTx(t.Context(), func(ctx context.Context) error {
		if gs, err := e.svc.lineGroups(ctx, ListFilter{Device: "pc-01"}); err != nil || len(gs) != 1 {
			t.Errorf("one device's blocks: %+v %v", gs, err)
		}
		items, err := e.svc.possibleItemsOf(ctx, "pc-01", false)
		if len(items) != 1 {
			t.Errorf("one device's possible CVEs: %+v", items)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if e.svc.display.items[0].cur != nil || e.svc.display.steps[0].cur != nil {
		t.Error("a read of one device computed every device's")
	}
	if err := e.svc.KeepDisplay(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.svc.display.items[0].cur == nil || e.svc.display.items[1].cur == nil || e.svc.display.steps[0].cur == nil {
		t.Error("KeepDisplay left something to compute")
	}
}

// An answer that went on without something it could not read is its own reader's alone: the next one computes, and gets the whole
// answer. So does the next reader after one that left while the shared value was computed.
func TestDisplayKept_AnIncompleteAnswerIsNotKept(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]func(cancel context.CancelFunc) error{
		"a read failed once":     func(context.CancelFunc) error { return errors.New("disk I/O error") },
		"the reader went away":   func(cancel context.CancelFunc) error { cancel(); return context.Canceled },
		"it left, the read went": func(cancel context.CancelFunc) error { cancel(); return nil },
	} {
		t.Run("possible CVEs: "+name, func(t *testing.T) {
			t.Parallel()
			e, f := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.askFirst(func(context.Context) error { return fail(cancel) })
			_, _ = e.svc.Possible(ctx, PossibleFilter{}, Page{Limit: PageMax})
			f.askFirst(nil)
			if rows, counts := possibleRows(t, e); rows["pc-01|"+cveCovered].Deferred == nil || counts.Deferred != 1 {
				t.Errorf("the next reader: counts %+v, want the CVE under the finding's update", counts)
			}
		})
	}
	t.Run("fix steps: the reader went away", func(t *testing.T) {
		t.Parallel()
		e, f := keptWorld(t, []string{"pc-01"}, cveAnchor)
		// a second finding of the line, fixed later, that the first one's release does not clear: the step needs the ranges
		cpe := "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:*:*:*"
		f.vulns = append(f.vulns, Vuln{CVE: "CVE-2024-77001", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{CPE: cpe, Range: VersionRange{EndExcl: "115.10.0"}},
			{CPE: cpe, Range: VersionRange{StartIncl: "115.11.0", EndExcl: "115.14.0"}}}})
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		step := func(ctx context.Context) (string, error) {
			c, err := e.svc.ByFix(ctx, ListFilter{}, Page{Limit: PageMax})
			if err != nil || len(c.Items) == 0 || c.Items[0].Fix.Version == nil {
				return "", err
			}
			return *c.Items[0].Fix.Version, nil
		}
		var direct string
		gs, err := e.svc.lineGroups(t.Context(), ListFilter{})
		if err != nil || len(gs) < 2 {
			t.Fatalf("groups %+v %v: want two fixes of one line", gs, err)
		}
		direct = gs[0].StepFix.Version
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		was := f.onMatchSet
		f.onMatchSet = cancel
		_, _ = step(ctx)
		f.onMatchSet = was
		if got, err := step(t.Context()); err != nil || got != direct {
			t.Errorf("the next reader is told to update to %q (%v), want %q", got, err, direct)
		}
	})
}

// A renewal does not make the readers wait: they get the value that is there until the new one is.
func TestKeptSlot_RenewalServesTheOldValueMeanwhile(t *testing.T) {
	t.Parallel()
	var c keptSlot[int]
	key, now := displayKey{gen: 1}, time.Now()
	value := func(v int) func(context.Context) (int, error) {
		return func(context.Context) (int, error) { return v, nil }
	}
	if v, err := c.get(t.Context(), key, now, false, value(1)); v != 1 || err != nil {
		t.Fatal(v, err)
	}
	later := now.Add(displayRenew)
	v, err := c.get(t.Context(), key, later, true, func(ctx context.Context) (int, error) {
		if v, err := c.get(ctx, key, later, false, value(3)); v != 1 || err != nil {
			t.Errorf("a reader during the renewal: %d %v, want the old value at once", v, err)
		}
		return 2, nil
	})
	if v != 2 || err != nil {
		t.Fatal(v, err)
	}
	if v, _ := c.get(t.Context(), key, later, false, value(4)); v != 2 {
		t.Errorf("after the renewal: %d, want 2", v)
	}
}

// Everything a kept value rests on retires it: the next read computes.
func TestDisplayKept_EveryInputRetiresIt(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(e *env, f *stampedFeeds){
		"a write of the findings": func(e *env, _ *stampedFeeds) { e.svc.changed(e.t.Context()) },
		"a feed pull":             func(_ *env, f *stampedFeeds) { f.move("pull-2") },
		"a device changed": func(e *env, _ *stampedFeeds) {
			NewFindingHandlers(e.t.Context(), e.svc, e.inv, e.svc.cfg.Feeds, nil).DevicesChanged(e.t.Context())
		},
		"a device ignored": func(e *env, _ *stampedFeeds) {
			e.inv.mu.Lock()
			defer e.inv.mu.Unlock()
			e.inv.ignored = map[string]bool{"pc-02": true}
		},
		"its age": func(e *env, _ *stampedFeeds) { e.advance(displayMax) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, f := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
			possibleRows(t, e)
			was := f.reads
			change(e, f)
			possibleRows(t, e)
			if f.reads == was {
				t.Error("the next read used the value kept before the change")
			}
		})
	}
}

// A person ignores a device: its rows are gone at the next read, before any event is handled.
func TestDisplayKept_AnIgnoredDeviceLeavesAtOnce(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
	if rows, _ := possibleRows(t, e); len(rows) != 2 {
		t.Fatalf("%d rows, want one a device", len(rows))
	}
	e.inv.mu.Lock()
	e.inv.ignored = map[string]bool{"pc-02": true}
	e.inv.mu.Unlock()
	if rows, _ := possibleRows(t, e); len(rows) != 1 {
		t.Errorf("%d rows after a device was ignored, want 1", len(rows))
	}
}

// A page that opened its read before a person's write must not leave its older answer for the reads after the write: a read whose
// transaction began before the state moved keeps nothing.
func TestDisplayKept_AnOlderTransactionKeepsNothing(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	id := anchorID(t, e, "pc-01")
	accept := func() error { // a person's write beside the read
		_, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionAccepted, "The vendor fix waits for the next window.", dayOf(t0).AddDate(0, 1, 0), "ana@example.com")
		return err
	}
	err := e.svc.displayTx(t.Context(), func(ctx context.Context) error {
		if _, err := e.svc.listRows(ctx, ListFilter{}, []string{"pc-01"}); err != nil { // the transaction's snapshot is taken
			return err
		}
		if err := accept(); err != nil {
			return err
		}
		items, err := e.svc.possibleItemsOf(ctx, "", false)
		if err == nil && (len(items) != 1 || items[0].Deferred == nil) {
			t.Errorf("inside the older read: %+v, want its own state, the CVE still under the finding's update", items)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if rows, _ := possibleRows(t, e); rows["pc-01|"+cveCovered].Deferred != nil {
		t.Error("after the finding was accepted its update still covers the CVE: the older read's answer was kept for the new state")
	}
}

// The reads that decide what is written never see a kept value.
func TestDisplayKept_DecidingReadsCompute(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	cards, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil || len(cards.Items) != 1 || len(cards.Items[0].Blocks) != 1 {
		t.Fatalf("by device: %+v %v", cards, err)
	}
	b := cards.Items[0].Blocks[0]
	kept := e.svc.display.steps[0].cur.v
	for k, v := range kept { // a kept value that is wrong
		v.block, v.step = "wrong", "wrong"
		kept[k] = v
	}
	if ids, err := e.svc.FixFindings(t.Context(), "pc-01", "s-pc-01", b.Fix.Key); err != nil || len(ids) != 1 {
		t.Errorf("the findings a person's handle closes: %v %v, want the block's one finding, read from the database", ids, err)
	}
	if shown, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax}); err != nil || shown.Items[0].Blocks[0].Fix.Key != "wrong" {
		t.Errorf("the list did not read the kept value (%v): this test proves nothing", err)
	}
}

// Whether a page could not be read is this process's memory and never kept.
func TestDisplayKept_UnreadPagesShowAtOnce(t *testing.T) {
	t.Parallel()
	e, _ := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	read := func() (out PossibleItem) {
		t.Helper()
		if err := e.svc.displayTx(t.Context(), func(ctx context.Context) error {
			items, err := e.svc.possibleItemsOf(ctx, "", false)
			if err == nil {
				out = items[0]
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	it := read()
	if it.Question.CheckKey == "" || it.Unread {
		t.Fatalf("the item: %+v", it)
	}
	e.svc.markUnread([]string{it.Question.CheckKey}, true, e.svc.now())
	if !read().Unread {
		t.Error("the page that could not be read does not show")
	}
	e.svc.markUnread([]string{it.Question.CheckKey}, false, e.svc.now())
	if read().Unread {
		t.Error("the page read since still shows as unread")
	}
}

// Two devices can hold the same CVE on no software line (the network OS a device states). A finding on one never hides the question of
// the other, whichever way the list is read.
func TestPossible_AFindingHidesOnlyItsOwnDevicesQuestion(t *testing.T) {
	t.Parallel()
	e, _ := coveredWorld(t, []string{"pc-01", "pc-02"}, cveAnchor, cveCovered)
	had, err := e.svc.findingKeys(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !had[deviceLineKey("pc-01", cveAnchor, "s-pc-01")] || had[deviceLineKey("pc-02", cveAnchor, "s-pc-01")] {
		t.Errorf("finding keys %v: want each on its own device", had)
	}
}

// Readers of one state share one computation; one that leaves stops waiting; a failed computation is no answer for the others.
func TestKeptSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c keptSlot[int]
		key, now := displayKey{gen: 1}, time.Now()
		release := make(chan error)
		calls := 0
		slow := func(context.Context) (int, error) { calls++; err := <-release; return 7, err }
		var wg sync.WaitGroup
		got := make([]int, 3)
		for i := range got {
			wg.Go(func() { got[i], _ = c.get(t.Context(), key, now, false, slow) })
		}
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := c.get(ctx, key, now, false, slow); !errors.Is(err, context.Canceled) {
			t.Errorf("a reader that left: %v", err)
		}
		release <- nil
		wg.Wait()
		if calls != 1 || got[0] != 7 || got[1] != 7 || got[2] != 7 {
			t.Errorf("%d computations gave %v, want one for all", calls, got)
		}

		failed := errors.New("no")
		key.gen = 2
		wg.Go(func() {
			if _, err := c.get(t.Context(), key, now, false, slow); !errors.Is(err, failed) {
				t.Errorf("the computing reader: %v, want its failure", err)
			}
		})
		synctest.Wait()
		wg.Go(func() {
			if v, err := c.get(t.Context(), key, now, false, func(context.Context) (int, error) { return 8, nil }); v != 8 || err != nil {
				t.Errorf("the waiting reader: %d %v, want its own computation", v, err)
			}
		})
		synctest.Wait()
		release <- failed
		wg.Wait()
		if v, err := c.get(t.Context(), key, now, false, func(context.Context) (int, error) { return 9, nil }); v != 9 || err != nil {
			t.Errorf("after a failure: %d %v, want a new computation", v, err)
		}
	})
}

// The lists and Home's overview that are kept in the background do not take an incomplete answer either: the one before stays, and the
// next computation replaces it.
func TestDisplayKept_TheKeptListsRefuseAnIncompleteAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := keptWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
		*e.clock = time.Now()
		fh := NewFindingHandlers(t.Context(), e.svc, e.inv, f, nil)
		fh.StartKept(t.Context())
		synctest.Wait()
		deferred := func() int {
			t.Helper()
			out, _, err := keptRead[oas.FindingsGetFindingsPossibleOK](t.Context(), fh, keptPossible, possibleArgs{P: Page{Limit: PageMax}})
			if err != nil {
				t.Fatal(err)
			}
			return out.Counts.Deferred
		}
		if n := deferred(); n != 1 {
			t.Fatalf("%d deferred, want 1", n)
		}
		var fails atomic.Int32
		f.askFirst(func(context.Context) error { fails.Add(1); return errors.New("disk I/O error") })
		e.svc.changed(t.Context())
		<-time.After(overviewQuiet)
		synctest.Wait()
		if n := deferred(); n != 1 || fails.Load() == 0 {
			t.Fatalf("%d deferred after %d failed reads, want the answer kept before", n, fails.Load())
		}
		f.askFirst(nil)
		<-time.After(keptBackoffMax)
		synctest.Wait()
		if n := deferred(); n != 1 {
			t.Fatalf("%d deferred once the read works again, want 1", n)
		}
	})
}
