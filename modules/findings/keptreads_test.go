package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/server"
)

// byDevice is By device's open findings as a person's request gets them (the first page with no filter, a kept list, or a search for
// q, computed on the request), and whether the answer is a kept one while a newer is computed.
func byDevice(t *testing.T, fh *FindingHandlers, q string) (int, bool, error) {
	t.Helper()
	return byDeviceIn(t.Context(), fh, q)
}

func byDeviceIn(ctx context.Context, fh *FindingHandlers, q string) (int, bool, error) {
	p := oas.FindingsGetFindingsDevicesParams{}
	if q != "" {
		p.Q = oas.NewOptString(q)
	}
	out, err := fh.FindingsGetFindingsDevices(ctx, p)
	if err != nil {
		return 0, false, err
	}
	return out.Findings, out.Stale.Or(false), nil
}

func mustByDevice(t *testing.T, fh *FindingHandlers) (int, bool) {
	t.Helper()
	return mustByDeviceIn(t.Context(), t, fh)
}

// mustByDeviceIn is mustByDevice in the request of ctx's person.
func mustByDeviceIn(ctx context.Context, t *testing.T, fh *FindingHandlers) (int, bool) {
	t.Helper()
	n, stale, err := byDeviceIn(ctx, fh, "")
	if err != nil {
		t.Fatal(err)
	}
	return n, stale
}

func preparing(err error) bool {
	var ae *apierr.Error
	return errors.As(err, &ae) && ae.Status == 503 && ae.Code == keptPreparingID
}

// keptListsEnv is one open finding (on a-1) and handlers that answer the Findings page's first lists from kept answers.
func keptListsEnv(t *testing.T) (*httpEnv, *FindingHandlers) {
	t.Helper()
	e := newHTTPEnv(t)
	e.seed()
	return e, NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil)
}

// personCtx is a person's request: what a write made in it shows to them at once.
func personCtx(t *testing.T) context.Context { return asPerson(t, "u-1") }

func asPerson(t *testing.T, id string) context.Context {
	return server.WithPrincipal(t.Context(), server.Principal{ID: id, Email: id + "@acme.example", Role: routes.Operator})
}

// The first start of a box: a kept list it never computed says the findings are being prepared, with how many lists are ready,
// while it is computed; then it answers from its kept answer. A list state that is not kept (a search) is computed on the request,
// before as after.
func TestKeptLists_PreparingOnlyForAListNeverKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, fh := keptListsEnv(t)
		_, _, err := byDevice(t, fh, "")
		var ae *apierr.Error
		if !preparing(err) || !errors.As(err, &ae) || ae.Extra["total"] != len(keptDefaults) || ae.Extra["retry_after"] != keptRetry {
			t.Fatalf("the first request of a first start: %v, want 503 findings_preparing with the progress", err)
		}
		if n, stale, err := byDevice(t, fh, "CVE-2022-27593"); err != nil || n != 1 || stale {
			t.Fatalf("a search on a first start: open %d stale %v %v, want it computed on the request", n, stale, err)
		}
		synctest.Wait()
		if n, stale := mustByDevice(t, fh); n != 1 || stale {
			t.Fatalf("once computed: open %d stale %v, want 1 from the kept answer", n, stale)
		}
		synctest.Wait()
	})
}

// A change the system made (a match pass) gives the kept answer at once, marked stale, and the new one once the writes are quiet;
// asking again meanwhile does not hurry it. A person's own action shows at their next request: it computes the answer (or waits for the
// computation started after the action), whatever the background is doing. Nobody else waits for it: they get the kept answer at once.
func TestKeptLists_APersonsActionShowsAtOnceTheSystemsInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		ignoreSeeded(e)
		e.svc.changed(t.Context()) // a match pass's write: no person
		start := time.Now()
		for range 3 { // the page asks again every few seconds
			if n, stale := mustByDevice(t, fh); n != 1 || !stale || time.Since(start) != 0 {
				t.Fatalf("after the system's change: open %d stale %v after %v, want the kept 1, stale, at once", n, stale, time.Since(start))
			}
			synctest.Wait()
		}
		<-time.After(overviewQuiet) // the writes are quiet: the background computes it
		synctest.Wait()
		if n, stale := mustByDevice(t, fh); n != 0 || stale {
			t.Fatalf("after the background pass: open %d stale %v, want 0", n, stale)
		}

		e.inv.mu.Lock()
		e.inv.ignored = nil
		e.inv.mu.Unlock()
		e.svc.changed(personCtx(t)) // the person's own action (a handling, a device back in the lists)
		start = time.Now()
		if n, stale := mustByDeviceIn(asPerson(t, "u-2"), t, fh); n != 0 || !stale || time.Since(start) != 0 {
			t.Fatalf("another person after the action: open %d stale %v after %v, want the kept 0, stale, at once", n, stale, time.Since(start))
		}
		if n, stale := mustByDeviceIn(personCtx(t), t, fh); n != 1 || stale || time.Since(start) != 0 {
			t.Fatalf("after the person's action: open %d stale %v after %v, want the new 1 at once", n, stale, time.Since(start))
		}
	})
}

// What the AI reads allow (ReadState: the AI module on, its budget) changes what Possible and Review say: the next request computes
// the answer under the new state.
func TestKeptLists_AChangeOfWhatTheAIReadsAllowShowsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		e.svc.SetChecker(&fakeChecker{}) // the AI module turned on: a reading can run
		mustByDevice(t, fh)
		fh.kept.mu.Lock()
		rs := fh.kept.order[0].state.rs
		fh.kept.mu.Unlock()
		if !rs.Ready {
			t.Fatalf("after the AI module was turned on the kept answer is still the one computed without it: %+v", rs)
		}
		synctest.Wait()
	})
}

// A pull that moved the feeds (FeedsMoved) has every kept list computed again at once, with no request; a change of a device the lists
// show (DevicesChanged) once such changes are quiet.
func TestKeptLists_APullOrADeviceChangeComputesThemAgainUnasked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		current := func() bool {
			fh.kept.mu.Lock()
			defer fh.kept.mu.Unlock()
			for _, d := range fh.kept.order {
				if d.state.outside != fh.kept.outside || d.state.gen != e.svc.gen.Load() {
					return false
				}
			}
			return true
		}
		ignoreSeeded(e) // read by the lists, no write of the findings
		fh.FeedsMoved(t.Context())
		synctest.Wait()
		if !current() {
			t.Fatal("after a pull the kept lists were not computed again")
		}
		if n, stale := mustByDevice(t, fh); n != 0 || stale {
			t.Fatalf("after a pull: open %d stale %v, want the new 0", n, stale)
		}
		e.inv.mu.Lock()
		e.inv.ignored = nil // a scan's device change: inventory's event, no write of the findings, no person
		e.inv.mu.Unlock()
		fh.DevicesChanged(t.Context())
		synctest.Wait()
		if current() {
			t.Fatal("a device's change computed the lists before the changes were quiet")
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
		if !current() {
			t.Fatal("after a device's change the kept lists were not computed again")
		}
		if n, stale := mustByDevice(t, fh); n != 1 || stale {
			t.Fatalf("after a device's change: open %d stale %v, want the new 1", n, stale)
		}
	})
}

// openList is By fix's first page narrowed by a status, as the Findings page asks for it when it opens.
func openList(t *testing.T, fh *FindingHandlers, status string, offset int) (findings int, stale bool) {
	t.Helper()
	return openListIn(t.Context(), t, fh, status, offset)
}

func openListIn(ctx context.Context, t *testing.T, fh *FindingHandlers, status string, offset int) (findings int, stale bool) {
	t.Helper()
	out, err := fh.FindingsGetFindingsFixes(ctx, oas.FindingsGetFindingsFixesParams{Status: oas.NewOptString(status),
		Offset: oas.NewOptString(strconv.Itoa(offset)), Limit: oas.NewOptString("30")})
	if err != nil {
		t.Fatalf("the list of %s: %v", status, err)
	}
	return out.Findings, out.Stale.Or(false)
}

// The Findings page opens on the most urgent status with something in it, a list no default names. Its first answer is computed on the
// request, never "being prepared"; from then on it is kept like the defaults: at once after a system's change and after a restart, and
// computed anew for a person's own action.
func TestKeptLists_TheListThePageOpensOnIsKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		if n, stale := openList(t, fh, "exploited", 0); n != 1 || stale {
			t.Fatalf("the first opening: %d findings, stale %v, want 1 computed on the request", n, stale)
		}
		<-time.After(overviewQuiet) // the box keeps it once things are quiet
		synctest.Wait()
		ignoreSeeded(e)
		e.svc.changed(t.Context()) // a match pass's write: no person
		start := time.Now()
		if n, stale := openList(t, fh, "exploited", 0); n != 1 || !stale || time.Since(start) != 0 {
			t.Fatalf("after the system's change: %d findings, stale %v after %v, want the kept 1, stale, at once", n, stale, time.Since(start))
		}
		restarted := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil) // nothing kept in memory
		if n, stale := openList(t, restarted, "exploited", 0); n != 1 || !stale || time.Since(start) != 0 {
			t.Fatalf("after a restart: %d findings, stale %v after %v, want the kept 1, stale, at once", n, stale, time.Since(start))
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
		if n, stale := openList(t, restarted, "exploited", 0); n != 0 || stale {
			t.Fatalf("after the background pass: %d findings, stale %v, want the new 0", n, stale)
		}
		e.inv.mu.Lock()
		e.inv.ignored = nil
		e.inv.mu.Unlock()
		e.svc.changed(personCtx(t)) // the person's own action: a device back in the lists
		if n, stale := openListIn(personCtx(t), t, restarted, "exploited", 0); n != 1 || stale {
			t.Fatalf("after the person's action: %d findings, stale %v, want the new 1", n, stale)
		}
		synctest.Wait()
	})
}

// Of the lists people opened only the last few stay, for a week after the last opening; another page of one, a search or a severity is
// never kept.
func TestKeptLists_OnlyTheLastListsOpenedStay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		opened := func() (out []string) {
			<-time.After(overviewQuiet)
			synctest.Wait()
			fh.kept.mu.Lock()
			defer fh.kept.mu.Unlock()
			for _, o := range fh.kept.order[len(keptDefaults):] {
				var a listArgs
				if err := json.Unmarshal(o.args, &a); err != nil {
					t.Fatal(err)
				}
				out = append(out, fmt.Sprint(a.F.Layers))
			}
			if got := e.count(`SELECT count(*) FROM fnd_reads_kept`); got != len(keptDefaults)+len(out) {
				t.Errorf("%d kept rows, want the %d defaults and the %d lists opened", got, len(keptDefaults), len(out))
			}
			return out
		}
		openList(t, fh, "exploited", 30)
		if _, err := fh.FindingsGetFindingsFixes(t.Context(), oas.FindingsGetFindingsFixesParams{Q: oas.NewOptString("nas")}); err != nil {
			t.Fatal(err)
		}
		if _, err := fh.FindingsGetFindingsFixes(t.Context(), oas.FindingsGetFindingsFixesParams{Severity: oas.NewOptString("low")}); err != nil {
			t.Fatal(err)
		}
		fh.StartKept(t.Context())
		if got := opened(); got != nil {
			t.Errorf("another page, a search and a severity are kept: %q", got)
		}
		for _, s := range []string{"under_attack", "exploited", "public_exploit", "under_attack", "critical_edge"} { // "exploited" was opened longest ago
			*e.clock = e.clock.Add(time.Minute)
			openList(t, fh, s, 0)
		}
		if got, want := opened(), []string{"[1]", "[3]", "[4]"}; !slices.Equal(got, want) {
			t.Errorf("the lists kept after five openings: %q, want the last three %q", got, want)
		}
		*e.clock = e.clock.Add(keptOpenedFor - time.Hour)
		openList(t, fh, "critical_edge", 0)
		*e.clock = e.clock.Add(2 * time.Hour)
		openList(t, fh, "critical_edge", 0)
		if got, want := opened(), []string{"[4]"}; !slices.Equal(got, want) {
			t.Errorf("the lists kept a week later: %q, want only the one opened since %q", got, want)
		}
	})
}

// A list opened every day stays, whatever its answer: one that did not change for days is still there after a restart. A request that
// ends before its answer leaves nothing: no list kept, no computation running.
func TestKeptLists_AnUnchangedListStaysAnAbandonedRequestLeavesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		gone, cancel := context.WithCancel(t.Context())
		cancel()
		for limit := 1; limit <= 40; limit++ {
			if _, err := fh.FindingsGetFindingsFixes(gone, oas.FindingsGetFindingsFixesParams{Status: oas.NewOptString("exploited"), Limit: oas.NewOptString(strconv.Itoa(limit))}); err == nil {
				t.Fatal("an answer for a request that ended")
			}
		}
		if n := len(fh.kept.order) - len(keptDefaults); n != 0 {
			t.Fatalf("%d lists kept from requests that ended before their answer", n)
		}
		for range 9 {
			openList(t, fh, "exploited", 0)
			<-time.After(overviewQuiet)
			synctest.Wait()
			*e.clock = e.clock.Add(24 * time.Hour)
		}
		restarted := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil)
		restarted.StartKept(t.Context())
		<-time.After(overviewQuiet)
		synctest.Wait()
		e.svc.changed(t.Context()) // a match pass's write: a kept list answers stale, one computed on the request does not
		if n, stale := openList(t, restarted, "exploited", 0); n != 1 || !stale {
			t.Fatalf("a list opened every day for nine days, after a restart: %d findings, stale %v, want the kept 1", n, stale)
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
	})
}

// The kept answers survive a restart (fnd_reads_kept): the first request of a new process gets the kept answer at once, stale, and
// the new one follows; a list state that is not kept is computed on the request at once, never "being prepared". A body written with
// another shape of the answer is not read: that list is prepared again.
func TestKeptLists_KeptAcrossARestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		ignoreSeeded(e)
		restarted := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil) // nothing kept in memory
		start := time.Now()
		if n, stale := mustByDevice(t, restarted); n != 1 || !stale || time.Since(start) != 0 {
			t.Fatalf("after a restart: open %d stale %v after %v, want the kept 1, stale, at once", n, stale, time.Since(start))
		}
		if n, stale, err := byDevice(t, restarted, "CVE-2022-27593"); err != nil || n != 0 || stale {
			t.Fatalf("a search right after a restart: open %d stale %v %v, want it computed on the request", n, stale, err)
		}
		synctest.Wait()
		if n, stale := mustByDevice(t, restarted); n != 0 || stale {
			t.Fatalf("after the background pass: open %d stale %v, want 0", n, stale)
		}
		if got := e.count(`SELECT count(*) FROM fnd_reads_kept`); got != len(keptDefaults) {
			t.Fatalf("%d kept rows, want one per kept list (%d)", got, len(keptDefaults))
		}
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE fnd_reads_kept SET shape = 'another build'`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := byDevice(t, NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil), ""); !preparing(err) {
			t.Fatalf("a kept body of another shape: %v, want the list prepared again", err)
		}
		synctest.Wait()
	})
}

// A failed computation is tried again after a growing wait, not at every write, and when the wait is over though nothing else happens;
// after keptFailures in a row a request gets the error, as Home does; a success clears it.
func TestKeptLists_FailuresWaitLongerThenSaySo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		entry := fh.kept.order[0]
		failures := func() int {
			fh.kept.mu.Lock()
			defer fh.kept.mu.Unlock()
			return entry.failures
		}
		waitOver := func() { // the wait of the last failure is over (it doubles from keptBackoff)
			<-time.After(keptBackoff << (failures() - 1))
			synctest.Wait()
		}
		e.inv.mu.Lock()
		e.inv.ignoredErr = errors.New("the inventory cannot be read")
		e.inv.mu.Unlock()
		e.svc.changed(t.Context()) // a write of the system, then the quiet the background waits for
		<-time.After(overviewQuiet)
		synctest.Wait()
		if n := failures(); n != 1 {
			t.Fatalf("after one pass: %d failures, want 1", n)
		}
		if n, stale := mustByDevice(t, fh); n != 1 || !stale {
			t.Fatalf("one failure: open %d stale %v, want the kept 1, stale", n, stale)
		}
		e.svc.changed(t.Context()) // within the wait: not tried again
		<-time.After(2 * overviewQuiet)
		synctest.Wait()
		if n := failures(); n != 1 {
			t.Fatalf("within the wait: %d failures, want still 1", n)
		}
		for range keptFailures - 1 { // no write: the box tries again when each wait is over
			waitOver()
		}
		if n := failures(); n != keptFailures {
			t.Fatalf("after the waits: %d failures, want %d", n, keptFailures)
		}
		if _, _, err := byDevice(t, fh, ""); err == nil {
			t.Fatalf("after %d failures in a row a request still gets the kept answer, want the error", keptFailures)
		}
		e.inv.mu.Lock()
		e.inv.ignoredErr = nil
		e.inv.mu.Unlock()
		waitOver()
		if n, stale := mustByDevice(t, fh); n != 1 || stale || failures() != 0 {
			t.Fatalf("after a success: open %d stale %v failures %d, want 1, current, none", n, stale, failures())
		}
	})
}

// A kept list the box never computed whose computation fails is not computed again at every request (the page asks every few
// seconds): it waits like any failure, and after keptFailures in a row the request gets the error instead of "being prepared".
func TestKeptLists_AListNeverKeptThatFailsSaysSo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		e.inv.mu.Lock()
		e.inv.ignoredErr = errors.New("the inventory cannot be read")
		e.inv.mu.Unlock()
		entry := fh.kept.order[0]
		failures := func() int {
			fh.kept.mu.Lock()
			defer fh.kept.mu.Unlock()
			return entry.failures
		}
		if _, _, err := byDevice(t, fh, ""); !preparing(err) {
			t.Fatalf("the first request: %v, want preparing", err)
		}
		synctest.Wait()
		for range 3 { // the page asks again within the wait
			if _, _, err := byDevice(t, fh, ""); !preparing(err) {
				t.Fatalf("within the wait: %v, want preparing", err)
			}
			synctest.Wait()
		}
		if n := failures(); n != 1 {
			t.Fatalf("the requests within the wait computed it again: %d failures, want 1", n)
		}
		for range keptFailures - 1 { // each wait doubles from keptBackoff
			<-time.After(keptBackoff << (failures() - 1))
			synctest.Wait()
		}
		if _, _, err := byDevice(t, fh, ""); err == nil || preparing(err) {
			t.Fatalf("after %d failures in a row: %v, want the error", keptFailures, err)
		}
		e.inv.mu.Lock()
		e.inv.ignoredErr = nil
		e.inv.mu.Unlock()
		<-time.After(keptBackoff << (failures() - 1))
		synctest.Wait()
		if n, stale := mustByDevice(t, fh); n != 1 || stale {
			t.Fatalf("after a success: open %d stale %v, want 1", n, stale)
		}
	})
}

// Right after a restart a person's own action still shows at once: the answer read back from disk is not served for it.
func TestKeptLists_APersonsActionRightAfterARestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		restarted := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil)
		restarted.StartKept(t.Context()) // reads the kept answers back
		ignoreSeeded(e)
		e.svc.changed(personCtx(t))
		if n, stale := mustByDeviceIn(personCtx(t), t, restarted); n != 0 || stale {
			t.Fatalf("a person's action right after a restart: open %d stale %v, want the new 0", n, stale)
		}
		synctest.Wait()
	})
}

// holdInv holds the first read of the ignored devices until hold closes, with what it read before: a computation that started first,
// on the older state, ends last.
type holdInv struct {
	*fakeInv
	hold  chan struct{}
	first bool
}

func (h *holdInv) IgnoredIDs(ctx context.Context) ([]string, error) {
	h.mu.Lock()
	wait := h.first
	h.first = false
	h.mu.Unlock()
	ids, err := h.fakeInv.IgnoredIDs(ctx)
	if wait {
		<-h.hold
	}
	return ids, err
}

// A computation that started earlier and ends later never replaces the answer of one that started after it.
func TestKeptLists_AnOlderComputationNeverReplacesANewerAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		hold := make(chan struct{})
		e.svc.cfg.Inventory = &holdInv{fakeInv: e.inv, hold: hold, first: true}
		fh.kept.mu.Lock()
		older := fh.kept.flightLocked(t.Context(), fh.kept.order[0], fh.kept.stateNow(ReadState{}))
		fh.kept.mu.Unlock()
		synctest.Wait() // it waits in the inventory, having read the findings as they were
		ignoreSeeded(e)
		e.svc.changed(personCtx(t))
		if n, stale := mustByDeviceIn(personCtx(t), t, fh); n != 0 || stale {
			t.Fatalf("the newer computation: open %d stale %v, want 0", n, stale)
		}
		close(hold)
		<-older.done
		if n, stale := mustByDevice(t, fh); n != 0 || stale {
			t.Fatalf("after the older computation ended: open %d stale %v, want the newer 0 kept", n, stale)
		}
	})
}

// gateInv holds every read of the ignored devices while the gate is shut, and counts those held: the computations of a list under way.
type gateInv struct {
	*fakeInv
	gate       chan struct{}
	held, most atomic.Int32
}

func (g *gateInv) IgnoredIDs(ctx context.Context) ([]string, error) {
	n := g.held.Add(1)
	for m := g.most.Load(); n > m && !g.most.CompareAndSwap(m, n); m = g.most.Load() {
	}
	<-g.gate
	g.held.Add(-1)
	return g.fakeInv.IgnoredIDs(ctx)
}

// While a pass writes device after device, or people act one after another, the requests that must show a person's change share a
// computation: each used to start its own, all at once, and everyone waited for all of them.
func TestKeptLists_RequestsShareAComputation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		ignoreSeeded(e)
		inv := &gateInv{fakeInv: e.inv, gate: make(chan struct{})}
		e.svc.cfg.Inventory = inv
		const asks = 30
		answers := make(chan string, 2*asks)
		ask := func(ctx context.Context) {
			go func() {
				n, _, err := byDeviceIn(ctx, fh, "")
				answers <- fmt.Sprint(n, err)
			}()
			synctest.Wait()
		}
		e.svc.changed(personCtx(t)) // the person's own action
		for range asks {
			e.svc.changed(t.Context()) // the pass's next write
			ask(personCtx(t))
		}
		if n := inv.most.Load(); n != 1 {
			t.Errorf("%d requests after one action, a write of the pass before each: %d computations at once, want 1", asks, n)
		}
		for i := range asks { // people acting one after another, each asking for the list again
			id := fmt.Sprint("u-", i)
			e.svc.changed(asPerson(t, id))
			ask(asPerson(t, id))
		}
		if n := inv.most.Load(); n > keptAtOnce {
			t.Errorf("%d people acting one after another: %d computations at once, want at most %d", asks, n, keptAtOnce)
		}
		<-time.After(overviewMaxWait) // the background waits its turn too
		synctest.Wait()
		if n := inv.most.Load(); n > keptAtOnce {
			t.Errorf("with the background pass: %d computations at once, want at most %d", n, keptAtOnce)
		}
		close(inv.gate)
		for range 2 * asks {
			if a := <-answers; a != "0 <nil>" {
				t.Fatalf("an answer after the person's own action: %s, want the new 0", a)
			}
		}
		<-time.After(overviewMaxWait) // the background computes the pass's last writes
		synctest.Wait()
		if n, stale := mustByDevice(t, fh); n != 0 || stale {
			t.Fatalf("once quiet: open %d stale %v, want 0", n, stale)
		}
	})
}

// An answer that shows the person's own action and not what a pass wrote since is marked stale: the page asks again for the newer one.
func TestKeptLists_AnAnswerOlderThanTheLastWriteIsStale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		ignoreSeeded(e)
		inv := &gateInv{fakeInv: e.inv, gate: make(chan struct{})}
		e.svc.cfg.Inventory = inv
		e.svc.changed(personCtx(t))
		type answer struct {
			n     int
			stale bool
			err   error
		}
		got := make(chan answer)
		go func() {
			n, stale, err := byDeviceIn(personCtx(t), fh, "")
			got <- answer{n, stale, err}
		}()
		synctest.Wait()
		e.svc.changed(t.Context()) // the pass writes while the answer is computed
		close(inv.gate)
		if a := <-got; a != (answer{0, true, nil}) {
			t.Fatalf("%+v, want the person's 0, stale", a)
		}
		synctest.Wait()
	})
}

// The first answer of a list the box never kept is computed once, however often people ask while a pass writes.
func TestKeptLists_AListNeverKeptIsComputedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		inv := &gateInv{fakeInv: e.inv, gate: make(chan struct{})}
		e.svc.cfg.Inventory = inv
		for range 30 {
			if _, _, err := byDevice(t, fh, ""); !preparing(err) {
				t.Fatalf("a list never kept: %v, want 503 findings_preparing", err)
			}
			synctest.Wait()
			e.svc.changed(t.Context())
		}
		if n := inv.most.Load(); n != 1 {
			t.Errorf("30 requests, a write of the pass after each: %d computations at once, want 1", n)
		}
		close(inv.gate)
		synctest.Wait()
		if n, _ := mustByDevice(t, fh); n != 1 {
			t.Fatalf("once computed: open %d, want 1", n)
		}
		<-time.After(overviewMaxWait)
		synctest.Wait()
	})
}

// A list a previous run kept says so too when it cannot be computed any more: served as it is, it would stay on the page for good.
func TestKeptLists_AListReadBackThatKeepsFailingSaysSo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		restarted := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil)
		e.inv.mu.Lock()
		e.inv.ignoredErr = errors.New("the disk is full")
		e.inv.mu.Unlock()
		if n, stale := mustByDevice(t, restarted); n != 1 || !stale {
			t.Fatalf("right after the restart: open %d stale %v, want the kept 1, stale", n, stale)
		}
		<-time.After(time.Hour) // it is tried again and again
		synctest.Wait()
		if n, stale, err := byDevice(t, restarted, ""); err == nil {
			t.Fatalf("after an hour of failures: open %d stale %v and no error, want the error", n, stale)
		}
	})
}

// The service stopping ends the background: a refresher waiting for the writes to be quiet ends at once, and nothing is computed
// after it.
func TestKeptLists_TheServiceStoppingEndsTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _ := keptListsEnv(t)
		service, stop := context.WithCancel(t.Context())
		fh := NewFindingHandlers(service, e.svc, e.inv, e.feeds, nil)
		fh.StartKept(t.Context())
		synctest.Wait()
		ignoreSeeded(e)
		e.svc.changed(t.Context()) // a refresher waits for the writes to be quiet
		synctest.Wait()
		if !fh.kept.running.Load() {
			t.Fatal("no refresher waits after a write")
		}
		stop()
		synctest.Wait()
		if fh.kept.running.Load() {
			t.Fatal("the refresher still runs after the service stopped")
		}
		fh.kept.mu.Lock()
		gen := fh.kept.order[0].state.gen
		fh.kept.mu.Unlock()
		if gen == e.svc.gen.Load() {
			t.Fatal("a list was computed after the service stopped")
		}
	})
}
