package findings

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// openOnHome is Home's open count and whether the answer is a kept one while a newer is computed.
func openOnHome(t *testing.T, fh *FindingHandlers) (int, bool) {
	t.Helper()
	o, err := fh.Overview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return o.Open.Findings, o.Stale
}

// ignoreSeeded ignores the device env.seed made a finding on: Home's open count goes from 1 to 0.
func ignoreSeeded(e *httpEnv) {
	e.inv.mu.Lock()
	e.inv.ignored = map[string]bool{"a-1": true}
	e.inv.mu.Unlock()
}

// After a change of the findings Home answers at once with the kept answer, saying a newer one is being computed; the background
// computes it once the writes are quiet, and the next request has it. A person's request never waits for the computation. An
// answer only older than overviewTTL is renewed the same way without being called stale.
func TestOverview_TheKeptAnswerAtOnceANewOneInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		if n, stale := openOnHome(t, e.fh); n != 1 || stale {
			t.Fatalf("first answer: open %d stale %v, want 1 and computed now", n, stale)
		}
		ignoreSeeded(e)
		e.svc.changed(t.Context()) // as every committed write of the service does
		if n, stale := openOnHome(t, e.fh); n != 1 || !stale {
			t.Fatalf("right after the change: open %d stale %v, want the kept 1, stale", n, stale)
		}
		<-time.After(overviewQuiet / 2) // writes keep coming: the background waits for them to stop
		e.svc.changed(t.Context())
		<-time.After(overviewQuiet / 2)
		synctest.Wait()
		if n, stale := openOnHome(t, e.fh); n != 1 || !stale {
			t.Fatalf("while writes come: open %d stale %v, want the kept answer", n, stale)
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
		if n, stale := openOnHome(t, e.fh); n != 0 || stale {
			t.Fatalf("once the writes are quiet: open %d stale %v, want the new 0", n, stale)
		}
		before, err := e.fh.Overview(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		e.advance(overviewTTL) // other modules' counts: a minute later the kept answer is renewed, not called stale
		if o, err := e.fh.Overview(t.Context()); err != nil || o.Stale || o.GeneratedAt != before.GeneratedAt {
			t.Fatalf("after overviewTTL: stale %v generated %s (%v), want the kept answer as it is", o.Stale, o.GeneratedAt, err)
		}
		synctest.Wait() // a request's wake computes at once, without the quiet wait
		if o, err := e.fh.Overview(t.Context()); err != nil || o.Stale || o.GeneratedAt == before.GeneratedAt {
			t.Fatalf("the answer was not renewed after overviewTTL: generated %s (%v)", o.GeneratedAt, err)
		}
	})
}

// While writes never stop (a match pass), the background computes after overviewMaxWait anyway, and again after the writes that
// came during the computation.
func TestOverview_WritesThatNeverStopWaitAtMostMaxWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		openOnHome(t, e.fh)
		ignoreSeeded(e)
		for range int(overviewMaxWait/time.Second) + 2 {
			e.svc.changed(t.Context())
			<-time.After(time.Second)
		}
		synctest.Wait()
		if n, _ := openOnHome(t, e.fh); n != 0 {
			t.Fatalf("after %v of writes every second: open %d, want the answer computed within overviewMaxWait (0)", overviewMaxWait+2*time.Second, n)
		}
		<-time.After(overviewMaxWait) // the writes stopped: the last ones are counted too
		synctest.Wait()
		if _, stale := openOnHome(t, e.fh); stale {
			t.Fatal("the writes during the computation were not counted in a second one")
		}
	})
}

// A write while the answer is being computed makes the background compute again: the answer it kept does not count that write.
func TestOverview_AWriteDuringTheComputationComputesAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		var runs atomic.Int32
		e.fh.SetHome(HomeSources{Devices: func(ctx context.Context) (int, int, error) {
			if runs.Add(1) == 2 { // the first background computation: a write lands in the middle of it
				e.svc.changed(ctx)
			}
			return 1, 0, nil
		}})
		openOnHome(t, e.fh) // run 1, on the request (SetHome left nothing current)
		e.svc.changed(t.Context())
		<-time.After(overviewQuiet)
		synctest.Wait()
		<-time.After(overviewQuiet)
		synctest.Wait()
		if got := runs.Load(); got != 3 {
			t.Fatalf("computations: %d, want 3 (the request's, the background's, and one more for the write during it)", got)
		}
		if _, stale := openOnHome(t, e.fh); stale {
			t.Fatal("the answer after the second computation is stale")
		}
	})
}

// Nobody looking, nothing computed: a write long after the last request for Home starts no computation; the next request finds the
// answer stale and starts one.
func TestOverview_NobodyLookingNothingComputed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		var runs atomic.Int32
		e.fh.SetHome(HomeSources{Devices: func(context.Context) (int, int, error) { runs.Add(1); return 1, 0, nil }})
		openOnHome(t, e.fh)
		e.advance(overviewWatched + time.Minute)
		ignoreSeeded(e)
		e.svc.changed(t.Context())
		<-time.After(overviewMaxWait)
		synctest.Wait()
		if got := runs.Load(); got != 1 {
			t.Fatalf("computations with nobody looking: %d, want 1 (the first request's only)", got)
		}
		if n, stale := openOnHome(t, e.fh); n != 1 || !stale {
			t.Fatalf("the next request: open %d stale %v, want the kept 1, stale", n, stale)
		}
		synctest.Wait()
		if n, stale := openOnHome(t, e.fh); n != 0 || stale {
			t.Fatalf("after it: open %d stale %v, want 0", n, stale)
		}
	})
}

// A computation that keeps failing is tried again after a growing wait, not at every request; after overviewFailures in a row a
// request gets the error (Home shows it, the nav stops asking), and the first success ends it.
func TestOverview_FailuresWaitLongerThenSaySo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		openOnHome(t, e.fh)
		var runs atomic.Int32
		broken := errors.New("devices unreadable")
		var fail atomic.Bool
		fail.Store(true)
		e.fh.SetHome(HomeSources{Devices: func(context.Context) (int, int, error) {
			runs.Add(1)
			if fail.Load() {
				return 0, 0, broken
			}
			return 1, 0, nil
		}})
		for i := 1; i < overviewFailures; i++ {
			if _, stale := openOnHome(t, e.fh); !stale {
				t.Fatalf("try %d: the kept answer is not marked stale", i)
			}
			synctest.Wait()
			openOnHome(t, e.fh) // within the wait: no new computation
			synctest.Wait()
			if got := runs.Load(); got != int32(i) {
				t.Fatalf("after failure %d and a request within the wait: %d computations, want %d", i, got, i)
			}
			e.advance(overviewBackoff << (i - 1))
		}
		openOnHome(t, e.fh) // failure number overviewFailures
		synctest.Wait()
		if _, err := e.fh.Overview(t.Context()); !errors.Is(err, broken) {
			t.Fatalf("after %d failures in a row: %v, want the error", overviewFailures, err)
		}
		fail.Store(false)
		e.advance(overviewBackoffMax)
		_, _ = e.fh.Overview(t.Context()) // still the error, and a new try in the background
		synctest.Wait()
		if _, err := e.fh.Overview(t.Context()); err != nil {
			t.Fatalf("after a success: %v", err)
		}
	})
}

// After nobody looked for longer than overviewWatched, the kept answer may miss counts other modules feed in (devices, alerts) though
// the findings did not change: it is served as stale, so Home asks again until the renewed one is there.
func TestOverview_AnAnswerNobodyLookedAtForLongIsStale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		openOnHome(t, e.fh)
		e.advance(overviewWatched + time.Minute)
		if _, stale := openOnHome(t, e.fh); !stale {
			t.Fatalf("an answer nobody looked at for %v is not marked stale", overviewWatched+time.Minute)
		}
		synctest.Wait()
		if _, stale := openOnHome(t, e.fh); stale {
			t.Fatal("the renewed answer is still stale")
		}
	})
}

// Notify switched off: a kept answer counted while it was on shows none of its data (INV-23), before the renewal too.
func TestOverview_NotifyOffHidesTheKeptNotifyData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		e.fh.SetHome(HomeSources{
			Alerts: func(context.Context, time.Time) (int, int, int, string, error) { return 3, 0, 0, "", nil },
		})
		if o, err := e.fh.Overview(t.Context()); err != nil || o.Alerts == nil {
			t.Fatalf("with notify on: %+v %v", o, err)
		}
		e.gate.Set(NotifyModule, false)
		if o, err := e.fh.Overview(t.Context()); err != nil || o.Alerts != nil {
			t.Fatalf("notify off, the kept answer: alerts %v (%v), want none", o.Alerts, err)
		}
		synctest.Wait()
	})
}

// The last answer survives a restart (fnd_overview_kept): the first request of a new process gets it at once, stale, and the new one
// follows; a body written with another shape of the answer is not read, the first answer is then computed on the request.
func TestOverview_KeptAcrossARestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		if n, _ := openOnHome(t, e.fh); n != 1 {
			t.Fatalf("first answer: open %d", n)
		}
		ignoreSeeded(e)
		restarted := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil) // nothing kept in memory
		if n, stale := openOnHome(t, restarted); n != 1 || !stale {
			t.Fatalf("after a restart: open %d stale %v, want the kept 1, stale", n, stale)
		}
		synctest.Wait()
		if n, stale := openOnHome(t, restarted); n != 0 || stale {
			t.Fatalf("after the background computation: open %d stale %v, want 0", n, stale)
		}
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE fnd_overview_kept SET shape = 'another build', body = json_set(body, '$.open.findings', 7)`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if n, stale := openOnHome(t, NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil)); n != 0 || stale {
			t.Fatalf("a kept body of another shape: open %d stale %v, want 0 computed now", n, stale)
		}
	})
}

// After an update whose answer has other fields nothing kept can be read: the start computes Home before anyone asks, so nobody waits
// for the whole count. A kept answer that can be read is served as it is; the start computes nothing then.
func TestOverview_TheStartComputesHomeWhenNothingKeptCanBeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		openOnHome(t, e.fh) // kept by this build
		start := func() (*FindingHandlers, *atomic.Int32) {
			fh, runs := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil), &atomic.Int32{}
			fh.SetHome(HomeSources{Devices: func(context.Context) (int, int, error) { runs.Add(1); return 1, 0, nil }})
			fh.StartKept(t.Context())
			synctest.Wait()
			return fh, runs
		}
		if _, runs := start(); runs.Load() != 0 {
			t.Fatalf("a kept answer that can be read: %d computations at the start, want none", runs.Load())
		}
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE fnd_overview_kept SET shape = 'another build'`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		fh, runs := start()
		if runs.Load() != 1 {
			t.Fatalf("nothing kept can be read: %d computations at the start, want 1", runs.Load())
		}
		// a new box finds its devices after its start: the first person gets the start's answer at once, and a newer one is counted
		if n, stale := openOnHome(t, fh); n != 1 || !stale {
			t.Fatalf("the first request: open %d stale %v, want the start's 1, stale", n, stale)
		}
		synctest.Wait()
		if _, stale := openOnHome(t, fh); stale || runs.Load() != 2 {
			t.Fatalf("the next request: stale %v after %d computations, want the newer answer after 2", stale, runs.Load())
		}
	})
}

// A person who opens Home while the start still counts it waits for that count alone: the findings written meanwhile are counted after
// the answer, in the background, not once more in front of the person. The same holds for a write during the person's own count.
func TestOverview_AFirstRequestWaitsForOneCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		source := func() (HomeSources, *atomic.Int32) { // somebody's write lands in the middle of the first count
			runs, counting, wrote := &atomic.Int32{}, make(chan struct{}), make(chan struct{})
			go func() {
				<-counting
				e.svc.changed(t.Context())
				close(wrote)
			}()
			return HomeSources{Devices: func(context.Context) (int, int, error) {
				if runs.Add(1) == 1 {
					close(counting)
					<-wrote
				}
				return 1, 0, nil
			}}, runs
		}
		src, runs := source()
		if err := e.fh.refreshOverview(t.Context(), src); err != nil { // the start's
			t.Fatal(err)
		}
		c, err := e.fh.firstOverview(t.Context(), src) // the request that waited for it
		if err != nil || c.val == nil || runs.Load() != 1 {
			t.Fatalf("the request that waited: %v after %d computations, want the answer of the 1 it waited for", err, runs.Load())
		}

		fh := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil)
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `DELETE FROM fnd_overview_kept`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		src, runs = source()
		fh.SetHome(src)
		if _, stale := openOnHome(t, fh); !stale {
			t.Fatal("a write during the first count: its answer does not hold it and must say so")
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
		if _, stale := openOnHome(t, fh); stale || runs.Load() != 2 {
			t.Fatalf("after it: stale %v after %d computations, want the newer answer after 2", stale, runs.Load())
		}
	})
}

// The service stopping ends Home's background: a refresher waiting for the writes to be quiet ends at once, and nothing is computed
// after it (a stopping core reads no more counts from a closing store).
func TestOverview_TheServiceStoppingEndsTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		service, stop := context.WithCancel(t.Context())
		fh := NewFindingHandlers(service, e.svc, e.inv, e.feeds, nil)
		var runs atomic.Int32
		fh.SetHome(HomeSources{Devices: func(context.Context) (int, int, error) { runs.Add(1); return 1, 0, nil }})
		openOnHome(t, fh) // Home is looked at: its first answer, computed on the request
		ignoreSeeded(e)
		e.svc.changed(t.Context()) // a refresher waits for the writes to be quiet
		synctest.Wait()
		if !fh.refreshing.Load() {
			t.Fatal("no refresher waits after a write while Home is looked at")
		}
		stop()
		synctest.Wait()
		if fh.refreshing.Load() {
			t.Fatal("Home's refresher still runs after the service stopped")
		}
		<-time.After(overviewMaxWait) // longer than any wait for quiet writes
		synctest.Wait()
		if got := runs.Load(); got != 1 {
			t.Fatalf("computations: %d, want 1 (the request's): Home was computed after the service stopped", got)
		}
	})
}

// The alert messages are read at every request: a failure a person marks as seen leaves the kept answer at once.
func TestOverview_ReadsTheAlertsAtEveryRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		failed := 8
		e.fh.SetHome(HomeSources{
			Alerts: func(context.Context, time.Time) (int, int, int, string, error) {
				if failed == 0 {
					return 9, 0, 8, "", nil
				}
				return 9, failed, 0, "2026-11-09T02:00:00.000Z", nil
			},
		})
		o, err := e.fh.Overview(t.Context())
		if err != nil || o.Alerts == nil || o.Alerts.Failed != 8 || o.Alerts.LastFailedAt == nil {
			t.Fatalf("before: %+v %v", o.Alerts, err)
		}
		failed = 0
		if o, err = e.fh.Overview(t.Context()); err != nil || o.Alerts.Failed != 0 || o.Alerts.Seen != 8 || o.Alerts.LastFailedAt != nil {
			t.Fatalf("marked as seen: %+v %v, want 0 failed, 8 seen", o.Alerts, err)
		}
		synctest.Wait()
	})
}
