package events_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
)

const coreMigrations = "../../modules/core/migrations/sqlite"

type env struct {
	t   *testing.T
	db  *store.DB
	bus *events.Bus
}

func newEnv(t *testing.T, opts ...events.Option) *env {
	t.Helper()
	e := newUnstarted(t, opts...)
	e.bus.Start() // the tests' subscribers run from their Subscribe on
	return e
}

// newUnstarted is newEnv before the bus is started, as main has it while it builds the services.
func newUnstarted(t *testing.T, opts ...events.Option) *env {
	t.Helper()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: os.DirFS(coreMigrations)})
	e := &env{t: t, db: db}
	e.bus = events.NewBus(t.Context(), slog.New(slog.DiscardHandler), db, opts...)
	t.Cleanup(e.bus.Stop) // before the database closes
	return e
}

// restart stops the bus and starts a new one over the same database, as a restart of the process does.
func (e *env) restart(opts ...events.Option) {
	e.bus.Stop()
	e.bus = events.NewBus(e.t.Context(), slog.New(slog.DiscardHandler), e.db, opts...)
	e.t.Cleanup(e.bus.Stop)
	e.bus.Start()
}

func (e *env) idle() {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.t.Context(), 72*time.Hour) // in a bubble the fake clock can pass a day of retries
	defer cancel()
	if err := e.bus.Idle(ctx); err != nil {
		e.t.Fatal(err)
	}
}

// advance moves a synctest bubble's clock by d and lets every goroutine run until it waits again.
func advance(d time.Duration) {
	<-time.After(d)
	synctest.Wait()
}

func (e *env) count(q string) int {
	e.t.Helper()
	var n int
	if err := e.db.Reader().QueryRowContext(e.t.Context(), q).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// change writes one change that announces evs, the way a module does: the events in the change's own transaction.
func (e *env) change(evs ...events.Event) error {
	return e.db.Write(e.t.Context(), func(tx *sql.Tx) error {
		for _, ev := range evs {
			if err := e.bus.AddTx(e.t.Context(), tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
}

// seen records what a handler received.
type seen struct {
	mu  sync.Mutex
	got []string
}

func (s *seen) add(x string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, x)
}

func (s *seen) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

func (s *seen) handle(_ context.Context, e events.Event) error {
	var v string
	if err := events.Decode(e.Data, &v); err != nil {
		return err
	}
	s.add(e.Name + ":" + v)
	return nil
}

func ev(name, v string) events.Event { return events.Event{Name: name, Data: v} }

func TestNames(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"core.module.enabled", "findings.finding.status_changed", "auth-oidc.login.failed", "scan.finding.confirmed", "core.os.install_finished"} {
		if !events.ValidName(n) {
			t.Errorf("%q should be valid", n)
		}
	}
	for _, n := range []string{"", "core", "core.module", "core.module.enabled.now", "Core.module.enabled", "core.module.", ".module.enabled", "core.mod ule.enabled", "core.module.1st", "core..enabled", "core.module.en-abled", "-core.module.enabled"} {
		if events.ValidName(n) {
			t.Errorf("%q should be invalid", n)
		}
	}
	e := newEnv(t)
	if err := e.bus.Publish(t.Context(), events.Event{Name: "bad"}); !errors.Is(err, events.ErrInvalid) {
		t.Errorf("Publish(bad name) = %v", err)
	}
	if err := e.change(events.Event{Name: "bad"}); !errors.Is(err, events.ErrInvalid) {
		t.Errorf("AddTx(bad name) = %v", err)
	}
}

func TestSubscribeRefusesASubscriberThatDoesNotSayHowItMayMissEvents(t *testing.T) {
	t.Parallel()
	ok := func(context.Context, events.Event) error { return nil }
	for name, s := range map[string]events.Subscriber{
		"neither durable nor reconciled": {Name: "a", Events: []string{"core.module.enabled"}, Handle: ok},
		"both":                           {Name: "a", Events: []string{"core.module.enabled"}, Durable: true, ReconciledBy: "core/x", Handle: ok},
		"no handler":                     {Name: "a", Events: []string{"core.module.enabled"}, Durable: true},
		"no event":                       {Name: "a", Durable: true, Handle: ok},
		"bad event name":                 {Name: "a", Events: []string{"bad"}, Durable: true, Handle: ok},
		"bad subscriber name":            {Name: "A b", Events: []string{"core.module.enabled"}, Durable: true, Handle: ok},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			defer func() {
				if recover() == nil {
					t.Error("Subscribe did not panic")
				}
			}()
			e.bus.Subscribe(s)
		})
	}
	e := newEnv(t)
	e.bus.Subscribe(events.Subscriber{Name: "a", Events: []string{"core.module.enabled"}, Durable: true, Handle: ok})
	defer func() {
		if recover() == nil {
			t.Error("a second subscriber of the same name did not panic")
		}
	}()
	e.bus.Subscribe(events.Subscriber{Name: "a", Events: []string{"core.module.enabled"}, ReconciledBy: events.AtStart, Handle: ok})
}

// A change that rolls back is never announced; one that commits is, in the order of the log, to the subscribers of its names only.
func TestOnlyACommittedChangeIsAnnouncedInOrder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var a, other seen
	e.bus.Subscribe(events.Subscriber{Name: "a", Events: []string{"core.module.enabled", "core.module.disabled"}, Durable: true, Handle: a.handle})
	e.bus.Subscribe(events.Subscriber{Name: "other", Events: []string{"core.setup.done"}, ReconciledBy: events.AtStart, Handle: other.handle})
	boom := errors.New("boom")
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		if err := e.bus.AddTx(t.Context(), tx, ev("core.module.enabled", "rolled back")); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if err := e.change(ev("core.module.enabled", "feeds"), ev("core.module.disabled", "scan")); err != nil {
		t.Fatal(err)
	}
	if err := e.change(ev("core.module.enabled", "logs"), ev("core.unread.event", "nobody reads it")); err != nil {
		t.Fatal(err)
	}
	e.idle()
	if got, want := a.list(), []string{"core.module.enabled:feeds", "core.module.disabled:scan", "core.module.enabled:logs"}; !slices.Equal(got, want) {
		t.Fatalf("a got %v, want %v", got, want)
	}
	if got := other.list(); len(got) != 0 {
		t.Fatalf("other got %v, want nothing", got)
	}
	if n := e.count(`SELECT count(*) FROM core_event_log WHERE name = 'core.unread.event'`); n != 0 {
		t.Fatalf("an event no subscriber reads was stored (%d rows)", n)
	}
}

// The publisher never waits for a subscriber, and a slow subscriber holds only itself.
func TestASlowSubscriberHoldsNeitherThePublisherNorTheOthers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		const work = time.Hour // the bubble's fake clock
		var fast seen
		e.bus.Subscribe(events.Subscriber{Name: "slow", Events: []string{"core.module.enabled"}, Durable: true, Timeout: 2 * work,
			Handle: func(ctx context.Context, _ events.Event) error {
				select {
				case <-time.After(work):
				case <-ctx.Done():
				}
				return nil
			}})
		e.bus.Subscribe(events.Subscriber{Name: "fast", Events: []string{"core.module.enabled"}, Durable: true, Handle: fast.handle})
		start := time.Now()
		if err := e.change(ev("core.module.enabled", "feeds")); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != 0 {
			t.Fatalf("the change took %v: it waited for a subscriber", took)
		}
		for len(fast.list()) == 0 {
			synctest.Wait()
		}
		if took := time.Since(start); took >= work {
			t.Fatalf("the fast subscriber got the event after %v: the slow one held it", took)
		}
		e.idle()
	})
}

// A durable subscriber is handed an event it failed on again, after a backoff, until it succeeds; the events after it wait for it.
func TestADurableSubscriberIsHandedAFailedEventAgainUntilItSucceeds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		var got seen
		fails := 3
		e.bus.Subscribe(events.Subscriber{Name: "flaky", Events: []string{"core.module.enabled"}, Durable: true,
			Handle: func(ctx context.Context, ev events.Event) error {
				if fails > 0 {
					fails--
					return errors.New("the writer is busy")
				}
				return got.handle(ctx, ev)
			}})
		if err := e.change(ev("core.module.enabled", "one"), ev("core.module.enabled", "two")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := e.count(`SELECT count(*) FROM core_event_cursor WHERE subscriber = 'flaky' AND failing_since IS NOT NULL AND last_error LIKE '%busy%'`); n != 1 {
			t.Fatalf("the failure is not recorded on the subscriber's place (%d rows)", n)
		}
		e.idle()
		if want := []string{"core.module.enabled:one", "core.module.enabled:two"}; !slices.Equal(got.list(), want) {
			t.Fatalf("got %v, want %v", got.list(), want)
		}
		if n := e.count(`SELECT count(*) FROM core_event_cursor WHERE subscriber = 'flaky' AND failing_since IS NULL AND seq = 2`); n != 1 {
			t.Fatal("the place is not stored past both events with the failure cleared")
		}
	})
}

// A durable subscriber goes on after a restart from its stored place: what it finished is not handed again, what was written while
// it was down, or what it was handling when the process stopped, is.
func TestADurableSubscriberGoesOnFromItsPlaceAfterARestart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		var got seen
		block := make(chan struct{})
		sub := events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(ctx context.Context, ev events.Event) error {
			var v string
			_ = events.Decode(ev.Data, &v)
			if v == "stuck" {
				select {
				case <-block:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return got.handle(ctx, ev)
		}}
		e.bus.Subscribe(sub)
		if err := e.change(ev("core.module.enabled", "one"), ev("core.module.enabled", "stuck")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()                                                      // "one" done, "stuck" running
		e.bus.Stop()                                                         // the stop cancels "stuck"
		if err := e.change(ev("core.module.enabled", "three")); err != nil { // written after the stop, before the next start
			t.Fatal(err)
		}
		close(block)
		e.restart()
		e.bus.Subscribe(sub)
		e.idle()
		if want := []string{"core.module.enabled:one", "core.module.enabled:stuck", "core.module.enabled:three"}; !slices.Equal(got.list(), want) {
			t.Fatalf("got %v, want %v", got.list(), want)
		}
	})
}

// An event that cannot be read is given up at once; one that keeps failing is given up after a day. Both are logged and counted,
// and the subscriber goes on with the next one.
func TestAnEventThatCannotBeHandledIsGivenUpAndCounted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		var got seen
		e.bus.Subscribe(events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(ctx context.Context, ev events.Event) error {
			var v string
			if err := events.Decode(ev.Data, &v); err != nil {
				return err // Decode's error is Permanent
			}
			if v == "always fails" {
				return errors.New("a bug")
			}
			return got.handle(ctx, ev)
		}})
		start := time.Now()
		if err := e.change(events.Event{Name: "core.module.enabled", Data: 42}, ev("core.module.enabled", "always fails"), ev("core.module.enabled", "fine")); err != nil {
			t.Fatal(err)
		}
		e.idle()
		if took := time.Since(start); took < 24*time.Hour || took > 25*time.Hour {
			t.Fatalf("the failing event held the subscriber for %v, want a day", took)
		}
		if want := []string{"core.module.enabled:fine"}; !slices.Equal(got.list(), want) {
			t.Fatalf("got %v, want %v", got.list(), want)
		}
		if n := e.count(`SELECT skipped FROM core_event_cursor WHERE subscriber = 'd' AND skipped_at IS NOT NULL AND failing_since IS NULL`); n != 2 {
			t.Fatalf("%d events counted as given up, want 2", n)
		}
	})
}

// Nothing is delivered before Start: main subscribes the readers while it builds the services, and a durable handler run before the
// services it uses exist would pass its event as done. An event written before Start waits for its readers.
func TestNothingIsDeliveredBeforeStart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newUnstarted(t)
		var durable, hint seen
		e.bus.Subscribe(events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: durable.handle})
		e.bus.Subscribe(events.Subscriber{Name: "h", Events: []string{"core.module.enabled"}, ReconciledBy: events.AtStart, Handle: hint.handle})
		if err := e.change(ev("core.module.enabled", "left from before")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(durable.list())+len(hint.list()) != 0 {
			t.Fatalf("handed before Start: %v %v", durable.list(), hint.list())
		}
		e.bus.Start()
		e.bus.Start() // a second call changes nothing
		e.idle()
		if want := []string{"core.module.enabled:left from before"}; !slices.Equal(durable.list(), want) || !slices.Equal(hint.list(), want) {
			t.Fatalf("after Start: %v %v, want %v for both", durable.list(), hint.list(), want)
		}
	})
}

// An event a durable subscriber reads cannot be published on its own: it is written with AddTx in the transaction of the change it
// announces, so the change cannot commit without it, or relayed (Relay) by a module whose change is in another database. Events only
// hints read are published as before.
func TestPublishRefusesAnEventADurableSubscriberReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bus.Subscribe(events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(context.Context, events.Event) error { return nil }})
	e.bus.Subscribe(events.Subscriber{Name: "h", Events: []string{"core.module.disabled"}, ReconciledBy: events.AtStart, Handle: func(context.Context, events.Event) error { return nil }})
	err := e.bus.Publish(t.Context(), ev("core.module.disabled", "x"), ev("core.module.enabled", "x"))
	if !errors.Is(err, events.ErrDurable) || !errors.Is(err, events.ErrInvalid) {
		t.Fatalf("publishing an event a durable subscriber reads: %v, want ErrDurable", err)
	}
	if n := e.count(`SELECT count(*) FROM core_event_log`); n != 0 {
		t.Fatalf("%d rows written by a refused publish, want 0", n)
	}
	if err := e.bus.Publish(t.Context(), ev("core.module.disabled", "x")); err != nil {
		t.Fatal(err)
	}
	if err := e.change(ev("core.module.enabled", "x")); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_event_log`); n != 2 {
		t.Fatalf("%d rows, want the hint's published event and the durable one written in its change", n)
	}
	// a change of another database relays its event, at least once
	if err := e.bus.Relay(t.Context(), ev("core.module.enabled", "from logs.db")); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_event_log`); n != 3 {
		t.Fatalf("%d rows, want the relayed one too", n)
	}
}

// A reader that fails on every event holds the log for a day, not a day per event: once it has failed for a day it gives up each
// event it fails on at once, until one succeeds, so the log is cleaned behind it; its place says since when it fails and what it gave up.
func TestABrokenReaderHoldsTheLogForADayNotADayPerEvent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		var got seen
		var broken atomic.Bool
		broken.Store(true)
		e.bus.Subscribe(events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(ctx context.Context, ev events.Event) error {
			if broken.Load() {
				return errors.New("a bug")
			}
			return got.handle(ctx, ev)
		}})
		start := time.Now()
		if err := e.change(ev("core.module.enabled", "a")); err != nil {
			t.Fatal(err)
		}
		advance(time.Hour)
		if n := e.count(`SELECT count(*) FROM core_event_cursor WHERE subscriber = 'd' AND failing_since IS NOT NULL AND skipped = 0`); n != 1 {
			t.Fatal("an hour of failures is not on the reader's place")
		}
		e.idle() // a is given up after a day
		if took := time.Since(start); took < 24*time.Hour || took > 25*time.Hour {
			t.Fatalf("the first event held the reader for %v, want a day", took)
		}
		later := time.Now()
		for _, v := range []string{"b", "c", "d"} {
			if err := e.change(ev("core.module.enabled", v)); err != nil {
				t.Fatal(err)
			}
		}
		e.idle()
		if took := time.Since(later); took > 10*time.Minute {
			t.Fatalf("the next events held the reader for %v: each waited again", took)
		}
		if n := e.count(`SELECT skipped FROM core_event_cursor WHERE subscriber = 'd' AND failing_since IS NOT NULL`); n != 4 {
			t.Fatalf("%d events given up while it fails, want 4", n)
		}
		broken.Store(false)
		if err := e.change(ev("core.module.enabled", "e")); err != nil {
			t.Fatal(err)
		}
		e.idle()
		if want := []string{"core.module.enabled:e"}; !slices.Equal(got.list(), want) {
			t.Fatalf("got %v, want %v", got.list(), want)
		}
		if n := e.count(`SELECT count(*) FROM core_event_cursor WHERE subscriber = 'd' AND failing_since IS NULL`); n != 1 {
			t.Fatal("a success does not end the failure on the reader's place")
		}
	})
}

// A row that cannot be read is the row's fault, not the reader's: giving it up leaves no failure on the reader's place (no
// events.reader_failing an hour later), and a day later, across a restart, the next row's passing error is retried, not given up.
func TestAnUnreadableRowLeavesNoFailureBehind(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		var got seen
		var busy atomic.Int32
		sub := events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(ctx context.Context, ev events.Event) error {
			var v string
			if err := events.Decode(ev.Data, &v); err != nil {
				return err // Decode's error is Permanent
			}
			if busy.Add(-1) >= 0 {
				return errors.New("the writer is busy")
			}
			return got.handle(ctx, ev)
		}}
		e.bus.Subscribe(sub)
		if err := e.change(events.Event{Name: "core.module.enabled", Data: 42}); err != nil {
			t.Fatal(err)
		}
		e.idle()
		if n := e.count(`SELECT count(*) FROM core_event_cursor WHERE subscriber = 'd' AND skipped = 1 AND failing_since IS NULL`); n != 1 {
			t.Fatal("the unreadable row left a failure on the reader's place, or was not counted")
		}
		advance(25 * time.Hour)
		e.restart()
		e.bus.Subscribe(sub)
		busy.Store(1)
		if err := e.change(ev("core.module.enabled", "next")); err != nil {
			t.Fatal(err)
		}
		e.idle()
		if want := []string{"core.module.enabled:next"}; !slices.Equal(got.list(), want) {
			t.Fatalf("got %v, want %v: a passing error was given up", got.list(), want)
		}
		if n := e.count(`SELECT skipped FROM core_event_cursor WHERE subscriber = 'd' AND failing_since IS NULL`); n != 1 {
			t.Fatalf("%d rows given up, want only the unreadable one", n)
		}
	})
}

// Events an attacker can cause (a trap hit, an intrusion alert) must not grow the log without bound while a durable subscriber is
// stuck: the log is cleaned up to the slowest live subscriber, and a stuck one stops holding it once it gives the event up (a day).
func TestTheLogIsCleanedUpToTheSlowestLiveSubscriber(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		var fast seen
		stuck := true
		e.bus.Subscribe(events.Subscriber{Name: "fast", Events: []string{"honeypot.hit.created"}, Durable: true, Handle: fast.handle})
		e.bus.Subscribe(events.Subscriber{Name: "hint", Events: []string{"honeypot.hit.created"}, ReconciledBy: events.AtStart, Handle: fast.handle})
		e.bus.Subscribe(events.Subscriber{Name: "slow", Events: []string{"honeypot.hit.created", "core.module.enabled"}, Durable: true,
			Handle: func(_ context.Context, ev events.Event) error {
				if ev.Name == "core.module.enabled" && stuck {
					return errors.New("stuck")
				}
				return nil
			}})
		if err := e.change(ev("honeypot.hit.created", "h1"), ev("core.module.enabled", "x")); err != nil { // slow stops at row 2
			t.Fatal(err)
		}
		for i := range 50 {
			if err := e.change(ev("honeypot.hit.created", fmt.Sprint("h", i+2))); err != nil {
				t.Fatal(err)
			}
		}
		advance(2 * time.Minute) // the bubble's clock: past one cleanup period
		if err := e.change(ev("honeypot.hit.created", "wake")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := e.count(`SELECT min(seq) FROM core_event_log`); n != 2 {
			t.Fatalf("the oldest row kept is %d, want 2 (the slow subscriber's first unfinished one)", n)
		}
		advance(25 * time.Hour) // the stuck row is given up
		if err := e.change(ev("honeypot.hit.created", "later")); err != nil {
			t.Fatal(err)
		}
		e.idle()
		advance(2 * time.Minute)
		if err := e.change(ev("honeypot.hit.created", "last")); err != nil {
			t.Fatal(err)
		}
		e.idle()
		advance(2 * time.Minute)
		synctest.Wait()
		if n := e.count(`SELECT count(*) FROM core_event_log`); n > 1 {
			t.Fatalf("%d rows left in the log once every subscriber passed them, want at most the last", n)
		}
	})
}

// The baseline mark and the time of the event travel with it through the log into the handler's context.
func TestTheBaselineMarkAndTheEventsTimeTravelWithIt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 1, 23, 59, 0, 0, time.UTC)
	e := newEnv(t, events.WithClock(func() time.Time { return at }))
	type got struct {
		baseline bool
		at       time.Time
	}
	var mu sync.Mutex
	var gots []got
	e.bus.Subscribe(events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(ctx context.Context, _ events.Event) error {
		a, _ := events.At(ctx)
		mu.Lock()
		gots = append(gots, got{events.IsBaseline(ctx), a})
		mu.Unlock()
		return nil
	}})
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		return e.bus.AddTx(events.WithBaseline(t.Context()), tx, ev("core.module.enabled", "old news"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.change(ev("core.module.enabled", "news")); err != nil {
		t.Fatal(err)
	}
	e.idle()
	mu.Lock()
	defer mu.Unlock()
	if want := []got{{true, at}, {false, at}}; !slices.Equal(gots, want) {
		t.Fatalf("got %v, want %v", gots, want)
	}
}

// A handler that claims the event in its own write stores the subscriber's place there: the bus writes nothing of its own, and the
// event handed again (Redeliver) finds it claimed.
func TestClaimStoresThePlaceInTheHandlersWrite(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.write(`CREATE TABLE tally (n INTEGER NOT NULL)`)
	e.write(`INSERT INTO tally VALUES (0)`)
	e.bus.Subscribe(events.Subscriber{Name: "counter", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(ctx context.Context, _ events.Event) error {
		return e.db.Write(ctx, func(tx *sql.Tx) error {
			first, err := events.Claim(ctx, tx)
			if err != nil || !first {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE tally SET n = n + 1`)
			return err
		})
	}})
	if err := e.change(ev("core.module.enabled", "a"), ev("core.module.enabled", "b")); err != nil {
		t.Fatal(err)
	}
	e.idle()
	before := e.bus.Writes()
	e.bus.Redeliver("counter")
	e.idle()
	if n := e.count(`SELECT n FROM tally`); n != 2 {
		t.Fatalf("tally %d after two events handed twice, want 2", n)
	}
	if n := e.count(`SELECT seq FROM core_event_cursor WHERE subscriber = 'counter'`); n != 2 {
		t.Fatalf("stored place %d, want 2", n)
	}
	if w := e.bus.Writes() - before; w != 0 {
		t.Fatalf("the bus wrote %d times for events its handler claimed, want 0", w)
	}
}

func (e *env) write(q string) {
	e.t.Helper()
	if err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(e.t.Context(), q); return err }); err != nil {
		e.t.Fatal(err)
	}
}

// A hint keeps no place: a failure is logged and passed, and nothing is stored.
func TestAHintPassesAFailedEventAndStoresNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var got seen
	e.bus.Subscribe(events.Subscriber{Name: "h", Events: []string{"core.module.enabled"}, ReconciledBy: "core/x", Handle: func(ctx context.Context, ev events.Event) error {
		var v string
		_ = events.Decode(ev.Data, &v)
		if v == "fails" {
			return errors.New("no")
		}
		return got.handle(ctx, ev)
	}})
	if err := e.change(ev("core.module.enabled", "fails"), ev("core.module.enabled", "next")); err != nil {
		t.Fatal(err)
	}
	e.idle()
	if want := []string{"core.module.enabled:next"}; !slices.Equal(got.list(), want) {
		t.Fatalf("got %v, want %v", got.list(), want)
	}
	if n := e.count(`SELECT count(*) FROM core_event_cursor`); n != 0 {
		t.Fatalf("a hint stored a place (%d rows)", n)
	}
}

// A batch subscriber gets the events of a page together and says how many it finished; its place is stored at once.
func TestABatchSubscriberGetsThePageAndGoesOnFromWhatItFinished(t *testing.T) {
	t.Parallel()
	synctest.Test(t, batchSubscriber)
}

func batchSubscriber(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	var calls [][]string
	failOnce := true
	e.bus.Subscribe(events.Subscriber{Name: "b", Events: []string{"core.module.enabled"}, Durable: true, Batch: func(_ context.Context, ds []events.Delivery) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		var vs []string
		for _, d := range ds {
			var v string
			if err := d.Decode(&v); err != nil {
				return 0, err
			}
			vs = append(vs, v)
		}
		calls = append(calls, vs)
		if failOnce && len(ds) > 1 {
			failOnce = false
			return 1, errors.New("the second one failed")
		}
		return len(ds), nil
	}})
	if err := e.change(ev("core.module.enabled", "a"), ev("core.module.enabled", "b"), ev("core.module.enabled", "c")); err != nil {
		t.Fatal(err)
	}
	e.idle()
	mu.Lock()
	defer mu.Unlock()
	if want := [][]string{{"a", "b", "c"}, {"b", "c"}}; !slices.EqualFunc(calls, want, slices.Equal) {
		t.Fatalf("calls %v, want %v", calls, want)
	}
	if n := e.count(`SELECT seq FROM core_event_cursor WHERE subscriber = 'b'`); n != 3 {
		t.Fatalf("stored place %d, want 3", n)
	}
}

// Data a subscriber could not read back is refused in the publisher's transaction, so a test of the publisher catches it.
func TestDataThatCannotBeStoredIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bus.Subscribe(events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: func(context.Context, events.Event) error { return nil }})
	for name, data := range map[string]any{"too large": strings.Repeat("x", 300<<10), "not JSON": func() {}} {
		if err := e.change(events.Event{Name: "core.module.enabled", Data: data}); !errors.Is(err, events.ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if n := e.count(`SELECT count(*) FROM core_event_log`); n != 0 {
		t.Fatalf("%d rows stored", n)
	}
}

// Retire drops the place of a subscriber that no longer exists, so it no longer holds the log.
func TestRetireDropsThePlaceOfASubscriberThatIsGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	nop := func(context.Context, events.Event) error { return nil }
	e.bus.Subscribe(events.Subscriber{Name: "old", Events: []string{"core.module.enabled"}, Durable: true, Handle: nop})
	if err := e.change(ev("core.module.enabled", "a")); err != nil {
		t.Fatal(err)
	}
	e.idle()
	e.restart()
	e.bus.Subscribe(events.Subscriber{Name: "new", Events: []string{"core.module.enabled"}, Durable: true, Handle: nop})
	e.idle()
	if err := e.bus.Retire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_event_cursor WHERE subscriber = 'old'`); n != 0 {
		t.Fatal("the place of the retired subscriber is still stored")
	}
}

// A commit wakes every subscriber, yet their reads of the log reuse the reader pool's idle connections: none is opened for the burst
// and closed again (each such open parses the whole schema), and every subscriber still handles every event.
func TestACommitOpensNoReaderConnectionBeyondTheIdleOnes(t *testing.T) {
	t.Parallel()
	e := newUnstarted(t)
	const subscribers, commits = 20, 30
	var handled [subscribers]atomic.Int64
	for i := range subscribers {
		s := events.Subscriber{Name: fmt.Sprintf("reader-%d", i), Events: []string{"core.module.enabled"}}
		if i%2 == 0 {
			s.Durable = true
		} else {
			s.ReconciledBy = events.AtStart
		}
		if i%5 == 0 {
			s.Batch = func(_ context.Context, ds []events.Delivery) (int, error) {
				handled[i].Add(int64(len(ds)))
				return len(ds), nil
			}
		} else {
			s.Handle = func(context.Context, events.Event) error {
				handled[i].Add(1)
				return nil
			}
		}
		e.bus.Subscribe(s)
	}
	before := e.db.Reader().Stats().MaxIdleClosed
	e.bus.Start() // every durable subscriber reads its stored place at once
	e.idle()
	for i := range commits {
		if err := e.change(ev("core.module.enabled", fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
		e.idle()
	}
	if closed := e.db.Reader().Stats().MaxIdleClosed - before; closed != 0 {
		t.Errorf("%d reader connections were opened beyond the idle ones and closed again", closed)
	}
	for i := range handled {
		if n := handled[i].Load(); n != commits {
			t.Errorf("reader-%d handled %d events, want %d", i, n, commits)
		}
	}
}

// A subscriber waiting for its turn to read the log ends when it is stopped: by its unsubscribe, or by the end of the bus.
func TestASubscriberStoppedWhileWaitingForAReadEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t)
		release := events.HoldReads(e.bus)
		defer release()
		var calls atomic.Int64
		nop := func(context.Context, events.Event) error { calls.Add(1); return nil }
		unsubscribe := e.bus.Subscribe(events.Subscriber{Name: "durable", Events: []string{"core.module.enabled"}, Durable: true, Handle: nop})
		e.bus.Subscribe(events.Subscriber{Name: "hint", Events: []string{"core.module.enabled"}, ReconciledBy: events.AtStart, Handle: nop})
		if err := e.change(ev("core.module.enabled", "a")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // both wait for a turn: the durable one to read its stored place, the hint one to read a page
		start := time.Now()
		unsubscribe() // returns once its goroutine ended
		e.bus.Stop()  // returns once every goroutine ended, or after stopWait on the bubble's clock
		if took := time.Since(start); took != 0 {
			t.Fatalf("stopping took %v: a subscriber kept waiting for its turn", took)
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("%d handler calls while every read turn was taken", n)
		}
	})
}

// Waiting finds the work a subscriber still has for some things (events whose data names them, by a member), Past its
// place, Head the log's end; once handled, nothing waits.
func TestWaitingIsTheWorkASubscriberStillHasForSomeThings(t *testing.T) {
	t.Parallel()
	e := newUnstarted(t)
	var got seen
	e.bus.Subscribe(events.Subscriber{Name: "d", Events: []string{"core.module.enabled"}, Durable: true, Handle: got.handle})
	type item struct {
		ID   string `json:"id"`
		Keep bool   `json:"keep"`
	}
	if err := e.change(events.Event{Name: "core.module.enabled", Data: item{ID: "a", Keep: false}}, events.Event{Name: "core.module.enabled", Data: item{ID: "b", Keep: true}}); err != nil {
		t.Fatal(err)
	}
	kept := func(d events.Delivery) bool {
		var it item
		return d.Decode(&it) == nil && it.Keep
	}
	waiting := func(values []string, keep func(events.Delivery) bool) bool {
		t.Helper()
		w, err := e.bus.Waiting(t.Context(), "d", "id", values, keep)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if !waiting([]string{"a"}, nil) || waiting([]string{"a"}, kept) || !waiting([]string{"b", "c"}, kept) || waiting([]string{"c"}, nil) {
		t.Fatal("Waiting does not find the events still to handle by thing and filter")
	}
	if w, err := e.bus.Waiting(t.Context(), "nobody", "id", []string{"a"}, nil); err != nil || w {
		t.Fatalf("no such subscriber: %v %v", w, err)
	}
	head, err := e.bus.Head(t.Context())
	if err != nil || head < 2 || e.bus.Past("d", head) {
		t.Fatalf("head %d %v, past before Start", head, err)
	}
	e.bus.Start()
	e.idle()
	if waiting([]string{"a", "b"}, nil) || !e.bus.Past("d", head) {
		t.Fatal("handled events still wait")
	}
}
