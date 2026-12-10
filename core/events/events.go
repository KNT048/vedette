// Package events is how modules tell each other that something happened (feeds.source.fetched, findings.finding.created,
// inventory.asset.discovered, ...). Names are "<module>.<object>.<verb>". There is no global bus: main builds one Bus over the
// database and hands it to the modules.
//
// Delivery rules:
//   - An event is a row of the event log (core_event_log), written in the same transaction as the change it announces (AddTx):
//     a committed change is always announced, a rolled-back one never is. Work that changes nothing in the database announces with
//     Publish, which writes the rows in one short transaction of their own.
//   - Every subscriber reads the log in order on its own goroutine, woken when a transaction that wrote events commits. The
//     publisher never waits for a subscriber, and a slow subscriber delays only itself. Nothing is delivered before Start: main
//     subscribes the readers while it builds the services and starts the bus once every service a handler uses exists.
//   - A commit wakes every subscriber, but a bus reads the log at most logReaders at a time (half the reader pool's idle
//     connections), and only for the query: handlers run outside that limit. Twenty reads at once opened and closed a pool
//     connection each, re-parsing the schema every time; the limit cut the CPU of a sample of the wired tests by 48 % (69 % under
//     the race detector).
//   - An event a durable subscriber reads is written in the transaction of the change it announces (AddTx); Publish refuses it, so
//     no change can commit without its event. A change of another database announces from a record of its own that is cleared only
//     once the event is written (at least once).
//   - A subscriber declares how it may miss events. Durable: its place in the log is stored (core_event_cursor), and a row it failed
//     on is handed to it again, after a backoff or a restart, until it succeeds (at least once). A row that can never be read
//     (Permanent) or that keeps failing for skipAfter is given up with an ERROR and counted (the selfcheck shows it). Hint
//     (ReconciledBy): its place is kept in memory only, a failure is logged and the row passed; a job (or the start of the
//     process) rebuilds what the subscriber keeps, so a missed event only delays it.
//   - A durable handler must be safe to run twice for one row: its effect is idempotent (a row keyed by the event), or the one
//     write that makes the effect calls Claim, which moves the subscriber's place in the same transaction.
//   - The data is stored as JSON: a subscriber decodes the field names the publisher documents (Delivery.Decode, or any decoder
//     that reads Event.Data through encoding/json), never a Go type. Fields are only added; a changed meaning is a new event name.
//     Do not put secrets in an event: events are stored and reach logs.
//   - The mark of old news (WithBaseline) and the time of the event travel in the row: the handler's context carries them again.
package events

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/store"
)

// DefaultTimeout bounds one handler call (one Batch call) when the subscriber does not set Timeout.
const DefaultTimeout = time.Minute

// AtStart is the ReconciledBy of a hint whose effect lives in the process (a cache, a wake-up) and is rebuilt when it starts.
const AtStart = "start"

const (
	pageSize       = 200
	maxData        = 256 << 10 // bytes of one event's JSON
	saveEvery      = time.Minute
	skipAfter      = 24 * time.Hour
	backoffFirst   = time.Second
	backoffLongest = 5 * time.Minute
	stopWait       = 10 * time.Second
)

// logReaders is how many reads of the log (a page, a stored place) one bus runs at a time: half the connections the reader pool keeps
// idle, so the reads a commit wakes reuse open connections and leave the rest of the pool to the requests and the handlers.
const logReaders = max(store.ReaderIdleConns/2, 1)

// ErrInvalid is wrapped by Publish and AddTx when the event name is malformed or its data cannot be stored.
var ErrInvalid = errors.New("events: invalid event")

// ErrDurable is wrapped by Publish for an event a durable subscriber reads: such an event is written with AddTx in the transaction of
// the change it announces, so the change and its event commit together.
var ErrDurable = fmt.Errorf("%w: a durable subscriber reads it; write it with AddTx in the transaction of its change", ErrInvalid)

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}\.[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$`)

var subRE = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,63}$`)

// ValidName reports whether name is a well-formed event name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Event is something that happened. A publisher sets Data to a value encoding/json can encode (a struct of its module, documented
// in its CONTRACT); a handler receives it as json.RawMessage.
type Event struct {
	Name string
	Data any
}

// Delivery is one row of the log as a subscriber receives it: Data is json.RawMessage.
type Delivery struct {
	Event
	Seq      int64
	At       time.Time // when the publisher's transaction ran
	Baseline bool      // published under WithBaseline
}

// Decode reads the event's data into v.
func (d Delivery) Decode(v any) error { return Decode(d.Data, v) }

// Decode reads event data, whatever Go value holds it (json.RawMessage from the log, a struct in a test), through its JSON form.
func Decode(data, v any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return Permanent(fmt.Errorf("events: read event data: %w", err))
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return Permanent(fmt.Errorf("events: read event data: %w", err))
	}
	return nil
}

// Handler receives one event. ctx carries the handler's timeout, the event's time (At) and its baseline mark; honour it.
type Handler func(ctx context.Context, e Event) error

// BatchHandler receives the events of one page of the log in order and returns how many of them it finished: on an error the first
// unfinished one is handed again later. Each Delivery carries its time and baseline mark (the context does not).
type BatchHandler func(ctx context.Context, ds []Delivery) (handled int, err error)

// Subscriber is one reader of the log: one goroutine reading Events in order. Exactly one of Durable and ReconciledBy, and exactly
// one of Handle and Batch, are set.
type Subscriber struct {
	Name   string   // unique, stable: a durable subscriber's place is stored under it ("notify", "findings.match")
	Events []string // the event names it reads
	// Durable: every event is handed until the handler succeeds (see the package rules).
	Durable bool
	// ReconciledBy is the job ("<module>/<job>") or AtStart that rebuilds what this hint subscriber keeps when it misses events.
	ReconciledBy string
	Handle       Handler
	Batch        BatchHandler
	Timeout      time.Duration // one call; 0: DefaultTimeout
}

// Permanent marks a handler error that handing the event again cannot fix (data that does not decode): the row is given up at once.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanent{err}
}

type permanent struct{ error }

func (p permanent) Unwrap() error { return p.error }

// Option configures a Bus.
type Option func(*Bus)

// WithClock sets the clock that stamps events (default time.Now).
func WithClock(now func() time.Time) Option {
	return func(b *Bus) {
		if now != nil {
			b.now = now
		}
	}
}

// SettleAfterCommit makes a transaction that wrote events wait, once it committed, until every subscriber handled them (at most limit),
// unless it is a handler's own: the effects of a change are then there when the code that made it goes on. For tests that read those
// effects right after; the box never waits.
func SettleAfterCommit(limit time.Duration) Option {
	return func(b *Bus) { b.settle = limit }
}

// Bus writes events to the log and runs the subscribers.
type Bus struct {
	log    *slog.Logger
	db     *store.DB
	now    func() time.Time
	settle time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu        sync.Mutex
	subs      []*sub
	byName    map[string]*sub
	counts    map[string]int // event name -> subscribers reading it
	durable   map[string]int // event name -> durable subscribers reading it (Publish refuses those names)
	started   bool           // Start was called: a subscriber runs from its Subscribe on
	progress  chan struct{}  // closed and replaced whenever a subscriber moves (Idle)
	lastPrune time.Time

	reads chan struct{} // a token per read of the log running now (logReaders)

	writes atomic.Int64 // transactions the bus itself ran (Writes)
}

type sub struct {
	Subscriber
	names    map[string]bool
	namesCol string
	wake     chan struct{}
	ctx      context.Context // the subscriber's own life, ended by unsubscribe or the bus's end
	cancel   context.CancelFunc
	done     chan struct{}
	unsub    func()
	running  bool // its goroutine was started (b.mu)

	pos     atomic.Int64 // the last row this subscriber is done with
	parked  atomic.Bool  // waiting to be woken: nothing in hand (Idle)
	saved   atomic.Int64 // the stored place (durable); -1 until it is read
	savedAt time.Time

	failSeq   int64     // the row it fails on now, 0 when none
	failSince time.Time // since when every call failed: set by a failure, cleared by a success only (a reader that fails on every row is bounded by time, not per row)
	failNoted bool
	lastErr   string
	backoff   time.Duration
	skips     int // rows given up since the last save
}

// NewBus returns a bus over db whose subscribers live until ctx ends or Stop. log and db must not be nil.
func NewBus(ctx context.Context, log *slog.Logger, db *store.DB, opts ...Option) *Bus {
	if log == nil || db == nil {
		panic("events: NewBus: nil logger or database")
	}
	b := &Bus{log: log, db: db, now: time.Now, byName: map[string]*sub{}, counts: map[string]int{}, durable: map[string]int{}, progress: make(chan struct{}),
		reads: make(chan struct{}, logReaders)}
	for _, o := range opts {
		o(b)
	}
	b.ctx, b.cancel = context.WithCancel(ctx)
	b.lastPrune = b.now()
	return b
}

// Stop ends every subscriber (a handler running is cancelled and its event handed again after the next start) and waits for them, at
// most stopWait. Call it before the database is closed.
func (b *Bus) Stop() {
	b.cancel()
	done := make(chan struct{})
	go func() { b.wg.Wait(); close(done) }()
	t := time.NewTimer(stopWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C: // a handler that ignores its context: its event is handed again after the next start
		b.log.Warn("events: a subscriber did not stop in time", "waited", stopWait)
	}
}

// Subscribe registers s: from then on the events s reads are written to the log, and s runs once the bus is started (at once after
// Start). A malformed subscriber is a programming error and panics. The returned function stops it (safe to call more than once); a
// durable subscriber's place stays stored.
func (b *Bus) Subscribe(s Subscriber) (unsubscribe func()) {
	if err := check(s); err != nil {
		panic("events: Subscribe: " + err.Error())
	}
	if s.Timeout <= 0 {
		s.Timeout = DefaultTimeout
	}
	n := &sub{Subscriber: s, names: map[string]bool{}, wake: make(chan struct{}, 1), done: make(chan struct{})}
	for _, e := range s.Events {
		n.names[e] = true
	}
	n.namesCol = "," + strings.Join(slices.Sorted(func(yield func(string) bool) {
		for e := range n.names {
			if !yield(e) {
				return
			}
		}
	}), ",") + ","
	n.saved.Store(-1)
	if !s.Durable { // a hint reads from now on: what was written before it subscribed is its reconciler's
		var head int64
		if err := b.db.Reader().QueryRowContext(b.ctx, `SELECT coalesce(max(seq), 0) FROM core_event_log`).Scan(&head); err == nil {
			n.pos.Store(head)
		}
	}
	b.mu.Lock()
	if _, dup := b.byName[s.Name]; dup {
		b.mu.Unlock()
		panic(fmt.Sprintf("events: Subscribe: subscriber %q registered twice", s.Name))
	}
	b.byName[s.Name] = n
	b.subs = append(b.subs, n)
	for e := range n.names {
		b.counts[e]++
		if s.Durable {
			b.durable[e]++
		}
	}
	n.ctx, n.cancel = context.WithCancel(b.ctx)
	if b.started {
		b.launch(n)
	}
	b.mu.Unlock()

	var once sync.Once
	n.unsub = func() {
		once.Do(func() {
			n.cancel()
			b.mu.Lock()
			running := n.running
			b.mu.Unlock()
			if running {
				<-n.done
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			delete(b.byName, s.Name)
			b.subs = slices.DeleteFunc(b.subs, func(x *sub) bool { return x == n })
			for e := range n.names {
				if b.counts[e]--; b.counts[e] == 0 {
					delete(b.counts, e)
				}
				if s.Durable {
					if b.durable[e]--; b.durable[e] == 0 {
						delete(b.durable, e)
					}
				}
			}
			b.moved()
		})
	}
	return n.unsub
}

// Start runs every subscriber registered so far, and any later one from its Subscribe. main calls it once, after every service the
// handlers use is built: a durable handler that ran before would find what it needs missing and pass its event as done.
func (b *Bus) Start() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started {
		return
	}
	b.started = true
	for _, n := range b.subs {
		b.launch(n)
	}
}

// launch starts n's goroutine. b.mu is held.
func (b *Bus) launch(n *sub) {
	n.running = true
	b.wg.Add(1)
	go b.run(n.ctx, n)
	select {
	case n.wake <- struct{}{}:
	default: // already woken
	}
}

// Replace subscribes s in the place of the subscriber of the same name, if one is subscribed (a module's service built again on the
// same bus): the one before is stopped first, and a durable s reads on from the stored place.
func (b *Bus) Replace(s Subscriber) (unsubscribe func()) {
	b.mu.Lock()
	old := b.byName[s.Name]
	b.mu.Unlock()
	if old != nil {
		old.unsub()
	}
	return b.Subscribe(s)
}

func check(s Subscriber) error {
	switch {
	case !subRE.MatchString(s.Name):
		return fmt.Errorf("malformed subscriber name %q", s.Name)
	case len(s.Events) == 0:
		return fmt.Errorf("%s reads no event", s.Name)
	case s.Durable == (s.ReconciledBy != ""):
		return fmt.Errorf("%s must be Durable or name what reconciles it (ReconciledBy), not both", s.Name)
	case (s.Handle == nil) == (s.Batch == nil):
		return fmt.Errorf("%s needs exactly one of Handle and Batch", s.Name)
	}
	for _, e := range s.Events {
		if !ValidName(e) {
			return fmt.Errorf("%s: malformed event name %q", s.Name, e)
		}
	}
	return nil
}

// Subscribers lists the subscribers in the order they subscribed (the wiring's meta-test reads it). Handlers are left out.
func (b *Bus) Subscribers() []Subscriber {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Subscriber, len(b.subs))
	for i, s := range b.subs {
		out[i] = Subscriber{Name: s.Name, Events: slices.Clone(s.Events), Durable: s.Durable, ReconciledBy: s.ReconciledBy, Timeout: s.Timeout}
	}
	return out
}

// Writes counts the write transactions the bus ran itself: Publish, the stored places of the subscribers and the cleanup of the log.
func (b *Bus) Writes() int64 { return b.writes.Load() }

func (b *Bus) read(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.counts[name] > 0
}

// AddTx writes e to the log inside tx, a transaction of store.DB.Write on the bus's database; the subscribers are woken once tx
// commits. An event no subscriber reads is not written. The baseline mark of ctx (WithBaseline) is stored with it. A malformed name or
// data that cannot be stored is an error wrapping ErrInvalid; return it so the change rolls back (a test catches it).
func (b *Bus) AddTx(ctx context.Context, tx *sql.Tx, e Event) error {
	if !ValidName(e.Name) {
		return fmt.Errorf("%w: name %q is not <module>.<object>.<verb>", ErrInvalid, e.Name)
	}
	if !b.read(e.Name) {
		return nil
	}
	raw, err := json.Marshal(e.Data)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalid, e.Name, err)
	}
	if len(raw) > maxData {
		return fmt.Errorf("%w: %s: %d bytes of data, at most %d", ErrInvalid, e.Name, len(raw), maxData)
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO core_event_log (name, at, baseline, data) VALUES (?, ?, ?, ?)`,
		e.Name, store.FormatTS(b.now()), IsBaseline(ctx), string(raw))
	if err != nil {
		return fmt.Errorf("events: store %s: %w", e.Name, err)
	}
	b.db.AfterCommit(tx, b.wakeAll)
	if _, handler := ctx.Value(deliveryKey{}).(*delivery); b.settle > 0 && !handler {
		seq, _ := res.LastInsertId()
		b.db.AfterCommit(tx, func() {
			sctx, cancel := context.WithTimeout(store.Detach(ctx), b.settle)
			defer cancel()
			if err := b.handled(sctx, e.Name, seq); err != nil {
				b.log.WarnContext(sctx, "events: the subscribers did not settle", "event", e.Name, "error", err)
			}
		})
	}
	return nil
}

// handled returns once every subscriber that reads name is past seq (SettleAfterCommit).
func (b *Bus) handled(ctx context.Context, name string, seq int64) error {
	for {
		b.mu.Lock()
		ch, done := b.progress, true
		for _, s := range b.subs {
			if s.names[name] && s.pos.Load() < seq {
				done = false
			}
		}
		b.mu.Unlock()
		if done {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return fmt.Errorf("events: waiting for the readers of %s: %w", name, ctx.Err())
		}
	}
}

// Publish writes evs to the log in one transaction of its own, for work that changes nothing in the database itself and events no
// durable subscriber reads (a hint's reconciler covers a lost one). It returns the error of the write: the events are not announced
// then. An event a durable subscriber reads is refused (ErrDurable): write it with AddTx in the transaction of its change.
func (b *Bus) Publish(ctx context.Context, evs ...Event) error { return b.publish(ctx, false, evs) }

// Relay writes evs to the log in one transaction of its own for a change committed in another database (logs.db), where AddTx cannot
// reach: the caller keeps what it has not relayed and calls again until Relay returns nil (at least once; a durable reader may be
// handed the event twice). Events durable subscribers read are taken.
func (b *Bus) Relay(ctx context.Context, evs ...Event) error { return b.publish(ctx, true, evs) }

func (b *Bus) publish(ctx context.Context, relay bool, evs []Event) error {
	var keep []Event
	for _, e := range evs {
		if !ValidName(e.Name) {
			return fmt.Errorf("%w: name %q is not <module>.<object>.<verb>", ErrInvalid, e.Name)
		}
		b.mu.Lock()
		read, durable := b.counts[e.Name] > 0, b.durable[e.Name] > 0
		b.mu.Unlock()
		if durable && !relay {
			return fmt.Errorf("%w: %s", ErrDurable, e.Name)
		}
		if read {
			keep = append(keep, e)
		}
	}
	if len(keep) == 0 {
		return nil
	}
	b.writes.Add(1)
	return b.db.Write(ctx, func(tx *sql.Tx) error {
		for _, e := range keep {
			if err := b.AddTx(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}

func (b *Bus) wakeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.subs {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// moved tells Idle that a subscriber moved. b.mu is held.
func (b *Bus) moved() {
	close(b.progress)
	b.progress = make(chan struct{})
}

func (b *Bus) park(s *sub, parked bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s.parked.Store(parked)
	b.moved()
}

func (b *Bus) advance(s *sub, seq int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if seq > s.pos.Load() {
		s.pos.Store(seq)
		b.moved()
	}
}

// Idle returns once every subscriber is done with every event written before the call, its place stored, and waits to be woken
// (tests wait on it, never on a clock). A durable subscriber that keeps failing holds it until ctx ends.
func (b *Bus) Idle(ctx context.Context) error {
	var head int64
	if err := b.db.Reader().QueryRowContext(ctx, `SELECT coalesce(max(seq), 0) FROM core_event_log`).Scan(&head); err != nil {
		return fmt.Errorf("events: read the log: %w", err)
	}
	for {
		b.mu.Lock()
		ch, idle := b.progress, true
		for _, s := range b.subs {
			if s.pos.Load() < head || !s.parked.Load() {
				idle = false
			}
		}
		b.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return fmt.Errorf("events: waiting for the subscribers: %w", ctx.Err())
		}
	}
}

// WaitFor returns once subscriber name is done with every event written before the call. A reader that must act on the effects of
// another one (the scan module records a new KEV entry once findings matched its devices) waits on it; ctx bounds the wait: give it
// a deadline of its own, as the other reader may be failing.
func (b *Bus) WaitFor(ctx context.Context, name string) error {
	head, err := b.Head(ctx)
	if err != nil {
		return err
	}
	return b.WaitPast(ctx, name, head)
}

// Head is the last event written to the log (0 when none): every event up to it has committed, so work that reads the database after
// the call sees each one's change.
func (b *Bus) Head(ctx context.Context) (int64, error) {
	var head int64
	if err := b.db.Reader().QueryRowContext(ctx, `SELECT coalesce(max(seq), 0) FROM core_event_log`).Scan(&head); err != nil {
		return 0, fmt.Errorf("events: read the log: %w", err)
	}
	return head, nil
}

// Past says whether subscriber name is done with every event up to seq now (WaitPast without the wait); false for no such subscriber.
func (b *Bus) Past(name string, seq int64) bool {
	b.mu.Lock()
	s := b.byName[name]
	b.mu.Unlock()
	return s != nil && s.pos.Load() >= seq
}

// Waiting says whether subscriber name has an event still to handle whose data's member key (a top-level JSON member, "asset_id") is
// one of values and that keep accepts (nil: any): work queued for those things. Events a subscriber has not handled are never pruned,
// so every one is read. false for no such subscriber.
func (b *Bus) Waiting(ctx context.Context, name, key string, values []string, keep func(Delivery) bool) (bool, error) {
	w, err := b.WaitingFor(ctx, name, key, values, keep)
	return len(w) > 0, err
}

// WaitingFor is Waiting by thing, in one read of the log: the values that have such an event.
func (b *Bus) WaitingFor(ctx context.Context, name, key string, values []string, keep func(Delivery) bool) (map[string]bool, error) {
	b.mu.Lock()
	s := b.byName[name]
	b.mu.Unlock()
	if s == nil || len(values) == 0 {
		return nil, nil
	}
	vs, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("events: %w", err)
	}
	done, err := b.readTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	rows, err := b.db.Reader().QueryContext(ctx, `SELECT seq, name, at, baseline, data, json_extract(data, '$.' || ?2) FROM core_event_log
		WHERE seq > ?1 AND json_extract(data, '$.' || ?2) IN (SELECT value FROM json_each(?3)) ORDER BY seq`, s.pos.Load(), key, string(vs))
	if err != nil {
		return nil, fmt.Errorf("events: read the log: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var r Delivery
		var at, data, value string
		if err := rows.Scan(&r.Seq, &r.Name, &at, &r.Baseline, &data, &value); err != nil {
			return nil, fmt.Errorf("events: read the log: %w", err)
		}
		if out[value] || !s.names[r.Name] {
			continue
		}
		r.At, _ = time.Parse(time.RFC3339Nano, at)
		r.Data = json.RawMessage(data)
		if keep == nil || keep(r) {
			out[value] = true
		}
	}
	return out, rows.Err()
}

// WaitPast returns once subscriber name is done with every event up to seq (Seq of a handler's context: the event it runs for).
func (b *Bus) WaitPast(ctx context.Context, name string, head int64) error {
	for {
		b.mu.Lock()
		s, ch := b.byName[name], b.progress
		b.mu.Unlock()
		if s == nil {
			return fmt.Errorf("events: no subscriber %q", name)
		}
		if s.pos.Load() >= head {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return fmt.Errorf("events: waiting for %s: %w", name, ctx.Err())
		}
	}
}

// Redeliver hands every event still in the log to subscriber name again, from its start, without moving its stored place: the
// tests of a durable handler use it to prove that one event handled twice has the effect of one.
func (b *Bus) Redeliver(name string) {
	b.mu.Lock()
	s := b.byName[name]
	b.mu.Unlock()
	if s == nil {
		return
	}
	s.pos.Store(0)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Retire drops the stored place of every durable subscriber not subscribed now (a reader a release removed or renamed), so it no
// longer holds rows in the log. main calls it once the wiring is done.
func (b *Bus) Retire(ctx context.Context) error {
	b.mu.Lock()
	keep := []string{} // "[]", not "null": no subscriber now drops every stored place
	for _, s := range b.subs {
		if s.Durable {
			keep = append(keep, s.Name)
		}
	}
	b.mu.Unlock()
	names, err := json.Marshal(keep)
	if err != nil {
		return fmt.Errorf("events: retire old subscribers: %w", err)
	}
	b.writes.Add(1)
	return b.db.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM core_event_cursor WHERE subscriber NOT IN (SELECT value FROM json_each(?))`, string(names))
		if err != nil {
			return fmt.Errorf("events: retire old subscribers: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			b.log.InfoContext(ctx, "events: dropped the place of subscribers that no longer exist", "count", n)
		}
		return nil
	})
}

type baselineKey struct{}

// WithBaseline marks ctx as work whose events are old news (a first load, a backlog): an event published under it carries the mark
// in the log, and its handlers run under the mark again, so what they cause downstream carries it too. notify tells nothing for it.
func WithBaseline(ctx context.Context) context.Context {
	return context.WithValue(ctx, baselineKey{}, true)
}

// IsBaseline reports whether ctx carries the mark of WithBaseline.
func IsBaseline(ctx context.Context) bool {
	v, _ := ctx.Value(baselineKey{}).(bool)
	return v
}

type deliveryKey struct{}

// delivery is the event a handler runs for, in its context.
type delivery struct {
	b       *Bus
	s       *sub
	seq     int64
	at      time.Time
	claimed atomic.Bool
}

// Seq returns the place in the log of the event the handler of ctx runs for; ok is false outside a handler.
func Seq(ctx context.Context) (seq int64, ok bool) {
	d, ok := ctx.Value(deliveryKey{}).(*delivery)
	if !ok {
		return 0, false
	}
	return d.seq, true
}

// At returns the time of the event the handler of ctx runs for (when its publisher's transaction ran); ok is false outside a handler.
func At(ctx context.Context) (at time.Time, ok bool) {
	d, ok := ctx.Value(deliveryKey{}).(*delivery)
	if !ok {
		return time.Time{}, false
	}
	return d.at, true
}

// Claim is called by a durable handler inside the one write that makes its effect: it moves the subscriber's stored place to this
// event in the same transaction, so the effect and "done" commit together (and the bus needs no write of its own). It answers false
// when the event was already done (handed again): the handler then writes nothing. Outside a durable handler it answers true.
func Claim(ctx context.Context, tx *sql.Tx) (bool, error) {
	d, ok := ctx.Value(deliveryKey{}).(*delivery)
	if !ok || !d.s.Durable {
		return true, nil
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO core_event_cursor (subscriber, seq, names, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (subscriber) DO UPDATE SET seq = excluded.seq, updated_at = excluded.updated_at WHERE core_event_cursor.seq < excluded.seq`,
		d.s.Name, d.seq, d.s.namesCol, store.FormatTS(d.b.now()))
	if err != nil {
		return false, fmt.Errorf("events: claim: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	d.b.db.AfterCommit(tx, func() { d.claimed.Store(true) })
	return true, nil
}

func (b *Bus) run(ctx context.Context, s *sub) {
	defer b.wg.Done()
	defer close(s.done)
	defer b.final(ctx, s)
	for ctx.Err() == nil {
		if s.Durable && s.saved.Load() < 0 {
			if err := b.load(ctx, s); err != nil {
				if !b.pause(ctx, s, err) {
					return
				}
				continue
			}
		}
		more, err := b.step(ctx, s)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if !b.pause(ctx, s, err) {
				return
			}
			continue
		}
		s.backoff = 0
		if more {
			continue
		}
		if !b.wait(ctx, s) {
			return
		}
	}
}

// wait blocks until the subscriber is woken. A durable subscriber whose place moved but is not stored yet stores it when saveEvery
// has passed, so the stored place never lags long behind (the selfcheck reads it).
func (b *Bus) wait(ctx context.Context, s *sub) bool {
	var due <-chan time.Time
	if s.Durable && s.pos.Load() > s.saved.Load() {
		t := time.NewTimer(max(saveEvery-b.now().Sub(s.savedAt), 0))
		defer t.Stop()
		due = t.C
	}
	b.park(s, true)
	defer b.park(s, false)
	select {
	case <-s.wake:
	case <-due:
		if err := b.store(ctx, s, s.pos.Load(), b.now()); err != nil && ctx.Err() == nil {
			b.log.WarnContext(ctx, "events: storing a subscriber's place failed", "subscriber", s.Name, "error", err)
		}
	case <-ctx.Done():
		return false
	}
	return true
}

// pause waits the backoff after a failure; false when ctx ended.
func (b *Bus) pause(ctx context.Context, s *sub, err error) bool {
	s.backoff = min(max(2*s.backoff, backoffFirst), backoffLongest)
	b.log.WarnContext(ctx, "event subscriber failed, trying again", "subscriber", s.Name, "error", err, "retry_in", s.backoff)
	t := time.NewTimer(s.backoff)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// readTurn waits until the bus runs fewer than logReaders reads of the log, or ctx ends; done gives the turn back. A turn covers one
// query and the scan of its rows, never a handler call, so a turn is always given back without waiting for anything else.
func (b *Bus) readTurn(ctx context.Context) (done func(), err error) {
	select {
	case b.reads <- struct{}{}:
		return func() { <-b.reads }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("events: read the log: %w", ctx.Err())
	}
}

func (b *Bus) load(ctx context.Context, s *sub) error {
	var seq int64
	var since sql.NullString
	done, err := b.readTurn(ctx)
	if err != nil {
		return err
	}
	err = b.db.Reader().QueryRowContext(ctx, `SELECT seq, failing_since FROM core_event_cursor WHERE subscriber = ?`, s.Name).Scan(&seq, &since)
	done()
	if errors.Is(err, sql.ErrNoRows) {
		seq, err = 0, nil
	}
	if err != nil {
		return fmt.Errorf("events: read the place of %s: %w", s.Name, err)
	}
	if t, perr := time.Parse(time.RFC3339Nano, since.String); since.Valid && perr == nil {
		s.failSince = t // a failure goes on across a restart: the time bound counts from its start
	}
	s.saved.Store(seq)
	s.savedAt = b.now()
	b.advance(s, seq)
	return nil
}

// page reads the rows after after, in a read turn (readTurn) that ends once the rows are closed.
func (b *Bus) page(ctx context.Context, after int64) ([]Delivery, error) {
	done, err := b.readTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer done() // deferred first, so it runs after rows.Close: the connection is back in the pool before the next read starts
	rows, err := b.db.Reader().QueryContext(ctx, `SELECT seq, name, at, baseline, data FROM core_event_log WHERE seq > ? ORDER BY seq LIMIT ?`, after, pageSize)
	if err != nil {
		return nil, fmt.Errorf("events: read the log: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Delivery
	for rows.Next() {
		var r Delivery
		var at, data string
		if err := rows.Scan(&r.Seq, &r.Name, &at, &r.Baseline, &data); err != nil {
			return nil, fmt.Errorf("events: read the log: %w", err)
		}
		r.At, _ = time.Parse(time.RFC3339Nano, at)
		r.Data = json.RawMessage(data)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("events: read the log: %w", err)
	}
	return out, nil
}

// step reads one page after the subscriber's place and hands it what it reads. more: a full page was read.
func (b *Bus) step(ctx context.Context, s *sub) (more bool, err error) {
	rows, err := b.page(ctx, s.pos.Load())
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, b.save(ctx, s, false)
	}
	var wanted []Delivery
	for _, r := range rows {
		if s.names[r.Name] {
			wanted = append(wanted, r)
		}
	}
	end := rows[len(rows)-1].Seq
	// A batch handler's work is costly to do again after a restart: its place is stored at once. A handler of one event either stores
	// the place in its own write (Claim) or is cheap and idempotent: its place is stored lazily.
	handled := false
	if s.Batch != nil && len(wanted) > 0 {
		n, err := b.callBatch(ctx, s, wanted)
		if n > 0 {
			handled = true
			b.succeeded(s, wanted[n-1].Seq)
		}
		if err != nil && n < len(wanted) {
			if !b.failed(ctx, s, wanted[n], err) {
				return false, errors.Join(err, b.save(ctx, s, true))
			}
			return true, b.save(ctx, s, true) // the failed row was given up: go on after it
		}
	}
	if s.Handle != nil {
		for _, d := range wanted {
			claimed, err := b.callOne(ctx, s, d)
			if claimed && d.Seq > s.saved.Load() {
				s.saved.Store(d.Seq) // its write stored the place
			}
			if err != nil {
				if !b.failed(ctx, s, d, err) {
					return false, errors.Join(err, b.save(ctx, s, false))
				}
				continue
			}
			b.succeeded(s, d.Seq)
		}
	}
	b.advance(s, end)
	return len(rows) == pageSize, b.save(ctx, s, handled)
}

// succeeded moves the subscriber past seq, which its handler finished, and ends its failure.
func (b *Bus) succeeded(s *sub, seq int64) {
	if s.failSeq != 0 && s.failSeq <= seq {
		s.failSeq = 0
	}
	s.failSince = time.Time{}
	b.advance(s, seq)
}

// failed decides about a row a handler failed on: true when it is given up (the subscriber moves past it), false when it is to be
// handed again. A hint gives every failed row up. A row a durable subscriber cannot read (Permanent) is given up at once and ends its
// failure: the row is broken, not the reader. A durable subscriber that has failed on every other call for skipAfter gives the row up,
// and every next row it fails on at once, until a call succeeds or a row is given up as unreadable: a reader broken for good holds the
// log for skipAfter, not a row per skipAfter.
func (b *Bus) failed(ctx context.Context, s *sub, d Delivery, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if !s.Durable {
		b.log.WarnContext(ctx, "event handler failed", "subscriber", s.Name, "event", d.Name, "error", err)
		b.advance(s, d.Seq)
		return true
	}
	now := b.now()
	var p permanent
	if errors.As(err, &p) { // the event cannot be read: the reader is not failing, the row is. Given up at once, the reader's failure ends.
		b.log.ErrorContext(ctx, "event given up: the subscriber cannot read it", "subscriber", s.Name, "event", d.Name, "seq", d.Seq, "error", err)
		s.skips++
		s.failSeq, s.failSince = 0, time.Time{}
		b.advance(s, d.Seq)
		return true
	}
	if s.failSince.IsZero() {
		s.failSince = now
	}
	if s.failSeq != d.Seq {
		s.failSeq, s.failNoted = d.Seq, false
	}
	if now.Sub(s.failSince) < skipAfter {
		s.lastErr = err.Error()
		return false
	}
	b.log.ErrorContext(ctx, "event given up: the subscriber could not handle it", "subscriber", s.Name, "event", d.Name, "seq", d.Seq, "error", err,
		"failing_for", now.Sub(s.failSince).Round(time.Second))
	s.skips++
	s.failSeq, s.failNoted = 0, false
	b.advance(s, d.Seq)
	return true
}

func (b *Bus) handlerCtx(ctx context.Context, s *sub) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.Timeout)
}

func (b *Bus) callOne(ctx context.Context, s *sub, d Delivery) (claimed bool, err error) {
	hctx, cancel := b.handlerCtx(ctx, s)
	defer cancel()
	dl := &delivery{b: b, s: s, seq: d.Seq, at: d.At}
	hctx = context.WithValue(hctx, deliveryKey{}, dl)
	if d.Baseline {
		hctx = WithBaseline(hctx)
	}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("event handler panicked: %v", p)
		}
		claimed = dl.claimed.Load()
	}()
	return false, s.Handle(hctx, d.Event)
}

func (b *Bus) callBatch(ctx context.Context, s *sub, ds []Delivery) (n int, err error) {
	hctx, cancel := b.handlerCtx(ctx, s)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("event handler panicked: %v", p)
		}
		n = min(max(n, 0), len(ds))
	}()
	return s.Batch(hctx, ds)
}

// save stores a durable subscriber's place: at once when it handled events (a restart must not hand them again) or when a failure or a
// given-up row is to be recorded, else at most once per saveEvery (rows it does not read only hold the log's cleanup back). The same
// write cleans the log up to the slowest subscriber, at most once per saveEvery.
func (b *Bus) save(ctx context.Context, s *sub, handled bool) error {
	if !s.Durable {
		return b.pruneDue(ctx)
	}
	pos, now := s.pos.Load(), b.now()
	ahead := pos > s.saved.Load()
	switch {
	case s.skips > 0, // a row given up is recorded at once
		!s.failSince.IsZero() && !s.failNoted, // so is the start of a failure
		s.failSince.IsZero() && s.failNoted,   // and its end
		ahead && (handled || now.Sub(s.savedAt) >= saveEvery):
		return b.store(ctx, s, pos, now)
	case ahead:
		return nil // stored lazily (wait)
	}
	return b.pruneDue(ctx)
}

func (b *Bus) store(ctx context.Context, s *sub, pos int64, now time.Time) error {
	var since, lastErr any
	if !s.failSince.IsZero() {
		msg := s.lastErr
		if len(msg) > 500 {
			msg = msg[:500]
		}
		since, lastErr = store.FormatTS(s.failSince), strings.ToValidUTF8(msg, "")
	}
	skips := s.skips
	prune, upto := b.pruneTarget(now, s, pos)
	b.writes.Add(1)
	err := b.db.Write(ctx, func(tx *sql.Tx) error {
		var skippedAt any
		if skips > 0 {
			skippedAt = store.FormatTS(now)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_event_cursor (subscriber, seq, names, failing_since, last_error, skipped, skipped_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (subscriber) DO UPDATE SET seq = max(core_event_cursor.seq, excluded.seq), names = excluded.names,
				failing_since = excluded.failing_since, last_error = excluded.last_error, skipped = core_event_cursor.skipped + excluded.skipped,
				skipped_at = coalesce(excluded.skipped_at, core_event_cursor.skipped_at), updated_at = excluded.updated_at`,
			s.Name, pos, s.namesCol, since, lastErr, skips, skippedAt, store.FormatTS(now)); err != nil {
			return fmt.Errorf("events: store the place of %s: %w", s.Name, err)
		}
		if prune {
			if _, err := tx.ExecContext(ctx, pruneSQL, upto, upto); err != nil {
				return fmt.Errorf("events: clean the log: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		if prune {
			b.mu.Lock()
			b.lastPrune = time.Time{}
			b.mu.Unlock()
		}
		return err
	}
	if pos > s.saved.Load() {
		s.saved.Store(pos)
	}
	s.savedAt, s.skips = now, s.skips-skips
	s.failNoted = !s.failSince.IsZero()
	return nil
}

// pruneSQL cleans the log up to a row, never past the stored place of any durable reader, also one not subscribed (yet) in this
// process: a reader is subscribed after the start's first writes, and an old one's place stays until Retire.
const pruneSQL = `DELETE FROM core_event_log WHERE seq <= min(?, coalesce((SELECT min(seq) FROM core_event_cursor), ?))`

// pruneTarget says whether the log is due for cleanup and up to which row: the slowest subscriber's place (a durable one's stored
// place, a hint's place in memory; pos stands for s's place about to be stored). It claims the cleanup (lastPrune).
func (b *Bus) pruneTarget(now time.Time, s *sub, pos int64) (bool, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.lastPrune) < saveEvery || len(b.subs) == 0 {
		return false, 0
	}
	upto := int64(-1)
	for _, x := range b.subs {
		p := x.pos.Load()
		if x.Durable {
			p = x.saved.Load()
			if x == s {
				p = pos
			}
		}
		if p < 0 {
			return false, 0
		}
		if upto < 0 || p < upto {
			upto = p
		}
	}
	b.lastPrune = now
	return upto > 0, upto
}

// pruneDue cleans the log in a write of its own when it is due and nothing else is written (a quiet box whose subscribers are done).
func (b *Bus) pruneDue(ctx context.Context) error {
	prune, upto := b.pruneTarget(b.now(), nil, 0)
	if !prune {
		return nil
	}
	var left int
	if err := b.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM core_event_log WHERE seq <= ?`, upto).Scan(&left); err != nil || left == 0 {
		return nil //nolint:nilerr // nothing to clean, or the read failed: the next cleanup tries again
	}
	b.writes.Add(1)
	return b.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, pruneSQL, upto, upto)
		return err
	})
}

// final stores a durable subscriber's place once it stops, with a short budget of its own (the bus's context has ended).
func (b *Bus) final(ctx context.Context, s *sub) {
	if !s.Durable || s.saved.Load() < 0 || s.pos.Load() <= s.saved.Load() {
		return
	}
	fctx, cancel := context.WithTimeout(store.Detach(ctx), 2*time.Second)
	defer cancel()
	if err := b.store(fctx, s, s.pos.Load(), b.now()); err != nil {
		b.log.WarnContext(fctx, "events: storing a subscriber's place at stop failed; it reads its last events again at the next start",
			"subscriber", s.Name, "error", err)
	}
}
