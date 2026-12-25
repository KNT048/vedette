package findings

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/store"
)

// The Findings page's first lists (By device, By fix, Not decided and Review AI answers, their first page with no filter, and the
// counts beside them, keptDefaults) answer from kept answers, as Home does (overview.go): a person opening the page never waits for
// a computation once the box has one. The page opens on the most urgent status with something in it, a list no default can name: such a
// list (By fix's first page, narrowed by statuses alone) is kept like a default from the first time it is asked for, the last
// keptOpened of them. Every other list state (a search, a severity, a device's or a CVE's page, another page) is computed on the
// request, as it always was (a few hundred milliseconds since the lists read only the entries they show).
//   - Each kept answer is in memory and in fnd_reads_kept (across a restart), and is computed again in the background after every
//     change of the findings (Service.changed: a match pass, a person's action), every pull that moved the feeds (FeedsMoved) and
//     every change of a device the lists show (DevicesChanged), whether or not anyone looks; the writes and device changes once they
//     are quiet (a match pass writes device after device), a pull at once. The new answer replaces the kept one when it is done.
//   - After a person's own action (a write or a device change made in their request) their next request, and after a change of what the
//     AI reads allow (ReadState) every request, computes the answer or waits for a computation started after the change: what the
//     person did shows to them at once. After any other change, another person's among them, the request gets the kept answer at once
//     with stale set, and the page asks again a few seconds later; asking does not hurry the background.
//   - Requests that need a newer answer share one computation, and at most keptAtOnce of a list run at the same time: a pass that
//     writes device after device, or several people at work, never makes each request compute the list for itself.
//   - An answer older than keptTTL (device names and other modules' data it shows) is served as it is and renewed in the background.
//   - A failed computation is tried again after a growing wait; after keptFailures in a row a request gets the error, as Home does.
//   - Only a box that never kept one of these answers (its first start, or a kept body of another build's shape) answers 503
//     findings_preparing for it, with how many are ready, while it is computed; the page says the findings are being prepared in its
//     content area, never blocking the rest of the app. The first answer of a list a page opens on is computed on the request instead.
// The answers are the same functions' answers on the request path (ByDevice, ByFix, Possible, Review): only when they are computed
// changes.

const (
	keptTTL         = 60 * time.Second
	keptTimeout     = 5 * time.Minute // one computation
	keptFailures    = 3
	keptBackoff     = 5 * time.Second
	keptBackoffMax  = 5 * time.Minute
	keptRetry       = 2 // seconds: Retry-After of findings_preparing
	keptPreparingID = "findings_preparing"

	keptAtOnce = 2 // computations of one list at the same time

	keptOpened    = 3                  // the lists people opened that stay kept beside the defaults, the last asked for
	keptOpenedFor = 7 * 24 * time.Hour // how long one nobody asks for stays
)

// ErrPreparing is the answer of a kept list the box never computed yet: done of total kept lists are ready.
type ErrPreparing struct{ Done, Total int }

func (e ErrPreparing) Error() string {
	return fmt.Sprintf("findings: the findings are being prepared (%d of %d lists ready)", e.Done, e.Total)
}

// keptOp is one list: its name in the key, the shape of its answer and how to compute it from the key's arguments. opens says which of
// its states a page opens on beside the defaults (kept from the first time one is asked for); nil: none.
type keptOp struct {
	name, shape string
	compute     func(ctx context.Context, s *Service, args []byte) (any, error)
	opens       func(args []byte) bool
}

func keptOpOf[A, R any](name string, opens func(args []byte) bool, f func(ctx context.Context, s *Service, a A) (R, error)) *keptOp {
	return &keptOp{name: name, shape: shapeOf(reflect.TypeFor[R]()), opens: opens, compute: func(ctx context.Context, s *Service, raw []byte) (any, error) {
		var a A
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		return f(ctx, s, a)
	}}
}

// The arguments of each list: its filter and its page, as the handler parsed them.
type (
	listArgs struct {
		F ListFilter
		P Page
	}
	possibleArgs struct {
		F PossibleFilter
		P Page
	}
	reviewArgs struct {
		F ReviewFilter
		P Page
	}
)

var (
	keptDevices = keptOpOf("devices", nil, func(ctx context.Context, s *Service, a listArgs) (DeviceCards, error) {
		return s.ByDevice(ctx, a.F, a.P)
	})
	keptFixes = keptOpOf("fixes", opensOn, func(ctx context.Context, s *Service, a listArgs) (FixCards, error) {
		return s.ByFix(ctx, a.F, a.P)
	})
	keptPossible = keptOpOf("possible", nil, func(ctx context.Context, s *Service, a possibleArgs) (PossibleList, error) {
		return s.Possible(ctx, a.F, a.P)
	})
	keptReview = keptOpOf("review", nil, func(ctx context.Context, s *Service, a reviewArgs) (ReviewList, error) {
		return s.Review(ctx, a.F, a.P)
	})
)

// opensOn says args are a list a page opens on: a first page narrowed by statuses alone, each named once and in order (one key a list),
// written as this build writes it (a key another build kept may not be).
func opensOn(args []byte) bool {
	var a listArgs
	if json.Unmarshal(args, &a) != nil || a.P.Offset != 0 {
		return false
	}
	same, err := json.Marshal(a)
	for i := 1; i < len(a.F.Layers); i++ {
		if a.F.Layers[i] <= a.F.Layers[i-1] {
			return false
		}
	}
	a.F.Layers = nil
	return err == nil && bytes.Equal(same, args) && reflect.DeepEqual(a.F, ListFilter{})
}

// keptDefault is one list state the Findings page asks for first (web/src/features/findings: ByDevice's first page, how many fixes there
// are, the possible counts and Review total beside them, Not decided and Review AI answers read whole, PAGE_MAX a request).
type keptDefault struct {
	op   *keptOp
	args any
}

var keptDefaults = []keptDefault{
	{keptDevices, listArgs{P: Page{Limit: PageDefault}}},
	{keptPossible, possibleArgs{P: Page{Limit: 1}}},
	{keptReview, reviewArgs{P: Page{Limit: 1}}},
	{keptFixes, listArgs{P: Page{Limit: 1}}},
	{keptPossible, possibleArgs{P: Page{Limit: PageMax}}},
	{keptReview, reviewArgs{P: Page{Limit: PageMax}}},
}

// keptState is what a kept answer was computed under: Service.gen, the changes outside the findings, a person's changes, and what
// the AI reads allow (ReadState, which Possible and Review show).
type keptState struct {
	gen, outside, person uint64
	rs                   ReadState
}

// keptEntry is one kept list's answer.
type keptEntry struct {
	op   *keptOp
	key  string
	args []byte

	body  []byte    // nil: never computed (nor read back)
	state keptState // its state; gen staleGen: read back from fnd_reads_kept
	at    time.Time // when its computation started
	seq   uint64    // the computation it came from: an older one never replaces it
	saved bool      // fnd_reads_kept holds this body

	opened bool      // no default: a list people opened (keptOp.opens)
	asked  time.Time // when an opened one was last asked for

	flight   *keptFlight // the computation started last, while it runs
	running  int         // the computations of it that run
	failures int         // failed computations in a row, the last error and when the next may start
	lastErr  error
	retryAt  time.Time // on the wall clock, as the timer that tries again then
}

// keptFlight is one computation of an entry; the requests and the background that need it wait for the same one.
type keptFlight struct {
	state keptState
	done  chan struct{}
	body  []byte
	err   error
}

// keptReads holds the kept answers and their background computation.
type keptReads struct {
	svc *Service

	mu      sync.Mutex
	m       map[string]*keptEntry // the defaults and the lists people opened, by key
	order   []*keptEntry          // the defaults in keptDefaults' order, then the opened ones; replaced, never changed in place
	outside uint64                // FeedsMoved, DevicesChanged and PublicChanged calls
	person  uint64                // changes made in a person's request
	acted   map[string]uint64     // the last of them each person made, by their id: what their own requests must show
	seq     uint64                // computations started

	once    sync.Once     // fnd_reads_kept read
	started atomic.Bool   // the first request or StartKept: the service's writes start background passes from then on
	asks    atomic.Uint64 // writes, device changes and pulls since the start
	running atomic.Bool   // a refresher runs
	urgent  chan struct{} // a pull or the start: the refresher skips its quiet wait

	base context.Context // the service's life (NewFindingHandlers): the background ends with it

	inline bool // tests of what the lists say: every read computed on the request, nothing kept
}

// life is the context of a computation or refresher that ctx starts: ctx's values and the service's life instead of ctx's, so a
// person leaving the page ends nothing and the service stopping ends it at once.
func (k *keptReads) life(ctx context.Context) context.Context {
	return serviceLife{Context: store.Detach(ctx), base: k.base}
}

// serviceLife has the values of its Context and the deadline, done channel and error of base.
type serviceLife struct {
	context.Context
	base context.Context
}

func (c serviceLife) Deadline() (time.Time, bool) { return c.base.Deadline() }
func (c serviceLife) Done() <-chan struct{}       { return c.base.Done() }
func (c serviceLife) Err() error                  { return c.base.Err() }

func newKeptReads(base context.Context, s *Service) *keptReads {
	k := &keptReads{svc: s, base: base, m: map[string]*keptEntry{}, acted: map[string]uint64{}, urgent: make(chan struct{}, 1)}
	for _, d := range keptDefaults {
		raw, err := json.Marshal(d.args)
		if err != nil {
			panic(err) // the defaults are fixed values
		}
		e := &keptEntry{op: d.op, key: keptKey(d.op, raw), args: raw}
		k.m[e.key] = e
		k.order = append(k.order, e)
	}
	return k
}

func keptKey(op *keptOp, args []byte) string { return op.name + " " + string(args) }

// entry is the kept answer of a list state, nil when it is not kept (yet: opens).
func (k *keptReads) entry(ctx context.Context, key string, opens bool) *keptEntry {
	k.mu.Lock()
	kept := opens || k.m[key] != nil
	k.mu.Unlock()
	if !kept {
		return nil
	}
	k.start(ctx) // a previous run may have kept it
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.m[key]
	if e != nil && e.opened {
		e.asked = k.svc.now()
	}
	return e
}

// onRequest is a list state's answer computed on the request, as every list's that is not kept, and ended with it. A list a page opens
// on is kept from this answer on.
func (k *keptReads) onRequest(ctx context.Context, op *keptOp, args []byte, opens bool) ([]byte, error) {
	var cur keptState
	var seq uint64
	at, partial := k.svc.now(), new(atomic.Bool)
	if opens {
		rs := k.svc.ReadState(ctx)
		k.mu.Lock()
		k.seq++
		cur, seq = k.stateNow(rs), k.seq
		k.mu.Unlock()
		ctx, partial = notePartial(ctx)
	}
	v, err := op.compute(withPublic(ctx, k.publicSource()), k.svc, args)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(v)
	if err != nil || !opens || partial.Load() {
		return body, err
	}
	k.mu.Lock()
	if key := keptKey(op, args); k.m[key] == nil { // not by another request meanwhile
		k.addOpened(&keptEntry{op: op, key: key, args: args, opened: true, asked: at, body: body, state: cur, at: at, seq: seq})
	}
	k.mu.Unlock()
	k.wake(ctx, false) // stored once things are quiet, so a restart has it
	return body, nil
}

// addOpened keeps e, a list a person opened; of more than keptOpened the one asked for longest ago makes room. k.mu is held.
func (k *keptReads) addOpened(e *keptEntry) {
	var opened []*keptEntry
	for _, o := range k.order {
		if o.opened {
			opened = append(opened, o)
		}
	}
	if len(opened) >= keptOpened {
		k.dropOpened(slices.MinFunc(opened, func(a, b *keptEntry) int { return a.asked.Compare(b.asked) }))
	}
	k.m[e.key], k.order = e, append(slices.Clone(k.order), e)
}

// dropOpened forgets e. k.mu is held.
func (k *keptReads) dropOpened(e *keptEntry) {
	delete(k.m, e.key)
	k.order = slices.DeleteFunc(slices.Clone(k.order), func(o *keptEntry) bool { return o == e })
}

// openedOf is the entry of a list a person opened, from the key a previous run kept it under; nil for any other key.
func openedOf(key string) *keptEntry {
	name, args, _ := strings.Cut(key, " ")
	if op := keptFixes; name == op.name && op.opens([]byte(args)) {
		return &keptEntry{op: op, key: key, args: []byte(args), opened: true}
	}
	return nil
}

// start reads what a previous run kept (once), and makes the service's writes start passes from then on.
func (k *keptReads) start(ctx context.Context) {
	k.once.Do(func() {
		k.load(ctx)
		k.started.Store(true)
	})
}

// stateNow is the state an answer computed now is computed under (k.mu held). ReadState is read before the lock: it asks the AI
// module.
func (k *keptReads) stateNow(rs ReadState) keptState {
	return keptState{gen: k.svc.gen.Load(), outside: k.outside, person: k.person, rs: rs}
}

// read is a list state's answer: a kept list's answer as described above (stale: computed before a change, a newer one is coming),
// every other list state's computed now.
func (k *keptReads) read(ctx context.Context, op *keptOp, args any) (body []byte, stale bool, err error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, false, err
	}
	if k.inline {
		body, err = k.onRequest(ctx, op, raw, false)
		return body, false, err
	}
	opens := op.opens != nil && op.opens(raw)
	e := k.entry(ctx, keptKey(op, raw), opens)
	if e == nil {
		body, err = k.onRequest(ctx, op, raw, opens)
		return body, false, err
	}
	rs := k.svc.ReadState(ctx)
	now := k.svc.now()
	k.mu.Lock()
	cur, mine := k.stateNow(rs), k.actedBy(ctx)
	switch {
	case e.body != nil && e.state == cur:
		body, old := e.body, now.Sub(e.at) >= keptTTL || now.Before(e.at)
		k.mu.Unlock()
		if old {
			k.wake(ctx, false)
		}
		return body, false, nil
	case e.body != nil && (e.state.person < mine || e.state.gen != staleGen && e.state.rs != cur.rs):
		// this person's own change (also right after a restart), or what the AI reads allow changed: the answer computed after it
		old := e.body
		f, err := k.flightOf(ctx, e, rs, func(f keptState) bool { return f.person >= mine && f.rs == rs })
		k.mu.Unlock()
		if err != nil {
			return nil, false, err
		}
		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
		k.mu.Lock()
		failures, later := e.failures, k.stateNow(rs) != f.state
		k.mu.Unlock()
		if f.err == nil {
			return f.body, later, nil // later: the system changed something since it started, and a newer answer is coming
		}
		if failures >= keptFailures {
			return nil, false, f.err
		}
		return old, true, nil
	case e.body != nil:
		// the system or another person changed the findings, a pull or a device moved, or a previous run kept it: the kept answer now, the
		// new one in the background
		body, failures, lastErr, before := e.body, e.failures, e.lastErr, e.state.gen == staleGen
		k.mu.Unlock()
		k.wake(ctx, before) // after failures too: the pass tries again once the wait is over
		if failures >= keptFailures {
			return nil, false, fmt.Errorf("findings: %d computations of a list in a row failed: %w", failures, lastErr)
		}
		return body, true, nil
	}
	// never kept: computed in the background, unless the last failure's wait is not over; after keptFailures in a row the error
	failures, lastErr := e.failures, e.lastErr
	if e.running == 0 && !time.Now().Before(e.retryAt) { // any answer is better than none: a running one is waited for, whatever changed since
		k.flightLocked(ctx, e, cur)
	}
	done, total := 0, 0
	for _, d := range k.order {
		if d.opened {
			continue
		}
		if total++; d.body != nil {
			done++
		}
	}
	k.mu.Unlock()
	if failures >= keptFailures {
		return nil, false, fmt.Errorf("findings: %d computations of a list in a row failed: %w", failures, lastErr)
	}
	return nil, false, ErrPreparing{Done: done, Total: total}
}

// actedBy is the last change the person of ctx made (k.person after it), 0 for none. k.mu is held.
func (k *keptReads) actedBy(ctx context.Context) uint64 {
	p, _ := server.PrincipalFrom(ctx)
	return k.acted[p.ID]
}

// personChanged counts a change made in a person's request; a change of the system counts nothing here. k.mu is held.
func (k *keptReads) personChanged(ctx context.Context) {
	if p, ok := server.PrincipalFrom(ctx); ok {
		k.person++
		k.acted[p.ID] = k.person
	}
}

// flightOf is a computation of e whose state will do: the one started last when it does, else a new one under the state now, once fewer
// than keptAtOnce run. k.mu is held, and let go while it waits.
func (k *keptReads) flightOf(ctx context.Context, e *keptEntry, rs ReadState, will func(keptState) bool) (*keptFlight, error) {
	for {
		f := e.flight
		if f != nil && will(f.state) {
			return f, nil
		}
		if f == nil || e.running < keptAtOnce { // nil: the last one ended, so fewer run
			return k.flightLocked(ctx, e, k.stateNow(rs)), nil
		}
		k.mu.Unlock()
		select {
		case <-f.done:
			k.mu.Lock()
		case <-ctx.Done():
			k.mu.Lock()
			return nil, ctx.Err()
		}
	}
}

// flightLocked starts a computation of e under cur. It runs apart from the request that started it (a person leaving the page ends
// nothing), within keptTimeout. k.mu is held.
func (k *keptReads) flightLocked(ctx context.Context, e *keptEntry, cur keptState) *keptFlight {
	k.seq++
	seq, f := k.seq, &keptFlight{state: cur, done: make(chan struct{})}
	e.flight = f
	e.running++
	at := k.svc.now()
	go func() {
		cctx, cancel := context.WithTimeout(k.life(ctx), keptTimeout)
		defer cancel()
		cctx, partial := notePartial(cctx)
		v, err := e.op.compute(withPublic(cctx, k.publicSource()), k.svc, e.args) // one read of the public issues per answer
		var body []byte
		if err == nil {
			body, err = json.Marshal(v)
		}
		k.mu.Lock()
		if err == nil && partial.Load() && e.failures < partialTries {
			body, err = nil, errPartial
		}
		f.body, f.err = body, err
		e.running--
		if e.flight == f {
			e.flight = nil
		}
		switch {
		case err != nil:
			e.failures++
			e.lastErr = err
			// the wait counts from the failure: a computation that hung until its timeout is not tried again at once; it is tried again
			// when the wait is over, though nothing else happens on the box
			wait := min(keptBackoff<<min(e.failures-1, 16), keptBackoffMax)
			e.retryAt = time.Now().Add(wait) // the timer's clock
			if k.base.Err() == nil {
				time.AfterFunc(wait, func() { k.wake(k.life(ctx), true) })
			}
		case seq > e.seq: // an older computation that ends later never replaces a newer answer
			if !bytes.Equal(e.body, body) {
				e.saved = false
			}
			e.body, e.state, e.at, e.seq = body, f.state, at, seq
			e.failures, e.lastErr, e.retryAt = 0, nil, time.Time{}
		}
		k.mu.Unlock()
		if err != nil && k.base.Err() == nil { // the service stopping is no failure to report
			k.svc.cfg.Log.WarnContext(cctx, "findings: computing a kept list failed", "list", e.key, "error", err)
		}
		close(f.done)
	}()
	return f
}

// changed counts a write of the service (Service.changed): a pass once the writes are quiet, from the first request or StartKept on;
// a person's write makes their next request compute its answer.
func (k *keptReads) changed(ctx context.Context) {
	if !k.started.Load() {
		return
	}
	k.mu.Lock()
	k.personChanged(ctx)
	k.mu.Unlock()
	k.asks.Add(1)
	k.wake(ctx, false)
}

// outsideChanged counts a change of what the lists read outside the findings (a pull, a device's name or state): every kept answer is
// computed again; urgent: at once, else once such changes are quiet (a scan changes device after device). A person's change makes their
// next request compute its answer.
func (k *keptReads) outsideChanged(ctx context.Context, urgent bool) {
	k.start(ctx)
	k.mu.Lock()
	k.outside++
	k.personChanged(ctx)
	k.mu.Unlock()
	k.asks.Add(1)
	k.wake(ctx, urgent)
}

// wake makes sure a refresher runs; urgent: without the quiet wait. The refresher outlives the request or write that started it: it
// keeps ctx's values and ends with the service (life).
func (k *keptReads) wake(ctx context.Context, urgent bool) {
	if urgent {
		select {
		case k.urgent <- struct{}{}:
		default:
		}
	}
	if k.running.CompareAndSwap(false, true) {
		go k.refresher(k.life(ctx))
	}
}

// refresher waits until no write came for overviewQuiet (at most overviewMaxWait: a match pass writes device after device; a pull
// cuts it short), computes every kept answer that is due, and goes again while writes came meanwhile; then it ends, as it does when the
// service stops.
func (k *keptReads) refresher(base context.Context) {
	for {
		seen, start := k.asks.Load(), time.Now()
	quiet:
		for {
			select {
			case <-k.urgent:
				break quiet
			case <-base.Done():
				k.running.Store(false)
				return
			case <-time.After(overviewQuiet):
			}
			n := k.asks.Load()
			if n == seen || time.Since(start) >= overviewMaxWait {
				break
			}
			seen = n
		}
		seen = k.asks.Load()
		k.pass(base)
		k.running.Store(false)
		// a write after the Store started its own refresher; one between the pass's start and the Store is ours
		if k.asks.Load() == seen || !k.running.CompareAndSwap(false, true) {
			return
		}
	}
}

// pass computes every kept answer that is due (never computed, computed under another state, or older than keptTTL), one after the
// other, except one whose last failure's wait is not over, and writes the new ones to fnd_reads_kept. A list nobody opened for
// keptOpenedFor is kept no more.
func (k *keptReads) pass(ctx context.Context) {
	k.mu.Lock()
	for _, e := range k.order {
		if e.opened && k.svc.now().Sub(e.asked) > keptOpenedFor {
			k.dropOpened(e)
		}
	}
	order := k.order
	k.mu.Unlock()
	for _, e := range order {
		if ctx.Err() != nil { // the service stopped
			return
		}
		rs := k.svc.ReadState(ctx)
		now := k.svc.now()
		k.mu.Lock()
		cur := k.stateNow(rs)
		due := e.body == nil || e.state != cur || now.Sub(e.at) >= keptTTL || now.Before(e.at)
		if !due || time.Now().Before(e.retryAt) {
			k.mu.Unlock()
			continue
		}
		f, err := k.flightOf(ctx, e, rs, func(f keptState) bool { return f == k.stateNow(rs) })
		k.mu.Unlock()
		if err != nil { // the service stopped
			return
		}
		<-f.done
	}
	k.save(ctx)
}

// load reads the answers a previous run kept (once per process). They count as stale: Service.gen is this process's.
func (k *keptReads) load(ctx context.Context) {
	rows, err := k.svc.cfg.DB.Reader().QueryContext(ctx, `SELECT key, shape, body, generated_at FROM fnd_reads_kept ORDER BY generated_at`)
	if err != nil {
		k.svc.cfg.Log.WarnContext(ctx, "findings: reading the kept lists failed", "error", err)
		return
	}
	defer func() { _ = rows.Close() }()
	k.mu.Lock()
	defer k.mu.Unlock()
	for rows.Next() {
		var key, shape, body, gen string
		if err := rows.Scan(&key, &shape, &body, &gen); err != nil {
			k.svc.cfg.Log.WarnContext(ctx, "findings: reading the kept lists failed", "error", err)
			return
		}
		e := k.m[key]
		if e == nil {
			e = openedOf(key)
		}
		at, terr := parseTS(gen)
		if e == nil || shape != e.op.shape || terr != nil || !json.Valid([]byte(body)) || e.body != nil {
			continue
		}
		e.body, e.state, e.at, e.saved = []byte(body), keptState{gen: staleGen}, at, true
		if e.opened { // when it was last asked for is not stored: its week starts again
			e.asked = k.svc.now()
			k.addOpened(e)
		}
	}
	if err := rows.Err(); err != nil {
		k.svc.cfg.Log.WarnContext(ctx, "findings: reading the kept lists failed", "error", err)
	}
}

// save writes the kept answers that changed since the last save to fnd_reads_kept, and removes the rows of any other list state (an
// older build's). It is not a change of the findings (no Service.gen). A failure only costs the next start its quick answers.
func (k *keptReads) save(ctx context.Context) {
	type row struct {
		e                    *keptEntry
		key, shape, body, at string
	}
	k.mu.Lock()
	keys := make([]string, 0, len(k.order))
	var rows []row
	for _, e := range k.order {
		keys = append(keys, e.key)
		if e.body != nil && !e.saved {
			rows = append(rows, row{e, e.key, e.op.shape, string(e.body), store.FormatTS(e.at)})
		}
	}
	k.mu.Unlock()
	all, err := json.Marshal(keys)
	if err == nil {
		err = k.svc.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM fnd_reads_kept WHERE key NOT IN (SELECT value FROM json_each(?))`, string(all)); err != nil {
				return err
			}
			for _, r := range rows {
				if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_reads_kept (key, shape, body, generated_at) VALUES (?, ?, ?, ?)
					ON CONFLICT (key) DO UPDATE SET shape = excluded.shape, body = excluded.body, generated_at = excluded.generated_at`,
					r.key, r.shape, r.body, r.at); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err != nil {
		k.svc.cfg.Log.WarnContext(ctx, "findings: keeping the lists failed", "error", err)
		return
	}
	k.mu.Lock()
	for _, r := range rows {
		if string(r.e.body) == r.body { // not replaced since: what the table holds
			r.e.saved = true
		}
	}
	k.mu.Unlock()
}

// keptRead is a handler's read of a list state: its answer as the response type T, and whether it is stale.
func keptRead[T any, P interface {
	*T
	json.Unmarshaler
}](ctx context.Context, h *FindingHandlers, op *keptOp, args any) (*T, bool, error) {
	h.watchWrites()
	body, stale, err := h.kept.read(ctx, op, args)
	if err != nil {
		var p ErrPreparing
		if errors.As(err, &p) {
			return nil, false, apierr.New(503, keptPreparingID, "Vedette is preparing the findings. This page shows them as soon as they are ready.").
				With("done", p.Done).With("total", p.Total).With("retry_after", keptRetry)
		}
		return nil, false, ToAPIError(err)
	}
	out, err := Into[T, P](json.RawMessage(body))
	return out, stale, err
}

// setPublic registers the public issues' source: every kept answer computed without it is computed again (k.outside), without
// starting anything (the binary calls it at start-up, before any request).
func (k *keptReads) setPublic(src PublicSource) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.svc.setPublicSource(src)
	k.outside++
}

// publicSource is the registered source of the public issues (the service keeps it: its other readers read it too); nil when none.
func (k *keptReads) publicSource() PublicSource { return k.svc.publicSource() }

// PublicChanged says External exposure's public issues changed (a scan wrote them, a person handled or reopened one, an accepted
// risk ran out, a target was deleted, the module was switched on or off): every kept answer is computed again, as after a pull
// (urgent: at once, else once such changes are quiet), and Home's answer is stale and counted again while Home is watched. A
// person's change makes their next request compute its answer, as their own writes of findings do (INV-45).
func (h *FindingHandlers) PublicChanged(ctx context.Context, urgent bool) {
	h.pubGen.Add(1)
	h.kept.outsideChanged(ctx, urgent)
	h.mu.RLock()
	watched := !h.lastAsked.IsZero() && h.svc.now().Sub(h.lastAsked) <= overviewWatched
	h.mu.RUnlock()
	if watched {
		h.wakeRefresher(ctx, !urgent)
	}
}

// FeedsMoved says a pull moved the feeds the lists read (cmd/vedette's warm-reads job, once the feeds' stamps stood still): every
// kept answer is computed again in the background, at once.
func (h *FindingHandlers) FeedsMoved(ctx context.Context) { h.kept.outsideChanged(ctx, true) }

// DevicesChanged says devices the lists show changed outside the findings (inventory's events: added, approved, ignored, edited,
// deleted; no ids: any device): what is kept of them is computed again at the next read (displayKept), and every kept answer once such
// changes are quiet.
func (h *FindingHandlers) DevicesChanged(ctx context.Context, ids ...string) {
	h.svc.display.changed(partChange{all: len(ids) == 0, devices: setOf(ids)})
	h.watchWrites()
	h.kept.outsideChanged(ctx, false)
}

// StartKept reads what a previous run kept and computes the kept answers in the background (at the start, before anyone asks). Home's
// answer is computed then only when none can be read: a new box, or an update whose Overview has other fields (overviewShape), after
// which the first person to open Home would wait for the whole count.
func (h *FindingHandlers) StartKept(ctx context.Context) {
	h.watchWrites()
	h.kept.start(ctx)
	h.kept.wake(ctx, true)
	h.mu.RLock()
	c, loaded := h.ov, h.ovLoaded
	h.mu.RUnlock()
	if !loaded {
		c = h.loadKept(ctx)
	}
	if c.val == nil {
		h.mu.Lock()
		h.startCount = true
		h.mu.Unlock()
		h.wakeRefresher(ctx, false)
	}
}
