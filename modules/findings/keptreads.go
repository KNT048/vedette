package findings

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// The findings lists (By device, By fix, Needs your input, Possible, Review AI answers) and a finding's view answer from kept
// answers, as Home does (overview.go): a person's request never waits for a computation once the list state it asks for (the list,
// its filter and its page) has an answer.
//   - Every list state asked for in the last keptRecent (and the Findings page's own first lists, keptDefaults) keeps its last answer,
//     in memory and in fnd_reads_kept (across a restart), and is computed again in the background after every change of the
//     findings (Service.changed: a match pass, a person's action) once the writes are quiet, and after every pull that moved the
//     feeds (FeedsMoved) or a device the lists show (DevicesChanged), whether or not anyone looks. Each new answer replaces the kept one when it is done: a reader never finds
//     the list missing or reads it cold.
//   - A request whose answer the findings or the feeds changed under waits up to keptFreshWait for its new answer (a person's own
//     action shows at once), then gets the kept one with stale set; the page asks again until it is there.
//   - An answer older than keptTTL (device names and other modules' data it shows) is served as it is and renewed in the background.
//   - A list state never computed is computed on the request once the first background pass ended; before that (the first start of
//     a box, or a list state no earlier run kept) the request gets 503 findings_preparing with the pass's progress, and the page
//     says the findings are being prepared in its content area, never blocking the rest of the app.
// The answers are the same functions' answers on the request path (ByDevice, ByFix, Input, Possible, Review, View): only when they
// are computed changes.

const (
	keptTTL       = 60 * time.Second
	keptRecent    = time.Hour
	keptMax       = 64
	keptFreshWait = time.Second
	keptTimeout   = 5 * time.Minute // one answer in the background
	keptRetry     = 2               // seconds: Retry-After of findings_preparing
)

// ErrPreparing is the answer of a list state the first background pass has not computed yet: done of total answers are ready.
type ErrPreparing struct{ Done, Total int }

func (e ErrPreparing) Error() string {
	return fmt.Sprintf("findings: the findings are being prepared (%d of %d lists ready)", e.Done, e.Total)
}

// keptOp is one list: its name in the key, the shape of its answer and how to compute it from the key's arguments.
type keptOp struct {
	name, shape string
	compute     func(ctx context.Context, s *Service, args []byte) (any, error)
}

func keptOpOf[A, R any](name string, f func(ctx context.Context, s *Service, a A) (R, error)) *keptOp {
	return &keptOp{name: name, shape: shapeOf(reflect.TypeFor[R]()), compute: func(ctx context.Context, s *Service, raw []byte) (any, error) {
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
	inputArgs struct {
		Device, Q string
		P         Page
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
	keptDevices = keptOpOf("devices", func(ctx context.Context, s *Service, a listArgs) (DeviceCards, error) {
		return s.ByDevice(ctx, a.F, a.P)
	})
	keptFixes = keptOpOf("fixes", func(ctx context.Context, s *Service, a listArgs) (FixCards, error) { return s.ByFix(ctx, a.F, a.P) })
	keptInput = keptOpOf("input", func(ctx context.Context, s *Service, a inputArgs) (InputList, error) {
		return s.Input(ctx, a.Device, a.Q, a.P)
	})
	keptPossible = keptOpOf("possible", func(ctx context.Context, s *Service, a possibleArgs) (PossibleList, error) {
		return s.Possible(ctx, a.F, a.P)
	})
	keptReview = keptOpOf("review", func(ctx context.Context, s *Service, a reviewArgs) (ReviewList, error) {
		return s.Review(ctx, a.F, a.P)
	})
	keptView = keptOpOf("view", func(ctx context.Context, s *Service, id string) (ViewJS, error) {
		v, err := s.View(ctx, id)
		if err != nil {
			return ViewJS{}, err
		}
		return v.JSON(), nil
	})
	keptOps = map[string]*keptOp{}
)

func init() {
	for _, op := range []*keptOp{keptDevices, keptFixes, keptInput, keptPossible, keptReview, keptView} {
		keptOps[op.name] = op
	}
}

// keptDefault is one list state the Findings page asks for first (web/src/features/findings: ByDevice, the counts beside it,
// Review AI answers): kept and computed from the first start on, before anyone asks.
type keptDefault struct {
	op   *keptOp
	args any
}

var keptDefaults = []keptDefault{
	{keptDevices, listArgs{P: Page{Limit: PageDefault}}},
	{keptPossible, possibleArgs{P: Page{Limit: 1}}},
	{keptReview, reviewArgs{P: Page{Limit: 1}}},
	{keptReview, reviewArgs{P: Page{Limit: PageMax}}},
	{keptFixes, listArgs{P: Page{Limit: PageDefault}}},
	{keptInput, inputArgs{P: Page{Limit: PageDefault}}},
}

// keptEntry is one list state's kept answer.
type keptEntry struct {
	op      *keptOp
	args    []byte
	body    []byte // nil: never computed
	gen     uint64 // Service.gen and keptReads.outside when it was computed; staleGen: read back from fnd_reads_kept
	outside uint64
	at      time.Time // when it was computed
	asked   time.Time // the last request for it; zero: a default nobody asked for yet
	def     bool      // one of keptDefaults: kept without being asked
	// what fnd_reads_kept holds of it: its body is the one written (saved), and the request time written
	saved      bool
	savedAsked time.Time
}

func (e *keptEntry) current(gen, outside uint64) bool {
	return e.body != nil && e.gen == gen && e.outside == outside
}

// keptReads holds the kept answers and their background computation.
type keptReads struct {
	svc *Service

	mu          sync.Mutex
	m           map[string]*keptEntry
	outside     uint64        // changes of what the lists read outside the findings: FeedsMoved and DevicesChanged calls
	ready       bool          // a background pass ended: a list state never computed is computed on the request
	done, total int           // the first pass's progress
	added       uint64        // list states added since the start: a pass running when one is added goes again
	landed      chan struct{} // closed and replaced whenever an answer is kept

	started atomic.Bool   // the first request or Start: the service's writes start background passes from then on
	asks    atomic.Uint64 // writes of the service and feed moves since the start
	running atomic.Bool   // a refresher runs
	urgent  chan struct{} // a request waits for a new answer: the refresher skips its quiet wait
	once    sync.Once

	inline bool // tests of what the lists say: every read computed on the request, nothing kept
}

func newKeptReads(s *Service) *keptReads {
	return &keptReads{svc: s, m: map[string]*keptEntry{}, landed: make(chan struct{}), urgent: make(chan struct{}, 1)}
}

func keptKey(op *keptOp, args []byte) string { return op.name + " " + string(args) }

// start reads what a previous run kept and puts in the defaults (once), and makes the service's writes start passes from then on.
func (k *keptReads) start(ctx context.Context) {
	k.once.Do(func() {
		k.load(ctx)
		k.mu.Lock()
		for _, d := range keptDefaults {
			raw, _ := json.Marshal(d.args)
			key := keptKey(d.op, raw)
			if e := k.m[key]; e != nil {
				e.def = true
			} else {
				k.m[key] = &keptEntry{op: d.op, args: raw, def: true}
			}
		}
		k.mu.Unlock()
		k.started.Store(true)
	})
}

// read is a list state's answer: its kept answer (stale: the findings or the feeds changed since and the new one is not done within
// keptFreshWait), or, once the first pass ended, the answer computed now; before that ErrPreparing.
func (k *keptReads) read(ctx context.Context, op *keptOp, args any) (body []byte, stale bool, err error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, false, err
	}
	if k.inline {
		v, err := op.compute(ctx, k.svc, raw)
		if err != nil {
			return nil, false, err
		}
		body, err = json.Marshal(v)
		return body, false, err
	}
	k.start(ctx)
	key := keptKey(op, raw)
	now := k.svc.now()
	k.mu.Lock()
	e := k.m[key]
	if e == nil {
		e = &keptEntry{op: op, args: raw}
		k.m[key] = e
		k.added++
		k.evictLocked()
	}
	e.asked = now
	switch {
	case e.current(k.svc.gen.Load(), k.outside):
		body, old := e.body, now.Sub(e.at) >= keptTTL || now.Before(e.at)
		k.mu.Unlock()
		if old {
			k.wake(ctx, false)
		}
		return body, false, nil
	case e.body != nil: // the findings or the feeds changed since: wait a little for the new answer, else the kept one
		body, restart := e.body, e.gen == staleGen // a previous run's answer: no new one is that close
		k.mu.Unlock()
		k.wake(ctx, true)
		if restart {
			return body, true, nil
		}
		if b, ok := k.waitFresh(ctx, key); ok {
			return b, false, nil
		}
		return body, true, nil
	case !k.ready:
		done, total := k.done, max(k.total, k.done+1)
		k.mu.Unlock()
		k.wake(ctx, true)
		return nil, false, ErrPreparing{Done: done, Total: total}
	}
	k.mu.Unlock()
	gen, outside := k.genNow()
	v, err := op.compute(ctx, k.svc, raw)
	if err != nil {
		k.mu.Lock()
		if k.m[key] == e && e.body == nil { // nothing to keep: a refused filter or a finding that is gone is not computed again
			delete(k.m, key)
		}
		k.mu.Unlock()
		return nil, false, err
	}
	if body, err = json.Marshal(v); err != nil {
		return nil, false, err
	}
	k.put(key, e, body, gen, outside, now)
	return body, false, nil
}

// genNow reads Service.gen and the outside changes before a computation: a change during it leaves the answer stale.
func (k *keptReads) genNow() (uint64, uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.svc.gen.Load(), k.outside
}

// put keeps an answer of e, unless e left the kept set meanwhile.
func (k *keptReads) put(key string, e *keptEntry, body []byte, gen, outside uint64, at time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m[key] != e {
		return
	}
	if !bytes.Equal(e.body, body) {
		e.saved = false
	}
	e.body, e.gen, e.outside, e.at = body, gen, outside, at
	close(k.landed)
	k.landed = make(chan struct{})
}

// evictLocked drops the list states asked for longest ago beyond keptMax (never a default).
func (k *keptReads) evictLocked() {
	for len(k.m) > keptMax+len(keptDefaults) {
		var oldest string
		for key, e := range k.m {
			if !e.def && (oldest == "" || e.asked.Before(k.m[oldest].asked)) {
				oldest = key
			}
		}
		if oldest == "" {
			return
		}
		delete(k.m, oldest)
	}
}

// waitFresh waits up to keptFreshWait for a current answer of key.
func (k *keptReads) waitFresh(ctx context.Context, key string) ([]byte, bool) {
	t := time.NewTimer(keptFreshWait)
	defer t.Stop()
	for {
		k.mu.Lock()
		e, ch := k.m[key], k.landed
		if e != nil && e.current(k.svc.gen.Load(), k.outside) {
			b := e.body
			k.mu.Unlock()
			return b, true
		}
		k.mu.Unlock()
		select {
		case <-ch:
		case <-t.C:
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

// changed counts a write of the service (Service.changed): a pass once the writes are quiet, from the first request or Start on.
func (k *keptReads) changed(ctx context.Context) {
	if !k.started.Load() {
		return
	}
	k.asks.Add(1)
	k.wake(ctx, false)
}

// outsideChanged counts a change of what the lists read outside the findings (a pull, a device's name or state): every kept answer is
// computed again; urgent: at once, else once such changes are quiet (a scan changes device after device).
func (k *keptReads) outsideChanged(ctx context.Context, urgent bool) {
	k.start(ctx)
	k.mu.Lock()
	k.outside++
	k.mu.Unlock()
	k.asks.Add(1)
	k.wake(ctx, urgent)
}

// wake makes sure a refresher runs; urgent: a request waits, so no quiet wait. The refresher outlives the request or write that
// started it: it keeps ctx's values, not its end.
func (k *keptReads) wake(ctx context.Context, urgent bool) {
	if urgent {
		select {
		case k.urgent <- struct{}{}:
		default:
		}
	}
	if k.running.CompareAndSwap(false, true) {
		go k.refresher(context.WithoutCancel(ctx))
	}
}

// refresher waits until no write came for overviewQuiet (at most overviewMaxWait: a match pass writes device after device; a
// waiting request cuts it short), computes every answer that is due, and goes again while writes came or list states were added
// meanwhile; then it ends.
func (k *keptReads) refresher(base context.Context) {
	for {
		seen, start := k.asks.Load(), time.Now()
	quiet:
		for {
			select {
			case <-k.urgent:
				break quiet
			case <-time.After(overviewQuiet):
			}
			n := k.asks.Load()
			if n == seen || time.Since(start) >= overviewMaxWait {
				break
			}
			seen = n
		}
		seen = k.asks.Load()
		k.mu.Lock()
		added := k.added
		k.mu.Unlock()
		k.pass(base)
		k.running.Store(false)
		k.mu.Lock()
		again := k.added != added
		k.mu.Unlock()
		// a write after the Store started its own refresher; one between the pass's start and the Store is ours
		if !again && k.asks.Load() == seen || !k.running.CompareAndSwap(false, true) {
			return
		}
	}
}

// pass computes every kept answer that is due (never computed, the findings or the feeds changed since, or older than keptTTL), the
// list states asked for last first, keeps each as it is done, and writes them to fnd_reads_kept. A list state nobody asked for in
// keptRecent leaves (a default stays).
func (k *keptReads) pass(ctx context.Context) {
	now := k.svc.now()
	k.mu.Lock()
	gen := k.svc.gen.Load()
	type job struct {
		key string
		e   *keptEntry
	}
	var todo []job
	for key, e := range k.m {
		if !e.def && now.Sub(e.asked) > keptRecent {
			delete(k.m, key)
			continue
		}
		if !e.current(gen, k.outside) || now.Sub(e.at) >= keptTTL || now.Before(e.at) {
			todo = append(todo, job{key, e})
		}
	}
	slices.SortFunc(todo, func(a, b job) int { return cmp.Or(b.e.asked.Compare(a.e.asked), cmp.Compare(a.key, b.key)) })
	if !k.ready {
		k.done, k.total = 0, len(todo)
	}
	k.mu.Unlock()
	for _, j := range todo {
		gen, outside := k.genNow()
		at := k.svc.now()
		cctx, cancel := context.WithTimeout(ctx, keptTimeout)
		v, err := j.e.op.compute(cctx, k.svc, j.e.args)
		cancel()
		var body []byte
		if err == nil {
			body, err = json.Marshal(v)
		}
		switch {
		case err == nil:
			k.put(j.key, j.e, body, gen, outside, at)
		case refused(err): // the finding of a view is gone, or the filter is refused: the next request says so
			k.mu.Lock()
			if k.m[j.key] == j.e {
				delete(k.m, j.key)
			}
			k.mu.Unlock()
		default:
			k.svc.cfg.Log.WarnContext(ctx, "findings: computing a kept list in the background failed", "list", j.e.op.name, "error", err)
		}
		k.mu.Lock()
		if !k.ready {
			k.done++
		}
		k.mu.Unlock()
	}
	k.mu.Lock()
	k.ready = true
	k.mu.Unlock()
	k.save(ctx)
}

// load reads the answers a previous run kept (once per process). They count as stale: Service.gen is this process's.
func (k *keptReads) load(ctx context.Context) {
	rows, err := k.svc.cfg.DB.Reader().QueryContext(ctx, `SELECT key, shape, body, generated_at, asked_at FROM fnd_reads_kept`)
	if err != nil {
		k.svc.cfg.Log.WarnContext(ctx, "findings: reading the kept lists failed", "error", err)
		return
	}
	defer func() { _ = rows.Close() }()
	k.mu.Lock()
	defer k.mu.Unlock()
	for rows.Next() {
		var key, shape, body, gen, asked string
		if err := rows.Scan(&key, &shape, &body, &gen, &asked); err != nil {
			k.svc.cfg.Log.WarnContext(ctx, "findings: reading the kept lists failed", "error", err)
			return
		}
		name, args, ok := cutKey(key)
		op := keptOps[name]
		at, gerr := parseTS(gen)
		askedAt, aerr := parseTS(asked)
		if !ok || op == nil || shape != op.shape || gerr != nil || aerr != nil || !json.Valid([]byte(body)) || k.m[key] != nil {
			continue
		}
		k.m[key] = &keptEntry{op: op, args: []byte(args), body: []byte(body), gen: staleGen, at: at, asked: askedAt, saved: true, savedAsked: askedAt}
	}
	if err := rows.Err(); err != nil {
		k.svc.cfg.Log.WarnContext(ctx, "findings: reading the kept lists failed", "error", err)
	}
}

// refused says err is an answer of the request (a 4xx), not a failure: computing it again gives the same.
func refused(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.HTTP < 500
}

func cutKey(key string) (name, args string, ok bool) {
	for i := range len(key) {
		if key[i] == ' ' {
			return key[:i], key[i+1:], true
		}
	}
	return "", "", false
}

// save brings fnd_reads_kept to the kept answers: the bodies that changed since the last save, the request times that moved, and no
// row for a list state that left. It is not a change of the findings (no Service.gen). A failure only costs the next start its quick
// answers (the rows are written again at the next save).
func (k *keptReads) save(ctx context.Context) {
	type row struct {
		e                       *keptEntry
		key, shape, body, at    string
		asked                   time.Time
		bodyChanged, askedMoved bool
	}
	k.mu.Lock()
	keys := make([]string, 0, len(k.m))
	var rows []row
	for key, e := range k.m {
		if e.body == nil {
			continue
		}
		keys = append(keys, key)
		if !e.saved || !e.asked.Equal(e.savedAsked) {
			rows = append(rows, row{e, key, e.op.shape, string(e.body), store.FormatTS(e.at), e.asked, !e.saved, !e.asked.Equal(e.savedAsked)})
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
				var err error
				if r.bodyChanged {
					_, err = tx.ExecContext(ctx, `INSERT INTO fnd_reads_kept (key, shape, body, generated_at, asked_at) VALUES (?, ?, ?, ?, ?)
						ON CONFLICT (key) DO UPDATE SET shape = excluded.shape, body = excluded.body, generated_at = excluded.generated_at,
						asked_at = excluded.asked_at`, r.key, r.shape, r.body, r.at, store.FormatTS(r.asked))
				} else {
					_, err = tx.ExecContext(ctx, `UPDATE fnd_reads_kept SET asked_at = ? WHERE key = ?`, store.FormatTS(r.asked), r.key)
				}
				if err != nil {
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
		r.e.savedAsked = r.asked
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
			return nil, false, apierr.New(503, "findings_preparing", "Vedette is preparing the findings. This page shows them as soon as they are ready.").
				With("done", p.Done).With("total", p.Total).With("retry_after", keptRetry)
		}
		return nil, false, ToAPIError(err)
	}
	out, err := Into[T, P](json.RawMessage(body))
	return out, stale, err
}

// FeedsMoved says a pull moved the feeds the lists read (cmd/vedette's warm-reads job, once the feeds' stamps stood still): every
// kept answer is computed again in the background.
func (h *FindingHandlers) FeedsMoved(ctx context.Context) { h.kept.outsideChanged(ctx, true) }

// DevicesChanged says a device the lists show changed outside the findings (inventory's events: added, approved, ignored, edited,
// deleted): every kept answer is computed again once such changes are quiet.
func (h *FindingHandlers) DevicesChanged(ctx context.Context) {
	h.watchWrites()
	h.kept.outsideChanged(ctx, false)
}

// StartKept reads what a previous run kept and computes the kept answers in the background (at the start, before anyone asks).
func (h *FindingHandlers) StartKept(ctx context.Context) {
	h.watchWrites()
	h.kept.start(ctx)
	h.kept.wake(ctx, true)
}
