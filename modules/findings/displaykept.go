package findings

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/winrel"
)

// Two derivations read every device of the box, and nearly every page needs one of them: the possible CVEs (possibleItemsOf) and the
// step each fix block belongs to (lineGroups: releaseJudge, combine, assignSteps). They change only when the findings, the feeds or a
// device change, a few times an hour, so the reads that DISPLAY them share one computation per state (displayTx).
//
// A read that DECIDES what is written (FixFindings, ConfirmReview, a check's or the research worker's choice of items) uses readTx and
// always computes from the database: it never sees a kept value.
//
// A kept value belongs to a displayKey. displayTx reads the key, opens its read transaction and compares the counters again: a write
// moves Service.gen after its commit, so equal counters mean the transaction sees the state the key names, or a newer one whose own
// move is about to retire the key. A value computed inside that transaction can therefore be kept under the key; when the counters
// moved, the read computes for itself and keeps nothing.
//
// What depends on the clock or on another module's memory is never kept: which pages could not be read, which questions the automatic
// reading holds and which readings are due are set again on every read (freshen).

const (
	displayRenew = 5 * time.Minute  // KeepDisplay computes a value older than this again, before anyone asks
	displayMax   = 10 * time.Minute // a value older than this is not served: the read computes it
)

// StampedFeeds is implemented by a Feeds whose data has a stamp: it changes whenever anything Feeds returns may have changed. Without
// it nothing is kept.
type StampedFeeds interface {
	Stamp(ctx context.Context) (string, error)
}

// displayKey names the state a kept value was computed under.
type displayKey struct {
	gen, devices uint64 // Service.gen, Service.devGen
	winrel       uint64 // the Windows releases learned so far (rangeParts reads them)
	feeds        string // StampedFeeds.Stamp
	ignored      string // the ignored devices, which both derivations leave out
}

func (k displayKey) sameCounters(s *Service) bool {
	return k.gen == s.gen.Load() && k.devices == s.devGen.Load() && k.winrel == winrel.Generation()
}

type displayKeyCtx struct{}

// displayState is the key of the state now; ok is false when it cannot be told.
func (s *Service) displayState(ctx context.Context) (k displayKey, ok bool) {
	st, stamped := s.cfg.Feeds.(StampedFeeds)
	if !stamped {
		return displayKey{}, false
	}
	k = displayKey{gen: s.gen.Load(), devices: s.devGen.Load(), winrel: winrel.Generation()}
	stamp, err := st.Stamp(ctx)
	if err != nil {
		return displayKey{}, false
	}
	ignored, err := s.cfg.Inventory.IgnoredIDs(ctx)
	if err != nil {
		return displayKey{}, false
	}
	ignored = slices.Clone(ignored)
	slices.Sort(ignored)
	k.feeds, k.ignored = stamp, strings.Join(ignored, "\x1f")
	return k, true
}

// displayTx is readTx for a read that only shows its answer: the derivations it needs may be the kept ones.
func (s *Service) displayTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if ctx.Value(readKey{}) != nil { // inside a read that began earlier: its transaction may be older than the key read now
		return s.readTx(ctx, fn)
	}
	key, ok := s.displayState(ctx)
	return s.readTx(ctx, func(ctx context.Context) error {
		if ok && key.sameCounters(s) {
			ctx = context.WithValue(ctx, displayKeyCtx{}, key)
		}
		return fn(ctx)
	})
}

// keptSlot keeps the value of one derivation for the newest key, computed once however many readers ask for it.
type keptSlot[T any] struct {
	mu  sync.Mutex
	cur *keptValue[T]
}

type keptValue[T any] struct {
	key  displayKey
	at   time.Time
	done chan struct{}
	v    T
	ok   bool // set before done is closed
}

// partialCtx carries the mark a computation sets when it left something out.
type partialCtx struct{}

// warnPartial logs that a derivation goes on without something it could not read, and marks the kept value being computed in ctx, if
// any, as incomplete: its own reader still gets the answer, no other one does.
func (s *Service) warnPartial(ctx context.Context, msg string, args ...any) {
	markPartial(ctx)
	s.cfg.Log.WarnContext(ctx, msg, args...)
}

func markPartial(ctx context.Context) {
	if p, ok := ctx.Value(partialCtx{}).(*atomic.Bool); ok {
		p.Store(true)
	}
}

// notePartial is ctx with a mark of its own, for a computation whose answer is kept (keptReads, Home's overview).
func notePartial(ctx context.Context) (context.Context, *atomic.Bool) {
	p := new(atomic.Bool)
	return context.WithValue(ctx, partialCtx{}, p), p
}

// errPartial is the failure of a computation that left out something it could not read: the answer kept before stays, and it is tried
// again after the usual wait. After partialTries in a row the incomplete answer is taken, as a read that stays broken would otherwise
// leave the lists without one.
var errPartial = errors.New("findings: a part of the data could not be read")

const partialTries = 2

// get is the kept value of key, or compute's, kept for the next reader when it is complete: not when it failed, left out something it
// could not read (warnPartial) or its reader went away meanwhile. A reader that finds the value being computed waits for it, and
// computes its own when it was not kept. renew: a value older than displayRenew is computed again, the readers served the old one
// until the new one is there.
func (c *keptSlot[T]) get(ctx context.Context, key displayKey, now time.Time, renew bool, compute func(ctx context.Context) (T, error)) (T, error) {
	cctx, partial := notePartial(ctx)
	defer func() {
		if partial.Load() { // the answer this one is part of is incomplete too
			markPartial(ctx)
		}
	}()
	whole := func(err error) bool { return err == nil && !partial.Load() && ctx.Err() == nil }
	c.mu.Lock()
	if e := c.cur; e != nil && e.key == key && now.Sub(e.at) < displayMax && !now.Before(e.at) {
		c.mu.Unlock()
		select {
		case <-e.done:
		case <-ctx.Done():
			var zero T
			return zero, ctx.Err()
		}
		if !e.ok {
			return compute(cctx)
		}
		if !renew || now.Sub(e.at) < displayRenew {
			return e.v, nil
		}
		v, err := compute(cctx)
		if whole(err) {
			n := &keptValue[T]{key: key, at: now, done: make(chan struct{}), v: v, ok: true}
			close(n.done)
			c.mu.Lock()
			if c.cur == e {
				c.cur = n
			}
			c.mu.Unlock()
		}
		return v, err
	}
	e := &keptValue[T]{key: key, at: now, done: make(chan struct{})}
	c.cur = e
	c.mu.Unlock()
	defer func() { // also when compute panics: the readers waiting are let go, and the failed value is never found again
		if !e.ok {
			c.mu.Lock()
			if c.cur == e {
				c.cur = nil
			}
			c.mu.Unlock()
		}
		close(e.done)
	}()
	v, err := compute(cctx)
	if whole(err) {
		e.v, e.ok = v, true
	}
	return v, err
}

// ready says a value of key is there, computed.
func (c *keptSlot[T]) ready(key displayKey, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.cur
	if e == nil || e.key != key || now.Sub(e.at) >= displayMax || now.Before(e.at) {
		return false
	}
	select {
	case <-e.done:
		return e.ok
	default:
		return false
	}
}

// displayKept is the Service's kept derivations.
type displayKept struct {
	items [2]keptSlot[keptItems] // possibleItemsOf of every device; [1] with the questions beside an older AI reading (review)
	steps [2]keptSlot[keptSteps] // the steps of every open fix block; [1] those of ignored devices
}

// keptItems is the possible CVEs of every device and the AI's readings their due mark is read from. Read only once kept.
type keptItems struct {
	items    []PossibleItem
	readings map[string]lineReading
}

// blockStep is what combine and assignSteps decided for one lineGroup.
type blockStep struct {
	block, step       string
	blockFix, stepFix Fix
}

// keptSteps is by (device, software line, fix key).
type keptSteps map[[3]string]blockStep

func slotOf(b bool) int {
	if b {
		return 1
	}
	return 0
}

type renewCtx struct{}

func renewing(ctx context.Context) bool { return ctx.Value(renewCtx{}) != nil }

// displayItems is possibleItemsOf from the kept list; ok is false outside a displayTx whose state is known.
func (s *Service) displayItems(ctx context.Context, device string, review bool) (out []PossibleItem, ok bool, err error) {
	key, ok := ctx.Value(displayKeyCtx{}).(displayKey)
	if !ok || device != "" && !s.display.items[slotOf(review)].ready(key, s.now()) {
		return nil, false, nil // a read of one device does not wait for every other device's
	}
	kept, err := s.display.items[slotOf(review)].get(ctx, key, s.now(), renewing(ctx), func(ctx context.Context) (keptItems, error) {
		items, readings, err := s.computeItems(ctx, "", review)
		return keptItems{items: items, readings: readings}, err
	})
	if err != nil {
		return nil, true, err
	}
	if device == "" {
		out = slices.Clone(kept.items) // the callers mark and drop items in place
	} else {
		for _, it := range kept.items {
			if it.Question.AssetID == device {
				out = append(out, it)
			}
		}
	}
	s.freshen(ctx, out, kept.readings)
	return out, true, nil
}

// freshen sets what a kept item does not hold: whether its pages could not be read, whether the automatic reading holds it, and whether
// its reading is due now. The same conditions as possibleItemOf.
func (s *Service) freshen(ctx context.Context, items []PossibleItem, readings map[string]lineReading) {
	now, unread := s.now(), s.unreadKeys()
	qs := make([]Question, 0, len(items))
	for _, it := range items {
		if it.Question.CheckKey != "" && it.Question.CVE == it.CVE {
			qs = append(qs, it.Question)
		}
	}
	held := s.heldKeys(ctx, qs, now)
	for i := range items {
		it := &items[i]
		q := it.Question
		if q.CheckKey == "" || q.CVE != it.CVE {
			continue
		}
		it.Unread, it.Held = unread[q.CheckKey], nil
		if h, ok := held[q.CheckKey]; ok {
			it.Held = &h
		}
		r, read := readings[q.CheckKey]
		it.Due = q.Detail.Check != nil && (!read || r.due(*q.Detail.Check, now))
	}
}

// displaySteps sets the block and step of each group from the kept ones; false when it cannot: outside a displayTx whose state is known,
// or when a group is not among them.
func (s *Service) displaySteps(ctx context.Context, gs []lineGroup, f ListFilter) (bool, error) {
	ignored := f.Ignored
	key, ok := ctx.Value(displayKeyCtx{}).(displayKey)
	some := f.Device != "" || f.Devices != nil // a read of some devices does not wait for every other device's
	if !ok || some && !s.display.steps[slotOf(ignored)].ready(key, s.now()) {
		return false, nil
	}
	kept, err := s.display.steps[slotOf(ignored)].get(ctx, key, s.now(), renewing(ctx), func(ctx context.Context) (keptSteps, error) {
		// without the key: the direct computation, in this read's own transaction
		all, err := s.lineGroups(context.WithValue(ctx, displayKeyCtx{}, nil), ListFilter{Ignored: ignored})
		if err != nil {
			return nil, err
		}
		m := make(keptSteps, len(all))
		for _, g := range all {
			if !isPublic(g.Asset) { // a public target's groups are read with every answer
				m[[3]string{g.Asset, g.Software, g.Key}] = blockStep{block: g.Block, step: g.Step, blockFix: g.BlockFix, stepFix: g.StepFix}
			}
		}
		return m, nil
	})
	if err != nil {
		return false, err
	}
	for _, g := range gs {
		if _, ok := kept[[3]string{g.Asset, g.Software, g.Key}]; !ok {
			return false, nil
		}
	}
	for i := range gs {
		b := kept[[3]string{gs[i].Asset, gs[i].Software, gs[i].Key}]
		gs[i].Block, gs[i].Step, gs[i].BlockFix, gs[i].StepFix = b.block, b.step, b.blockFix, b.stepFix
	}
	return true, nil
}

// KeepDisplay computes the kept derivations that are missing, belong to an older state or are older than displayRenew, so a person
// opening a page does not wait for them (cmd/vedette's warm-reads job, every minute).
func (s *Service) KeepDisplay(ctx context.Context) error {
	return s.displayTx(context.WithValue(ctx, renewCtx{}, true), func(ctx context.Context) error {
		if ctx.Value(displayKeyCtx{}) == nil {
			return nil
		}
		if _, err := s.lineGroups(ctx, ListFilter{}); err != nil {
			return fmt.Errorf("findings: keeping the fix blocks: %w", err)
		}
		for _, review := range []bool{false, true} {
			if _, err := s.possibleItemsOf(ctx, "", review); err != nil {
				return fmt.Errorf("findings: keeping the possible CVEs: %w", err)
			}
		}
		return nil
	})
}

// KeepDisplay is Service.KeepDisplay, for the job that keeps the reads warm.
func (h *FindingHandlers) KeepDisplay(ctx context.Context) error { return h.svc.KeepDisplay(ctx) }
