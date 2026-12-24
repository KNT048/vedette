package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/winrel"
)

// Two derivations read every device of the box, and nearly every page needs one of them: the possible CVEs (possibleItemsOf) and the
// step each fix block belongs to (lineGroups: releaseJudge, combine, assignSteps). Neither looks at two devices at once, so the reads
// that DISPLAY them keep each device's part and put the box's answer together from the parts (displayTx). A change retires the parts it
// concerns: a match of one device costs the next page that device alone, and a page of a feed pull costs it nothing unless it names a
// CVE a part read. A new box writes both for hours.
//
// A read that DECIDES what is written (FixFindings, ConfirmReview, a check's or the research worker's choice of items) uses readTx and
// always computes from the database: it never sees a kept part.
//
// What a part rests on, and who tells that it changed (partChange):
//   - the device's findings and questions, the checks and the readings of its CVEs: the database, after each commit (partTables);
//   - the device's rows as the matcher reads them (MatchInput), when the part read them: inventory's events (DevicesChanged), a new
//     identity of one of their software names (identityCache.dropNames), a Windows release learned (winrel.Generation);
//   - what Feeds says about the CVEs the part asked for (partDeps): FollowedFeeds.Changed, asked before each read.
//
// Each display read is a displayView, told of every change from before its transaction begins. A part it computes, or finds kept, is of
// its transaction's state exactly when no change it was told of concerns the part: only then is the part kept, or served. Else the read
// computes the device for itself.
//
// What depends on the clock or on another module's memory is never kept: which pages could not be read, which questions the automatic
// reading holds and which readings are due are set again on every read (freshen).

const (
	displayRenew = 5 * time.Minute  // KeepDisplay computes a part older than this again, before anyone asks
	displayMax   = 10 * time.Minute // a part older than this is not served: the read computes it
)

// FollowedFeeds is implemented by a Feeds that says what changed in its data. Without it nothing is kept.
type FollowedFeeds interface {
	// Changed is the position of the data now, and what changed since an earlier position ("" for none): the CVEs about which Feeds may
	// answer otherwise, or all of them.
	Changed(ctx context.Context, since string) (now string, all bool, cves []string, err error)
}

// partTables are the tables the derivations read, by the column naming the device or the CVE of a row (fnd_line_research: the reading
// whose research it is). TestDisplayPartsCoverTheTables classifies every other table of the module.
var partTables = map[string]string{
	"fnd_finding":        "asset_id",
	"fnd_question":       "asset_id",
	"fnd_possible_check": "cve",
	"fnd_line_statement": "cve",
	"fnd_line_research":  "statement_key",
}

type partKind uint8

const (
	partItems        partKind = iota // the possible CVEs (computeItems)
	partSteps                        // the step of each open fix block
	partIgnoredSteps                 // the same, of a device a person ignored
)

type partKey struct {
	kind   partKind
	device string
}

// displayPart is one derivation of one device. Read only once kept.
type displayPart struct {
	at       time.Time
	deps     partDeps
	items    [2][]PossibleItem       // [1]: with the questions beside an older AI reading; the same slice when there are none
	readings map[string]lineReading  // the AI's readings the items' due mark is read from, by check key
	steps    map[[2]string]blockStep // by (software line, fix key)
}

// blockStep is what combine and assignSteps decided for one lineGroup.
type blockStep struct {
	block, step       string
	blockFix, stepFix Fix
}

// partDeps is what a derivation read beside its device's own findings and questions: the CVEs it asked Feeds, the checks and the
// readings about, and whether it read the device's rows as the matcher does, with the names their identities are found by
// (softwareNames).
type partDeps struct {
	cves  map[string]bool
	rows  bool
	names map[string]bool
}

type partDepsCtx struct{}

// readsCVEs notes that the derivation computed in ctx to be kept, if any, rests on what is said about these CVEs. Every derivation
// that asks Feeds about a CVE notes it.
func readsCVEs(ctx context.Context, cves []string) {
	if d, ok := ctx.Value(partDepsCtx{}).(*partDeps); ok {
		for _, cve := range cves {
			d.cves[cve] = true
		}
	}
}

// readsRows notes that the derivation computed in ctx to be kept, if any, rests on the device's rows as the matcher reads them.
func readsRows(ctx context.Context, rows []Software) {
	if d, ok := ctx.Value(partDepsCtx{}).(*partDeps); ok {
		d.rows = true
		for _, s := range rows {
			for _, n := range softwareNames(s) {
				d.names[n] = true
			}
		}
	}
}

// partChange is what changed: the parts it concerns are of an older state.
type partChange struct {
	all     bool
	rows    bool // what the matcher reads of any device's rows
	devices map[string]bool
	cves    map[string]bool
	names   map[string]bool // what the rows of software of these names are identified as (softwareNames)
}

func (c *partChange) empty() bool {
	return !c.all && !c.rows && len(c.devices) == 0 && len(c.cves) == 0 && len(c.names) == 0
}

func (c *partChange) add(o partChange) {
	c.all, c.rows = c.all || o.all, c.rows || o.rows
	c.devices, c.cves, c.names = union(c.devices, o.devices), union(c.cves, o.cves), union(c.names, o.names)
}

// union is to with the members of from.
func union(to, from map[string]bool) map[string]bool {
	if to == nil {
		to = make(map[string]bool, len(from))
	}
	maps.Copy(to, from)
	return to
}

// ofDevice says every part of the device is concerned, whatever the part read.
func (c *partChange) ofDevice(device string) bool { return c.all || c.devices[device] }

func (c *partChange) concerns(device string, d partDeps) bool {
	return c.ofDevice(device) || c.rows && d.rows || overlap(c.cves, d.cves) || overlap(c.names, d.names)
}

func overlap(a, b map[string]bool) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	for x := range a {
		if b[x] {
			return true
		}
	}
	return false
}

func setOf(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// displayKept is the Service's kept parts and the reads under way.
type displayKept struct {
	mu       sync.Mutex
	parts    map[partKey]*displayPart
	building map[partKey]chan struct{} // the parts being computed to be kept: closed when the computation ended
	views    map[*displayView]bool
	feeds    string // the position of Feeds' data the parts are current at (FollowedFeeds)
	winrel   uint64 // winrel.Generation the parts are current at
	ignored  map[string]bool
}

// displayView is one display read.
type displayView struct {
	ignored map[string]bool // the devices a person ignored, when the read began
	told    partChange      // what changed since; read and written under displayKept.mu
}

type displayViewCtx struct{}

func viewOf(ctx context.Context) *displayView {
	v, _ := ctx.Value(displayViewCtx{}).(*displayView)
	return v
}

// changed retires the parts c concerns and tells the reads under way.
func (d *displayKept) changed(c partChange) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.apply(c)
}

// apply is changed; mu is held.
func (d *displayKept) apply(c partChange) {
	if c.empty() {
		return
	}
	for v := range d.views {
		v.told.add(c)
	}
	for k, p := range d.parts {
		if c.concerns(k.device, p.deps) {
			delete(d.parts, k)
		}
	}
}

// watchParts has the database tell the kept parts of every committed change of partTables.
func (s *Service) watchParts() {
	s.cfg.DB.WatchRows(partTables, func(ch store.RowChanges) {
		c := partChange{all: ch.All, devices: setOf(slices.Concat(ch.Keys["fnd_finding"], ch.Keys["fnd_question"])),
			cves: setOf(slices.Concat(ch.Keys["fnd_possible_check"], ch.Keys["fnd_line_statement"]))}
		if ks := ch.Keys["fnd_line_research"]; len(ks) > 0 { // a reading that went with it is in the change by its own row
			of, err := s.statementCVEs(ks)
			c.all = c.all || err != nil
			for _, cve := range of {
				c.cves[cve] = true
			}
		}
		s.display.changed(c)
	})
	s.idCache.dropped = func(names map[string]bool) { s.display.changed(partChange{rows: names == nil, names: names}) }
}

// statementCVEs is the CVEs of these readings (fnd_line_statement).
func (s *Service) statementCVEs(ks []string) ([]string, error) {
	b, err := json.Marshal(ks)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.DB.Reader().QueryContext(context.Background(), `SELECT DISTINCT cve FROM fnd_line_statement WHERE statement_key IN (SELECT value FROM json_each(?))`, string(b))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var cve string
		if err := rows.Scan(&cve); err != nil {
			return nil, err
		}
		out = append(out, cve)
	}
	return out, rows.Err()
}

// openView begins a display read: what changed since the last one retires its parts first, and the read is told of every change from
// here on. nil when what changed cannot be told: the read then computes everything.
func (s *Service) openView(ctx context.Context) *displayView {
	followed, ok := s.cfg.Feeds.(FollowedFeeds)
	if !ok {
		return nil
	}
	ids, err := s.cfg.Inventory.IgnoredIDs(ctx)
	if err != nil {
		return nil
	}
	v, d := &displayView{ignored: setOf(ids)}, &s.display
	for {
		d.mu.Lock()
		from := d.feeds
		d.mu.Unlock()
		now, all, cves, err := followed.Changed(ctx, from)
		if err != nil {
			return nil
		}
		gen := winrel.Generation()
		d.mu.Lock()
		if d.feeds != from { // another read followed the feeds meanwhile
			d.mu.Unlock()
			continue
		}
		c := partChange{all: all, rows: gen != d.winrel, cves: setOf(cves), devices: map[string]bool{}}
		for id := range v.ignored {
			if !d.ignored[id] {
				c.devices[id] = true
			}
		}
		for id := range d.ignored {
			if !v.ignored[id] {
				c.devices[id] = true
			}
		}
		d.apply(c)
		d.feeds, d.winrel, d.ignored = now, gen, v.ignored
		if d.views == nil {
			d.parts, d.building, d.views = map[partKey]*displayPart{}, map[partKey]chan struct{}{}, map[*displayView]bool{}
		}
		d.views[v] = true
		d.mu.Unlock()
		return v
	}
}

// displayTx is readTx for a read that only shows its answer: the derivations it needs may be put together from kept parts.
func (s *Service) displayTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if ctx.Value(readKey{}) != nil { // inside a read that began earlier: a change since is not known
		return s.readTx(ctx, fn)
	}
	v := s.openView(ctx) // before the transaction begins
	if v == nil {
		return s.readTx(ctx, fn)
	}
	defer func() {
		s.display.mu.Lock()
		delete(s.display.views, v)
		s.display.mu.Unlock()
	}()
	return s.readTx(ctx, func(ctx context.Context) error { return fn(context.WithValue(ctx, displayViewCtx{}, v)) })
}

// partialCtx carries the mark a computation sets when it left something out.
type partialCtx struct{}

// markPartial says a derivation goes on without something it could not read (its caller logs what): the kept value being computed in
// ctx, if any, is incomplete, so its own reader still gets the answer and no other one does.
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

// part is part k for the display read v: the kept one, else compute's, kept for the next reader when it is complete (not when it failed,
// left out something it could not read, or its reader went away meanwhile). A reader that finds the part being computed waits for it, and
// computes its own when that one was not kept. A renewal (KeepDisplay) computes a part older than displayRenew again, the readers served
// the old one until the new one is there.
func (s *Service) part(ctx context.Context, v *displayView, k partKey, compute func(ctx context.Context) (*displayPart, error)) (*displayPart, error) {
	d, now := &s.display, s.now()
	usable := func(p *displayPart) bool {
		return p != nil && now.Sub(p.at) < displayMax && !now.Before(p.at) && !v.told.concerns(k.device, p.deps)
	}
	d.mu.Lock()
	if busy := d.building[k]; busy != nil && !usable(d.parts[k]) && !v.told.ofDevice(k.device) {
		d.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		d.mu.Lock()
	}
	busy := d.building[k] != nil
	if p := d.parts[k]; usable(p) && (busy || !renewing(ctx) || now.Sub(p.at) < displayRenew) {
		d.mu.Unlock()
		return p, nil
	}
	if !busy && !v.told.ofDevice(k.device) {
		done := make(chan struct{})
		d.building[k] = done
		defer func() { // also when compute panics: the readers waiting are let go
			d.mu.Lock()
			delete(d.building, k)
			d.mu.Unlock()
			close(done)
		}()
	}
	d.mu.Unlock()
	cctx, partial := notePartial(ctx)
	deps := partDeps{cves: map[string]bool{}, names: map[string]bool{}}
	p, err := compute(context.WithValue(cctx, partDepsCtx{}, &deps))
	if partial.Load() { // the answer this part goes into is incomplete too
		markPartial(ctx)
	}
	if err != nil {
		return nil, err
	}
	p.at, p.deps = now, deps
	if !partial.Load() && ctx.Err() == nil {
		d.mu.Lock()
		if !v.told.concerns(k.device, deps) {
			d.parts[k] = p
		}
		d.mu.Unlock()
	}
	return p, nil
}

type renewCtx struct{}

func renewing(ctx context.Context) bool { return ctx.Value(renewCtx{}) != nil }

// displayItems is possibleItemsOf put together from the devices' parts; ok is false outside a displayTx.
func (s *Service) displayItems(ctx context.Context, device string, review bool) (out []PossibleItem, ok bool, err error) {
	v := viewOf(ctx)
	if v == nil {
		return nil, false, nil
	}
	ids, err := s.askedDevices(ctx, device)
	if err != nil {
		return nil, true, err
	}
	list := 0
	if review {
		list = 1
	}
	var parts []*displayPart
	n := 0
	for _, id := range ids {
		if v.ignored[id] {
			continue
		}
		p, err := s.part(ctx, v, partKey{partItems, id}, func(ctx context.Context) (*displayPart, error) {
			items, reviewed, readings, err := s.computeItems(ctx, id)
			return &displayPart{items: [2][]PossibleItem{items, reviewed}, readings: readings}, err
		})
		if err != nil {
			return nil, true, err
		}
		parts, n = append(parts, p), n+len(p.items[list])
	}
	if n == 0 {
		return nil, true, nil
	}
	out = make([]PossibleItem, 0, n) // a copy: the callers mark and drop items in place
	for _, p := range parts {        // by device, as computeItems sorts them
		out = append(out, p.items[list]...)
	}
	s.freshen(ctx, out, parts, list)
	return out, true, nil
}

// askedDevices is the devices with an open question, sorted; of device alone unless "". Any other device has no possible CVE, and an id
// a request made up keeps no part.
func (s *Service) askedDevices(ctx context.Context, device string) ([]string, error) {
	rows, err := s.rd(ctx).QueryContext(ctx, `SELECT DISTINCT asset_id FROM fnd_question WHERE answer IS NULL AND `+eqOrAll("asset_id", "?", device)+` ORDER BY asset_id`, device)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the devices with questions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reading the devices with questions: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// freshen sets what a kept item does not hold: whether its pages could not be read, whether the automatic reading holds it, and whether
// its reading is due now. The same conditions as possibleItemOf.
func (s *Service) freshen(ctx context.Context, items []PossibleItem, parts []*displayPart, list int) {
	now, unread := s.now(), s.unreadKeys()
	qs := make([]Question, 0, len(items))
	for _, it := range items {
		if it.Question.CheckKey != "" && it.Question.CVE == it.CVE {
			qs = append(qs, it.Question)
		}
	}
	held := s.heldKeys(ctx, qs, now)
	i := 0
	for _, p := range parts {
		for range p.items[list] {
			it := &items[i]
			i++
			q := it.Question
			if q.CheckKey == "" || q.CVE != it.CVE {
				continue
			}
			it.Unread, it.Held = unread[q.CheckKey], nil
			if h, ok := held[q.CheckKey]; ok {
				it.Held = &h
			}
			r, read := p.readings[q.CheckKey]
			it.Due = q.Detail.Check != nil && (!read || r.due(*q.Detail.Check, now))
		}
	}
}

// displaySteps sets the block and step of each group from its device's part; false when it cannot: outside a displayTx, or when a group
// is not in its device's part.
func (s *Service) displaySteps(ctx context.Context, gs []lineGroup, f ListFilter) (bool, error) {
	v := viewOf(ctx)
	if v == nil {
		return false, nil
	}
	kind := partSteps
	if f.Ignored {
		kind = partIgnoredSteps
	}
	parts := map[string]*displayPart{}
	for _, g := range gs {
		p := parts[g.Asset]
		if p == nil {
			var err error
			p, err = s.part(ctx, v, partKey{kind, g.Asset}, func(ctx context.Context) (*displayPart, error) {
				// outside the view: the direct computation, in this read's own transaction, without the public targets
				all, err := s.lineGroups(withPublic(context.WithValue(ctx, displayViewCtx{}, nil), nil), ListFilter{Device: g.Asset, Ignored: f.Ignored})
				if err != nil {
					return nil, err
				}
				m := make(map[[2]string]blockStep, len(all))
				for _, x := range all {
					m[[2]string{x.Software, x.Key}] = blockStep{block: x.Block, step: x.Step, blockFix: x.BlockFix, stepFix: x.StepFix}
				}
				return &displayPart{steps: m}, nil
			})
			if err != nil {
				return false, err
			}
			parts[g.Asset] = p
		}
		if _, ok := p.steps[[2]string{g.Software, g.Key}]; !ok {
			return false, nil
		}
	}
	for i := range gs {
		b := parts[gs[i].Asset].steps[[2]string{gs[i].Software, gs[i].Key}]
		gs[i].Block, gs[i].Step, gs[i].BlockFix, gs[i].StepFix = b.block, b.step, b.blockFix, b.stepFix
	}
	return true, nil
}

// KeepDisplay computes the parts that are missing or older than displayRenew, so a person opening a page does not wait for them
// (cmd/vedette's warm-reads job, every minute), and drops those no read is served any more (displayMax).
func (s *Service) KeepDisplay(ctx context.Context) error {
	defer s.dropOldParts()
	return s.displayTx(context.WithValue(ctx, renewCtx{}, true), func(ctx context.Context) error {
		if viewOf(ctx) == nil {
			return nil
		}
		if _, err := s.lineGroups(ctx, ListFilter{}); err != nil {
			return fmt.Errorf("findings: keeping the fix blocks: %w", err)
		}
		if _, err := s.possibleItemsOf(ctx, "", false); err != nil {
			return fmt.Errorf("findings: keeping the possible CVEs: %w", err)
		}
		return nil
	})
}

// KeepDisplay is Service.KeepDisplay, for the job that keeps the reads warm.
func (h *FindingHandlers) KeepDisplay(ctx context.Context) error { return h.svc.KeepDisplay(ctx) }

func (s *Service) dropOldParts() {
	d, now := &s.display, s.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	maps.DeleteFunc(d.parts, func(_ partKey, p *displayPart) bool { return now.Sub(p.at) >= displayMax || now.Before(p.at) })
}
