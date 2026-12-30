package findings

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	oc "github.com/knt048/vedette/core/outcome"
	"github.com/knt048/vedette/core/store"
)

// The outcome of a person's write (core/outcome): the write's handler runs it through Settle, which takes the devices' findings and
// questions before it (snapshot), matches the devices the write changed in the request, at most MatchWait, and answers with what
// changed. A match that runs past the wait goes on; GET /findings/outcome reads the result later (OutcomeSince), from the findings'
// history and the questions as they are then.
//
// Every match of a device runs under the device's own lock (matchLedger), so a person's match and the findings.match reader's never
// run side by side on one device, and the one that comes second skips its match when the first already read past its change: the
// reader skips a device a person's match read after its events (MatchForEvents), a person's match one the reader read after the write.

// MatchWait is how long a person's write waits in the request for the matches of its devices (Settle). A small device matches in well
// under a second, so its result is in the answer; a device of a thousand findings takes seconds on a small box: it is answered pending,
// at once when its last match ran longer than this, and the page reads the result later, so nobody waits in front of a form.
const MatchWait = 1500 * time.Millisecond

// SetMatchWait replaces MatchWait for this service: a test that reads a settled answer must not depend on how fast its machine is.
func (s *Service) SetMatchWait(d time.Duration) { s.matchWait = d }

// matchTries is how many times a device that changes while it is matched is matched before the last try matches it inside the write.
const matchTries = 3

// Why a device was matched (the cause of the log line of each match).
const (
	causePerson   = "person"   // a person's write, in the request (Settle)
	causeReader   = "reader"   // the findings.match reader of inventory's events (MatchForEvents)
	causeFindings = "findings" // findings' own work: a check, an identification, research (OnMatchChanged)
)

// matchCause says why a match runs and when it could be skipped.
type matchCause struct {
	name   string
	queued time.Time // when it was asked for (an event's time, a write's end); zero: now
	// reader: the last event of the device it matches for; skipped when the device's last match read past it (0: never)
	last int64
	// person: when the write was done (monotonic) and, for a write that announced its change in the event log, the log's last event
	// then; skipped when a match that started after the one, or read the log past the other, already ran
	after    time.Time
	afterSeq int64
}

// matchMark is what the ledger keeps of a device's last match.
type matchMark struct {
	head      int64     // the event log's last event when the match started: it read every change up to it (0: not known)
	started   time.Time // monotonic
	startedAt time.Time // when it started (the service's clock)
	at        time.Time // when it ended (the service's clock)
	ended     time.Time // monotonic (set by mark)
	err       error
}

// PersonMatchSlots is how many matches people's writes run at once on the box (matchNow): a bulk of writes, or one write naming many
// devices, queues behind them instead of starting a match of every device together; the reader and the hourly pass are not counted.
const PersonMatchSlots = 2

// matchLedger holds each device's lock, the matches asked for and not done, and its last match.
type matchLedger struct {
	mu       sync.Mutex
	lock     map[string]chan struct{}
	inflight map[string]int
	queued   map[string]int // matches findings' own change asked for (rematch), from its stamp dropped to its match done
	last     map[string]matchMark
	idle     chan struct{} // closed and replaced whenever a match ends (tests wait on it)
	slots    chan struct{} // a token per person's match running (PersonMatchSlots)
}

func (l *matchLedger) init() {
	if l.lock == nil {
		l.lock, l.inflight, l.last, l.idle = map[string]chan struct{}{}, map[string]int{}, map[string]matchMark{}, make(chan struct{})
		l.queued = map[string]int{}
		l.slots = make(chan struct{}, PersonMatchSlots)
	}
}

// slot is the ledger's token channel of people's matches.
func (l *matchLedger) slot() chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init()
	return l.slots
}

// busy says whether a match of one of the devices runs or waits now: its lock is held, a person's match of it is asked for, or
// findings' own change queued one (rematch).
func (l *matchLedger) busy(ids []string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init()
	for _, id := range ids {
		if len(l.lock[id]) > 0 || l.inflight[id] > 0 || l.queued[id] > 0 {
			return true
		}
	}
	return false
}

// acquire takes the device's lock, waiting for a match of it that runs.
func (l *matchLedger) acquire(ctx context.Context, id string) error {
	l.mu.Lock()
	l.init()
	ch := l.lock[id]
	if ch == nil {
		ch = make(chan struct{}, 1)
		l.lock[id] = ch
	}
	l.mu.Unlock()
	select {
	case ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *matchLedger) release(id string) {
	l.mu.Lock()
	ch := l.lock[id]
	l.mu.Unlock()
	<-ch
}

// enter counts a match of the device asked for; leave counts it done and hands over its result.
func (l *matchLedger) enter(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init()
	l.inflight[id]++
}

// leave's two steps are one for everybody who asks the ledger: whoever has the result finds the match done (else the read right after a
// settled answer says pending), and whoever finds it done finds its result there (else a failure hides behind pending). results has room
// for it: nothing waits under the lock.
func (l *matchLedger) leave(id string, results chan<- error, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inflight[id]--; l.inflight[id] <= 0 {
		delete(l.inflight, id)
	}
	results <- err
	close(l.idle)
	l.idle = make(chan struct{})
}

// queue counts a match of each device findings' own change asked for (rematch); the function it returns counts one done.
func (l *matchLedger) queue(ids []string) (done func(id string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init()
	for _, id := range ids {
		l.queued[id]++
	}
	return func(id string) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.queued[id]--; l.queued[id] <= 0 {
			delete(l.queued, id)
		}
	}
}

func (l *matchLedger) mark(id string, m matchMark) {
	m.ended = time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init()
	l.last[id] = m
}

// endedSince says whether a match of the device by itself ended at at or later: it may have read the device later than at.
func (l *matchLedger) endedSince(id string, at time.Time) bool {
	_, m, ok := l.state(id)
	return ok && !m.ended.Before(at)
}

func (l *matchLedger) state(id string) (inflight bool, m matchMark, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init()
	m, ok = l.last[id]
	return l.inflight[id] > 0, m, ok
}

// took is how long the device's last match ran, 0 when none is known.
func (l *matchLedger) took(id string) time.Duration {
	_, m, _ := l.state(id)
	return m.ended.Sub(m.started)
}

// waitIdle returns once no match a person's write asked for is running (tests).
func (l *matchLedger) waitIdle(ctx context.Context) error {
	for {
		l.mu.Lock()
		l.init()
		n, ch := len(l.inflight), l.idle
		l.mu.Unlock()
		if n == 0 {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// eventHead is the event log's last event, 0 when not known.
func (s *Service) eventHead(ctx context.Context) int64 {
	if s.cfg.EventHead == nil {
		return 0
	}
	h, err := s.cfg.EventHead(ctx)
	if err != nil {
		return 0
	}
	return h
}

// MatchForEvents is the findings.match reader's match of a device for its events up to last, asked for at queued (the first event's
// time): skipped when the device's last match read past last (a person's write matched it in the request after those events). last 0
// is never skipped (the reader gives 0 for baseline events, so a baseline is always matched under its mark).
func (s *Service) MatchForEvents(ctx context.Context, assetID string, queued time.Time, last int64) (UpsertResult, error) {
	return s.matchLogged(ctx, assetID, matchCause{name: causeReader, queued: queued, last: last})
}

// matchLogged is one match of a device under its lock, with one log line: why it ran, how long it waited and ran.
func (s *Service) matchLogged(ctx context.Context, assetID string, c matchCause) (res UpsertResult, err error) {
	ctx, cancel := eventContext(ctx)
	defer cancel()
	// cut loose from its caller, never from the service's end: a stop does not wait 10 min for it
	defer context.AfterFunc(s.life(), cancel)() //nolint:contextcheck // the service's life, on purpose not the caller's
	asked := time.Now()
	if c.queued.IsZero() {
		c.queued = s.now()
	}
	if err := s.matches.acquire(ctx, assetID); err != nil {
		return res, fmt.Errorf("findings: waiting for the device's match: %w", err)
	}
	defer s.matches.release(assetID)
	_, last, known := s.matches.state(assetID)
	skip := known && last.err == nil && (c.name == causeReader && c.last > 0 && last.head >= c.last ||
		c.name == causePerson && (last.started.After(c.after) || c.afterSeq > 0 && last.head >= c.afterSeq))
	if !skip && c.name == causePerson { // the device's lock first, then a slot: a second save of one device waits without taking a slot from another device's
		slots := s.matches.slot()
		select {
		case slots <- struct{}{}:
		case <-s.life().Done():
			return res, fmt.Errorf("findings: the service stopped before the device's match: %w", s.life().Err())
		}
		defer func() { <-slots }()
		var done context.CancelFunc
		ctx, done = eventContext(ctx) // the wait for a slot takes nothing from the match's own time
		defer done()
		defer context.AfterFunc(s.life(), done)() //nolint:contextcheck // as above
	}
	start := time.Now()
	if !skip {
		// marked in a defer: a match that panics reads back as failed (the panic goes on to its caller's recover)
		try := func(read rereadMode) (moved bool) {
			head, start, startedAt := s.eventHead(ctx), time.Now(), s.now() // of this try: it reads the device again, so every change before it
			defer func() {
				r := recover()
				if r != nil {
					err = fmt.Errorf("findings: matching device %q panicked: %v", assetID, r)
				}
				if moved = errors.Is(err, errDeviceMoved); !moved {
					s.matches.mark(assetID, matchMark{head: head, started: start, startedAt: startedAt, at: s.now(), err: err})
				}
				if r != nil {
					panic(r)
				}
			}()
			res, err = s.matchDevice(ctx, assetID, read)
			return false // moved is set by the defer
		}
		for n := 1; ; n++ {
			read := rereadRetry
			if n == matchTries {
				read = rereadInWrite
			}
			if !try(read) {
				break
			}
		}
	}
	end := time.Now()
	lag := s.now().Sub(c.queued)
	level := slog.LevelDebug
	if c.name == causePerson || lag >= slowMatch {
		level = slog.LevelInfo
	}
	s.cfg.Log.Log(ctx, level, "findings: a device was matched", "device", assetID, "cause", c.name, "skipped", skip,
		"wait_ms", start.Sub(asked).Milliseconds(), "ms", end.Sub(start).Milliseconds(), "lag_ms", lag.Milliseconds(),
		"created", len(res.Created), "closed", res.Closed, "reopened", res.Reopened, "error", errText(err))
	return res, err
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Settle runs write, a person's change of what findings reads of devices, and says what came of it. devices are the devices the
// person acts on (their findings and questions are read before the write); write returns the devices it asked findings to match again
// (inventory's write: the devices of its events; findings' own: the devices its change concerns), which are matched in the request,
// each under its lock, at most MatchWait in all. A write that fails returns its error and no outcome; once it succeeded Settle never
// fails: what it could not read is an outcome failed ("the change is saved"). A device the write matched that devices did not name
// counts from the findings' history since the write started (OutcomeSince). A match of a device that ran or waited when the write
// started (another person's write, the reader behind on its events: PendingFor) will be in the counts too: other_changes.
func (s *Service) Settle(ctx context.Context, devices []string, actor string, write func(ctx context.Context) ([]string, error)) (oc.Outcome, error) {
	since := s.now().UTC().Truncate(time.Millisecond)
	devices = deviceSet(devices)
	before, err := s.snapshot(ctx, devices)
	if err != nil {
		return oc.Outcome{}, err
	}
	inFlight := s.matches.busy(devices)
	if !inFlight && s.cfg.PendingFor != nil && len(devices) > 0 {
		if p, err := s.cfg.PendingFor(ctx, devices); err == nil {
			inFlight = p
		} else {
			s.cfg.Log.WarnContext(ctx, "findings: reading whether the devices wait for a match failed", "error", err)
		}
	}
	notes := &settleNotes{}
	matched, err := write(context.WithValue(ctx, settleKey{}, notes))
	if err != nil {
		return oc.Outcome{}, err
	}
	// the change is saved: a read from now on shows it, though the bus has not told of it yet
	s.display.changed(partChange{devices: setOf(slices.Concat(devices, matched))})
	s.changed(ctx)
	out, err := s.afterWrite(ctx, devices, actor, since, before, matched, notes)
	if err != nil { // the write is saved: say so, and that its result could not be read
		s.cfg.Log.WarnContext(ctx, "findings: reading the outcome of a person's change failed", "error", err)
		out = oc.Outcome{State: oc.Failed, Since: oc.Millis{Time: since}, Devices: deviceSet(append(slices.Clone(devices), matched...)),
			FailedWhy: "The change is saved; its result could not be read. The hourly match pass matches the device."}
	}
	out.OtherChanges = out.OtherChanges || inFlight
	if out.Follow != nil { // the later read cannot see what ran or waited then: it is told so (GET /findings/outcome others)
		out.Follow.OtherChanges = out.OtherChanges
	}
	return out, nil
}

// afterWrite is Settle once the write is done: the matches, the snapshot after and the difference.
func (s *Service) afterWrite(ctx context.Context, devices []string, actor string, since time.Time, before snapshot, matched []string, notes *settleNotes) (oc.Outcome, error) {
	done := time.Now()
	head := s.eventHead(ctx) // past every event the write made: a match that read past it read the write
	notes.mu.Lock()
	own := deviceSet(notes.devices)
	notes.mu.Unlock()
	byEvents := map[string]bool{}
	for _, d := range matched {
		byEvents[d] = !slices.Contains(own, d)
	}
	matched = deviceSet(append(matched, own...))
	out := oc.Outcome{State: oc.Settled, Since: oc.Millis{Time: since}, Devices: deviceSet(append(slices.Clone(devices), matched...))}
	// A device the reader still has old news for (a first catalogue load's baseline) is left to the reader: matched here its backlog
	// would be news, and every old finding would alert. The reader matches it under the mark, then the write's own events.
	toMatch, baseline := matched, s.baselineFor(ctx, matched)
	if len(baseline) > 0 {
		toMatch = slices.DeleteFunc(slices.Clone(matched), func(d string) bool { return slices.Contains(baseline, d) })
	}
	var failed error
	pending := len(baseline) > 0
	held := len(toMatch) > 0 && s.dataWaits(ctx) // the first data load has not ended: the matches wait for it (datawait.go)
	if len(toMatch) > 0 {
		late, ferr := s.matchNow(ctx, toMatch, done, head, byEvents)
		failed, pending = ferr, pending || late
	}
	if slices.ContainsFunc(toMatch, s.olderWait.waits) { // a new device waits for the older CVEs of its software: its result is read later
		pending = true
	}
	if pending {
		// a write with no event (findings' own change) has none to follow: read later, only the matches it left running tell
		after := int64(0)
		for _, d := range matched {
			if byEvents[d] || slices.Contains(baseline, d) {
				after = head
			}
		}
		out.State, out.Follow = oc.Pending, &oc.Follow{After: after}
	}
	after, err := s.snapshot(ctx, out.Devices) // every device: a finding a merge or split moved to another one did not close
	if err != nil {
		return oc.Outcome{}, err
	}
	gone, err := s.goneOf(ctx, devices)
	if err != nil {
		return oc.Outcome{}, err
	}
	asked, open := diffSnapshots(&out, before, after, devices, gone)
	var others []string
	for _, d := range matched {
		if !slices.Contains(devices, d) {
			others = append(others, d)
		}
	}
	if len(others) > 0 {
		if err := s.countSince(ctx, &out, others, since, before.findings); err != nil {
			return oc.Outcome{}, err
		}
		if err := s.questionsSince(ctx, &out, others, since, asked, open, before.questions); err != nil {
			return oc.Outcome{}, err
		}
	}
	out.Questions.Reason = mainReason(asked, open)
	// old news the reader matches for the device (a baseline) will be in the counts read later: not this write's
	out.OtherChanges = len(baseline) > 0
	if s.cfg.OthersChanged != nil {
		if o, err := s.cfg.OthersChanged(ctx, out.Devices, since, actor); err == nil {
			out.OtherChanges = out.OtherChanges || o
		} else {
			s.cfg.Log.WarnContext(ctx, "findings: reading whether others changed the devices failed", "error", err)
		}
	}
	switch {
	case failed != nil: // pending too: one device failed while another still matches (follow stays)
		out.State, out.FailedWhy = oc.Failed, failedWhy(failed)
	case out.State == oc.Settled && !out.Changed() && held:
		out.UnchangedWhy = heldWhy
	case out.State == oc.Settled && !out.Changed():
		out.UnchangedWhy = s.unchangedWhy(ctx, matched)
	}
	return out, nil
}

// matchNow matches devices for a person's write done at done, each in a goroutine of its own cut loose from the request (eventContext),
// at most PersonMatchSlots at once on the box: it returns when every one ended or MatchWait passed (pending: one still runs, or waits
// for a slot, and goes on; at once when a device's last match ran longer than that), with the first failure that is not the device being gone. A device's match is skipped when one that read the write already ran: one that started after done, or, for a
// device the write's events named (byEvents), one that read the event log past head (the reader, which picks the events up as the
// write commits). A device only findings' own change named has no event to tell by: its match is skipped only by time.
func (s *Service) matchNow(ctx context.Context, devices []string, done time.Time, head int64, byEvents map[string]bool) (pending bool, failed error) {
	results := make(chan error, len(devices)) // room for each: leave sends under the ledger's lock
	for _, d := range devices {
		s.matches.enter(d)
		c := matchCause{name: causePerson, queued: s.now(), after: done}
		if byEvents[d] {
			c.afterSeq = head
		}
		go func() { s.matches.leave(d, results, s.personMatch(ctx, d, c)) }() // personMatch returns also after a panic
	}
	note := func(err error) {
		if err != nil && !errors.Is(err, ErrUnknownAsset) && failed == nil {
			failed = err
			s.cfg.Log.WarnContext(ctx, "findings: matching a device after a person's change failed", "error", err)
		}
	}
	var fire <-chan time.Time
	if s.waitDone != nil {
		fire = s.waitDone()
	} else {
		wait := s.matchWait
		if wait == 0 {
			wait = MatchWait
		}
		if slices.ContainsFunc(devices, func(d string) bool { return s.matches.took(d) > wait }) {
			wait = 0 // its last match ran past the wait: the result will be read later, so nobody waits for nothing
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		fire = timer.C
	}
	got := 0
wait:
	for got < len(devices) {
		select {
		case err := <-results:
			note(err)
			got++
		case <-fire:
			break wait
		case <-ctx.Done():
			break wait
		}
	}
	// the wait is over: a result that came with its end still counts (a failure is never left to a later read)
	for got < len(devices) {
		select {
		case err := <-results:
			note(err)
			got++
			continue
		default:
		}
		break
	}
	return got < len(devices), failed
}

// personMatch is one device's match for a person's write, in its own goroutine: it waits for the device's lock and then for one of the
// PersonMatchSlots (or the service's end), and a panic of the match is its error, logged, never the end of the process.
func (s *Service) personMatch(ctx context.Context, id string, c matchCause) (err error) {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Log.ErrorContext(ctx, "findings: a device's match panicked", "device", id, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = fmt.Errorf("findings: matching device %q panicked: %v", id, r)
		}
	}()
	_, err = s.matchLogged(ctx, id, c)
	return err
}

// baselineFor is BaselineFor of devices; none when it is not set, every one when it fails (logged): a backlog is never risked as news.
func (s *Service) baselineFor(ctx context.Context, devices []string) []string {
	if s.cfg.BaselineFor == nil || len(devices) == 0 {
		return nil
	}
	ds, err := s.cfg.BaselineFor(ctx, devices)
	if err != nil { // not known: left to the reader as if they did, never matched as news
		s.cfg.Log.WarnContext(ctx, "findings: reading whether the devices wait for old news failed", "error", err)
		return devices
	}
	return ds
}

// settleKey marks the context of a write Settle runs: the devices findings' own change asks to match again (rematch) are noted there,
// and Settle matches them with its wait.
type settleKey struct{}

type settleNotes struct {
	mu      sync.Mutex
	devices []string
}

// rematch matches devices again after findings' own change of what their match reads (a person's word on an identity, a rejected
// reading, a confirmed answer): each one's match stamp goes, then each is matched now, a failure logged (the hourly pass matches it).
// Under Settle the devices are only noted: Settle matches them, within its wait, and says what came of it.
func (s *Service) rematch(ctx context.Context, devices []string, after string) {
	for _, d := range devices {
		s.stamps.drop(d)
	}
	if n, ok := ctx.Value(settleKey{}).(*settleNotes); ok {
		n.mu.Lock()
		n.devices = append(n.devices, devices...)
		n.mu.Unlock()
		return
	}
	done := s.matches.queue(devices) // a person's write meanwhile counts them as other changes (busy)
	for _, d := range devices {
		func() {
			defer done(d) // also when the match panics: the device is never left counted as queued
			if _, err := s.OnMatchChanged(ctx, d); err != nil && !errors.Is(err, ErrUnknownAsset) {
				s.cfg.Log.WarnContext(ctx, "findings: matching a device again after a change failed", "change", after, "device", d, "error", err)
			}
		}()
	}
}

// failedWhy is a failed match in words.
func failedWhy(err error) string {
	if store.IsTransient(err) {
		return "The database was busy, so Vedette could not match the device again now. The change is saved; the hourly match pass matches it."
	}
	return "Matching the device again failed. The change is saved; the hourly match pass matches it again."
}

// unchangedWhy says why a write changed no finding and no question.
func (s *Service) unchangedWhy(ctx context.Context, matched []string) string {
	if len(matched) == 0 {
		return "Nothing Vedette matches on changed, so no finding or question changed."
	}
	for _, d := range matched {
		if ig, err := s.cfg.Inventory.IsIgnored(ctx, d); err == nil && ig {
			return "The device is ignored, so Vedette does not match it."
		}
	}
	return "Vedette matched the device again with the change; no finding or question changed."
}

// deviceSet is ids sorted, each once, without "".
func deviceSet(ids []string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	out = slices.Compact(out)
	if i := slices.Index(out, ""); i >= 0 {
		out = slices.Delete(out, i, i+1)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// snapshot is what a write can change of devices' findings and questions: each finding's CVE and whether it is open, each question's
// kind and whether it waits for a person.
type snapshot struct {
	findings  map[string]snapFinding
	questions map[string]snapQuestion
}

type snapFinding struct {
	asset, cve string
	open       bool
	kept       bool // handled as accepted risk or mitigated: still affected, never told as closed
}

type snapQuestion struct {
	asset string
	kind  QuestionKind
	open  bool // not answered, and asked in Needs your input (a question held for Review AI answers is not)
	// line is the software line the question is about; waits says it waits for that line's version (versionWaitingQuestion): the
	// line's questions are ONE item to the person (PossibleItem.VersionWaiting), so they count once (unit).
	line  string
	waits bool
}

// unit is what a person sees of the question: the line it waits for the version of (one item for every CVE the version would decide),
// else the question itself.
func (q snapQuestion) unit(id string) string {
	if q.open && q.waits {
		return "wait|" + q.asset + "|" + q.line
	}
	return id
}

// questionWaits is versionWaitingQuestion of an unanswered question as the question table keeps it: its kind, and the version and the
// undecided reason of its detail.
func questionWaits(kind QuestionKind, version, reason string) bool {
	return versionWaitingQuestion(Question{Kind: kind, Detail: QuestionDetail{Version: version, Undecided: &Undecided{Reason: reason}}})
}

func (s *Service) snapshot(ctx context.Context, devices []string) (snapshot, error) {
	out := snapshot{findings: map[string]snapFinding{}, questions: map[string]snapQuestion{}}
	if len(devices) == 0 {
		return out, nil
	}
	ids, _ := json.Marshal(devices)
	q := s.rd(ctx)
	rows, err := q.QueryContext(ctx, `SELECT id, asset_id, cve, state = 'open', state = 'handled' AND resolution IN ('accepted', 'mitigated') FROM fnd_finding WHERE asset_id IN (SELECT value FROM json_each(?))`, string(ids))
	if err != nil {
		return out, fmt.Errorf("findings: reading the devices' findings: %w", err)
	}
	for rows.Next() {
		var id string
		var f snapFinding
		if err := rows.Scan(&id, &f.asset, &f.cve, &f.open, &f.kept); err != nil {
			_ = rows.Close()
			return out, fmt.Errorf("findings: reading the devices' findings: %w", err)
		}
		out.findings[id] = f
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return out, fmt.Errorf("findings: reading the devices' findings: %w", err)
	}
	rows, err = q.QueryContext(ctx, `SELECT id, asset_id, kind, answer IS NULL AND coalesce(json_extract(detail, '$.review'), 0) = 0,
		coalesce(software_id, ''), coalesce(json_extract(detail, '$.version'), ''), coalesce(json_extract(detail, '$.undecided.reason'), '')
		FROM fnd_question WHERE asset_id IN (SELECT value FROM json_each(?))`, string(ids))
	if err != nil {
		return out, fmt.Errorf("findings: reading the devices' questions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, version, reason string
		var x snapQuestion
		if err := rows.Scan(&id, &x.asset, &x.kind, &x.open, &x.line, &version, &reason); err != nil {
			return out, fmt.Errorf("findings: reading the devices' questions: %w", err)
		}
		x.waits = questionWaits(x.kind, version, reason)
		out.questions[id] = x
	}
	return out, rows.Err()
}

// diffSnapshots adds to out what changed from before (of the devices named) to after (of them and of every other device the write
// matched); asked and open count the kinds of the questions asked (new or again) and of those open, for the main reason. gone are the
// named devices that no longer exist after (merged into another).
//
// A (device, CVE) changes, not a row: a finding folded into another row of its CVE on its device (a line's findings joined, a source's
// parts joined) did not close while one stays open there (handled, when the one left is accepted or mitigated); a new row of a CVE open
// there before did not open it. A row that kept its id is judged on the device it is on after (a split moved it: no change). A row of
// a device that is gone (merged into another) is judged on the CVE across the devices left: closed only when none of them has it open.
// A row after on a device the person did not name, that before did not have, is left to the history (countSince, questionsSince).
func diffSnapshots(out *oc.Outcome, before, after snapshot, named []string, gone map[string]bool) (asked, open map[QuestionKind]int) {
	type key struct{ dev, cve string }
	type side struct{ open, kept bool }
	bef, aft, cveAft := map[key]side{}, map[key]side{}, map[string]side{}
	opened, reopened, closed, handled := map[key]bool{}, map[key]bool{}, map[key]bool{}, map[key]bool{}
	for id, b := range before.findings {
		dev := b.asset
		if a, ok := after.findings[id]; ok {
			dev = a.asset // judged where it is now
		} else if gone[b.asset] {
			continue // judged on the CVE, below
		}
		k := key{dev, b.cve}
		bef[k] = side{open: bef[k].open || b.open}
	}
	for id, a := range after.findings {
		b, had := before.findings[id]
		if !had && !slices.Contains(named, a.asset) {
			continue
		}
		k := key{a.asset, a.cve}
		aft[k] = side{open: aft[k].open || a.open, kept: aft[k].kept || a.kept}
		cveAft[a.cve] = side{open: cveAft[a.cve].open || a.open, kept: cveAft[a.cve].kept || a.kept}
		switch {
		case !had && a.open:
			opened[k] = true
		case had && !b.open && a.open:
			reopened[k] = true
		case had && b.open && !a.open && a.kept:
			handled[k] = true
		case had && b.open && !a.open:
			closed[k] = true
		}
	}
	var goneCVEs []string
	for id, b := range before.findings {
		if _, ok := after.findings[id]; ok || !b.open {
			continue
		}
		if gone[b.asset] {
			goneCVEs = append(goneCVEs, b.cve)
			continue
		}
		closed[key{b.asset, b.cve}] = true // gone with its software, or folded into another row (then the device keeps the CVE)
	}
	keys := slices.Collect(maps.Keys(bef))
	for k := range aft {
		if _, ok := bef[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(x, y key) int { return cmp.Or(cmp.Compare(x.cve, y.cve), cmp.Compare(x.dev, y.dev)) })
	left := map[string]bool{} // CVEs a device left closed or handled: a merged-away device's row of them is that change
	for _, k := range keys {
		b, a := bef[k], aft[k]
		if b.open && !a.open && (handled[k] || closed[k]) {
			left[k.cve] = true
		}
		switch {
		case a.open && !b.open && reopened[k]:
			out.Reopened.Add(k.dev, k.cve)
		case a.open && !b.open && opened[k]:
			out.Opened.Add(k.dev, k.cve)
		case b.open && !a.open && (handled[k] || closed[k] && a.kept):
			out.Handled.Add(k.dev, k.cve)
		case b.open && !a.open && closed[k]:
			out.Closed.Add(k.dev, k.cve)
		}
	}
	// a merged-away device's open CVE: closed only when no device left has it open; handled when one has it accepted or mitigated
	slices.Sort(goneCVEs)
	for _, c := range slices.Compact(goneCVEs) {
		switch {
		case cveAft[c].open, left[c]:
		case cveAft[c].kept:
			out.Handled.Add("", c)
		default:
			out.Closed.Add("", c)
		}
	}
	// what a person sees is counted: a line waiting for its version is one question however many CVEs it would decide (snapQuestion.unit)
	asked, open = map[QuestionKind]int{}, map[QuestionKind]int{}
	openBefore, openAfter, told := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for id, b := range before.questions {
		if b.open {
			openBefore[b.unit(id)] = true
		}
	}
	for id, a := range after.questions {
		if a.open {
			openAfter[a.unit(id)] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(after.questions)) {
		a := after.questions[id]
		b, had := before.questions[id]
		u := a.unit(id)
		switch {
		case !had && !slices.Contains(named, a.asset):
		case !a.open || told[u] || openBefore[u]:
		case !had:
			told[u] = true
			out.Questions.Added++
			asked[a.kind]++
		case !b.open:
			told[u] = true
			out.Questions.AskedAgain++
			asked[a.kind]++
		}
	}
	removed := 0
	for u := range openBefore {
		if !openAfter[u] {
			removed++
		}
	}
	out.Questions.Removed = &removed
	counted := map[string]bool{}
	for _, id := range slices.Sorted(maps.Keys(after.questions)) {
		a := after.questions[id]
		if _, had := before.questions[id]; a.open && (had || slices.Contains(named, a.asset)) && !counted[a.unit(id)] { // the others' are counted from their rows
			counted[a.unit(id)] = true
			out.Questions.Open++
			open[a.kind]++
		}
	}
	return asked, open
}

// mainReason is what most of the asked questions ask, in words; with none asked, what most of the open ones ask.
func mainReason(asked, open map[QuestionKind]int) string {
	m := asked
	if len(m) == 0 {
		m = open
	}
	var best QuestionKind
	for _, k := range QuestionKinds {
		if m[k] > m[best] {
			best = k
		}
	}
	if m[best] == 0 {
		return ""
	}
	return questionWords(best)
}

// OutcomeSince is the outcome of the changes of a device since a time, read later (a pending outcome's Follow). Pending while a match
// of it a person's write asked for runs. Then, from what shows the device was matched after the write: a match of it that started
// since then (failed when it failed, else settled), or one that read the event log past after; for a write with events (after > 0),
// the findings.match reader past after (settled) or not yet (pending). Nothing of that (a write with no event, findings' own change,
// whose match a restart lost): unknown, never settled. The counts come from the findings' history since then (opened, closed,
// handled, opened again, whoever made them) and the questions as they are: Questions.Removed is not known then, and OtherChanges
// says whether someone other than actor changed the device's software since, or others (the write's Follow.OtherChanges) says its
// answer already included other changes (a baseline the reader matched, a match running then).
func (s *Service) OutcomeSince(ctx context.Context, device string, since time.Time, after int64, others bool, actor string) (oc.Outcome, error) {
	if ok, err := s.deviceKnown(ctx, device); err != nil {
		return oc.Outcome{}, err
	} else if !ok {
		return oc.Outcome{}, ErrUnknownAsset
	}
	since = since.UTC().Truncate(time.Millisecond)
	out := oc.Outcome{State: oc.Settled, Since: oc.Millis{Time: since}, Devices: []string{device}}
	inflight, last, known := s.matches.state(device)
	matchedSince := known && !last.startedAt.Before(since)
	if !matchedSince && s.passes.Load() == 0 {
		// the reader is past the write's events but nothing was matched: the box restarted while the device waited for its data, and the
		// first pass matches it
		if never, err := s.neverMatched(ctx, device); err != nil {
			return oc.Outcome{}, fmt.Errorf("findings: reading when a device was checked: %w", err)
		} else if never && after > 0 {
			inflight = true
		}
	}
	switch {
	case inflight, s.olderWait.waits(device): // or a new device that waits for the older CVEs of its software (olderwait.go)
		out.State = oc.Pending
	case matchedSince && last.err != nil && !errors.Is(last.err, ErrUnknownAsset):
		out.State, out.FailedWhy = oc.Failed, failedWhy(last.err)
	case matchedSince, known && after > 0 && last.head >= after: // matched after the write, whatever the reader's place
	case after > 0 && s.cfg.MatchPast != nil && s.cfg.MatchPast(after): // the reader matched (or skipped as matched) its events
	case after > 0 && s.cfg.MatchPast != nil:
		out.State = oc.Pending
	default:
		out.State = oc.Unknown
	}
	if out.State == oc.Pending {
		out.Follow = &oc.Follow{After: after}
	}
	if err := s.countSince(ctx, &out, []string{device}, since, nil); err != nil {
		return oc.Outcome{}, err
	}
	asked, open := map[QuestionKind]int{}, map[QuestionKind]int{}
	if err := s.questionsSince(ctx, &out, []string{device}, since, asked, open, nil); err != nil {
		return oc.Outcome{}, err
	}
	out.Questions.Reason = mainReason(asked, open)
	out.OtherChanges = others // what the write's own answer already knew (Follow.OtherChanges)
	if s.cfg.OthersChanged != nil {
		if o, err := s.cfg.OthersChanged(ctx, out.Devices, since, actor); err == nil {
			out.OtherChanges = out.OtherChanges || o
		}
	}
	if out.State == oc.Pending {
		out.Follow.OtherChanges = out.OtherChanges
	}
	if out.State == oc.Settled && !out.Changed() {
		out.UnchangedWhy = "No finding or question of the device changed since then."
	}
	return out, nil
}

// goneOf is the devices of devices that no longer exist (merged into another, deleted).
func (s *Service) goneOf(ctx context.Context, devices []string) (map[string]bool, error) {
	if len(devices) == 0 {
		return nil, nil
	}
	m, err := s.cfg.Inventory.Assets(ctx, devices)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the devices: %w", err)
	}
	gone := map[string]bool{}
	for _, d := range devices {
		if _, ok := m[d]; !ok {
			gone[d] = true
		}
	}
	return gone, nil
}

// deviceKnown says whether the device exists for the findings' readers (MatchInput leaves out an ignored one; Assets does not).
func (s *Service) deviceKnown(ctx context.Context, device string) (bool, error) {
	m, err := s.cfg.Inventory.Assets(ctx, []string{device})
	if err != nil {
		return false, fmt.Errorf("findings: reading the device: %w", err)
	}
	_, ok := m[device]
	return ok, nil
}

// countSince adds to out the (device, CVE) changes of devices since a time, from their findings' history, in CVE order: a finding
// created since then and open now is opened, unless another of its CVE was open on its device then (a re-row); one handled since
// then and handled now is closed (handled when it, or another row of its CVE left there, is accepted or mitigated), unless its CVE is
// open on its device now; one opened again since then and open now (not created since) is opened again. A finding of counted (the
// snapshot of the devices named: one a merge or split moved) is counted there.
func (s *Service) countSince(ctx context.Context, out *oc.Outcome, devices []string, since time.Time, counted map[string]snapFinding) error {
	ids, _ := json.Marshal(devices)
	rows, err := s.rd(ctx).QueryContext(ctx, `SELECT f.id, f.asset_id, f.cve, f.state = 'open', ifnull(f.resolution, '') IN ('accepted', 'mitigated'),
			max(e.kind = 'created'), max(e.kind = 'handled'), max(e.kind = 'reopened'),
			EXISTS (SELECT 1 FROM fnd_finding o WHERE o.asset_id = f.asset_id AND o.cve = f.cve AND o.id <> f.id AND o.state = 'open'),
			EXISTS (SELECT 1 FROM fnd_finding o WHERE o.asset_id = f.asset_id AND o.cve = f.cve AND o.id <> f.id
				AND o.resolution IN ('accepted', 'mitigated')),
			EXISTS (SELECT 1 FROM fnd_finding o WHERE o.asset_id = f.asset_id AND o.cve = f.cve AND o.id <> f.id AND o.first_seen < ?2
				AND (o.state = 'open' OR o.resolved_at >= ?2))
		FROM fnd_finding_event e JOIN fnd_finding f ON f.id = e.finding_id
		WHERE f.asset_id IN (SELECT value FROM json_each(?1)) AND e.ts >= ?2 AND e.kind IN ('created', 'handled', 'reopened')
		GROUP BY f.id ORDER BY f.cve, f.asset_id, f.id`, string(ids), store.FormatTS(since))
	if err != nil {
		return fmt.Errorf("findings: reading the devices' history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, dev, cve string
		var open, kept, created, handled, reopened, otherOpen, otherKept, openBefore bool
		if err := rows.Scan(&id, &dev, &cve, &open, &kept, &created, &handled, &reopened, &otherOpen, &otherKept, &openBefore); err != nil {
			return fmt.Errorf("findings: reading the devices' history: %w", err)
		}
		if _, ok := counted[id]; ok {
			continue
		}
		switch {
		case created && open && !openBefore:
			out.Opened.Add(dev, cve)
		case created:
		case reopened && open && !openBefore:
			out.Reopened.Add(dev, cve)
		case open, otherOpen: // the CVE is open on the device: no change of it
		case handled && (kept || otherKept):
			out.Handled.Add(dev, cve)
		case handled:
			out.Closed.Add(dev, cve)
		}
	}
	return rows.Err()
}

// questionsSince adds to out the devices' questions as they are now: the open ones, and those asked since a time (new or asked again:
// the two are one row each, told apart only before and after a write). asked and open count their kinds; a question of counted
// (the snapshot of the devices named, one a merge or split moved) is counted there.
func (s *Service) questionsSince(ctx context.Context, out *oc.Outcome, devices []string, since time.Time, asked, open map[QuestionKind]int,
	counted map[string]snapQuestion) error {
	ids, _ := json.Marshal(devices)
	rows, err := s.rd(ctx).QueryContext(ctx, `SELECT id, asset_id, kind, asked_at >= ?, coalesce(software_id, ''),
		coalesce(json_extract(detail, '$.version'), ''), coalesce(json_extract(detail, '$.undecided.reason'), '') FROM fnd_question
		WHERE asset_id IN (SELECT value FROM json_each(?)) AND answer IS NULL AND coalesce(json_extract(detail, '$.review'), 0) = 0`,
		store.FormatTS(since), string(ids))
	if err != nil {
		return fmt.Errorf("findings: reading the devices' questions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	seenOpen, seenAsked := map[string]bool{}, map[string]bool{}
	for id, c := range counted { // a line counted there is not counted again by another of its questions
		if c.open {
			seenOpen[c.unit(id)] = true
		}
	}
	for rows.Next() {
		var id, version, reason string
		q := snapQuestion{open: true}
		var recent bool
		if err := rows.Scan(&id, &q.asset, &q.kind, &recent, &q.line, &version, &reason); err != nil {
			return fmt.Errorf("findings: reading the devices' questions: %w", err)
		}
		if _, ok := counted[id]; ok {
			continue
		}
		q.waits = questionWaits(q.kind, version, reason)
		u := q.unit(id)
		if !seenOpen[u] {
			seenOpen[u] = true
			out.Questions.Open++
			open[q.kind]++
		}
		if recent && !seenAsked[u] {
			seenAsked[u] = true
			out.Questions.Added++
			asked[q.kind]++
		}
	}
	return rows.Err()
}

// devicesOf is the devices of findings or questions (ids of either kind): the devices a person's write about them acts on, read before
// it (Settle). An unknown id has none: the write itself says it is not found.
func (s *Service) devicesOf(ctx context.Context, findings, questions []string) ([]string, error) {
	f, _ := json.Marshal(findings)
	q, _ := json.Marshal(questions)
	if findings == nil {
		f = []byte("[]")
	}
	if questions == nil {
		q = []byte("[]")
	}
	rows, err := s.rd(ctx).QueryContext(ctx, `SELECT asset_id FROM fnd_finding WHERE id IN (SELECT value FROM json_each(?))
		UNION SELECT asset_id FROM fnd_question WHERE id IN (SELECT value FROM json_each(?))`, string(f), string(q))
	if err != nil {
		return nil, fmt.Errorf("findings: reading the devices of a change: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reading the devices of a change: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// settled runs write, a person's change of findings or questions about the findings and questions given (their devices are read
// first), through Settle: what came of it.
func (s *Service) settled(ctx context.Context, user string, findings, questions, devices []string, write func(ctx context.Context) error) (*oc.Outcome, error) {
	ds, err := s.devicesOf(ctx, findings, questions)
	if err != nil {
		return nil, err
	}
	o, err := s.Settle(ctx, append(ds, devices...), user, func(ctx context.Context) ([]string, error) { return nil, write(ctx) })
	if err != nil {
		return nil, err
	}
	return &o, nil
}
