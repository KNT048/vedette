package findings

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The research queue (P-12): one background worker (ResearchWorker, the module's "research" job) works through the possible CVEs
// that are due, as soon as they are, with researchParallel CVEs at once, instead of a run after each hourly match. Its queue is the
// database's state (what is due is read again after each pass), so nothing is lost on a restart; a person's check goes in front
// (pushed), and a match that leaves new work wakes it.
const (
	researchParallel = 2 // CVEs researched at once (each its own lines in turn); a constant, not a setting
	// researchSettle is how long the worker leaves a check key it has just taken, whatever the result: a key whose state a pass does
	// not change (a record that cannot be read) is so never taken in a loop. A new record makes a new key, which is due at once.
	researchSettle = 15 * time.Minute
	// researchPause is how long the worker rests after a pass that stopped (a budget, the AI unavailable, failed calls in a row),
	// unless a person's request arrives; researchIdle is the longest it waits for work with nothing due.
	researchPause = time.Hour
	researchIdle  = time.Hour
)

// ResearchJob is the name of the research worker's job (Jobs).
const ResearchJob = "research"

// researchQueue is the worker's state beside the check's (guarded by checkState.mu).
type researchQueue struct {
	wake     chan struct{}        // a pending wake of the worker (capacity 1)
	pushed   []pushedUnit         // a person's requests, first in first out, ahead of what is due
	inflight map[string]bool      // check keys being checked now
	tried    map[string]time.Time // check keys the worker took, when (researchSettle)
	pause    time.Time            // the worker rests until then (researchPause); a person's request still runs
	// heldUntil is the soonest time a line the ledger holds may be asked again, as the last look found it (nextLook)
	heldUntil time.Time
}

// pushedUnit is a unit a person asked for, with who asked (a person's research is not the automatic one: no daily number, no share).
type pushedUnit struct {
	unit  checkUnit
	actor string
}

// wakeCh is the worker's wake channel, made on first use.
func (s *Service) wakeCh() chan struct{} {
	s.check.mu.Lock()
	defer s.check.mu.Unlock()
	if s.check.rq.wake == nil {
		s.check.rq.wake = make(chan struct{}, 1)
	}
	return s.check.rq.wake
}

// wakeResearch tells the worker to look for work now (new possible CVEs, a changed record, a person's request); it never blocks.
func (s *Service) wakeResearch() {
	select {
	case s.wakeCh() <- struct{}{}:
	default:
	}
}

// push puts a person's units in front of the queue, leaving out those already queued or being checked (one call per line at a time),
// clears their retry times (a person's request reads them at once), marks the check running under the same lock and only then wakes the
// worker, and returns the check's state.
func (s *Service) push(units []checkUnit, actor string) CheckRun {
	s.check.mu.Lock()
	for _, u := range units {
		if s.check.rq.inflight[u.key] || slices.ContainsFunc(s.check.rq.pushed, func(p pushedUnit) bool { return p.unit.key == u.key }) {
			continue
		}
		delete(s.check.rq.tried, u.key)
		s.check.rq.pushed = append(s.check.rq.pushed, pushedUnit{unit: u, actor: actor})
	}
	run := s.queuedRunLocked(len(units), actor)
	s.check.mu.Unlock()
	s.wakeResearch()
	return run
}

// ResearchWorker is the research job's run: it works through what is due until ctx ends (the module turned off, the box shutting
// down), then returns. A pass checks every due unit (dueUnits) and the person's requests that arrive meanwhile; the next pass starts at
// once, or once the worker is woken, the next retry time comes, or researchIdle passes.
func (s *Service) ResearchWorker(ctx context.Context) error {
	wake := s.wakeCh()
	for ctx.Err() == nil {
		units := s.dueUnits(ctx)
		if len(units) > 0 || s.hasPushed() {
			s.startRun(units)
			s.runPossibleCheck(ctx, units, SystemUser)
			continue
		}
		t := time.NewTimer(s.nextLook())
		select {
		case <-ctx.Done():
		case <-wake:
		case <-t.C:
		}
		t.Stop()
	}
	return nil
}

func (s *Service) hasPushed() bool {
	s.check.mu.Lock()
	defer s.check.mu.Unlock()
	return len(s.check.rq.pushed) > 0
}

// startRun records a new pass as the check's state.
func (s *Service) startRun(units []checkUnit) {
	s.check.mu.Lock()
	defer s.check.mu.Unlock()
	s.check.run = &CheckRun{Running: true, Total: len(units), By: SystemUser, StartedAt: store.FormatTS(s.now())}
	s.check.run.LinesTotal, s.check.run.LinesDone = s.check.lines.total, s.check.lines.done
}

// dueUnits is what the automatic research takes now: nothing while the AI cannot run, the automatic reading is off or its budget (the
// daily number, the research share of the month) is used up, the worker rests after a stop, or no full match pass ran since the start;
// else every due unit (a CVE an exploited list added in the last freshExploited first, the newest first; then exploited, then CVSS,
// the longest waiting line first), less those whose pages could not be read in the
// last day, those waiting for their retry time, those just taken (researchSettle) and those of a CVE outside the reporting window
// (windowOut): the research reads a CVE's reference pages by its id, and an older CVE asked for by id would tell which software the
// network runs. A person's own check (StartPossibleCheck) reads them.
func (s *Service) dueUnits(ctx context.Context) []checkUnit {
	if s.cfg.Checker == nil || s.cfg.Checker.Ready(ctx) != nil {
		return nil
	}
	if b := s.cfg.Checker.Budget(ctx); !b.Auto || b.Reached || b.ResearchReached {
		return nil
	}
	if !s.check.adopted.Load() { // once per start: the answers from before the ledger that stand for their record as it is
		if err := s.adoptStanding(ctx); err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: recording the research answers that stand failed", "error", err)
			return nil
		}
		s.check.adopted.Store(true)
	}
	now := s.now()
	s.check.mu.Lock()
	paused := now.Before(s.check.rq.pause)
	s.check.mu.Unlock()
	if paused {
		return nil
	}
	older, known := s.older.read()
	if !known { // no full pass since the start: which CVEs are outside the reporting window is not known yet
		return nil
	}
	items, err := s.possibleItems(ctx, "")
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading possible findings for the research failed", "error", err)
		return nil
	}
	items = s.researchItems(ctx, items)
	all := slices.Clone(items)
	s.check.mu.Lock()
	recent := func(k string) bool { at, ok := s.check.unread[k]; return ok && now.Sub(at) < 24*time.Hour }
	items = slices.DeleteFunc(items, func(it PossibleItem) bool { return recent(it.Question.CheckKey) })
	s.check.mu.Unlock()
	units := s.unitsToCheck(ctx, items)
	s.check.mu.Lock()
	// a finding's due line from check.due too: one whose pages could not be read waits a day like a possible CVE's; never a CVE outside
	// the reporting window (its pages are fetched by its id)
	units = slices.DeleteFunc(units, func(u checkUnit) bool { return s.waiting(u.key, now) || recent(u.key) || older[u.cve] })
	s.check.mu.Unlock()
	units = s.ledgerHeld(ctx, units, now)
	s.freshFirst(ctx, units, now)
	if len(units) > possibleAutoMax {
		units = units[:possibleAutoMax]
	}
	total, done := lineCount(all, units)
	s.check.mu.Lock()
	s.check.lines.total, s.check.lines.done = total, done
	s.check.mu.Unlock()
	return units
}

// ledgerHeld leaves out of units the lines the ai module's ledger holds (a failed call's wait, kept in the database, so a restart does
// not ask again) and those it does not let the automatic research ask for the record the line has now (researchMark: answered for this
// input, or final): they are taken again when the record moves on. It notes the soonest wait for nextLook.
func (s *Service) ledgerHeld(ctx context.Context, units []checkUnit, now time.Time) []checkUnit {
	l := s.ledger()
	if l == nil || len(units) == 0 {
		return units
	}
	items := make([]string, 0, len(units))
	for _, u := range units {
		items = append(items, researchItem(u.cve, u.id))
	}
	held, err := l.AskHeld(ctx, AskKindResearch, items)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading the research questions failed", "error", err)
		return nil // nothing is taken blind: the next look reads it again
	}
	var soonest time.Time
	out := slices.DeleteFunc(units, func(u checkUnit) bool {
		st, ok := held[researchItem(u.cve, u.id)]
		switch {
		case !ok || st.Due:
			return false
		case st.Until.After(now):
			if soonest.IsZero() || st.Until.Before(soonest) {
				soonest = st.Until
			}
			return true
		}
		return st.Mark == researchMark(u.id)
	})
	s.check.mu.Lock()
	s.check.rq.heldUntil = soonest
	s.check.mu.Unlock()
	return out
}

// waiting says a key is not to be taken now: the worker took it a moment ago. Called with checkState.mu held.
func (s *Service) waiting(key string, now time.Time) bool {
	at, ok := s.check.rq.tried[key]
	return ok && now.Sub(at) < researchSettle
}

// nextLook is how long the worker waits with nothing due: until the first retry time, settle or rest ends, at most researchIdle.
func (s *Service) nextLook() time.Duration {
	now := s.now()
	next := now.Add(researchIdle)
	s.check.mu.Lock()
	defer s.check.mu.Unlock()
	soonest := func(t time.Time) {
		if t.After(now) && t.Before(next) {
			next = t
		}
	}
	soonest(s.check.rq.heldUntil)
	for _, at := range s.check.rq.tried {
		soonest(at.Add(researchSettle))
	}
	soonest(s.check.rq.pause)
	return max(next.Sub(now), time.Second)
}

// groupJob is one CVE's units checked together, with who asked.
type groupJob struct {
	units []checkUnit
	actor string
}

// drain checks the groups take hands out, researchParallel at once, never two of one CVE at a time (so never two calls for one line),
// until take has nothing left and every group has ended. take is called by drain's goroutine alone, with the CVEs being checked.
func drain(take func(busy map[string]bool) (groupJob, bool), check func(groupJob)) {
	busy := map[string]bool{}
	done := make(chan string)
	running := 0
	for {
		var job groupJob
		ok := false
		if running < researchParallel {
			job, ok = take(busy)
		}
		if !ok {
			if running == 0 {
				return
			}
			delete(busy, <-done)
			running--
			continue
		}
		cve := job.units[0].cve
		busy[cve] = true
		running++
		go func() {
			check(job)
			done <- cve
		}()
	}
}

// ResumeResearch ends the worker's rest after a stop and wakes it: the AI settings changed (a budget raised, the research share, the
// automatic research turned on, a profile routed). The next pass rests again only when it would still stop: dueUnits takes nothing
// while the budget says so, and a profile still at its cap sends nothing (the router refuses it before a request).
func (s *Service) ResumeResearch() {
	s.check.mu.Lock()
	s.check.rq.pause = time.Time{}
	s.check.mu.Unlock()
	s.wakeResearch()
}

// windowOut is the CVEs outside the reporting window (Vuln.OutsideWindow) that the last full match pass read, with those a match of one
// device read since: the automatic research never takes them (dueUnits). known is false until the first full pass after a start.
type windowOut struct {
	mu    sync.Mutex
	cves  map[string]bool
	known bool
}

// note records the CVEs of vulns outside the reporting window: the whole set of a full pass (full) replaces what is kept, a device's
// match adds its own, into a new map (a reader may hold the one read returned).
func (w *windowOut) note(vulns []Vuln, full bool) {
	var add []string
	for _, v := range vulns {
		if v.OutsideWindow {
			add = append(add, v.CVE)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case full:
		next := make(map[string]bool, len(add))
		for _, c := range add {
			next[c] = true
		}
		w.cves, w.known = next, true
	case !w.known: // a device's match before the first full pass: that pass reads every one
	case slices.ContainsFunc(add, func(c string) bool { return !w.cves[c] }):
		next := maps.Clone(w.cves)
		for _, c := range add {
			next[c] = true
		}
		w.cves = next
	}
}

// read is the CVEs kept and whether a full pass ran since the start. The map is read only.
func (w *windowOut) read() (map[string]bool, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cves, w.known
}

// freshExploited is how recently an exploited list must have added a CVE for its research to go first: the ai module releases the
// research's reads of a day in parts (00:00, 06:00, 12:00, 18:00 in the box's zone), and a CVE added during the day takes the next part
// before the lines that waited longer.
const freshExploited = 7 * 24 * time.Hour

// freshFirst moves to the front of units, the newest addition first, the CVEs an exploited list added in the last freshExploited; the
// order of the rest stays, and a CVE's units stay together. Nothing moves when the list cannot be read.
func (s *Service) freshFirst(ctx context.Context, units []checkUnit, now time.Time) {
	if len(units) == 0 {
		return
	}
	cves := make([]string, 0, len(units))
	for _, u := range units {
		cves = append(cves, u.cve)
	}
	infos, err := s.cfg.Feeds.KevInfo(ctx, uniqueIDs(cves))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading the exploited list to order the research failed", "error", err)
		return
	}
	added := map[string]time.Time{}
	for cve, k := range infos {
		if d, err := time.Parse(time.DateOnly, k.DateAdded); err == nil {
			added[cve] = d
		}
	}
	orderFresh(units, added, now)
}

// orderFresh is freshFirst's order: units of a CVE added in the last freshExploited (added) first, the newest addition first.
func orderFresh(units []checkUnit, added map[string]time.Time, now time.Time) {
	fresh := func(cve string) (time.Time, bool) {
		d, ok := added[cve]
		return d, ok && !d.Before(now.Add(-freshExploited))
	}
	slices.SortStableFunc(units, func(a, b checkUnit) int {
		da, fa := fresh(a.cve)
		db, fb := fresh(b.cve)
		switch {
		case fa && fb:
			return cmp.Or(db.Compare(da), strings.Compare(a.cve, b.cve)) // one day's additions by id: a CVE's units stay together
		case fa:
			return -1
		case fb:
			return 1
		}
		return 0
	})
}
