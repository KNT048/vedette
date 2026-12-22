package sensoractive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// ---- What the box will do with a device, and in the next scan window (GET /scanning/history?asset=, GET /scanning plan) ----
//
// Both are read only and made of the rules the window's driver (Tick) runs by: the same reads of what a device is owed (owedState,
// owedReason), the same policy (allPortsPlan), the same window arithmetic and the same estimates the runs show (typicalCheck,
// deviceCheck, sweepTime, the time this box's own recent runs of a kind took). A time the box cannot tell is nil, never a guess.

// Steps of the window's plan, in the order Tick runs them. The page's "Order in the window" list has the same keys.
const (
	PlanFirst      = "first"       // the first checks of devices no check reached yet, before the sweep
	PlanSNMP       = "snmp"        // the window's round of SNMP reads
	PlanSweep      = "sweep"       // the pass of the ranges
	PlanChecks     = "checks"      // the rest of the waiting device checks and the scans devices are owed
	PlanWeeklyFull = "weekly_full" // the weekly scan of every port
)

// CheckNow is the live device check of a device: the one running now, else the first that waits.
type CheckNow struct {
	RunID   string
	Running bool       // false: it is queued for the scanner, or waits for its turn in the scan window
	Ahead   int        // the runs the box takes before it (0 while it runs)
	EndsAt  *time.Time // when the box expects it to end; nil when it cannot tell
}

// DeviceOutlook is what the box does with a device now and next.
type DeviceOutlook struct {
	Now *CheckNow
	// NextCheckAt is when the box next checks the device by itself: its first check, the scan it is owed or its weekly scan of every
	// port, the earliest, moved into the scan window. Nil when the box does not check it by itself again (the policy of a fragile,
	// unclassified or never-scan device, scanning off) or cannot tell when.
	NextCheckAt *time.Time
	// NextFullPortsAt is when the weekly scan of every port of the device is next made: a week after the last one, moved into the scan
	// window and to a place with room for a whole run. Nil when the device never gets it, or scanning is off.
	NextFullPortsAt *time.Time
}

// DeviceOutlook reads DeviceOutlook of device id; sweepAt is the next start of the sweep's schedule (nil: none), which the plan of the
// window the weekly scan falls in needs. An unknown device has none. Nothing is written.
func (s *Service) DeviceOutlook(ctx context.Context, id string, sweepAt *time.Time) (DeviceOutlook, error) {
	var out DeviceOutlook
	now, err := s.checkNow(ctx, id)
	if err != nil {
		return out, err
	}
	out.Now = now
	if s.off.Load() {
		return out, nil
	}
	st, err := s.inv.Settings(ctx)
	if err != nil {
		return out, err
	}
	if st.allowed() != nil || !st.hasWindow() {
		return out, nil
	}
	dec, err := s.inv.ScanPolicy(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if !dec.checkable() {
		return out, nil
	}
	if out.NextFullPortsAt, err = s.nextFullPorts(ctx, st, dec, id, sweepAt); err != nil {
		return out, err
	}
	var owedAt *time.Time
	switch {
	case now != nil && !now.Running: // queued or waiting: it is checked when the window lets it
		owedAt = s.inWindow(st, s.clock(), 0)
	case now != nil: // being checked now
	default:
		if owedAt, err = s.nextOwed(ctx, st, dec, id); err != nil {
			return out, err
		}
	}
	out.NextCheckAt = earliest(owedAt, out.NextFullPortsAt)
	return out, nil
}

// checkNow is the live device check of device id (the running one first, else the oldest that waits) and where it stands in its lane.
func (s *Service) checkNow(ctx context.Context, id string) (*CheckNow, error) {
	var rid string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT id FROM core_run WHERE module = ? AND kind = ? AND subject_kind = 'device' AND subject_id = ?
		AND status IN ('running', 'stopping', 'queued', 'waiting')
		ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'stopping' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END, queued_at, rowid LIMIT 1`, ModuleID, RunCheck, id).Scan(&rid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // no live check
	}
	if err != nil {
		return nil, fmt.Errorf("sensoractive: read the live check of a device: %w", err)
	}
	r, err := s.runs.Read(ctx, rid)
	if errors.Is(err, run.ErrNotFound) {
		return nil, nil //nolint:nilnil // it ended between the two reads
	}
	if err != nil {
		return nil, err
	}
	at := s.runs.Standing(ctx, r)
	return &CheckNow{RunID: r.ID, Running: at.Running, Ahead: at.Ahead, EndsAt: at.EndsAt}, nil
}

// nextOwed is when the window's queue next checks device id for what it owes it: its first check, or the normal scan after a gentle
// look. Nil when nothing is owed, or when the queue already tried it in this process (it queues each device once: a refused or failed
// scan is not queued again until the box restarts or the settings change).
func (s *Service) nextOwed(ctx context.Context, st Settings, dec Decision, id string) (*time.Time, error) {
	s.mu.Lock()
	tried := s.owedTried[id]
	s.mu.Unlock()
	if tried {
		return nil, nil
	}
	o, err := s.owedState(ctx, id, store.FormatTS(s.clock().Add(-owedRetry)))
	if err != nil {
		return nil, err
	}
	if owedReason(dec, o) != "" {
		return s.afterQueue(st, s.inWindow(st, s.clock(), 0)), nil
	}
	// A normal scan was made lately: the next one is owed once it is owedRetry old (only a device that had a gentle look).
	if o.queuedNow == 0 && o.busy > 0 && o.gentle > 0 && !dec.Fragile && (!dec.Unclassified || dec.VersionsOnly) && !dec.FirstGentle && o.lastNormal != "" {
		if last, err := time.Parse(time.RFC3339Nano, o.lastNormal); err == nil {
			return s.afterQueue(st, s.inWindow(st, last.Add(owedRetry), 0)), nil
		}
	}
	return nil, nil
}

// queueRanIn says the window's queue already looked at what the devices are owed in the window that is open now (queueOwedNormal runs
// once per window); end is when that window closes.
func (s *Service) queueRanIn(st Settings) (end time.Time, ran bool) {
	start, end, ok := st.window(s.local())
	if !ok {
		return time.Time{}, false
	}
	p := s.owedQueued.Load()
	return end, p != nil && p.Equal(start)
}

// afterQueue moves a time at which a device is owed a check out of the open window when the queue already ran in it: what became owed
// after that is queued when the next window opens.
func (s *Service) afterQueue(st Settings, at *time.Time) *time.Time {
	if at == nil {
		return nil
	}
	if end, ran := s.queueRanIn(st); ran && at.Before(end) {
		return s.inWindow(st, end, 0)
	}
	return at
}

// nextFullPorts is when the weekly scan of every port of device id is next made; nil when the policy gives the device none, and when the
// box cannot tell: the round takes one device at a time, so the device's place in it (the plan's own order and room) decides whether it
// is reached in the window it falls due in, and when.
func (s *Service) nextFullPorts(ctx context.Context, st Settings, dec Decision, id string, sweepAt *time.Time) (*time.Time, error) {
	if _, why := allPortsPlan(dec, st); why != "" {
		return nil, nil
	}
	var last, outcome string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT coalesce(last_at, ''), coalesce(outcome, '') FROM sa_all_ports WHERE asset_id = ?`, id).Scan(&last, &outcome)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("sensoractive: read the weekly scan of a device: %w", err)
	}
	at := s.inWindow(st, s.fullDueAt(last, outcome, id, st), nmapargv.AllPortsWindowRoom)
	if at == nil {
		return nil, nil
	}
	start, end, ok := st.scanWindow().Span(at.In(s.zone()), s.zone())
	if !ok {
		return nil, nil
	}
	pl, err := s.planOf(ctx, PlanInput{From: start, To: end, SweepAt: sweepAt})
	if err != nil {
		return nil, err
	}
	idx := slices.Index(pl.weekly, id)
	if idx < 0 {
		return nil, nil // the window has no room for it: the round reaches it in a later window, which the box cannot tell yet
	}
	var from *time.Time
	for _, p := range pl.steps {
		if p.Step == PlanWeeklyFull {
			from = p.Start
		}
	}
	if from == nil || (idx > 0 && !pl.perKnown) {
		return nil, nil
	}
	t := from.Add(time.Duration(idx) * pl.per)
	if t.Before(*at) {
		t = *at
	}
	t = t.UTC()
	return &t, nil
}

// fullDueAt is when device id's weekly scan falls due: now when it never had one (or its last is a week old), else a week after it. A
// device the round holds out of the window that is open now (its first failure) is due when that window ends.
func (s *Service) fullDueAt(last, outcome, id string, st Settings) time.Time {
	due := s.clock()
	if at, err := time.Parse(time.RFC3339Nano, last); err == nil && at.Add(allPortsEvery).After(due) {
		due = at.Add(allPortsEvery)
	}
	if start, end, ok := st.window(s.local()); ok && outcome == allPortsRetry && s.heldAllPorts(id, start) && due.Before(end) {
		due = end
	}
	return due
}

// inWindow is the first moment not before t at which a run that needs room of the scan window can start: inside a window with at least
// room left, else when the next window opens. Nil when no window ever opens.
func (s *Service) inWindow(st Settings, t time.Time, room time.Duration) *time.Time {
	w, loc := st.scanWindow(), s.zone()
	for range 16 { // a window can be too short for room: the next ones are tried (a week has at most seven)
		at := w.OpenAt(t, loc)
		start, end, ok := w.Span(at, loc)
		if !ok || (at.Equal(t) && !w.Contains(t, loc)) {
			return nil // it never opens
		}
		if start.After(at) {
			at = start
		}
		if end.Sub(at) >= room {
			u := at.UTC()
			return &u
		}
		t = end
	}
	return nil
}

// hasWindow says the box's window opens at all: days are chosen and it has a length.
func (st Settings) hasWindow() bool { return len(st.Days) > 0 && st.From != st.To }

func earliest(a, b *time.Time) *time.Time {
	switch {
	case a == nil:
		return b
	case b == nil || a.Before(*b):
		return a
	}
	return b
}

// ---- the plan of a window ----

// PlanInput is the window to plan, as absolute times, and what the sweep's schedule says: its next start (nil: none is set), which the
// sweep step uses when no pass is going on.
type PlanInput struct {
	From, To time.Time
	SweepAt  *time.Time
}

// PlanStep is one step of the plan: what the window's driver does with the devices it covers, and when, as far as the box can tell.
type PlanStep struct {
	Step    string
	Devices int        // devices (the sweep: addresses) it covers in this window
	Start   *time.Time // nil when a step before it cannot tell how long it takes
	Minutes *int       // nil when the box has no estimate of its time
	// GivesWay: a person's scan started during it takes the scanner first and the step goes on after it.
	GivesWay bool
}

// WindowPlan is the steps the window [in.From, in.To) runs, in the order Tick runs them, with what each covers and, where the box has an
// estimate, when it starts and how long it takes. A step with nothing to do in the window is left out; no steps while scanning is off,
// the scope is not confirmed or the module is off. A start is the window's opening (or now, inside it) plus the estimates of the steps
// before it, and nil when one of them has none. Nothing is written. It reads every device: the answer is kept 30 s.
func (s *Service) WindowPlan(ctx context.Context, in PlanInput) ([]PlanStep, error) {
	p, err := s.planOf(ctx, in)
	return slices.Clone(p.steps), err
}

// planned is a plan with what the device answers need of its weekly step: the devices it covers in the round's order and the time one
// takes (perKnown: the box has one).
type planned struct {
	steps    []PlanStep
	weekly   []string
	per      time.Duration
	perKnown bool
}

// planFor is how long a plan is kept: it reads every device, and the device page asks again every few seconds.
const planFor = 30 * time.Second

type planMemo struct {
	in PlanInput
	at time.Time
	p  planned
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// planOf is plan(in), kept planFor for the same window and sweep time.
func (s *Service) planOf(ctx context.Context, in PlanInput) (planned, error) {
	s.mu.Lock()
	if m := s.planMemo; m != nil && s.clock().Sub(m.at) < planFor && m.in.From.Equal(in.From) && m.in.To.Equal(in.To) && sameTime(m.in.SweepAt, in.SweepAt) {
		p := m.p
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()
	p, err := s.plan(ctx, in)
	if err != nil {
		return planned{}, err
	}
	s.mu.Lock()
	s.planMemo = &planMemo{in: in, at: s.clock(), p: p}
	s.mu.Unlock()
	return p, nil
}

func (s *Service) plan(ctx context.Context, in PlanInput) (planned, error) {
	if s.off.Load() {
		return planned{}, nil
	}
	st, err := s.inv.Settings(ctx)
	if err != nil {
		return planned{}, err
	}
	if st.allowed() != nil || !in.To.After(in.From) {
		return planned{}, nil
	}
	now := s.clock()
	begin := in.From
	if now.After(begin) {
		begin = now // inside the window: what is left of it
	}
	if !begin.Before(in.To) {
		return planned{}, nil
	}
	open := !now.Before(in.From)
	_, queueRan := s.queueRanIn(st)
	queueRan = queueRan && open // this window's queue already ran: what became owed since waits for the next window
	// What every device is owed, read once. first: no check reached it yet; checks: the other checks queued or owed.
	addrs, err := s.inv.Addresses(ctx)
	if err != nil {
		return planned{}, err
	}
	since := store.FormatTS(now.Add(-owedRetry))
	last, err := s.weeklyTimes(ctx)
	if err != nil {
		return planned{}, err
	}
	var first, rest, weekly []string
	for _, id := range addrs {
		dec, err := s.inv.ScanPolicy(ctx, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return planned{}, err
		}
		if !dec.checkable() {
			continue
		}
		o, err := s.owedState(ctx, id, since)
		if err != nil {
			return planned{}, err
		}
		s.mu.Lock()
		tried := s.owedTried[id]
		s.mu.Unlock()
		switch {
		case o.checked == 0 && (o.queuedNow > 0 || (!tried && !queueRan)):
			first = append(first, id)
		case o.queuedNow > 0 || (!tried && !queueRan && owedReason(dec, o) != ""):
			rest = append(rest, id)
		}
		if _, why := allPortsPlan(dec, st); why == "" {
			if at, ok := last[id]; !ok || at.Add(allPortsEvery).Before(in.To) {
				weekly = append(weekly, id)
			}
		}
	}
	slices.SortFunc(weekly, func(a, b string) int { // the round's order: never scanned first, then the oldest
		if c := last[a].Compare(last[b]); c != 0 {
			return c
		}
		return cmpStr(a, b)
	})

	var out []PlanStep
	cursor := &begin // nil once a step cannot tell its time
	add := func(step string, devices int, at *time.Time, d *time.Duration, giveWay bool) {
		if devices == 0 {
			return
		}
		ps := PlanStep{Step: step, Devices: devices, GivesWay: giveWay}
		if at != nil {
			t := *at
			ps.Start = &t
		}
		if d != nil {
			m := int(math.Ceil(d.Minutes()))
			ps.Minutes = &m
		}
		out = append(out, ps)
		if at != nil && d != nil {
			end := at.Add(*d)
			cursor = &end
		} else {
			cursor = nil
		}
	}
	typical := s.typicalCheck(ctx)

	// 1. the first checks, a quarter of the window at most (30 minutes), then the sweep goes on
	firstFor := min(st.windowLength()/firstShare, firstMax)
	nFirst := min(len(first), firstBeforeSweep, max(1, int(math.Ceil(float64(firstFor)/float64(typical)))))
	if nFirst > 0 {
		d := time.Duration(nFirst) * typical
		add(PlanFirst, nFirst, cursor, &d, true)
	}
	later := first[nFirst:] // the rest are checked after the sweep, with the queue

	// 2. the round of SNMP reads, once a window
	if n, err := s.planSNMP(ctx, open, st, now); err != nil {
		return planned{}, err
	} else if n > 0 {
		per, ok := s.perItem(ctx, RunSNMP)
		var d *time.Duration
		if ok {
			t := time.Duration(n) * per
			d = &t
		}
		add(PlanSNMP, n, cursor, d, false)
	}

	// 3. the pass of the ranges: the one going on, else the one the sweep's schedule starts in this window
	if st.Rate > 0 {
		sw, err := s.liveRun(ctx, RunSweep)
		if err != nil {
			return planned{}, err
		}
		switch {
		case sw != nil && sw.Priority != run.Person:
			if n := max(sw.Total-sw.Done, 0); n > 0 {
				d := s.sweepTime(ctx, st, n)
				add(PlanSweep, n, cursor, &d, true)
			}
		case in.SweepAt != nil && !in.SweepAt.Before(in.From) && in.SweepAt.Before(in.To):
			if n := newScope(st).count(); n > 0 {
				d := s.sweepTime(ctx, st, n)
				var at *time.Time // a step before it with no length leaves its start unknown, schedule or not
				if cursor != nil {
					t := *in.SweepAt
					if cursor.After(t) {
						t = *cursor
					}
					at = &t
				}
				add(PlanSweep, n, at, &d, true)
			}
		}
	}

	// 4. the checks that wait or are owed, and the first checks that did not fit before the sweep
	if n := len(later) + len(rest); n > 0 {
		var d time.Duration
		d += time.Duration(len(later)) * typical
		for _, id := range rest {
			if own, ok := s.deviceCheck(ctx, id); ok {
				d += own
			} else {
				d += typical
			}
		}
		add(PlanChecks, n, cursor, &d, true)
	}

	// 5. the weekly scans of every port, one device at a time while the window has room for a whole run
	res := planned{}
	if len(weekly) > 0 && st.Rate >= nmapargv.AllPortsMinRate {
		per, known := s.perItem(ctx, RunAllPorts)
		n := len(weekly)
		if cursor != nil {
			left := in.To.Sub(*cursor)
			if left < nmapargv.AllPortsWindowRoom {
				n = 0
			} else if known && per > 0 {
				n = min(n, int((left-nmapargv.AllPortsWindowRoom)/per)+1)
			}
		}
		if n > 0 {
			var d *time.Duration
			if known {
				t := time.Duration(n) * per
				d = &t
			}
			add(PlanWeeklyFull, n, cursor, d, true)
			res.weekly, res.per, res.perKnown = weekly[:n], per, known
		}
	}
	res.steps = out
	return res, nil
}

// planSNMP is how many devices the window's round of SNMP reads covers: none when no round is set up, or when this window's round
// already ran.
func (s *Service) planSNMP(ctx context.Context, open bool, st Settings, now time.Time) (int, error) {
	if s.snmp == nil || s.secrets == nil {
		return 0, nil
	}
	rows, err := s.snmpUsable(ctx)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	if open {
		if start, _, ok := st.window(now.In(s.zone())); ok {
			if due, err := s.snmpRoundDue(ctx, start); err != nil || !due {
				return 0, err
			}
		}
	}
	return len(rows), nil
}

// weeklyTimes is when each device's weekly scan of every port last ended; a device that never had one is not in it.
func (s *Service) weeklyTimes(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT asset_id, last_at FROM sa_all_ports WHERE last_at IS NOT NULL AND last_at <> ''`)
	if err != nil {
		return nil, fmt.Errorf("sensoractive: read the weekly scans: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, at string
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		if t, err := time.Parse(time.RFC3339Nano, at); err == nil {
			out[id] = t
		}
	}
	return out, rows.Err()
}

// perItemSamples is how many runs of a kind perItem reads.
const perItemSamples = 5

// perItem is how long this box's recent runs of kind took for each device they covered (the runs that ended done, at most
// perItemSamples of them): the estimate of a step no rate bounds. False when there is none: the box then has no figure.
func (s *Service) perItem(ctx context.Context, kind string) (time.Duration, bool) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT started_at, ended_at, total FROM core_run WHERE module = ? AND kind = ? AND status = 'done'
		AND started_at IS NOT NULL AND ended_at IS NOT NULL AND total > 0 ORDER BY ended_at DESC LIMIT ?`, ModuleID, kind, perItemSamples)
	if err != nil {
		return 0, false
	}
	defer func() { _ = rows.Close() }()
	var took time.Duration
	var items int
	for rows.Next() {
		var from, to string
		var total int
		if rows.Scan(&from, &to, &total) != nil {
			continue
		}
		a, e1 := time.Parse(time.RFC3339Nano, from)
		b, e2 := time.Parse(time.RFC3339Nano, to)
		if e1 == nil && e2 == nil && b.After(a) {
			took += min(b.Sub(a), typicalMax)
			items += total
		}
	}
	if rows.Err() != nil || items == 0 {
		return 0, false
	}
	return took / time.Duration(items), true
}
