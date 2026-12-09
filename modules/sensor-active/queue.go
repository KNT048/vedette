package sensoractive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/run"
)

// The engines' queues. Every nmap job is a run of the lane nmap and every nuclei job a run of the lane nuclei (template_scan); the
// SNMP reads are runs of the lane snmp. core/run orders each queue by priority (a person's run, then a scheduled one, then background
// work) and gives the nmap and nuclei lanes two slots: slot 0 for any run, slot 1 for a person's run only. The slot of a run is the
// slot of the scan worker its jobs go to (Dispatcher.ProbeSlot, NucleiRequest.Slot). admit keeps two jobs off one device and never
// lets a run use a slot the worker does not have. Nothing here waits with a timer: a run waits in its queue until it starts, is
// stopped, its module turns off, or core's safety net (run.QueueLimit) fails a step of a live run that waited 4 hours.
//
// On the LAN at most two nmap jobs run at once (the two slots), each at most at the customer's rate (INV-4): the packets the box sends
// stay within twice the rate, with no check of their sum.

// ErrWaitedTooLong says an engine job never ran: it waited run.QueueLimit in its engine's queue, as a step of a run that was still
// going on, and core's safety net failed it ("Waited 4 hours for the nmap scanner"). Nothing was sent.
var ErrWaitedTooLong = errors.New("sensoractive: the scanner's queue did not reach the job in 4 hours")

// ErrBoundEnded says the bound its caller gave an engine job (ScanExternalWithin, ScanExternalOnWithin, NucleiRequest.Timeout of
// Service.RunNuclei) ended it after it had started: counted from when the engine was granted, never the time it waited in the queue.
// It wraps context.DeadlineExceeded, so a caller that reads "the bound ran out" from it needs no other case.
var ErrBoundEnded = fmt.Errorf("sensoractive: the job ran past the time its caller gave it: %w", context.DeadlineExceeded)

// boundEnded is err as the caller of a job sees it: a job its bound ended (ctx is the job's run context, whose only deadline is that
// bound) is ErrBoundEnded, whatever the job said. The deadline is read from the clock too: a job's own timeout that ends at the same
// moment (nmap's, cut to what is left of the bound) may fire before ctx's, so the job returns while ctx does not say so yet.
func boundEnded(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrBoundEnded
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return ErrBoundEnded
	}
	return err
}

// Lines of a run the lane keeps queued (admit).
const (
	whyOneSlot    = "The scan worker runs one job at a time; update Vedette's scan container to run a second"
	whySameDevice = "Waiting for “%s”: it is checking the same device"
	// boundEndedNote ends a job its caller's bound cut (ErrBoundEnded).
	boundEndedNote = "Did not finish within the time the scan that asked for it gave it"
	targetDevice   = "device:"
	targetAddress  = "address:"
	slotsLocalNmap = 2 // nmap on this box (no scan worker): each job is a process of its own
)

// slotCounter is a Prober that says how many jobs of each engine its scan worker runs at once (*Dispatcher).
type slotCounter interface {
	Slots() (nmap, nuclei int)
}

// engineSlots is how many jobs of lane's engine can run at once.
func (s *Service) engineSlots(lane string) int {
	c, ok := s.prober.(slotCounter)
	if !ok {
		if lane == laneNuclei {
			return 1
		}
		return slotsLocalNmap
	}
	nmap, nuclei := c.Slots()
	if lane == laneNuclei {
		return nuclei
	}
	return nmap
}

// admit is the admission of the nmap and nuclei lanes (run.LaneSpec.Admit): a queued run cand may start beside the live runs of its
// lane unless it would use a slot the scan worker does not have (an older worker runs one job of each engine), or it checks a device
// one of them checks. It reads only what the process holds in memory (the work handed with a run, the jobs in progress), never the
// database: core calls it outside its write transaction and checks the slot again when it starts the run.
func (s *Service) admit(_ context.Context, cand run.Run, live []run.Run) run.Admission {
	slot, inSlot0 := 0, ""
	for _, l := range live {
		if slotOfRun(l) == 0 {
			slot, inSlot0 = 1, l.ID
		}
	}
	if slot >= s.engineSlots(cand.Lane) {
		return run.Admission{Why: whyOneSlot, Reason: run.ReasonNeedsUpdate, Behind: inSlot0}
	}
	mine := s.targetsOf(cand)
	for _, l := range live {
		for t := range s.targetsOf(l) {
			if mine[t] {
				return run.Admission{Why: fmt.Sprintf(whySameDevice, l.Title), Reason: run.ReasonSameDevice, Behind: l.ID}
			}
		}
	}
	return run.Admission{OK: true}
}

// slotOfRun is the slot a live run holds; a row without one holds slot 0 (as core counts it).
func slotOfRun(r run.Run) int {
	if r.Slot == nil {
		return 0
	}
	return *r.Slot
}

// targetsOf is what run r checks, as far as the process knows: its subject (a device, an address), the targets its caller handed
// with it, and the device and addresses of its job in progress. A sweep names its addresses only while a batch of it runs.
func (s *Service) targetsOf(r run.Run) map[string]bool {
	out := map[string]bool{}
	if r.Subject != nil && r.Subject.ID != "" {
		switch r.Subject.Kind {
		case "device":
			out[targetDevice+r.Subject.ID] = true
		case "address":
			out[addressTarget(r.Subject.ID)] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.pend[r.ID]; p != nil {
		for _, t := range p.targets {
			out[t] = true
		}
	}
	if c := s.curs[r.ID]; c != nil {
		if c.asset != "" {
			out[targetDevice+c.asset] = true
		}
		for _, a := range c.targets {
			out[targetAddress+a.Unmap().String()] = true
		}
	}
	return out
}

// addressTarget is the target of an address written as text (a host of a nuclei target, a run's subject).
func addressTarget(host string) string {
	if a, err := netip.ParseAddr(host); err == nil {
		return targetAddress + a.Unmap().String()
	}
	return targetAddress + host
}

// laneRuns are the live and the queued runs of lane, in the order of its queue, as the yield checks read them: enough of each for
// the slots and admit.
func (s *Service) laneRuns(ctx context.Context, lane string) (live, queued []run.Run, err error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id, title, lane, priority, status, slot, subject_kind, subject_id FROM core_run
		WHERE lane = ? AND status IN ('queued', 'running', 'stopping') ORDER BY priority, queued_at, rowid`, lane)
	if err != nil {
		return nil, nil, fmt.Errorf("sensoractive: read the runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var r run.Run
		var slot sql.NullInt64
		var sk, sid sql.NullString
		if err := rows.Scan(&r.ID, &r.Title, &r.Lane, &r.Priority, &r.Status, &slot, &sk, &sid); err != nil {
			return nil, nil, fmt.Errorf("sensoractive: read the runs: %w", err)
		}
		if slot.Valid {
			n := int(slot.Int64)
			r.Slot = &n
		}
		if sk.Valid {
			r.Subject = &run.Subject{Kind: sk.String, ID: sid.String}
		}
		if r.Status == run.Queued {
			queued = append(queued, r)
		} else {
			live = append(live, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("sensoractive: read the runs: %w", err)
	}
	return live, queued, nil
}

// canStart says queued run q could start beside live now: a slot of its lane it may use is free and the lane admits it.
func (s *Service) canStart(ctx context.Context, q run.Run, live []run.Run) bool {
	var held [2]bool
	for _, l := range live {
		held[min(max(slotOfRun(l), 0), 1)] = true
	}
	twoSlots := q.Lane == laneNmap || q.Lane == laneNuclei
	switch {
	case !held[0]:
	case twoSlots && q.Priority == run.Person && !held[1]:
	default:
		return false
	}
	return !twoSlots || s.admit(ctx, q, live).OK
}

// outrankedBy is the queued run that outranks run id (a lower priority) and cannot start while id holds its slot, but could once id
// gave it up; nil when there is none. Work gives way only to such a run: never to work that does not outrank it, nor to a run that
// starts anyway (the person slot is free) or that would still wait if it gave way.
func (s *Service) outrankedBy(ctx context.Context, id string) (*run.Run, error) {
	if id == "" {
		return nil, nil //nolint:nilnil // outside a run: nothing to give way to
	}
	r, err := s.runs.Read(ctx, id)
	if err != nil {
		return nil, err
	}
	live, queued, err := s.laneRuns(ctx, r.Lane)
	if err != nil {
		return nil, err
	}
	var without []run.Run
	for _, l := range live {
		if l.ID != id {
			without = append(without, l)
		}
	}
	for _, q := range queued {
		if !s.goesFirst(q, r.Priority) {
			continue
		}
		if !s.canStart(ctx, q, live) && s.canStart(ctx, q, without) {
			return &q, nil
		}
	}
	return nil, nil //nolint:nilnil // nothing outranks it
}

// goesFirst says queued run q goes before work of priority p in its lane: it outranks it, or it is a device check the window's
// driver gave its turn between two batches of the pass (setTurn), so the window's checks are not held until a long pass ends.
func (s *Service) goesFirst(q run.Run, p run.Priority) bool {
	if q.Priority < p {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.turns[q.ID]
}

// setTurn marks device check id as one the window's driver gave its turn (on), or takes the mark away. runOf takes it away when the
// check starts.
func (s *Service) setTurn(id string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !on {
		delete(s.turns, id)
		return
	}
	if s.turns == nil {
		s.turns = map[string]bool{}
	}
	s.turns[id] = true
}

// ahead is the first run queued in the nmap lane, other than except, that goes before work of priority p (goesFirst): a pass that gave way
// goes on once none is left (resumeYielded), and the weekly round starts no device while one waits.
func (s *Service) ahead(ctx context.Context, p run.Priority, except string) (string, error) {
	_, queued, err := s.laneRuns(ctx, laneNmap)
	if err != nil {
		return "", err
	}
	for _, q := range queued {
		if q.ID != except && s.goesFirst(q, p) {
			return q.ID, nil
		}
	}
	return "", nil
}

// slotZeroHeld says a run holds slot 0 of lane: work the box starts on its own (the weekly round) waits until it is free.
func (s *Service) slotZeroHeld(ctx context.Context, lane string) (bool, error) {
	live, _, err := s.laneRuns(ctx, lane)
	if err != nil {
		return false, err
	}
	for _, l := range live {
		if slotOfRun(l) == 0 {
			return true, nil
		}
	}
	return false, nil
}

type slotKey struct{}

// withSlotOf is ctx carrying the slot run id holds: its engine jobs go to that slot of the scan worker.
func (s *Service) withSlotOf(ctx context.Context, id string) context.Context {
	r, err := s.runs.Read(ctx, id)
	if err != nil || r.Slot == nil {
		return ctx
	}
	return context.WithValue(ctx, slotKey{}, *r.Slot)
}

// slotFrom is the slot of ctx's run; 0 outside one.
func slotFrom(ctx context.Context) int {
	n, _ := ctx.Value(slotKey{}).(int)
	return n
}

// probeIn runs one nmap job in the slot of ctx's run.
func (s *Service) probeIn(ctx context.Context, argv []string) (Output, error) {
	if p, ok := s.prober.(SlotProber); ok {
		return p.ProbeSlot(ctx, argv, slotFrom(ctx))
	}
	return s.prober.Probe(ctx, argv)
}

// setBoundEnd records when the bound of run id's work ends (zero: forget it), for its Hold.
func (s *Service) setBoundEnd(id string, end time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if end.IsZero() {
		delete(s.boundEnds, id)
		return
	}
	if s.boundEnds == nil {
		s.boundEnds = map[string]time.Time{}
	}
	s.boundEnds[id] = end
}

// boundHold is how long a service scan or a nuclei job keeps its slot (run.Kind.Hold): at most its caller's bound, which starts when
// it starts. Unknown when its caller gave none, or when another process made it.
func (s *Service) boundHold(_ context.Context, r run.Run) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Status {
	case run.Queued:
		if p := s.pend[r.ID]; p != nil && p.bound > 0 {
			return p.bound, true
		}
	case run.Running:
		if end, ok := s.boundEnds[r.ID]; ok {
			return max(end.Sub(s.clock()), time.Minute), true
		}
	}
	return 0, false
}

type queueNoteKey struct{}

// WithQueueNote makes every engine job sensor-active queues for ctx's work tell note, while it waits in its engine's queue, the line
// of its run that says why: its place in line ("2 runs ahead of it ...") or what keeps it ("Waiting for “Check of printer”: it is
// checking the same device"), each time it changes. The caller shows it as the note of its own step that waits. note must be quick.
func WithQueueNote(ctx context.Context, note func(line string)) context.Context {
	return context.WithValue(ctx, queueNoteKey{}, note)
}

type grantNoteKey struct{}

// WithGrantNote makes every engine job sensor-active queues for ctx's work call granted once its engine is granted to it (its run
// starts, before anything is sent). A caller that shares one bound among several jobs counts each job's share from there, never the
// time it waited in the queue. granted must be quick; it is called on the job's own goroutine.
func WithGrantNote(ctx context.Context, granted func()) context.Context {
	return context.WithValue(ctx, grantNoteKey{}, granted)
}

// Granted tells the note WithGrantNote set on ctx, if any, that the engine was granted to ctx's job. sensor-active calls it when a
// queued job's run starts; a fake engine of a caller's test calls it the same way.
func Granted(ctx context.Context) {
	if fn, _ := ctx.Value(grantNoteKey{}).(func()); fn != nil {
		fn()
	}
}

// queueNoteOf is the note WithQueueNote set on ctx; nil when none.
func queueNoteOf(ctx context.Context) func(string) {
	fn, _ := ctx.Value(queueNoteKey{}).(func(string))
	return fn
}

// personWhenAlone is the priority of a run a person asks for directly (an identification for Scan now, outside any run): a person's.
// Under another run (ctx's) it is nil: the run takes the priority of the run it is a step of.
func personWhenAlone(ctx context.Context) *run.Priority {
	if run.IDFrom(ctx) != "" {
		return nil
	}
	p := run.Person
	return &p
}
