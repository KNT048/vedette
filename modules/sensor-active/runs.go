package sensoractive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/progress"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
)

// Every piece of work of the module is a run of core/run (DB-DESIGN core_run): the run is its record (the Runs tab, the run page,
// every "Open the run"), its queue (the queued and waiting rows survive a restart, in the order of their priority) and its lane. The
// nmap work shares the lane nmap and the nuclei jobs the lane nuclei: each has slot 0 for any run and slot 1 for a person's run only
// (queue.go), so a person's check starts beside background work and a background run never waits behind more than one other. The
// SNMP reads have their own lane, one at a time. No engine job waits anywhere else: no lock of the module's own, no give-up timer.
const (
	// ModuleID is the module's id: the module of its runs.
	ModuleID = "sensor-active"

	RunSweep    = "lan_sweep"     // one pass over the confirmed ranges, across windows: a step per range, its done count the cursor
	RunCheck    = "device_check"  // the nmap check of one device: the window's queue, a person's check, Scan now's identification
	RunSNMP     = "snmp_read"     // the window's SNMP round, or the read of one device a person asked for
	RunAllPorts = "all_ports"     // the weekly scan of every port of one device
	RunService  = "service_scan"  // the nmap -sV of one public address for an exposure scan
	RunTemplate = "template_scan" // one nuclei job: a vulnerability check's templates on its targets

	laneNmap   = "nmap"
	laneNuclei = "nuclei"
	laneSNMP   = "snmp"
)

// Words of the runs' units, for the line each run reads as (run.Kind.Unit).
const (
	unitAddresses = "addresses"
	unitDevices   = "devices"
)

// noteLost ends a queued run a restart left that only the process that made it could run (it waits for a result in memory).
const noteLost = "Vedette restarted before this began, so it did not run"

// workFunc is the work of a run made with submit: it runs once the lane is free, with the values of the caller's context and the
// cancellation of the run's.
type workFunc func(ctx context.Context, x *run.Exec) (run.Result, error)

type pending struct {
	values context.Context // the caller's context, for its values only (a progress sink, the deadline marks)
	work   workFunc
	// targets are what the work probes beyond its subject ("address:8.8.8.8"): the lane's admission keeps two jobs off one device
	targets []string
	// bound is how long the work's engine job may take (the caller's budget), counted from when it starts; 0: none
	bound time.Duration
}

// outcome is how a run's work ended, for the caller that waits for it (await).
type outcome struct {
	res run.Result
	err error
}

type execKey struct{}

// execOf is the run whose work ctx carries; nil outside a run.
func execOf(ctx context.Context) *run.Exec {
	x, _ := ctx.Value(execKey{}).(*run.Exec)
	return x
}

// registerKinds adds the module's kinds of run to the manager; New calls it, so the restart recovery knows them.
func (s *Service) registerKinds() error {
	kinds := []run.Kind{
		{Module: ModuleID, Name: RunSweep, Lane: laneNmap, Resumable: true, AdminResume: true, Unit: unitAddresses, Estimate: s.sweepEstimate,
			Hold: s.sweepHold, EndsIn: s.sweepEndsIn, Run: s.runOf(s.runSweep)},
		{Module: ModuleID, Name: RunCheck, Lane: laneNmap, Resumable: true, AdminResume: true, Unit: unitDevices, Estimate: s.checkEstimate,
			Hold: s.checkHold, EndsIn: s.checkEndsIn, Run: s.runOf(s.runCheck)},
		{Module: ModuleID, Name: RunAllPorts, Lane: laneNmap, Unit: unitDevices, Estimate: s.allPortsEstimate, Hold: s.allPortsHold,
			GiveWay: s.allPortsGiveWay, Run: s.runOf(s.runAllPorts)},
		{Module: ModuleID, Name: RunSNMP, Lane: laneSNMP, Unit: unitDevices, Run: s.runOf(s.runSNMP)},
		{Module: ModuleID, Name: RunService, Lane: laneNmap, Hold: s.boundHold, Run: s.runOf(nil)},
		{Module: ModuleID, Name: RunTemplate, Lane: laneNuclei, Hold: s.boundHold, Run: s.runOf(nil)},
	}
	for _, k := range kinds {
		k.Ended = s.runEnded
		if err := s.runs.Register(k); err != nil {
			return err
		}
	}
	for _, lane := range []string{laneNmap, laneNuclei} { // the snmp lane keeps one slot: the scan worker runs one SNMP job
		if err := s.runs.RegisterLane(lane, run.LaneSpec{PersonSlot: true, Admit: s.admit}); err != nil {
			return err
		}
	}
	return nil
}

// runOf is the Run of a kind: the work a caller handed with submit when there is one, else the kind's own work from what the run
// stored (self; nil: the run cannot go on without its caller, so it ends with noteLost). The waiting caller hears how it ended.
func (s *Service) runOf(self workFunc) func(ctx context.Context, x *run.Exec) (run.Result, error) {
	return func(ctx context.Context, x *run.Exec) (res run.Result, err error) {
		defer func() { s.tell(x.ID(), outcome{res, err}) }()
		s.mu.Lock()
		p := s.pend[x.ID()]
		delete(s.pend, x.ID())
		delete(s.turns, x.ID()) // a check given its turn has it now
		s.mu.Unlock()
		work, values, bound := self, context.Context(nil), time.Duration(0)
		if p != nil {
			work, values, bound = p.work, p.values, p.bound
		}
		if work == nil {
			return run.Result{Status: run.Failed, Error: noteLost}, nil
		}
		if s.off.Load() { // the module was turned off: nothing is sent, and the run ends stopped
			s.stopForModuleOff(ctx, x.ID())
			return run.Result{Status: run.Partial, Error: run.ModuleOffReason}, nil
		}
		if values != nil { // the caller's values, cancelled with the run
			wctx, cancel := context.WithCancelCause(values)
			stop := context.AfterFunc(ctx, func() { cancel(context.Cause(ctx)) })
			defer stop()
			defer cancel(nil)
			ctx = wctx //nolint:contextcheck // the caller's values, cancelled with the run's context by the AfterFunc above
		}
		if progress.SinkFrom(ctx) == nil { // what the worker reports of its nmap goes to the run's estimate (workerEstimate)
			ctx = progress.WithSink(ctx, s.runSink(x.ID()))
			defer s.dropProgress(x.ID())
		}
		if bound > 0 { // the caller's budget starts now, when the engine is granted, never while the run waited in the queue
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, bound)
			defer cancel()
			s.setBoundEnd(x.ID(), s.clock().Add(bound))
			defer s.setBoundEnd(x.ID(), time.Time{})
		}
		Granted(ctx) // its caller's grant note (WithGrantNote): the engine is the run's from now
		res, err = work(context.WithValue(s.withSlotOf(ctx, x.ID()), execKey{}, x), x)
		if ctx.Err() != nil && err == nil && (res.Status == "" || res.Status == run.Done) {
			// stopped while it worked: what it read cannot be told from a run cut short, so it ends stopped, never done
			res = run.Result{Status: run.Partial, Error: "stopped"}
		}
		// The module turned off under the work (Stop) ends it stopped, whichever comes first: core/run's own stop of the module's runs
		// (it runs on its own goroutine) or the work noticing its cancelled context. Work that had finished stays done.
		if s.off.Load() && (err != nil || (res.Status != "" && res.Status != run.Done)) {
			s.stopForModuleOff(ctx, x.ID())
		}
		return res, err
	}
}

// stopForModuleOff records the stop of run id by its module turned off, before its work returns: core/run then ends it stopped.
func (s *Service) stopForModuleOff(ctx context.Context, id string) {
	if err := s.runs.Stop(store.Detach(ctx), id, run.System, run.ModuleOffReason); err != nil && !errors.Is(err, run.ErrEnded) {
		s.log.WarnContext(ctx, "sensoractive: recording the stop of a run of a module turned off failed", "run", id, "error", err)
	}
}

// runEnded is every kind's Ended: it runs once a run's end, or its wait, is recorded, so what it reads is what the run left.
//   - A person's check or pass that recorded a wait for the scan worker after the worker had reported goes on: the report found it
//     still running and passed it by (workerReported), and nothing else wakes it before the next tick.
//   - The pass that gave way to this run goes on after it (resumeYielded). A pass marks itself as one that gave way before it reads
//     the lane (resumePersonsPass), so either that read sees this run ended or this sees the mark.
func (s *Service) runEnded(ctx context.Context, id string) {
	ctx, cancel := context.WithTimeout(ctx, workerReportedFor) // the box's Close waits for it, like the worker's report
	defer cancel()
	s.setTurn(id, false)    // a check given its turn that ended or waits again before it started has no turn left
	s.consentEnded(ctx, id) // a person's consent ends with its run, never with a wait (the worker, the window)
	if st, err := s.inv.Settings(ctx); err == nil && st.allowed() == nil && s.available(ctx) == nil {
		s.resumePersonsChecks(ctx)
		s.resumePersonsPass(ctx)
	}
	s.resumeYielded(ctx, id)
}

// resumeYielded queues again the pass that gave way to work that outranks it in the nmap lane (sweepMayGoOn), once no run that
// outranks it is left queued and the pass may go on now: in the window, or within the hour of a person's sweep or of a new box's
// first pass. Outside them the pass keeps waiting for the window (the window's driver resumes it then). It is every kind's Ended, so it
// reads the state the ending run recorded; the pass's own recorded wait counts too (the work it gave way to may have started first).
// Queued again, the pass takes its place by priority: whatever still outranks it starts first.
func (s *Service) resumeYielded(ctx context.Context, ending string) {
	sw, err := s.liveRun(ctx, RunSweep)
	if err != nil || sw == nil || sw.Status != run.Waiting || !s.isYielded(sw.ID) {
		return
	}
	if other, err := s.ahead(ctx, sw.Priority, ending); err != nil || other != "" {
		return // more work that outranks it waits for the lane: the end of the last of it resumes the pass
	}
	if s.sweepWait(withManualUntil(ctx, s.sweepUntil(ctx, *sw))).Status == run.Waiting {
		return
	}
	if err := s.resumeWaiting(ctx, sw.ID); err != nil && !errors.Is(err, run.ErrNotResumable) { // its mark stays until it runs (runSweep)
		s.log.WarnContext(ctx, "sensoractive: resuming the pass after the work it gave way to failed", "run", sw.ID, "error", err)
	}
}

// tell hands how a run's work ended to the caller that waits for it, if one does.
func (s *Service) tell(id string, o outcome) {
	s.mu.Lock()
	ch := s.waits[id]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- o:
		default:
		}
	}
}

// submit queues a run (or creates it waiting, spec.WaitingFor) with its work, in one transaction with inTx (nil: none). work nil:
// the kind's own work runs it.
func (s *Service) submit(ctx context.Context, spec run.Spec, work workFunc, inTx func(tx *sql.Tx, id string) error) (string, error) {
	return s.submitFor(ctx, spec, &pending{work: work}, inTx)
}

// submitFor is submit with the work p (nil, or p.work nil: the kind's own work), its targets and its bound.
func (s *Service) submitFor(ctx context.Context, spec run.Spec, p *pending, inTx func(tx *sql.Tx, id string) error) (string, error) {
	var id string
	err := s.db.Write(ctx, func(tx *sql.Tx) error {
		var err error
		id, err = s.submitTx(ctx, tx, spec, p, inTx)
		return err
	})
	if err != nil {
		if id != "" {
			s.mu.Lock()
			delete(s.pend, id)
			delete(s.waits, id)
			s.mu.Unlock()
		}
		return "", fmt.Errorf("sensoractive: queue the run: %w", err)
	}
	return id, nil
}

// submitTx is submitFor inside the caller's transaction: the schedule of the sweep queues its run in its own.
func (s *Service) submitTx(ctx context.Context, tx *sql.Tx, spec run.Spec, p *pending, inTx func(tx *sql.Tx, id string) error) (string, error) {
	spec.Module = ModuleID
	if spec.RequestedBy == "" {
		spec.RequestedBy = run.System
	}
	if spec.Trigger == "" {
		spec.Trigger = run.Event
	}
	if spec.ParentID == "" {
		spec.ParentID = run.IDFrom(ctx) // the work of another module's run (a vulnerability check, an exposure scan) is its step
	}
	id, err := s.runs.CreateTx(ctx, tx, spec)
	if err != nil {
		return "", err
	}
	if inTx != nil {
		if err := inTx(tx, id); err != nil {
			return id, err
		}
	}
	if p != nil && p.work != nil { // before the commit: the dispatcher cannot start the run before it, and then finds its work and its caller
		s.mu.Lock()
		s.pend[id] = &pending{values: store.Detach(ctx), work: p.work, targets: p.targets, bound: p.bound}
		s.mu.Unlock()
		s.expect(id)
	}
	return id, nil
}

// await waits until run id has ended or waits for something (or ctx ends) and returns it as stored then, with how its work
// ended when this process ran it. A queued run waits for its turn as long as it takes: no timer gives up on it (its lane's safety
// net, run.QueueLimit, fails a step of a live run that waited 4 hours). onWait, when set, is told the run's line while it is queued
// (its place in line, or why its lane keeps it), each time it changes. stopOnCancel stops it when ctx ends first (a caller that
// gives up); the window's driver leaves it to run.
func (s *Service) await(ctx context.Context, id string, onWait func(line string), stopOnCancel bool) (r run.Run, got *outcome, err error) {
	ch := s.expect(id)
	defer func() {
		s.mu.Lock()
		delete(s.waits, id)
		if !r.Status.Live() && r.Status != run.Queued { // it ran, or never will in this wait: work it never took is not kept
			delete(s.pend, id)
		}
		s.mu.Unlock()
	}()
	poll := time.NewTicker(250 * time.Millisecond) // a run stopped while queued never runs: only its row says so
	defer poll.Stop()
	bg := store.Detach(ctx)
	told := ""
	for {
		r, err = s.runs.Read(bg, id)
		if err != nil {
			return r, got, err
		}
		if r.Status.Ended() || r.Status == run.Waiting {
			if got == nil { // the work hands its end over before core records it: an end read first still has it waiting here
				select {
				case o := <-ch:
					got = &o
				default:
				}
			}
			return r, got, nil
		}
		if onWait != nil && r.Status == run.Queued && r.Summary != told {
			told = r.Summary
			onWait(told)
		}
		select {
		case o := <-ch:
			got = &o
			poll.Reset(20 * time.Millisecond) // the manager records the end right after the work returned
		case <-ctx.Done():
			if stopOnCancel {
				if err := s.runs.Stop(bg, id, run.System, "The work that asked for it stopped"); err != nil && !errors.Is(err, run.ErrEnded) {
					s.log.WarnContext(bg, "sensoractive: stopping a run whose caller gave up failed", "run", id, "error", err)
				}
				if now, err := s.runs.Read(bg, id); err == nil {
					r = now // stopped while queued: the work handed to it is dropped (the deferred clean-up)
				}
			}
			return r, got, ctx.Err()
		case <-poll.C:
		}
	}
}

// expect registers the caller that is about to wait for run id (await), before the run can start and end: an end it would miss
// otherwise is only seen at the next poll.
func (s *Service) expect(id string) chan outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.waits[id]
	if ch == nil {
		ch = make(chan outcome, 1)
		s.waits[id] = ch
	}
	return ch
}

// workOpts are how a caller's work runs in its lane (doRun, doWork).
type workOpts struct {
	// targets are what the work probes beyond the run's subject ("address:8.8.8.8"), for the lane's admission.
	targets []string
	// bound is how long the work may take once its engine is granted (it starts); 0: the caller's own deadline only.
	bound time.Duration
	// onWait is told the run's line while it is queued (await); nil: the caller's queue note (WithQueueNote), if it set one.
	onWait func(line string)
}

// doRun submits a run with its work and waits for it, as await does; the work's own error is returned when it ran. A run that
// never ran because its lane's safety net failed it is ErrWaitedTooLong.
func (s *Service) doRun(ctx context.Context, spec run.Spec, work workFunc, o workOpts) error {
	id, err := s.submitFor(ctx, spec, &pending{work: work, targets: o.targets, bound: o.bound}, nil)
	if err != nil {
		return err
	}
	onWait := o.onWait
	if onWait == nil {
		onWait = queueNoteOf(ctx)
	}
	r, got, err := s.await(ctx, id, onWait, true)
	if err != nil {
		return err
	}
	if got != nil && got.err != nil {
		return got.err
	}
	if got == nil && r.Status == run.Failed {
		return ErrWaitedTooLong
	}
	return nil
}

// doWork runs fn as the work of a run made from spec and waits for it, as doRun does, and returns fn's own error (when it did not
// run: ErrStopped, ErrWaitedTooLong, or the run's error). result maps fn's error to how the run ends.
func (s *Service) doWork(ctx context.Context, spec run.Spec, fn func(ctx context.Context) error, result func(ctx context.Context, err error) run.Result,
	o workOpts) error {
	got := make(chan error, 1)
	err := s.doRun(ctx, spec, func(ctx context.Context, x *run.Exec) (run.Result, error) {
		err := fn(ctx)
		got <- err
		r := result(ctx, err)
		s.endPlannedSteps(ctx, x, r) // the steps it was planned with end with it (core/run never counts an open step done)
		return r, nil
	}, o)
	select {
	case werr := <-got:
		return werr
	default:
		if err == nil {
			err = ErrStopped // stopped before it ran
		}
		return err
	}
}

// endPlannedSteps records the steps of a run whose work ended with res that are still open as ending the same way: done, partly
// done or failed with the run's error as their note, their units as the work counted them (an SNMP round counts the devices that
// answered). A run that waits keeps them open: it goes on.
func (s *Service) endPlannedSteps(ctx context.Context, x *run.Exec, res run.Result) {
	st, note := res.Status, res.Error
	switch st {
	case "", run.Done:
		st, note = run.Done, ""
	case run.Partial, run.Failed:
	default:
		return
	}
	d, err := x.Run(store.Detach(ctx)) // a stopped run's steps end too
	if err != nil {
		s.runWrite(ctx, "read the steps", err)
		return
	}
	for _, step := range d.Steps {
		if step.Status.Ended() || step.Status == run.Skipped {
			continue
		}
		s.stepEnd(ctx, x, step.Seq, st, note)
	}
}

// liveRun is a run of the module of kind that has not ended (queued, waiting, running or stopping), the newest; nil when none.
func (s *Service) liveRun(ctx context.Context, kind string) (*run.Run, error) {
	var id string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT id FROM core_run WHERE module = ? AND kind = ? AND status IN ('queued', 'waiting', 'running', 'stopping')
		ORDER BY queued_at DESC, rowid DESC LIMIT 1`, ModuleID, kind).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // none
	}
	if err != nil {
		return nil, fmt.Errorf("sensoractive: read the runs: %w", err)
	}
	r, err := s.runs.Read(ctx, id)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// windowWait is what a run of the window waits for while it is closed: "the scan window (opens 23 Nov 2026, 23:00)", in the
// organization's zone.
func (s *Service) windowWait(st Settings) string {
	at := st.nextOpening(s.local())
	if at == nil {
		return "the scan window (no window is set)"
	}
	return "the scan window (opens " + orgtime.Stamp(*at, s.zone()) + ")"
}

// label is how a run names a device: its name and address, its address, or its id.
func label(a Asset) string {
	switch {
	case a.Name != "" && a.IP.IsValid():
		return a.Name + " (" + a.IP.String() + ")"
	case a.Name != "":
		return a.Name
	case a.IP.IsValid():
		return a.IP.String()
	}
	return a.ID
}

// deviceLabel is label of device id, or its id when the inventory does not answer.
func (s *Service) deviceLabel(ctx context.Context, id string) string {
	a, err := s.inv.Asset(ctx, id)
	if err != nil {
		return id
	}
	return label(a)
}

// hostItem is the item of an address a sweep found: the device when the inventory has one there.
func hostItem(addr netip.Addr, assetID, outcome string) run.Item {
	if assetID != "" {
		return run.Item{SubjectKind: "device", SubjectID: assetID, Label: addr.String(), Outcome: outcome}
	}
	return run.Item{SubjectKind: "host", Label: addr.String(), Outcome: outcome}
}
