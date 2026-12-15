package sensoractive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/progress"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
)

// ---- Scan the LAN now and Check this device now (#850, INV-21) ----

// ErrSlotBusy says a sweep is going now, or gave way to other work and goes on by itself once that work is done: a second sweep is
// refused (the one going is the person's answer); a person's check is queued behind it instead and says so.
var ErrSlotBusy = errors.New("sensoractive: discovery is running nmap now")

// TargetError is why one target of a manual run may not be checked; nothing was started. Reason is one of the Refuse* values.
type TargetError struct {
	Target string
	Reason string
	Detail string // the inventory's reason (regular_scan_never, declared_by_hand, no_ip, box, ...) behind Reason
}

func (e *TargetError) Error() string {
	return "sensoractive: target " + e.Target + " refused: " + e.Reason + " (" + e.Detail + ")"
}

// Reasons of TargetError.
const (
	RefuseUnknown    = "unknown_device" // no device has this address or id
	RefuseOutOfScope = "out_of_scope"   // excluded, or the box itself or a decoy
	RefuseNotAllowed = "not_scannable"  // the device's own safety rules refuse a check (never scan, no address, too many)
	// RefuseNeedsConsent: the device is outside the automatic scope (Detail: its scope reason, turned_off, by_hand, outside_networks,
	// agent_address or address_doubt) and the pick does not name it in override, the person's consent for it.
	RefuseNeedsConsent = "needs_consent"
	RefuseBadOverride  = "bad_override" // an override id that no target names
	RefuseNotLocal     = "not_local"    // the device's address is not a local network address
	RefuseIgnored      = "ignored"      // a person ignored the device
)

// MaxManualTargets bounds the devices of one Check now.
const MaxManualTargets = 64

// manualFor bounds a manual sweep: the window counts as open for it, and for the checks of the devices it found, for this long.
const manualFor = time.Hour

// ManualRun is a run a person started (#850, INV-21): a sweep of the whole scope now (Assets empty), or the checks of the chosen
// devices now, one device_check run each (ID is the first). Its record is core_run.
type ManualRun struct {
	ID        string
	Runs      []string   // every run it queued: the sweep, or one check per device in the order of Assets
	Assets    []string   // the device ids checked, in order; empty for a sweep
	IP        netip.Addr // the address of the device when there is one; invalid otherwise
	Ranges    []string   // the scope a sweep covers
	StartedAt time.Time
	Until     time.Time // a sweep's end outside the window at the latest: manualFor after its start
	Progress  *progress.View
	// Queued is true while the run waits: for the run in its way, for the scan worker, or after it gave way (Progress says what
	// for); see waits.
	Queued bool
	// Consented are the devices of Assets checked with the person's consent although the automatic scope leaves them out (override):
	// the audit row names them.
	Consented []string
}

// waits says run r waits for something (ManualRun.Queued): it is waiting, or queued behind the run that holds its lane. A queued
// run whose lane is free is only not picked up by the dispatcher yet: it starts at once.
func waits(r run.Run) bool {
	return r.Status == run.Waiting || r.Status == run.Queued && r.BlockedBy != nil
}

// sweepUntil is when the window stops counting as open for pass r: a person's sweep, or a pass a person asked to go on now (Scan the
// LAN now on a pass that waits, or its Start now), runs outside the window for manualFor from the moment it began working after the
// person's latest ask; zero for every other pass. The ask is read from the run's record (run.Manager.Asked), so a restart keeps it: a
// person's pass goes on after a restart within its hour, and Start now means now. A pass that has not started since the ask has not
// begun its hour: it ends manualFor after now.
func (s *Service) sweepUntil(ctx context.Context, r run.Run) time.Time {
	asked, began, err := s.runs.Asked(ctx, r)
	if err != nil || asked.IsZero() {
		return time.Time{}
	}
	if began.IsZero() {
		began = s.clock()
	}
	return began.Add(manualFor)
}

type manualKey struct{}

// withManualUntil marks ctx as the work of a person's "Scan the LAN now" whose hour ends at t: windowNow lets it run until then.
// A zero t marks nothing.
func withManualUntil(ctx context.Context, t time.Time) context.Context {
	if t.IsZero() {
		return ctx
	}
	return context.WithValue(ctx, manualKey{}, t)
}

func manualUntil(ctx context.Context) time.Time { t, _ := ctx.Value(manualKey{}).(time.Time); return t }

// Manual is the newest run a person started that is queued or going now, nil when none.
func (s *Service) Manual(ctx context.Context) *ManualRun {
	r, err := s.manualLive(ctx)
	if err != nil || r == nil {
		return nil
	}
	return s.manualOf(ctx, *r)
}

// Persons is every run a person started that is queued or going now, oldest first (the order they run in): each one says what
// it waits for. A pass a person asked to go on now counts while it goes on within their hour.
func (s *Service) Persons(ctx context.Context) []ManualRun {
	runs, err := s.personRuns(ctx)
	if err != nil {
		return nil
	}
	out := make([]ManualRun, 0, len(runs))
	for _, r := range runs {
		out = append(out, *s.manualOf(ctx, r))
	}
	return out
}

// personRuns is every run of the nmap lane a person started that is not over, oldest first: personRunIDs as stored now, a person's pass
// that waits counted only while it goes on by itself (goesOnByItself), and then a pass a person asked to go on now, within their hour.
func (s *Service) personRuns(ctx context.Context) ([]run.Run, error) {
	ids, err := s.personRunIDs(ctx)
	if err != nil {
		return nil, err
	}
	var out []run.Run
	for _, id := range ids {
		r, err := s.runs.Read(ctx, id)
		if err != nil || r.Status.Ended() || (r.Kind == RunSweep && r.Status == run.Waiting && !s.goesOnByItself(ctx, r)) {
			continue
		}
		out = append(out, r)
	}
	if sw, err := s.liveRun(ctx, RunSweep); err == nil && sw != nil && sw.Trigger != run.Manual && !sw.Status.Ended() &&
		s.clock().Before(s.sweepUntil(ctx, *sw)) && (sw.Status != run.Waiting || s.goesOnByItself(ctx, *sw)) {
		out = append(out, *sw)
	}
	return out, nil
}

// goesOnByItself says waiting pass r goes on by itself within its person's hour: it gave way to other work in the nmap lane, or waits
// for the scan worker (after a restart, until it reports). A pass that waits for the settings, or for the window once the hour is over,
// waits for a person or the window and is not a person's run going on.
func (s *Service) goesOnByItself(ctx context.Context, r run.Run) bool {
	if !s.clock().Before(s.sweepUntil(ctx, r)) {
		return false
	}
	return s.isYielded(r.ID) || (r.WaitingFor != nil && *r.WaitingFor == waitWorker)
}

// personLive is the SQL condition of a person's run of the nmap lane that is not over: queued or going, or waiting (a check waits for
// the scan worker when asked while it had not reported; a sweep waits for the run it gave way to, or for the worker after a restart).
const personLive = `trigger = 'manual' AND parent_id IS NULL AND status IN ('queued', 'waiting', 'running', 'stopping')`

// personRunIDs are the runs of the nmap lane a person started (not steps of another module's run) that are not over (personLive),
// oldest first.
func (s *Service) personRunIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM core_run WHERE module = ? AND lane = ? AND `+personLive+`
		ORDER BY queued_at, rowid LIMIT ?`, ModuleID, laneNmap, MaxManualTargets*2)
	if err != nil {
		return nil, fmt.Errorf("sensoractive: read the runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// manualOf is run r as a person's run.
func (s *Service) manualOf(ctx context.Context, r run.Run) *ManualRun {
	m := &ManualRun{ID: r.ID, Runs: []string{r.ID}}
	if r.StartedAt != nil {
		m.StartedAt, _ = time.Parse(time.RFC3339Nano, *r.StartedAt)
	} else {
		m.StartedAt, _ = time.Parse(time.RFC3339Nano, r.QueuedAt)
	}
	switch {
	case r.Kind == RunSweep && r.Subject != nil:
		m.Ranges = strings.Split(r.Subject.Label, ", ")
		m.Until = s.sweepUntil(ctx, r)
	case r.Subject != nil:
		m.Assets = []string{r.Subject.ID}
		if a, err := s.inv.Asset(ctx, r.Subject.ID); err == nil {
			m.IP = a.IP
		}
	}
	m.Progress = runView(r)
	if r.Kind != RunSweep { // one device: its count ("0 of 1") says nothing, and its step is where its nmap is, not "finding the device"
		m.Progress.Done, m.Progress.Total, m.Progress.Unit = nil, nil, nil
	}
	if p, ok := s.lastProgress(r.ID); ok && r.Status.Live() {
		if !p.at.IsZero() { // the worker reports while the row stays as it is: "Last report" is the worker's
			m.Progress.UpdatedAt = store.FormatTS(p.at)
		}
		if r.Kind != RunSweep && phaseOrder[p.u.Phase] > 0 {
			m.Progress.Phase = p.u.Phase
		}
	}
	m.Queued = waits(r)
	return m
}

// manualLive is the newest run of the nmap lane a person started (not a step of another module's run) that is not over (personRuns).
func (s *Service) manualLive(ctx context.Context) (*run.Run, error) {
	runs, err := s.personRuns(ctx)
	if err != nil || len(runs) == 0 {
		return nil, err
	}
	newest := runs[0]
	for _, r := range runs[1:] {
		if r.QueuedAt >= newest.QueuedAt {
			newest = r
		}
	}
	return &newest, nil
}

// StartManual checks a person's run and queues it (INV-21): no targets sweeps the whole scope now, with the window counted open for
// manualFor, and then checks the devices the sweep found ("Scan the LAN now"); targets (IPv4 addresses of devices or device ids, at
// most MaxManualTargets) queue one check per device, run at once whatever the window ("Check this device now"). Every rule but the
// window holds and is checked before anything is queued: the module on (ErrStopped once Stop ran), active scanning on
// (ErrScanningOff), the scope confirmed (ErrScopeNotConfirmed, ErrNoRanges), nmap present (ErrUnavailable), no sweep going now for a
// sweep (ErrSlotBusy), no sweep started in the last SweepGap (a *TooSoonError), and per target the device exists, is inside the scope
// and outside the exclusions and the box, and its policy lets a person check it (a *TargetError). Whatever else holds the scanner, a
// person's run is queued behind it and says so (INV-28): another person's run, the window's checks, the weekly scan of every port
// (which gives the lane up at once); a sweep gives way to it between two batches. A device that already has a person's check queued
// or going keeps that one (its run is answered, nothing new is queued or recorded). record writes the person's consent (the audit
// row) in the transaction that queues the runs: its error refuses the run and nothing is queued. by is the person.
//
// override names the devices of targets (by id) the person consented to check although the automatic scope leaves them out (the
// consent dialog): without it such a device is refused (needs_consent), and an override no target names is refused (bad_override).
// The consent is held for the run of that device only, at the address it has now (consent.go), and the audit row names it.
func (s *Service) StartManual(ctx context.Context, by string, targets, override []string, record func(tx *sql.Tx, m ManualRun) error) (ManualRun, error) {
	g, err := s.manualGate(ctx, targets, override)
	if err != nil {
		return ManualRun{}, err
	}
	st, ids, ip, wait := g.st, g.ids, g.ip, g.wait
	now := s.clock()
	m := ManualRun{Assets: ids, IP: ip, Ranges: slices.Clone(st.LANRanges), StartedAt: now, Until: now.Add(manualFor)}
	for _, id := range ids {
		if _, ok := g.consent[id]; ok {
			m.Consented = append(m.Consented, id)
		}
	}
	if len(ids) == 0 {
		// the pass going on is the answer (ErrSlotBusy: no second consent, no second pass), and a sweep within SweepGap of the last is
		// refused: read in this order, so a person's sweep that started at once in the person slot, pressed again a moment later, is
		// told it goes on, not that one ran too recently
		sw, err := s.manualSweepGate(ctx)
		if err != nil {
			return ManualRun{}, err
		}
		if sw != nil && s.passFitsAnHour(ctx, st) {
			// The waiting pass covers a scope one person's hour sweeps whole: a fresh pass now is truer than going on with one whose
			// first addresses were swept hours ago (Scan the LAN now means the LAN as it is now). It is never a second pass: the old
			// one ends first, saying why.
			if err := s.runs.Stop(ctx, sw.ID, run.System, replacedReason); err != nil && !errors.Is(err, run.ErrEnded) {
				return ManualRun{}, err
			}
			sw = nil
		}
		if sw != nil { // a pass of many windows that waits goes on now from its cursor, under the person's hour: never a second pass
			err := s.db.Write(ctx, func(tx *sql.Tx) error {
				m.ID, m.Runs = sw.ID, []string{sw.ID}
				if record == nil {
					return nil
				}
				return record(tx, m)
			})
			if err != nil {
				return ManualRun{}, err
			}
			s.expect(sw.ID) // the person's Resume below records the ask: the pass's hour (sweepUntil) holds across a restart
			if err := s.runs.Resume(ctx, sw.ID, by); err != nil {
				return ManualRun{}, err
			}
			m.Progress, m.Queued = s.stateOfRun(ctx, sw.ID)
			if m.Progress != nil && m.Progress.Message != nil {
				// the answer says plainly that the old pass goes on, and how far it got, before what it waits for now; how far is the
				// cursor read while it waited (sw): once resumed it may already be sending its next batch
				msg := join([]string{goesOnWith(*sw), *m.Progress.Message})
				m.Progress.Message = &msg
			}
			return m, nil
		}
		id, err := s.newSweep(ctx, st, run.Spec{Trigger: run.Manual, RequestedBy: by}, func(tx *sql.Tx, id string) error {
			// read again in the transaction that queues: of people pressing at the same moment, one sweep is queued
			var other int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM core_run WHERE module = ? AND kind = ? AND id <> ?
				AND status IN ('queued', 'waiting', 'running', 'stopping')`, ModuleID, RunSweep, id).Scan(&other); err != nil {
				return err
			}
			if other > 0 {
				return ErrSlotBusy
			}
			m.ID, m.Runs = id, []string{id}
			if record == nil {
				return nil
			}
			return record(tx, m)
		})
		if err != nil {
			return ManualRun{}, err
		}
		m.ID, m.Runs = id, []string{id}
		m.Progress, m.Queued = s.stateOfRun(ctx, id)
		return m, nil
	}
	m.Until = time.Time{}
	labels := make([]string, len(ids))
	for i, id := range ids {
		labels[i] = s.deviceLabel(ctx, id)
	}
	var created, consented []string // consented: the runs given a consent in this transaction
	err = s.db.Write(ctx, func(tx *sql.Tx) error {
		// A device that already has a person's check queued or going keeps that one: asking again shows it, never a second check.
		// Read in the transaction that queues: two people asking at the same moment get one check.
		have, err := s.personChecks(ctx, tx)
		if err != nil {
			return err
		}
		m.Runs, created, consented = m.Runs[:0], created[:0], consented[:0]
		// The consent is recorded inside the transaction that queues the run: core/run kicks its dispatcher here, so a run that
		// starts at once already has it. A check queued before keeps going, now with the consent (a repeat pick joins it).
		consent := func(rid, id string) {
			if c, ok := g.consent[id]; ok {
				s.setConsent(rid, c)
				consented = append(consented, rid)
			}
		}
		for i, id := range ids {
			if rid := have[id]; rid != "" {
				m.Runs = append(m.Runs, rid)
				consent(rid, id)
				continue
			}
			lbl := labels[i]
			rid, err := s.runs.CreateTx(ctx, tx, checkSpec(by, lbl, id, wait))
			if err != nil {
				return err
			}
			consent(rid, id)
			m.Runs, created = append(m.Runs, rid), append(created, id)
		}
		m.ID = m.Runs[0]
		if record == nil || (len(created) == 0 && len(consented) == 0) { // nothing new was queued or consented to
			return nil
		}
		return record(tx, m)
	})
	if err != nil {
		for _, rid := range consented { // the transaction rolled back: its runs do not exist, nor their consent
			s.dropConsent(rid)
		}
		return ManualRun{}, err
	}
	for _, id := range created { // the window's own row of the device: checked now, it waits for nothing
		s.dropWaiting(ctx, id, "Checked now at a person's request")
	}
	m.Progress, m.Queued = s.stateOfRun(ctx, m.ID)
	return m, nil
}

// manualGateResult is what a person's run reads before anything is queued.
type manualGateResult struct {
	st   Settings
	ids  []string   // the devices to check, in order; empty for a sweep
	ip   netip.Addr // the address of the only device when there is one
	wait string     // what a check waits for instead of queueing ("" when it does not): the scan worker that has not reported yet
	// consent: the devices of ids checked with the person's consent (override), each at the address it has now
	consent map[string]consentRef
}

// manualGate is every rule of a person's run that holds whatever the queue looks like, checked before anything is queued (StartManual) or
// forecast (ForecastManual): the module on, at most MaxManualTargets, active scanning on, the scope confirmed, the scanner present
// (a check may wait for a worker that has not reported yet, a sweep may not), and per target the device exists, is in scope and may be
// checked. It writes nothing.
func (s *Service) manualGate(ctx context.Context, targets, override []string) (manualGateResult, error) {
	if s.off.Load() {
		return manualGateResult{}, ErrStopped
	}
	if len(targets) > MaxManualTargets {
		return manualGateResult{}, &TargetError{Target: targets[MaxManualTargets], Reason: RefuseNotAllowed, Detail: "too_many"}
	}
	st, err := s.inv.Settings(ctx)
	if err != nil {
		return manualGateResult{}, err
	}
	if err := st.allowed(); err != nil {
		return manualGateResult{}, err
	}
	if len(targets) == 0 { // Scan the LAN now: a sweep needs a network (checks of devices do not)
		if err := st.sweepAllowed(); err != nil {
			return manualGateResult{}, err
		}
	}
	// A scan worker that has not reported (right after a restart of core or of the scan container) comes back by itself: a person's
	// checks wait for it, as the window's do, and the window's driver starts them once it reports (resumePersonsChecks). A sweep, and
	// a scanner that cannot run nmap at all, are refused.
	wait := ""
	if err := s.available(ctx); err != nil {
		if len(targets) == 0 || !s.workerAbsent() {
			return manualGateResult{}, err
		}
		wait = waitWorker
	}
	ids, ip, consent, err := s.checkTargets(ctx, st, targets, override)
	if err != nil {
		return manualGateResult{}, err
	}
	return manualGateResult{st: st, ids: ids, ip: ip, wait: wait, consent: consent}, nil
}

// manualSweepGate is the refusals of a person's sweep read before anything is written: a pass going on, or one that gave way and goes on
// by itself, is the answer (ErrSlotBusy); a sweep started within SweepGap of the last is refused (*TooSoonError). It returns the pass that
// waits for a person or the window, nil when there is none.
func (s *Service) manualSweepGate(ctx context.Context) (*run.Run, error) {
	sw, err := s.liveRun(ctx, RunSweep)
	if err != nil {
		return nil, err
	}
	if sw != nil && (sw.Status != run.Waiting || s.goesOnAfterOthers(ctx, *sw)) {
		return nil, ErrSlotBusy
	}
	if err := s.sweepGap(ctx); err != nil {
		return nil, err
	}
	return sw, nil
}

// goesOnWith is how the answer to a Scan the LAN now that goes on with the pass that waits begins: before what the pass waits for now.
func goesOnWith(sw run.Run) string {
	return "Goes on with the pass that was waiting, from where it stopped (" + run.Count(sw.Done, sw.Total, unitAddresses) + " done)"
}

// replacedReason is the stop reason of a waiting pass that a person's Scan the LAN now replaced with a fresh one.
const replacedReason = "A person started a new sweep of the whole scope instead"

// passFitsAnHour says one pass over the scope of st takes less than a person's hour (manualFor) at its rate: Scan the LAN now then
// starts a fresh pass rather than going on with a waiting one.
func (s *Service) passFitsAnHour(ctx context.Context, st Settings) bool {
	c := st.Cost(s.localPrefixes(ctx))
	return st.Rate >= 1 && c.Pass <= manualFor
}

// goesOnAfterOthers says pass sw waits only because it gave way to other work in the nmap lane, and goes on by itself once that work
// is done (resumeYielded: in the window, or within a person's hour).
func (s *Service) goesOnAfterOthers(ctx context.Context, sw run.Run) bool {
	return sw.Status == run.Waiting && s.isYielded(sw.ID) && s.sweepWait(withManualUntil(ctx, s.sweepUntil(ctx, sw))).Status != run.Waiting
}

// personChecks is, by device, the person's check of it that is queued, waiting for the scan worker or going now.
func (s *Service) personChecks(ctx context.Context, tx interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT subject_id, id FROM core_run WHERE module = ? AND kind = ? AND trigger = 'manual'
		AND parent_id IS NULL AND subject_kind = 'device' AND status IN ('queued', 'waiting', 'running', 'stopping')`, ModuleID, RunCheck)
	if err != nil {
		return nil, fmt.Errorf("sensoractive: read the runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var dev, id string
		if err := rows.Scan(&dev, &id); err != nil {
			return nil, err
		}
		out[dev] = id
	}
	return out, rows.Err()
}

// checkSpec is the run of a person's check of device id (label lbl), created waiting for wait when that is not empty.
func checkSpec(by, lbl, id, wait string) run.Spec {
	return run.Spec{Module: ModuleID, Kind: RunCheck, Title: "Check of " + lbl, Trigger: run.Manual, RequestedBy: by,
		Subject: &run.Subject{Kind: "device", ID: id, Label: lbl}, Steps: []run.StepPlan{{Name: lbl, Total: 1}}, WaitingFor: wait}
}

// runView is the progress of a run as the engine cards show it: its phase, its count and its line of words.
func runView(r run.Run) *progress.View {
	msg := r.Summary
	at := derefOr(r.StartedAt, r.QueuedAt)
	if r.RunningSince != nil { // a running run's elapsed time counts from its current turn, not from a turn before a restart or a wait
		at = *r.RunningSince
	}
	v := &progress.View{Phase: progress.PhaseDiscovery, StartedAt: at, PhaseStartedAt: at, UpdatedAt: r.UpdatedAt, Message: &msg}
	if r.Total > 0 {
		done, total, unit := int64(r.Done), int64(r.Total), progress.UnitHosts
		v.Done, v.Total, v.Unit = &done, &total, &unit
	}
	return v
}

// stateOfRun is runView of run id as stored now and whether it has not started yet (ManualRun.Queued); a bare view when it cannot
// be read.
func (s *Service) stateOfRun(ctx context.Context, id string) (*progress.View, bool) {
	r, err := s.runs.Read(ctx, id)
	if err != nil {
		now := s.now()
		return &progress.View{Phase: progress.PhaseDiscovery, StartedAt: now, PhaseStartedAt: now, UpdatedAt: now}, false
	}
	return runView(r), waits(r)
}

// SweepGap is the least time between two sweeps a person starts, or a person's and the window's (INV-21, review #857 L4): the window
// stays the rule, a sweep on demand the exception.
const SweepGap = 10 * time.Minute

// TooSoonError refuses a sweep that would start within SweepGap of the last one; RetryAfter is how long until it may.
type TooSoonError struct{ RetryAfter time.Duration }

func (e *TooSoonError) Error() string {
	return "sensoractive: a sweep ran less than " + SweepGap.String() + " ago"
}

// sweepGap refuses a sweep within SweepGap of the newest sweep's start (one queued that never started does not count: a live one is
// refused as going on, ErrSlotBusy).
func (s *Service) sweepGap(ctx context.Context) error {
	var last sql.NullString
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT max(started_at) FROM core_run WHERE module = ? AND kind = ? AND started_at IS NOT NULL`, ModuleID, RunSweep).Scan(&last); err != nil {
		return fmt.Errorf("sensoractive: read the last sweep: %w", err)
	}
	if !last.Valid {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, last.String)
	if err != nil {
		return fmt.Errorf("sensoractive: read the last sweep: %w", err)
	}
	if wait := t.Add(SweepGap).Sub(s.clock()); wait > 0 {
		return &TooSoonError{RetryAfter: wait}
	}
	return nil
}

// checkTargets resolves the targets to devices and refuses the first one a person may not check now; ip is the address of the only
// device when there is one. A device outside the automatic scope that a person may check with consent (Decision.Consentable) is
// refused unless override names it (needs_consent), and then checked with that consent at the address it has now (consent). A pick
// does not read the sweep's ProtectedIPs: the device's policy decides, and the box and its decoys are refused whatever it says.
func (s *Service) checkTargets(ctx context.Context, st Settings, targets, override []string) (ids []string, ip netip.Addr, consent map[string]consentRef, err error) {
	if len(targets) == 0 {
		return nil, netip.Addr{}, nil, nil
	}
	addrs, err := s.inv.Addresses(ctx)
	if err != nil {
		return nil, netip.Addr{}, nil, err
	}
	box, err := s.inv.BoxIPs(ctx) // the box and its decoys: never, whatever the device row says (review #857 L3)
	if err != nil {
		return nil, netip.Addr{}, nil, err
	}
	consent = map[string]consentRef{}
	named := map[string]bool{} // the device ids the targets name
	for _, t := range targets {
		id := t
		if a, perr := netip.ParseAddr(t); perr == nil {
			if id = addrs[a.Unmap()]; id == "" {
				return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseUnknown, Detail: "no_device"}
			}
		}
		asset, aerr := s.inv.Asset(ctx, id)
		if errors.Is(aerr, ErrNotFound) {
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseUnknown, Detail: "no_device"}
		}
		if aerr != nil {
			return nil, netip.Addr{}, nil, aerr
		}
		named[asset.ID] = true
		dec, perr := s.inv.ScanPolicy(ctx, asset.ID)
		if perr != nil {
			return nil, netip.Addr{}, nil, perr
		}
		consented := dec.Consentable && slices.Contains(override, asset.ID)
		_, _, why := pickedPlan(dec, st.Rate, consented)
		switch {
		case dec.Scope == scopeBox || why == reasonBox:
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseOutOfScope, Detail: reasonBox}
		case dec.Scope == scopeIgnored:
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseIgnored, Detail: scopeIgnored}
		case dec.Scope == scopeNotLocal:
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseNotLocal, Detail: scopeNotLocal}
		case dec.Scope == scopeExcluded:
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseOutOfScope, Detail: "out_of_scope"}
		case why == reasonNeedsConsent:
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseNeedsConsent, Detail: dec.Scope}
		case why == "out_of_scope":
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseOutOfScope, Detail: why}
		case why != "":
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseNotAllowed, Detail: why}
		case !asset.IP.IsValid():
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseNotAllowed, Detail: "no_ip"}
		case slices.Contains(box, asset.IP):
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseOutOfScope, Detail: reasonBox}
		case dec.IP.Unmap() != asset.IP.Unmap(): // the device moved between the two reads: the pick is asked again
			return nil, netip.Addr{}, nil, &TargetError{Target: t, Reason: RefuseNotAllowed, Detail: "moved"}
		}
		if consented {
			consent[asset.ID] = consentRef{asset: asset.ID, ip: asset.IP.Unmap()}
		}
		if !slices.Contains(ids, asset.ID) {
			ids = append(ids, asset.ID)
			ip = asset.IP
		}
	}
	for _, o := range override { // the consent names devices of this pick only
		if !named[o] {
			return nil, netip.Addr{}, nil, &TargetError{Target: clipOverride(o), Reason: RefuseBadOverride, Detail: "not_a_target"}
		}
	}
	if len(ids) != 1 {
		ip = netip.Addr{}
	}
	return ids, ip, consent, nil
}

// clipOverride bounds an override id a refusal repeats.
func clipOverride(s string) string {
	if r := []rune(s); len(r) > 96 {
		return string(r[:96])
	}
	return s
}

// The inventory's scope reasons a person's pick tells apart (Decision.Scope).
const (
	scopeBox      = "box"
	scopeIgnored  = "ignored"
	scopeNotLocal = "not_local"
	scopeExcluded = "excluded"
)

// ---- the engine cards of Settings › Scanning (#850) ----

// JobHead is a run of the module as Settings › Scanning and the history list it (core_run).
type JobHead struct {
	ID, Kind, Status string
	Reason           string // "" when none (a window's run); scan_now for an identification a person asked for
	StartedAt        string
	FinishedAt       *string
	Targets          int
	NewDevices       int
	Error            string
}

// Current is the LAN job holding the nmap slot now: a sweep (Asset "") or the scan of one device. External runs (exposure) are not
// listed: their own module shows them.
type Current struct {
	JobID     string // its run
	Kind      string // sweep or device
	Asset     string
	Targets   []netip.Addr
	Manual    bool // part of the manual run
	StartedAt time.Time
}

// EngineView is what Settings › Scanning shows of active discovery, the version scans and the SNMP rounds.
type EngineView struct {
	Health     Health
	NextWindow *time.Time         // the next time a window opens; nil when the settings have none
	Open       bool               // a window is open now
	Last       map[string]JobHead // the newest job that ended, by kind (sweep, device, snmp)
	Current    *Current
	SNMP       *JobHead // the SNMP read running now, nil when none
	Manual     *ManualRun
	Persons    []ManualRun // every run a person started that is queued or going, oldest first (Persons)
}

// Engine reads EngineView.
func (s *Service) Engine(ctx context.Context) (EngineView, error) {
	v := EngineView{Health: s.Health(ctx), Last: map[string]JobHead{}, Manual: s.Manual(ctx), Persons: s.Persons(ctx)}
	st, err := s.inv.Settings(ctx)
	if err != nil {
		return EngineView{}, err
	}
	now := s.local()
	_, _, v.Open = st.window(now)
	v.NextWindow = st.nextOpening(now)
	for _, k := range []string{RunSweep, RunCheck, RunSNMP} {
		rows, err := s.jobHeads(ctx, `WHERE r.module = ? AND r.kind = ? AND r.status IN ('done', 'partial', 'failed', 'stopped') ORDER BY r.queued_at DESC, r.rowid DESC LIMIT 1`, ModuleID, k)
		if err != nil {
			return EngineView{}, err
		}
		if len(rows) == 1 {
			v.Last[rows[0].Kind] = rows[0].JobHead
		}
	}
	s.mu.Lock()
	for _, c := range s.curs { // the LAN job that started first, when two run
		if c.external || v.Current != nil && !c.started.Before(v.Current.StartedAt) {
			continue
		}
		kind := KindDevice
		if c.asset == "" && !c.picked {
			kind = KindSweep
		}
		v.Current = &Current{JobID: c.runID, Kind: kind, Asset: c.asset, Targets: slices.Clone(c.targets), Manual: v.Manual != nil, StartedAt: c.started}
	}
	s.mu.Unlock()
	if r, err := s.liveRun(ctx, RunSNMP); err != nil {
		return EngineView{}, err
	} else if r != nil && r.Status == run.Running {
		v.SNMP = &JobHead{ID: r.ID, Kind: KindSNMP, Status: StatusRunning, StartedAt: derefOr(r.StartedAt, r.QueuedAt), Targets: r.Total}
	}
	return v, nil
}

func derefOr(p *string, def string) string {
	if p == nil {
		return def
	}
	return *p
}

// JobRow is a run of the module for a list of past runs, with every probe it sent (read only): a sweep runs in batches, an SNMP
// read records "ok: n of m answered", so what the run found is in its probes, never only in the row's target count.
type JobRow struct {
	JobHead
	Probes []JobProbe // in the order they were sent; empty when it sent none
	// Found is what a device check found (its items): nil for the other kinds, a check that found nothing it could record (the
	// device did not answer, nmap failed or was stopped) and the checks stored before it was kept.
	Found *DeviceFound
	// AssetID is the device a device check was for (the run's subject); "" for the other kinds.
	AssetID string
	// Own is, in JobsOf only, how the device's own read went in this SNMP read (sa_snmp_device.last_status of the read that
	// stored it: ok, no_answer, auth_failed, unknown_user, error); "" when it is not known (an older read of the device).
	Own string
}

// JobProbe is one probe of a job: its targets (an address, or the ranges of a sweep batch) and its result as recorded ("ok: 3 hosts
// up", "ok: 2 of 3 answered", "failed: …"; "" while it runs).
type JobProbe struct{ Targets, Result string }

// Jobs lists the newest runs of the LAN (sweeps, device checks, SNMP reads, scans of every port), newest first, at most limit
// (1..500), each with its probes. Read only: the history of Settings › Scanning.
func (s *Service) Jobs(ctx context.Context, limit int) ([]JobRow, error) {
	limit = clamp(limit, 1, 500)
	out, err := s.jobHeads(ctx, `WHERE r.module = ? AND r.kind IN (?, ?, ?, ?) ORDER BY r.queued_at DESC, r.rowid DESC LIMIT ?`,
		ModuleID, RunSweep, RunCheck, RunSNMP, RunAllPorts, limit)
	if err != nil {
		return nil, err
	}
	return out, s.jobProbes(ctx, out)
}

// snmpReadsScanned is how many of the newest SNMP reads JobsOf looks through: a read keeps its addresses as a compact list with
// ranges, which SQL cannot match, so they are matched here. An older read of the address is not found (the contract says so).
const snmpReadsScanned = 1000

// JobsOf lists the LAN runs of device id (the device page's Last checks), newest first, at most limit (1..500) of each kind: its
// checks (the window's, a person's, Scan now's identification, the weekly scan of every port: the runs whose subject it is), and the
// SNMP reads that asked the read address of its SNMP settings, among the newest snmpReadsScanned reads. A device without SNMP set up
// has no SNMP read. No sweep: it reaches every address of the scope and identifies nothing. addr is kept for the callers; the runs
// name their device.
func (s *Service) JobsOf(ctx context.Context, id string, _ netip.Addr, limit int) ([]JobRow, error) {
	limit = clamp(limit, 1, 500)
	out, err := s.jobHeads(ctx, `WHERE r.module = ? AND r.kind IN (?, ?) AND r.subject_kind = 'device' AND r.subject_id = ?
ORDER BY r.queued_at DESC, r.rowid DESC LIMIT ?`, ModuleID, RunCheck, RunAllPorts, id, limit)
	if err != nil {
		return nil, err
	}
	if err := s.jobProbes(ctx, out); err != nil {
		return nil, err
	}
	var from string
	var checked, status sql.NullString // the device's own last read: when, and how it went
	switch err := s.db.Reader().QueryRowContext(ctx, `SELECT read_from, last_checked_at, last_status FROM sa_snmp_device WHERE asset_id = ?`, id).Scan(&from, &checked, &status); {
	case errors.Is(err, sql.ErrNoRows):
		return out, nil
	case err != nil:
		return nil, fmt.Errorf("sensoractive: list jobs: %w", err)
	}
	readAt, err := netip.ParseAddr(from)
	if err != nil {
		return out, nil //nolint:nilerr // a read address that is not one was never asked
	}
	reads, err := s.jobHeads(ctx, `WHERE r.module = ? AND r.kind = ? ORDER BY r.queued_at DESC, r.rowid DESC LIMIT ?`, ModuleID, RunSNMP, snmpReadsScanned)
	if err != nil {
		return nil, err
	}
	if err := s.jobProbes(ctx, reads); err != nil {
		return nil, err
	}
	n := 0
	for _, r := range reads {
		if n == limit {
			break
		}
		if slices.ContainsFunc(r.Probes, func(p JobProbe) bool { return targetsHave(p.Targets, readAt) }) {
			// the device's own result is kept for its last read only: the read during which it was stored
			if checked.Valid && status.Valid && r.StartedAt <= checked.String && (r.FinishedAt == nil || checked.String <= *r.FinishedAt) {
				r.Own = status.String
			}
			out = append(out, r)
			n++
		}
	}
	slices.SortStableFunc(out, func(a, b JobRow) int { return strings.Compare(b.StartedAt, a.StartedAt) })
	return out, nil
}

// targetsHave tells whether a probe's compact target list ("10.142.0.1-10.142.0.4,10.142.0.9", compactTargets) names addr.
func targetsHave(list string, addr netip.Addr) bool {
	for part := range strings.SplitSeq(list, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := netip.ParseAddr(lo)
		if err != nil {
			continue
		}
		if !isRange {
			if a == addr {
				return true
			}
			continue
		}
		if b, err := netip.ParseAddr(hi); err == nil && a.Compare(addr) <= 0 && addr.Compare(b) <= 0 {
			return true
		}
	}
	return false
}

// jobKinds maps a kind of run to the kind of the history (KindSweep, KindDevice, KindSNMP).
var jobKinds = map[string]string{RunSweep: KindSweep, RunCheck: KindDevice, RunAllPorts: KindDevice, RunSNMP: KindSNMP}

// jobStatus maps a run's state to the history's: a run that has not ended is running, one that ended partly failed (a batch or a
// device did not answer).
func jobStatus(st run.Status) string {
	switch st {
	case run.Done:
		return StatusDone
	case run.Stopped:
		return StatusStopped
	case run.Partial:
		return StatusPartial
	case run.Failed:
		return StatusFailed
	}
	return StatusRunning
}

// jobHeads reads runs of the module as history rows: where is the rest of the statement after FROM core_run r (WHERE, ORDER BY and
// LIMIT). A device check's Found is read back from its items.
func (s *Service) jobHeads(ctx context.Context, where string, args ...any) ([]JobRow, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT r.id, r.kind, r.status, r.trigger, COALESCE(r.trigger_note, ''), COALESCE(r.started_at, r.queued_at),
		r.ended_at, r.total, r.done, COALESCE(r.error, r.stop_reason, r.waiting_for, ''), COALESCE(r.subject_id, ''), COALESCE(r.subject_kind, ''),
		(SELECT count(*) FROM core_run_item i WHERE i.run_id = r.id AND i.outcome = 'new')
		FROM core_run r `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("sensoractive: list jobs: %w", err)
	}
	var out []JobRow
	for rows.Next() {
		var r JobRow
		var kind, status, trigger, note, subID, subKind string
		var total, done int
		if err := rows.Scan(&r.ID, &kind, &status, &trigger, &note, &r.StartedAt, &r.FinishedAt, &total, &done, &r.Error, &subID, &subKind, &r.NewDevices); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("sensoractive: list jobs: %w", err)
		}
		r.Kind, r.Status, r.Targets = jobKinds[kind], jobStatus(run.Status(status)), total
		if kind == RunSweep {
			r.Targets = done
		}
		switch {
		case kind == RunAllPorts:
			r.Reason = "all_ports"
		case kind == RunCheck && trigger == string(run.Manual):
			r.Reason = "scan_now"
		case kind == RunSNMP && trigger == string(run.Manual):
			r.Reason = snmpReasonTest
		}
		if subKind == "device" {
			r.AssetID = subID
		}
		if run.Status(status) == run.Done {
			r.Error = ""
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("sensoractive: list jobs: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("sensoractive: list jobs: %w", err)
	}
	for i := range out {
		if out[i].Kind == KindDevice {
			if f, ok, err := s.loadFound(ctx, out[i].ID); err != nil {
				return nil, err
			} else if ok {
				out[i].Found = &f
			}
		}
	}
	return out, nil
}

// jobProbes fills the probes of these runs, in the order they were sent, in one read (sa_probe (run_id)).
func (s *Service) jobProbes(ctx context.Context, out []JobRow) error {
	if len(out) == 0 {
		return nil
	}
	at := make(map[string]int, len(out))
	for i, r := range out {
		at[r.ID] = i
	}
	for start := 0; start < len(out); start += 400 {
		chunk := out[start:min(start+400, len(out))]
		marks := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for i, r := range chunk {
			args[i] = r.ID
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT run_id, targets, result FROM sa_probe WHERE run_id IN (`+marks+`) ORDER BY id`, args...)
		if err != nil {
			return fmt.Errorf("sensoractive: list job probes: %w", err)
		}
		for rows.Next() {
			var id string
			var p JobProbe
			if err := rows.Scan(&id, &p.Targets, &p.Result); err != nil {
				_ = rows.Close()
				return fmt.Errorf("sensoractive: list job probes: %w", err)
			}
			if i, ok := at[id]; ok {
				out[i].Probes = append(out[i].Probes, p)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("sensoractive: list job probes: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("sensoractive: list job probes: %w", err)
		}
	}
	return nil
}

// WaitManual returns once no run a person started is queued or going, or with ctx's error (tests, and a shutdown that must not
// leave nmap running).
func (s *Service) WaitManual(ctx context.Context) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		r, err := s.manualLive(ctx)
		if err != nil || r == nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
