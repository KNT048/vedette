package run

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// retryEvery is how often the dispatcher looks at the queue without being kicked.
const retryEvery = time.Minute

// dispatchLoop starts queued runs whenever it is kicked, until Close.
func (m *Manager) dispatchLoop() {
	defer m.loop.Done()
	tick := time.NewTicker(retryEvery) // a dispatch that failed (a busy or failed write) is tried again without waiting for a kick
	defer tick.Stop()
	orphans := map[string]*orphan{}
	for {
		select {
		case <-m.base.Done():
			return
		case <-tick.C:
			m.reportOrphans(m.base, orphans)
			if err := m.net(m.base); err != nil && m.base.Err() == nil {
				m.cfg.Log.Error("runs: could not end the engine steps that waited too long", "error", err)
			}
			m.Kick()
		case <-m.kick:
			if err := m.dispatch(m.base); err != nil && m.base.Err() == nil {
				m.cfg.Log.Error("runs: could not start the queued runs", "error", err)
			}
		}
	}
}

// QueueLimit is the safety net of an engine's queue: a run queued this long in a lane registered with RegisterLane, as a step of a run
// that is live, fails (net), so the run waiting for it goes on and reports the step as not run (CauseWaitedTooLong) rather than wait
// for ever. A run on its own is never failed for waiting: it keeps its place until its turn comes.
const QueueLimit = 4 * time.Hour

// net fails the runs queued for QueueLimit or more in a registered lane whose parent is live ("Waited 4 hours for the nmap scanner").
// A queued run's updated_at is when it entered the queue this time: nothing else writes a queued run (a resume queues it again and
// writes it, so the time it waited before does not count).
func (m *Manager) net(ctx context.Context) error {
	m.mu.Lock()
	lanes := make([]any, 0, len(m.lanes))
	for name := range m.lanes {
		lanes = append(lanes, name)
	}
	m.mu.Unlock()
	if len(lanes) == 0 {
		return nil
	}
	in := strings.TrimSuffix(strings.Repeat("?, ", len(lanes)), ", ")
	cutoff := store.FormatTS(m.cfg.Clock().Add(-QueueLimit))
	return m.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		args := append([]any{string(Queued), cutoff, string(Running), string(Stopping)}, lanes...)
		//nolint:gosec // in is only "?" placeholders
		rows, err := tx.QueryContext(ctx, `SELECT r.id, r.lane FROM core_run r JOIN core_run p ON p.id = r.parent_id
			WHERE r.status = ? AND r.updated_at <= ? AND p.status IN (?, ?) AND r.lane IN (`+in+`)`, args...)
		if err != nil {
			return err
		}
		type late struct{ id, lane string }
		var ls []late
		for rows.Next() {
			var l late
			if err := rows.Scan(&l.id, &l.lane); err != nil {
				_ = rows.Close()
				return err
			}
			ls = append(ls, l)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		now := m.now()
		for _, l := range ls {
			text := fmt.Sprintf("Waited %s for the %s scanner", durationWords(QueueLimit, math.Round), l.lane)
			if _, err := tx.ExecContext(ctx, `UPDATE core_run SET status = ?, error = ?, ended_at = ?, updated_at = ? WHERE id = ? AND status = ?`,
				string(Failed), text, now, now, l.id, string(Queued)); err != nil {
				return fmt.Errorf("fail %s: %w", l.id, err)
			}
			if err := m.closeSteps(ctx, tx, l.id, Failed, now, noteNotReached); err != nil {
				return err
			}
			if err := logTx(ctx, tx, l.id, now, Error, "Failed: "+text); err != nil {
				return err
			}
			m.cfg.Log.WarnContext(ctx, "runs: an engine step waited too long in its queue", "run", l.id, "lane", l.lane)
		}
		return nil
	})
}

// orphanAfter is how long a run's row may say running or stopping while this process executes nothing for it before it is reported.
const orphanAfter = 2 * time.Minute

// orphan is a run seen running or stopping with no execution in this process.
type orphan struct {
	since    time.Time
	reported bool
}

// reportOrphans logs, once each, the runs whose row has said running or stopping for orphanAfter while this process executes none
// of them: such a row holds its lane with nothing that will ever end it. That cannot happen by design (dispatch hands every run it
// starts to launch, an execution leaves the live map only once its end is recorded, and Recover ends what a previous process
// left), so this finds a break of that rule and repairs nothing: a stop ends the run, a restart recovers it. It runs on the
// dispatcher's goroutine, the one that starts runs and launches them, so a run between its start and its launch is never seen;
// after Close it looks at nothing (launch leaves the runs of a closing process running on purpose). seen is the dispatcher's own
// memory of the runs found so far.
func (m *Manager) reportOrphans(ctx context.Context, seen map[string]*orphan) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	live := make(map[string]bool, len(m.live))
	for id := range m.live { // read before the rows: a run that leaves the map after this has its end recorded first
		live[id] = true
	}
	m.mu.Unlock()
	rows, err := m.cfg.DB.Reader().QueryContext(ctx, `SELECT id, module, kind FROM core_run WHERE status IN (?, ?)`, string(Running), string(Stopping))
	if err != nil {
		return // read again at the next look
	}
	type row struct{ id, module, kind string }
	var rs []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.module, &r.kind); err != nil {
			_ = rows.Close()
			return
		}
		rs = append(rs, r)
	}
	if rows.Err() != nil {
		return
	}
	now := time.Now()
	still := make(map[string]bool, len(rs))
	for _, r := range rs {
		if live[r.id] {
			continue
		}
		still[r.id] = true
		o, ok := seen[r.id]
		if !ok {
			seen[r.id] = &orphan{since: now}
			continue
		}
		if !o.reported && now.Sub(o.since) >= orphanAfter {
			o.reported = true
			m.cfg.Log.ErrorContext(ctx, "runs: a run says it is running but nothing executes it; it holds its lane until it is stopped or Vedette restarts",
				"run", r.id, "module", r.module, "kind", r.kind, "for", now.Sub(o.since).Round(time.Second))
		}
	}
	for id := range seen {
		if !still[id] {
			delete(seen, id)
		}
	}
}

type idKey struct{}

// IDFrom is the id of the run whose work ctx belongs to: the context a Kind's Run is called with carries it, so the work another
// module does for that run (a scan of a device inside a vulnerability check) is recorded against it. "" when ctx is no run's.
func IDFrom(ctx context.Context) string {
	id, _ := ctx.Value(idKey{}).(string)
	return id
}

// ShuttingDown says the work of ctx ends because Vedette is stopping, not because the run was stopped: the run is left running and the
// next start records it as stopped by the restart (Recover), so the work writes no stop line of its own.
func ShuttingDown(ctx context.Context) bool { return errors.Is(context.Cause(ctx), errShutdown) }

// starting is a run the dispatcher moved to running, to hand to its Kind.
type starting struct {
	id      string
	kind    Kind
	resumed bool
	slot    int
}

// holder is the running run that holds a slot, for its kind's GiveWay.
type holder struct {
	id   string
	kind Kind
}

// slotOf is the slot a live run holds; a row without one (written before slots) holds slot 0, as core_run_live counts it.
func slotOf(r Run) int {
	if r.Slot == nil {
		return 0
	}
	return *r.Slot
}

// laneState is a lane as one dispatch sees it: the runs live in it, by slot, and those of them whose kind gives way.
type laneState struct {
	spec    LaneSpec
	live    []Run
	held    [2]bool
	holders [2]*holder
}

// freeSlot is the lowest slot of the lane run r may use that is free, or -1: slot 0 takes any run, slot 1 (a lane with a person slot)
// only a person's run.
func (l *laneState) freeSlot(r Run) int {
	if !l.held[0] {
		return 0
	}
	if l.spec.PersonSlot && r.Priority == Person && !l.held[1] {
		return 1
	}
	return -1
}

// inTheWay are the holders of the slots run r could use whose kind gives way and is not r's own.
func (l *laneState) inTheWay(r Run, k Kind, giveWay map[string]holder) {
	for s, h := range l.holders {
		if h == nil || h.kind.key() == k.key() || (s == 1 && (!l.spec.PersonSlot || r.Priority != Person)) {
			continue
		}
		giveWay[h.id] = *h // told after the commit, so every check the holder makes sees this run
	}
}

// dispatch starts the queued runs that can start: in the order of the queue (by priority, then the oldest), each in the lowest free
// slot of its lane it may use, when its module is on, its kind is registered and its lane's Admit takes it. It tells the running run
// whose kind gives way (Kind.GiveWay) that a run of another kind is queued behind it and cannot start.
//
// The live and queued runs are read in a transaction of the writer, so the read comes after every transaction that queued a run and
// kicked the dispatcher (Kick inside it is safe). What may start is decided after that transaction, so a lane's Admit is never called
// while the writer is held; the start itself is the conditional update of a second transaction, which the unique index core_run_live
// and the priority check make right whatever changed in between. Only this goroutine starts runs: a run that ended in between frees a
// slot the next dispatch sees (its end kicks the dispatcher).
func (m *Manager) dispatch(ctx context.Context) error {
	var live, queued []Run
	err := m.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		var err error
		if live, err = m.readBare(ctx, tx, `SELECT `+runCols+` FROM core_run r WHERE r.status IN (?, ?)`, string(Running), string(Stopping)); err != nil {
			return err
		}
		queued, err = m.readBare(ctx, tx, `SELECT `+runCols+` FROM core_run r WHERE r.status = ? ORDER BY r.priority, r.queued_at, r.rowid`, string(Queued))
		return err
	})
	if err != nil {
		return err
	}
	lanes := map[string]*laneState{}
	laneOf := func(name string) *laneState {
		l, ok := lanes[name]
		if !ok {
			spec, _ := m.lane(name)
			l = &laneState{spec: spec}
			lanes[name] = l
		}
		return l
	}
	for _, r := range live {
		l, s := laneOf(r.Lane), min(max(slotOf(r), 0), 1)
		l.live, l.held[s] = append(l.live, r), true
		if k, ok := m.kind(r.Module, r.Kind); ok && k.GiveWay != nil && r.Status == Running {
			l.holders[s] = &holder{id: r.ID, kind: k}
		}
	}
	var plan []starting
	giveWay, why := map[string]holder{}, map[string]string{}
	for _, q := range queued {
		k, ok := m.kind(q.Module, q.Kind)
		if !ok || (m.cfg.Gate != nil && !m.cfg.Gate.Enabled(q.Module)) {
			continue // it waits in the queue for its module
		}
		l := laneOf(q.Lane)
		slot := l.freeSlot(q)
		if slot < 0 {
			l.inTheWay(q, k, giveWay)
			continue
		}
		if l.spec.Admit != nil {
			if a := m.admit(ctx, l.spec, q, l.live); !a.OK {
				why[q.ID] = admitWhy(a)
				l.inTheWay(q, k, giveWay)
				continue
			}
		}
		started := q
		started.Status, started.Slot = Running, &slot
		l.live, l.held[slot] = append(l.live, started), true
		if k.GiveWay != nil {
			l.holders[slot] = &holder{id: q.ID, kind: k}
		}
		plan = append(plan, starting{id: q.ID, kind: k, resumed: q.StartedAt != nil, slot: slot})
	}
	var start []starting
	err = m.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		start = start[:0]
		now := m.now()
		for _, s := range plan {
			res, err := tx.ExecContext(ctx, `UPDATE core_run SET status = ?, slot = ?, started_at = COALESCE(started_at, ?), updated_at = ?,
				waiting_for = NULL, stop_reason = NULL, error = NULL, ended_at = NULL WHERE id = ? AND status = ? AND (? = 0 OR priority = ?)`,
				string(Running), s.slot, now, now, s.id, string(Queued), s.slot, int(Person))
			if store.IsUniqueViolation(err) {
				continue // the slot is held: the database says so, whatever the read before believed
			}
			if err != nil {
				return fmt.Errorf("start %s: %w", s.id, err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue // stopped since the read
			}
			text := LineStarted
			if s.resumed {
				text = LineResumed
			}
			if err := logTx(ctx, tx, s.id, now, Info, text); err != nil {
				return err
			}
			start = append(start, s)
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.why = why
	m.mu.Unlock()
	for _, s := range start {
		m.launch(s) //nolint:contextcheck // a run outlives this dispatch call: it runs under the manager's own base context
	}
	for id, h := range giveWay {
		h.kind.GiveWay(m.base, id) //nolint:contextcheck // the holder runs under the manager's own base context
	}
	return nil
}

// admit asks a lane's Admit about queued run cand; a panic refuses it and is logged.
func (m *Manager) admit(ctx context.Context, l LaneSpec, cand Run, live []Run) (a Admission) {
	defer func() {
		if p := recover(); p != nil {
			m.cfg.Log.ErrorContext(ctx, "runs: the admission of a lane panicked", "run", cand.ID, "lane", cand.Lane, "panic", p, "stack", string(debug.Stack()))
			a = Admission{}
		}
	}()
	return l.Admit(ctx, cand, slices.Clone(live))
}

// launch executes a run that dispatch moved to running.
func (m *Manager) launch(s starting) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return // the row stays running: the next start recovers it
	}
	ctx, cancel := context.WithCancelCause(context.WithValue(m.base, idKey{}, s.id))
	ex := &executor{cancel: cancel}
	m.live[s.id] = ex
	m.runs.Add(1)
	m.mu.Unlock()
	// leave takes this execution out of the live map, and only this one: once its end is recorded the run may be queued and started
	// again (by its own Ended, or by anyone) before this goroutine returns, and the new execution's entry must stay for Stop to find.
	leave := func() {
		m.mu.Lock()
		if m.live[s.id] == ex {
			delete(m.live, s.id)
		}
		m.mu.Unlock()
	}
	go func() {
		defer m.runs.Done()
		defer cancel(nil)
		defer leave()
		// A stop that came between the start and this point found no executor and recorded the end itself.
		var st Status
		if err := m.cfg.DB.Reader().QueryRowContext(ctx, `SELECT status FROM core_run WHERE id = ?`, s.id).Scan(&st); err == nil && !st.Live() {
			cancel(errStopAsked)
		}
		ctx := m.originContext(ctx, s.id) // what the work records keeps the origin of who asked
		x := &Exec{m: m, id: s.id, Resumed: s.resumed}
		res, err := m.execute(ctx, s.kind, x)
		res.NotBegun = res.NotBegun && !s.resumed // a run that began before keeps its start
		if errors.Is(context.Cause(ctx), errShutdown) {
			return // left running on purpose: Recover records it at the next start
		}
		// The executor leaves the live map only once its end is recorded: a stop in between finds it (and its stopping row is
		// then ended by finish) instead of recording a stop over work that finished, and the run's lane is held by this execution
		// rather than by a row that nothing executes.
		if !m.recordEnd(ctx, s.id, res, err, errors.Is(context.Cause(ctx), errStopAsked)) {
			return // Vedette is stopping before the end could be recorded: Recover records it at the next start
		}
		leave()
		if s.kind.Ended != nil {
			m.callEnded(store.Detach(ctx), s.kind, s.id)
		}
		if m.ended != nil {
			m.ended(s.id)
		}
		m.Kick()
	}()
}

// recordEndFirstRetry is how long recordEnd waits before it tries a refused write again; each later wait is twice the one before,
// up to retryEvery.
const recordEndFirstRetry = time.Second

// recordEnd records how the execution of run id ended (finish) and reports whether it did. A write the database refuses (a full
// disk, a writer held past its wait, the freeze of a factory reset) is tried again with the same result, the one the work returned,
// until it is recorded or Vedette stops (false). It never gives up on its own: a run whose row says running keeps an execution in
// the live map, so its lane is freed exactly when its real end is recorded.
func (m *Manager) recordEnd(ctx context.Context, id string, res Result, runErr error, stopAsked bool) bool {
	wctx := store.Detach(ctx) // a stop asked now must not cut the write of an end that is already known
	wait := recordEndFirstRetry
	for tries := 1; ; tries++ {
		err := m.finish(wctx, id, res, runErr, stopAsked)
		if err == nil {
			if tries > 1 {
				m.cfg.Log.InfoContext(wctx, "runs: recorded the end of a run once the database took the write", "run", id, "tries", tries)
			}
			return true
		}
		if tries == 1 {
			m.cfg.Log.ErrorContext(wctx, "runs: could not record the end of a run; trying again until it is recorded", "run", id, "error", err)
		}
		t := time.NewTimer(wait)
		select {
		case <-m.base.Done():
			t.Stop()
			return false
		case <-t.C:
		}
		wait = min(2*wait, retryEvery)
	}
}

// executor is one execution of a run in this process, as the live map holds it.
type executor struct{ cancel context.CancelCauseFunc }

// callEnded calls the kind's Ended and turns a panic into a log line: it runs on the run's goroutine, outside execute's recover.
func (m *Manager) callEnded(ctx context.Context, k Kind, id string) {
	defer func() {
		if p := recover(); p != nil {
			m.cfg.Log.ErrorContext(ctx, "runs: the end hook of a run panicked", "run", id, "kind", k.key(), "panic", p, "stack", string(debug.Stack()))
		}
	}()
	k.Ended(ctx, id)
}

// execute calls the kind's Run and turns a panic into a failure.
func (m *Manager) execute(ctx context.Context, k Kind, x *Exec) (res Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			m.cfg.Log.ErrorContext(ctx, "runs: a run panicked", "run", x.id, "kind", k.key(), "panic", p, "stack", string(debug.Stack()))
			res, err = Result{}, errors.New("the run stopped on an internal error")
		}
	}()
	return k.Run(ctx, x)
}

// finish records how a run ended. A stop asked while it ran makes it stopped unless it finished all its work anyway.
func (m *Manager) finish(ctx context.Context, id string, res Result, runErr error, stopAsked bool) error {
	st := res.Status
	if st == "" {
		st = Done
	}
	errText := res.Error
	switch {
	case stopAsked && st != Done:
		st = Stopped
	case runErr != nil:
		st, errText = Failed, runErr.Error()
	case st != Done && st != Partial && st != Failed && st != Waiting:
		st, errText = Failed, fmt.Sprintf("the run ended with the state %q, which a run cannot end in", st)
	}
	waitingFor := ""
	if st == Waiting {
		waitingFor = clip(res.WaitingFor, 200)
		if waitingFor == "" {
			waitingFor = "a person to resume it"
		}
	}
	return m.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		now := m.now()
		var ended any
		if st.Ended() {
			ended = now
		}
		up, err := tx.ExecContext(ctx, `UPDATE core_run SET status = ?, waiting_for = ?, error = ?, ended_at = ?, updated_at = ?, slot = NULL,
			stop_reason = CASE WHEN ? THEN stop_reason ELSE NULL END
			WHERE id = ? AND status IN (?, ?)`,
			string(st), nullable(waitingFor, 200), nullable(errText, 1000), ended, now, st == Stopped, id, string(Running), string(Stopping))
		if err != nil {
			return err
		}
		if n, _ := up.RowsAffected(); n == 0 {
			return nil // already recorded (a stop of a run this process did not execute)
		}
		if err := m.settleSteps(ctx, tx, id, st, now, noteNotReached); err != nil {
			return err
		}
		if st == Done { // done is every step that should have run having run
			n, first, err := notRun(ctx, tx, id)
			if err != nil {
				return err
			}
			if n > 0 {
				st, errText = Partial, notRunText(n, first)
				if _, err := tx.ExecContext(ctx, `UPDATE core_run SET status = ?, error = ? WHERE id = ?`, string(st), nullable(errText, 1000), id); err != nil {
					return err
				}
			}
		}
		if st == Waiting && res.NotBegun {
			if err := unstart(ctx, tx, id); err != nil {
				return err
			}
		}
		return logTx(ctx, tx, id, now, levelOf(st), endText(st, waitingFor, errText))
	})
}

// unstart takes back the start of a run whose first turn waited before it did any work (Result.NotBegun): it has not started, so it
// has no started time and its log has no "Started" line; the next turn that really works starts it. Its steps lose the start of that
// turn too.
func unstart(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE core_run SET started_at = NULL WHERE id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE core_run_step SET started_at = NULL WHERE run_id = ? AND done = 0`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM core_run_log WHERE id = (SELECT max(id) FROM core_run_log WHERE run_id = ? AND text = ?)`, id, LineStarted)
	return err
}

// settleSteps gives the steps still running when the run leaves running the run's new state, and once the run has ended closes the
// steps no turn will come for (closeSteps, with note for those it never reached). A run that ends done never makes a step done whose
// counted work is not all done: that step is left to closeSteps, which skips it not reached, so the run ends partly done.
func (m *Manager) settleSteps(ctx context.Context, tx *sql.Tx, id string, st Status, now, note string) error {
	var ended any
	if st.Ended() {
		ended = now
	}
	if _, err := tx.ExecContext(ctx, `UPDATE core_run_step SET status = ?, ended_at = ? WHERE run_id = ? AND status = ?
		AND NOT (? AND total > 0 AND done < total)`, string(st), ended, id, string(Running), st == Done); err != nil {
		return err
	}
	if !st.Ended() {
		return nil
	}
	return m.closeSteps(ctx, tx, id, st, now, note)
}

// closeSteps leaves no step of run id, which ended in st, waiting for a turn: a step whose work was all counted is done, any other is
// skipped as not reached (CauseNotReached, with note when it had none). A stopped run whose kind goes on from its steps keeps them (a
// person can resume it), and so does a stopped run of a kind this process does not know (as Recover leaves it).
func (m *Manager) closeSteps(ctx context.Context, tx *sql.Tx, id string, st Status, now, note string) error {
	if st == Stopped {
		var module, kind string
		if err := tx.QueryRowContext(ctx, `SELECT module, kind FROM core_run WHERE id = ?`, id).Scan(&module, &kind); err != nil {
			return err
		}
		if k, ok := m.kind(module, kind); !ok || k.Resumable {
			return nil
		}
	}
	open := quoted(Queued, Waiting, Running, Stopping)
	//nolint:gosec // open is our own status constants, quoted
	if _, err := tx.ExecContext(ctx, `UPDATE core_run_step SET status = ?, ended_at = ? WHERE run_id = ? AND status IN (`+open+`)
		AND total > 0 AND done = total`, string(Done), now, id); err != nil {
		return err
	}
	//nolint:gosec // open is our own status constants, quoted
	_, err := tx.ExecContext(ctx, `UPDATE core_run_step SET status = ?, cause = ?, note = COALESCE(note, ?), ended_at = ? WHERE run_id = ?
		AND status IN (`+open+`)`, string(Skipped), string(CauseNotReached), nullable(note, 500), now, id)
	return err
}

// notRun counts the steps of run id that should have run and did not (a cause other than CauseNotNeeded), with the note of the first.
func notRun(ctx context.Context, tx *sql.Tx, id string) (n int, first string, err error) {
	err = tx.QueryRowContext(ctx, `SELECT count(*), COALESCE((SELECT note FROM core_run_step WHERE run_id = ?1 AND cause IS NOT NULL AND cause <> ?2
		AND note IS NOT NULL ORDER BY seq LIMIT 1), '') FROM core_run_step WHERE run_id = ?1 AND cause IS NOT NULL AND cause <> ?2`,
		id, string(CauseNotNeeded)).Scan(&n, &first)
	return n, first, err
}

// notRunText is the error of a run whose steps did not all run: "2 steps did not run: The scan worker is not connected".
func notRunText(n int, first string) string {
	s := "1 step did not run"
	if n != 1 {
		s = Number(n) + " steps did not run"
	}
	if first != "" {
		s += ": " + first
	}
	return s
}

func levelOf(st Status) Level {
	switch st {
	case Failed:
		return Error
	case Partial, Stopped:
		return Warn
	}
	return Info
}

// endText is the log line of a run's end.
func endText(st Status, waitingFor, errText string) string {
	switch st {
	case Waiting:
		return "Waiting for " + waitingFor
	case Failed:
		if errText == "" {
			return "Failed"
		}
		return "Failed: " + errText
	case Partial:
		if errText == "" {
			return "Partly done"
		}
		return "Partly done: " + errText
	case Stopped:
		return "Stopped"
	}
	return "Done"
}
