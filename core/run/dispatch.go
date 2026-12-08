package run

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime/debug"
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
			m.Kick()
		case <-m.kick:
			if err := m.dispatch(m.base); err != nil && m.base.Err() == nil {
				m.cfg.Log.Error("runs: could not start the queued runs", "error", err)
			}
		}
	}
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
}

// holder is the running run that holds a lane, for its kind's GiveWay.
type holder struct {
	id   string
	kind Kind
}

// dispatch starts the first queued run (by priority, then the oldest) of every free lane whose module is on and whose kind is
// registered, and tells the running run of a lane whose kind gives way (Kind.GiveWay) that a run of another kind is queued behind it.
func (m *Manager) dispatch(ctx context.Context) error {
	var start []starting
	var giveWay map[string]holder
	err := m.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		start, giveWay = start[:0], map[string]holder{}
		busy := map[string]bool{}
		holders := map[string]holder{} // by lane: the running run whose kind gives way
		rows, err := tx.QueryContext(ctx, `SELECT id, module, kind, lane, status FROM core_run WHERE status IN (?, ?)`, string(Running), string(Stopping))
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, module, kind, lane string
			var st Status
			if err := rows.Scan(&id, &module, &kind, &lane, &st); err != nil {
				_ = rows.Close()
				return err
			}
			busy[lane] = true
			if k, ok := m.kind(module, kind); ok && k.GiveWay != nil && st == Running {
				holders[lane] = holder{id: id, kind: k}
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		type queued struct {
			id, module, kind, lane string
			resumed                bool
		}
		var qs []queued
		rows, err = tx.QueryContext(ctx, `SELECT id, module, kind, lane, started_at IS NOT NULL FROM core_run WHERE status = ? ORDER BY priority, queued_at, rowid`, string(Queued))
		if err != nil {
			return err
		}
		for rows.Next() {
			var q queued
			if err := rows.Scan(&q.id, &q.module, &q.kind, &q.lane, &q.resumed); err != nil {
				_ = rows.Close()
				return err
			}
			qs = append(qs, q)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		now := m.now()
		for _, q := range qs {
			k, ok := m.kind(q.module, q.kind)
			if !ok || (m.cfg.Gate != nil && !m.cfg.Gate.Enabled(q.module)) {
				continue // it waits in the queue for its module
			}
			if busy[q.lane] {
				if h, ok := holders[q.lane]; ok && h.kind.key() != k.key() {
					giveWay[h.id] = h // told after the commit, so every check the holder makes sees this run
				}
				continue
			}
			res, err := tx.ExecContext(ctx, `UPDATE core_run SET status = ?, started_at = COALESCE(started_at, ?), updated_at = ?,
				waiting_for = NULL, stop_reason = NULL, error = NULL, ended_at = NULL WHERE id = ? AND status = ?`,
				string(Running), now, now, q.id, string(Queued))
			if store.IsUniqueViolation(err) { // another run holds the lane: the database says so, whatever this map believed
				busy[q.lane] = true
				continue
			}
			if err != nil {
				return fmt.Errorf("start %s: %w", q.id, err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}
			busy[q.lane] = true
			if k.GiveWay != nil {
				holders[q.lane] = holder{id: q.id, kind: k}
			}
			text := LineStarted
			if q.resumed {
				text = LineResumed
			}
			if err := logTx(ctx, tx, q.id, now, Info, text); err != nil {
				return err
			}
			start = append(start, starting{id: q.id, kind: k, resumed: q.resumed})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, s := range start {
		m.launch(s) //nolint:contextcheck // a run outlives this dispatch call: it runs under the manager's own base context
	}
	for id, h := range giveWay {
		h.kind.GiveWay(m.base, id) //nolint:contextcheck // the holder runs under the manager's own base context
	}
	return nil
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
		up, err := tx.ExecContext(ctx, `UPDATE core_run SET status = ?, waiting_for = ?, error = ?, ended_at = ?, updated_at = ?,
			stop_reason = CASE WHEN ? THEN stop_reason ELSE NULL END
			WHERE id = ? AND status IN (?, ?)`,
			string(st), nullable(waitingFor, 200), nullable(errText, 1000), ended, now, st == Stopped, id, string(Running), string(Stopping))
		if err != nil {
			return err
		}
		if n, _ := up.RowsAffected(); n == 0 {
			return nil // already recorded (a stop of a run this process did not execute)
		}
		if err := settleSteps(ctx, tx, id, st, now); err != nil {
			return err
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

// settleSteps gives the steps still running when the run leaves running the run's new state.
func settleSteps(ctx context.Context, tx *sql.Tx, id string, st Status, now string) error {
	var ended any
	if st.Ended() {
		ended = now
	}
	_, err := tx.ExecContext(ctx, `UPDATE core_run_step SET status = ?, ended_at = ? WHERE run_id = ? AND status = ?`, string(st), ended, id, string(Running))
	return err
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
