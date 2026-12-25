// Package run is the one model of every piece of scanning work a person can see: a LAN sweep, a device check, an SNMP read, the
// vulnerability checks, an exposure scan and its engine steps. A run is a core_run row with its steps (the cursor a resumed run
// continues from), the devices it touched (items) and a capped log.
//
// The queue is the rows in status queued, so it survives a restart. Each run occupies a slot of a lane (nmap, nuclei, exposure, ...)
// and the database holds one live run per slot: the partial unique index core_run_live refuses a second running row in a slot, so two
// starts in one slot cannot both succeed whatever the code does. A lane has one slot, or two when its module registers a person slot
// for it (RegisterLane): slot 1 takes only a person's run, so it never waits behind background work. The Manager starts the first queued run of every free lane (a person's
// before a scheduled one before background work, then the oldest: Priority), gives it to the Run function its module registered,
// and records how it ended.
//
// A restart never loses a run: a queued run stays queued, a running one is marked stopped with the reason "Vedette restarted",
// and when its kind is resumable and it has work left it is queued again and continues from its steps.
package run

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

// Retention and caps (core/run Prune and Exec.Log).
const (
	KeepRuns    = 400 * 24 * time.Hour // an ended run is deleted with its steps, items and log this long after it ended
	KeepLog     = 30 * 24 * time.Hour  // a log line is deleted this long after it was written
	MaxLogLines = 2000                 // log lines kept per run; the oldest go first
	PruneEvery  = 24 * time.Hour       // how often the core job "run-prune" runs
)

// The log lines the dispatcher and a person's resume write. They are also read back: Asked finds a person's latest ask and the turn
// that began after it, and Run.RunningSince is the latest turn of a running run.
const (
	LineStarted     = "Started"     // the dispatcher started a run that never ran before
	LineResumed     = "Resumed"     // the dispatcher started again a run that ran before
	lineResumedBy   = "Resumed by " // a person resumed the run (Resume): followed by who
	lineQueuedAgain = "Queued again"
)

// The reasons the box itself writes.
const (
	RestartReason   = "Vedette restarted"
	ModuleOffReason = "Its module was turned off"
	// System is the requested_by of a run nobody asked for, and the actor of a stop or resume the box makes itself.
	System = "system"
)

// The errors of the Manager. The API maps them to answers (modules/core handlers_runs.go).
var (
	ErrNotFound     = errors.New("run: no such run")
	ErrUnknownKind  = errors.New("run: no such kind of run")
	ErrInvalid      = errors.New("run: invalid run")
	ErrEnded        = errors.New("run: the run has already ended")
	ErrNotResumable = errors.New("run: the run cannot be resumed")
	ErrNotLive      = errors.New("run: the run is not running")
	ErrStopped      = errors.New("run: the manager is closed")
)

// The causes of a run's context ending.
var (
	errStopAsked = errors.New("run: a stop was asked")
	errShutdown  = errors.New("run: Vedette is stopping")
)

// Gate says whether a module is on. modreg.Registry satisfies it.
type Gate interface {
	Enabled(id string) bool
}

// LaneSpec is how a lane runs more than one run at once, registered by the module that owns the engine behind it (RegisterLane). A
// lane nobody registers has one slot: one live run at a time.
type LaneSpec struct {
	// PersonSlot gives the lane a second slot, slot 1, for a person's run (Priority Person) only: work a person asks for starts beside
	// the background work that holds slot 0 instead of waiting for it. Slot 0 takes a run of any priority; a run takes the lowest
	// slot it may use that is free.
	PersonSlot bool
	// Admit, when set, is asked before a queued run starts in a free slot of the lane, with the runs live in the lane (those the same
	// dispatch starts first included): the owning module refuses what its engine cannot take beside them (the same device, a scan
	// worker with one slot), with why in words for the run's summary. A refused run stays queued in its place and is asked again at
	// every dispatch. It is called on the dispatcher's goroutine outside any transaction, on rows read just before, and the start is
	// then decided by the database (a conditional update and the unique index core_run_live): it must be quick and must not read the
	// database. A panic in it refuses the run and is logged.
	Admit func(ctx context.Context, cand Run, live []Run) Admission
}

// Admission is a lane's answer to a queued run that could start (LaneSpec.Admit).
type Admission struct {
	OK  bool
	Why string // with !OK: why it cannot start now, in words ("Waiting for “Check of printer”: it is checking the same device")
	// Reason, with !OK, is the stable word for Why that GET /runs/forecast gives (ReasonSameDevice, ReasonNeedsUpdate); empty is
	// ReasonEngineFull.
	Reason string
	// Behind, with !OK, is the id of the live run in the way, when there is one that Why is about; empty when it is not one run.
	Behind string
}

// admitWhy is the words of a refusal by a lane's Admit, as the run's summary shows them: clipped, or the default.
func admitWhy(a Admission) string {
	if w := clip(a.Why, 200); w != "" {
		return w
	}
	return lineAdmitDefault
}

// lineAdmitDefault is the summary of a run a lane's Admit refused without saying why.
const lineAdmitDefault = "Queued; its engine cannot take it beside the work it runs now"

// Kind is a kind of run a module registers: where it runs (Lane) and what does the work (Run).
type Kind struct {
	Module string // the owning module: its runs start only while it is on
	Name   string // core_run.kind, e.g. lan_sweep, device_check, vuln_check
	Lane   string // what a run occupies, e.g. nmap, nuclei, exposure: one live run per lane
	// Resumable says a stopped run with work left can go on from its steps: after a restart it is queued again, and a person
	// can resume it. Its Run must then skip the steps that are done (Exec.Steps).
	Resumable bool
	// AdminResume makes Resume an administrator's, for a kind whose start is one (a LAN sweep only an admin may start);
	// otherwise an operator may resume it.
	AdminResume bool
	// Unit names the units a run of this kind counts in its steps (plural, e.g. "addresses", "devices"): the summary says "6,272 of
	// 65,792 addresses". Empty: "6,272 of 65,792".
	Unit string
	// Estimate, when set, adds the time a running or waiting run has left to its summary, in words ("about 9 more nights at 50
	// packets/s"); "" when it cannot tell. It is called while the runs are read, so it must be cheap.
	Estimate func(ctx context.Context, r Run) string
	// Hold, when set, is how long a run of this kind keeps its lane from the runs queued behind it: a running one until it lets the
	// lane go (its end, or the end of its current batch for a kind that gives way between batches), a queued one how long it will
	// keep the lane once it starts. ok is false when it cannot tell. A queued run's summary adds up the run in its way and the runs
	// queued ahead of it ("it starts in about 25 minutes"). It is called while the runs are read, so it must be cheap.
	Hold func(ctx context.Context, r Run) (d time.Duration, ok bool)
	// EndsIn, when set, is how long a running run of this kind is expected to take until it ends (not until it lets the lane go, which
	// is Hold): GET /runs/engines adds it to the time now for the run's eta_at. ok is false when the box cannot tell; a kind that knows
	// only an upper bound (a ceiling is not an expectation) leaves it unset. It is called while the runs are read, so it must be cheap.
	EndsIn func(ctx context.Context, r Run) (d time.Duration, ok bool)
	// GiveWay, when set, is told that a run of another kind is queued behind run id of this kind, which holds the lane: it should let
	// the lane go soon. The dispatcher calls it after the transaction that saw the queued run, so that run is committed and every check
	// the holder makes from then on sees it. It is called again at every dispatch while both stay so: it must be cheap and safe to repeat.
	GiveWay func(ctx context.Context, id string)
	// Ended, when set, is called on the run's goroutine once its end (or its wait) is recorded, so what that end lets go on next (the
	// work that gave way to it) reads the recorded state. It is not called when the end could not be recorded, nor for a run the box's
	// shutdown cut short (the next start recovers it). It may queue the same run again. A panic in it is logged. It must not block for
	// long: Close waits for it.
	Ended func(ctx context.Context, id string)
	// Run does the work. It ends when ctx ends (a stop, or the box stopping) and returns how the run ended. An error makes
	// the run failed with the error's text, so the text must be fit for the person who reads the run page.
	Run func(ctx context.Context, x *Exec) (Result, error)
}

func (k Kind) key() string { return k.Module + "/" + k.Name }

// Result is how a Run ended.
type Result struct {
	Status     Status // Done (the zero value means Done), Partial, Failed or Waiting
	WaitingFor string // with Waiting: what it waits for, e.g. "the scan window (opens 23:00)"
	Error      string // with Failed or Partial: what went wrong, in words
	// NotBegun, with Waiting, says the run waits before it did any work (the scan worker had not reported yet): on its first turn
	// the run is then not started (no started time, no "Started" line), so its Started time, its elapsed time and the estimates
	// count from the turn that really works, not from a turn that only found it had to wait. A run that began before keeps its start.
	NotBegun bool
}

// Subject is what a run is about: a device, an exposure target, a scope.
type Subject struct {
	Kind  string `json:"kind"`  // device | target | scope | ...
	ID    string `json:"id"`    // its id in its module
	Label string `json:"label"` // a snapshot of its name, kept when the subject goes
}

// StepPlan is a step known when the run is created (the ranges of a sweep): it starts queued.
type StepPlan struct {
	Name  string
	Total int
}

// Priority is the order the queue of a lane starts runs in: the lowest first, and within one priority the oldest (core_run.priority).
type Priority int

// The priorities.
const (
	Person     Priority = 0 // a person asked for it, or for the run it is a step of
	Scheduled  Priority = 1 // a schedule came due
	Background Priority = 2 // the box started it on its own (a new device, a finished sweep)
)

// Valid reports whether p is one of the three priorities.
func (p Priority) Valid() bool { return p >= Person && p <= Background }

// priorityOf is the priority a run of spec s gets when s does not set one: its parent's for a run under another, else a person's for
// a run a person asked for, Scheduled for a schedule's, Background otherwise.
func priorityOf(ctx context.Context, tx *sql.Tx, s Spec) (Priority, error) {
	if s.Priority != nil {
		if !s.Priority.Valid() {
			return 0, fmt.Errorf("%w: priority %d", ErrInvalid, *s.Priority)
		}
		return *s.Priority, nil
	}
	if s.ParentID != "" {
		var p Priority
		err := tx.QueryRowContext(ctx, `SELECT priority FROM core_run WHERE id = ?`, s.ParentID).Scan(&p)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("run: priority of the parent: %w", err)
		}
		// no such parent: the insert's foreign key refuses the run
	}
	return ownPriority(s), nil
}

// ownPriority is the priority of a run of spec s that is not a step of another run: a person's for a run a person asked for,
// Scheduled for a schedule's, Background otherwise.
func ownPriority(s Spec) Priority {
	switch {
	case s.Trigger == Manual && s.RequestedBy != System:
		return Person
	case s.Trigger == Schedule:
		return Scheduled
	}
	return Background
}

// Spec is a run to create.
type Spec struct {
	Module, Kind string // a registered Kind
	Title        string // what the run does, e.g. "LAN sweep of 192.0.2.0/24"
	Trigger      Trigger
	TriggerNote  string // optional words on the trigger, e.g. "a new device appeared"
	RequestedBy  string // an email, or System
	ScheduleID   string // optional: the schedule that came due
	Subject      *Subject
	ParentID     string // optional: the run this one is a step of
	// Priority, when set, is the run's place in its lane's queue; nil derives it (priorityOf): the parent's for a run under another,
	// Person for a run a person asked for, Scheduled for a schedule's, Background otherwise.
	Priority *Priority
	Steps    []StepPlan
	// WaitingFor, when set, creates the run waiting for what it names (e.g. "the scan window (opens 23:00)") instead of queued: it
	// holds no place in its lane's queue until it is resumed (Resume).
	WaitingFor string
}

// Config wires a Manager. DB is required.
type Config struct {
	DB    *store.DB
	Audit *audit.Log // the audit rows of a person's stop and resume; nil writes none (tests)
	Gate  Gate       // nil: every module is on
	Log   *slog.Logger
	Clock func() time.Time
}

// Manager creates, queues, starts and records runs.
type Manager struct {
	cfg Config

	mu      sync.Mutex
	kinds   map[string]Kind
	lanes   map[string]LaneSpec  // the lanes registered with RegisterLane
	why     map[string]string    // the queued runs a lane's Admit refused at the latest dispatch: why, by run id
	live    map[string]*executor // the runs this process executes, by id
	started bool
	closed  bool
	base    context.Context
	stop    context.CancelCauseFunc
	kick    chan struct{}
	closing chan struct{}   // closed by Close: ends the retries of a module's stops
	loop    sync.WaitGroup  // the dispatcher
	runs    sync.WaitGroup  // the executing runs
	bg      sync.WaitGroup  // the stops of a module turned off
	ended   func(id string) // test hook: called after a run's end is recorded
}

// New returns a Manager. Register the kinds, then Start it.
func New(cfg Config) (*Manager, error) {
	if cfg.DB == nil {
		return nil, errors.New("run: DB is required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Manager{cfg: cfg, kinds: map[string]Kind{}, lanes: map[string]LaneSpec{}, why: map[string]string{}, live: map[string]*executor{},
		kick: make(chan struct{}, 1), closing: make(chan struct{})}, nil
}

// Register adds a kind of run. Call it before Start: the restart recovery resumes only the kinds it knows.
func (m *Manager) Register(k Kind) error {
	if k.Module == "" || len(k.Module) > 32 || !wordRE.MatchString(k.Name) || !wordRE.MatchString(k.Lane) || k.Run == nil {
		return fmt.Errorf("%w: kind %q of %q needs a module, a name and a lane of [a-z0-9_]{1,40} and a Run", ErrInvalid, k.Name, k.Module)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.kinds[k.key()]; ok {
		return fmt.Errorf("%w: kind %s registered twice", ErrInvalid, k.key())
	}
	m.kinds[k.key()] = k
	return nil
}

// RegisterLane says how lane name runs more than one run at once (LaneSpec). Call it before Start, once per lane; a lane that is not
// registered runs one run at a time.
func (m *Manager) RegisterLane(name string, l LaneSpec) error {
	if !wordRE.MatchString(name) {
		return fmt.Errorf("%w: lane %q needs a name of [a-z0-9_]{1,40}", ErrInvalid, name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || m.closed {
		return fmt.Errorf("%w: lane %s registered after Start", ErrInvalid, name)
	}
	if _, ok := m.lanes[name]; ok {
		return fmt.Errorf("%w: lane %s registered twice", ErrInvalid, name)
	}
	m.lanes[name] = l
	return nil
}

// lane is the spec of a lane; the zero LaneSpec (one slot, no Admit) for a lane nobody registered.
func (m *Manager) lane(name string) (LaneSpec, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.lanes[name]
	return l, ok
}

// whyQueued is why a lane's Admit kept queued run id at the latest dispatch; "" when it did not.
func (m *Manager) whyQueued(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.why[id]
}

func (m *Manager) kind(module, name string) (Kind, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.kinds[module+"/"+name]
	return k, ok
}

func (m *Manager) now() string { return store.FormatTS(m.cfg.Clock()) }

// Start recovers the runs a previous process left (Recover), then starts the queued runs and keeps starting them as lanes free
// up, until Close. ctx carries values only: the runs end with Close, not with ctx.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.started || m.closed {
		m.mu.Unlock()
		return errors.New("run: Start called twice or after Close")
	}
	m.started = true
	m.base, m.stop = context.WithCancelCause(store.Detach(ctx))
	m.mu.Unlock()
	if err := m.Recover(ctx); err != nil {
		return err
	}
	m.loop.Add(1)
	go m.dispatchLoop()
	m.Kick()
	return nil
}

// Kick asks the dispatcher to look at the queue now. It never blocks. Calling it inside the write transaction that queued a
// run is safe: the dispatcher's own transaction waits for the writer, so it sees the run once that transaction commits.
func (m *Manager) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Close ends every executing run and waits for them, then stops the dispatcher. The rows of the runs it ends are left as they
// are (running): the next start records them as stopped by the restart and resumes those that can go on, the same as after a
// crash. Close the Manager before the database.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.closing)
	started := m.started
	m.mu.Unlock()
	m.bg.Wait() // no Add after closed is set: ModuleChanged checks it under mu
	if !started {
		return
	}
	m.stop(errShutdown)
	m.runs.Wait()
	m.loop.Wait()
}

// Create queues a run in its own transaction and returns its id.
func (m *Manager) Create(ctx context.Context, s Spec) (string, error) {
	var id string
	err := m.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		var err error
		id, err = m.CreateTx(ctx, tx, s)
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// CreateTx queues a run inside the caller's transaction (with the module's own rows keyed by its id) and returns its id. The
// run starts once the transaction commits and its lane is free; a rollback leaves nothing.
func (m *Manager) CreateTx(ctx context.Context, tx *sql.Tx, s Spec) (string, error) {
	k, ok := m.kind(s.Module, s.Kind)
	if !ok {
		return "", fmt.Errorf("%w: %s/%s", ErrUnknownKind, s.Module, s.Kind)
	}
	title := clip(s.Title, 200)
	by := clip(s.RequestedBy, 320)
	if title == "" || by == "" || !s.Trigger.Valid() {
		return "", fmt.Errorf("%w: a run needs a title, who asked and a trigger", ErrInvalid)
	}
	var subKind, subID, subLabel *string
	if s.Subject != nil {
		if !wordRE.MatchString(s.Subject.Kind) || s.Subject.ID == "" || len(s.Subject.ID) > 96 {
			return "", fmt.Errorf("%w: subject %q %q", ErrInvalid, s.Subject.Kind, s.Subject.ID)
		}
		subKind, subID, subLabel = &s.Subject.Kind, &s.Subject.ID, nullable(s.Subject.Label, 200)
	}
	prio, err := priorityOf(ctx, tx, s)
	if err != nil {
		return "", err
	}
	id := store.NewID("run")
	now := m.now()
	st, waitingFor := Queued, nullable(s.WaitingFor, 200)
	if waitingFor != nil {
		st = Waiting
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO core_run (id, module, kind, lane, title, trigger, trigger_note, requested_by, schedule_id,
		subject_kind, subject_id, subject_label, parent_id, status, waiting_for, queued_at, updated_at, priority)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, k.Module, k.Name, k.Lane, title, string(s.Trigger), nullable(s.TriggerNote, 200), by, nullable(s.ScheduleID, 96),
		subKind, subID, subLabel, nullable(s.ParentID, 96), string(st), waitingFor, now, now, int(prio))
	if err != nil {
		return "", fmt.Errorf("run: create: %w", err)
	}
	if by != System {
		if err := keepOrigin(ctx, tx, id); err != nil {
			return "", err
		}
	}
	for i, p := range s.Steps {
		name := clip(p.Name, 200)
		if name == "" || p.Total < 0 {
			return "", fmt.Errorf("%w: step %d needs a name and a total of 0 or more", ErrInvalid, i+1)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_run_step (run_id, seq, name, status, total) VALUES (?, ?, ?, ?, ?)`,
			id, i+1, name, string(Queued), p.Total); err != nil {
			return "", fmt.Errorf("run: create step: %w", err)
		}
	}
	if err := rollup(ctx, tx, id, now); err != nil {
		return "", err
	}
	if waitingFor != nil {
		if err := logTx(ctx, tx, id, now, Info, "Waiting for "+*waitingFor); err != nil {
			return "", err
		}
		return id, nil
	}
	m.Kick()
	return id, nil
}

// rollup sets a run's total and done to the sums of its steps': the one writer of those two columns once a run has steps.
func rollup(ctx context.Context, tx *sql.Tx, id, now string) error {
	_, err := tx.ExecContext(ctx, `UPDATE core_run SET
		total = COALESCE((SELECT sum(total) FROM core_run_step WHERE run_id = ?1), 0),
		done  = COALESCE((SELECT sum(done)  FROM core_run_step WHERE run_id = ?1), 0),
		updated_at = ?2
		WHERE id = ?1`, id, now)
	if err != nil {
		return fmt.Errorf("run: progress: %w", err)
	}
	return nil
}

// logTx appends a line to a run's log and drops the lines past MaxLogLines.
func logTx(ctx context.Context, tx *sql.Tx, id, now string, lvl Level, text string) error {
	text = clip(text, 1000)
	if text == "" || !lvl.Valid() {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO core_run_log (run_id, ts, level, text) VALUES (?, ?, ?, ?)`, id, now, string(lvl), text); err != nil {
		return fmt.Errorf("run: log: %w", err)
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM core_run_log WHERE run_id = ?1 AND id <= (
		SELECT id FROM core_run_log WHERE run_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)`, id, MaxLogLines)
	if err != nil {
		return fmt.Errorf("run: log cap: %w", err)
	}
	return nil
}
