// Package jobs is the in-process job scheduler (docs/ARCHITECTURE.md section 4, core IMPACT "jobs").
// A job belongs to a module and runs only while that module is on: turning the module off cancels the
// run in progress at once and the job stays idle until the module is turned on again. A job never
// overlaps itself, a panic in a job is logged and counted as an error, and every finished run is
// recorded through a Recorder.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"runtime/debug"
	"sync"
	"time"

	"github.com/knt048/vedette/core/store"
)

var (
	moduleRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	nameRE   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

// ErrInvalid is wrapped by Add when the job is malformed or a duplicate.
var ErrInvalid = errors.New("jobs: invalid job")

// ErrStopped is returned by Add after the scheduler has stopped.
var ErrStopped = errors.New("jobs: scheduler stopped")

// maxErrorText bounds the error text stored with a run (the core_job_run CHECK allows 1000).
const maxErrorText = 1000

// Job is one scheduled task.
type Job struct {
	Module string                          // owning module id; the job runs only while it is on (unless Housekeeping)
	Name   string                          // unique within the module, for example "pull-kev"
	Every  time.Duration                   // delay between the end of one run and the start of the next
	Run    func(ctx context.Context) error // ctx is cancelled when the module is turned off (unless Housekeeping) or the scheduler stops
	// Limit is how long one run may take before it counts as stuck; zero means DefaultLimit. The run is not cancelled: Running
	// reports it, and the health checks tell it. A job whose run takes long on a slow box or a large network sets it.
	Limit time.Duration
	// LongLived says why Run lasts until its context ends (a listener, a queue's worker): such a job has no limit and is never
	// stuck. "" for a job whose run ends by itself. A test of the box's wiring fails for a run that does not end without it.
	LongLived string
	// Housekeeping runs the job while its module is off too (SYS-5 exception). Only for a job that deletes
	// data past the retention the customer set or the product states (CONTRACT and GUI), or over a documented storage cap (logs);
	// it may write the audit row of that deletion. It never opens a port or a route, never calls out, and its Run must
	// not need the module on.
	Housekeeping bool
}

// DefaultLimit is the limit of a job that sets none.
const DefaultLimit = time.Hour

// Running is a run in progress.
type Running struct {
	Module, Job string
	Since       time.Time
	Limit       time.Duration
}

// Status is how a run ended.
type Status string

// The values of core_job_run.status.
const (
	StatusOK        Status = "ok"
	StatusError     Status = "error"
	StatusCancelled Status = "cancelled"
)

// Run is the record of one finished run.
type Run struct {
	Module, Job string
	StartedAt   time.Time
	FinishedAt  time.Time
	Status      Status
	Error       string // empty unless Status is error
}

// Gate says whether a module is on. modreg.Registry satisfies it.
type Gate interface {
	Enabled(id string) bool
}

// Recorder stores finished runs. It is called after the run ended, from the job's goroutine.
type Recorder interface {
	Record(ctx context.Context, r Run) error
}

// Option configures a Scheduler.
type Option func(*Scheduler)

// WithRecorder stores run history. Without it runs are only logged.
func WithRecorder(r Recorder) Option { return func(s *Scheduler) { s.rec = r } }

// Scheduler runs jobs. Create it with New, Add jobs, then call Run.
type Scheduler struct {
	log  *slog.Logger
	now  func() time.Time
	gate Gate
	rec  Recorder

	mu      sync.Mutex
	jobs    map[string]*job // key module + "/" + name
	ctx     context.Context // set by Run
	stopped bool
	wg      sync.WaitGroup
}

type job struct {
	Job
	wake chan struct{} // capacity 1: "the module may have changed, look again"

	mu     sync.Mutex
	cancel context.CancelFunc // of the run in progress; nil when idle
	since  time.Time          // when that run started
	// The runs that failed in a row (a cancelled run neither counts nor resets), and when the first of them started. seeded
	// says the history was read, so a streak goes on across a restart.
	seeded       bool
	finished     bool // a run ended since the start
	failures     int
	failingSince time.Time
}

// New returns a scheduler. gate decides which modules are on and must not be nil; clock may be nil
// (time.Now) and is used only for the timestamps of recorded runs.
func New(log *slog.Logger, gate Gate, clock func() time.Time, opts ...Option) *Scheduler {
	if clock == nil {
		clock = time.Now
	}
	s := &Scheduler{log: log, gate: gate, now: clock, jobs: map[string]*job{}}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Add registers a job. It may be called before or after Run; after Run starts the job begins at once
// (if its module is on).
func (s *Scheduler) Add(j Job) error {
	switch {
	case !moduleRE.MatchString(j.Module):
		return fmt.Errorf("%w: module %q must match %s", ErrInvalid, j.Module, moduleRE)
	case !nameRE.MatchString(j.Name):
		return fmt.Errorf("%w: name %q must match %s", ErrInvalid, j.Name, nameRE)
	case j.Every <= 0:
		return fmt.Errorf("%w: %s/%s has Every %v, want > 0", ErrInvalid, j.Module, j.Name, j.Every)
	case j.Run == nil:
		return fmt.Errorf("%w: %s/%s has no Run", ErrInvalid, j.Module, j.Name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return ErrStopped
	}
	key := j.Module + "/" + j.Name
	if _, dup := s.jobs[key]; dup {
		return fmt.Errorf("%w: %s is registered twice", ErrInvalid, key)
	}
	jb := &job{Job: j, wake: make(chan struct{}, 1)}
	s.jobs[key] = jb
	if s.ctx != nil {
		s.start(jb)
	}
	return nil
}

// Run starts every job and blocks until ctx is done and all running jobs have returned. Call it once.
func (s *Scheduler) Run(ctx context.Context) {
	s.mu.Lock()
	if s.ctx != nil || s.stopped {
		s.mu.Unlock()
		s.log.ErrorContext(ctx, "scheduler run called twice")
		return
	}
	s.ctx = ctx
	for _, jb := range s.jobs {
		s.start(jb)
	}
	s.mu.Unlock()

	<-ctx.Done()
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.wg.Wait()
}

// start launches the loop of one job; s.mu is held.
func (s *Scheduler) start(jb *job) {
	s.wg.Go(func() { s.loop(s.ctx, jb) })
}

// ModuleChanged tells the scheduler that a module was turned on or off (modreg.Registry.OnChange).
// The state is read from the gate, not from the arguments, so a late or repeated call is harmless.
// Off: the module's running jobs are cancelled before this returns (housekeeping jobs are left alone). On: its idle jobs run now.
func (s *Scheduler) ModuleChanged(id string, _ bool) {
	s.mu.Lock()
	var mine []*job
	for _, jb := range s.jobs {
		if jb.Module == id && !jb.Housekeeping { // housekeeping keeps its own timer whatever the module does
			mine = append(mine, jb)
		}
	}
	s.mu.Unlock()
	on := s.gate.Enabled(id)
	for _, jb := range mine {
		if !on {
			jb.mu.Lock()
			if jb.cancel != nil {
				jb.cancel()
			}
			jb.mu.Unlock()
		}
		select {
		case jb.wake <- struct{}{}:
		default:
		}
	}
}

// active says whether the job may run now: its module is on, or it is a housekeeping job.
func (s *Scheduler) active(jb *job) bool { return jb.Housekeeping || s.gate.Enabled(jb.Module) }

// Wake runs the named job now, under the same gate and the same cancellable context as a scheduled run, then its timer
// starts again from Every. It does nothing when the job is unknown, its module is off (unless Housekeeping) or it is
// running already. For a module that needs a run sooner than its timer, for example a purge once stored bytes pass a bound.
func (s *Scheduler) Wake(module, name string) {
	s.mu.Lock()
	jb := s.jobs[module+"/"+name]
	s.mu.Unlock()
	if jb == nil || !s.active(jb) {
		return
	}
	jb.mu.Lock()
	running := jb.cancel != nil
	jb.mu.Unlock()
	if running {
		return
	}
	select {
	case jb.wake <- struct{}{}:
	default:
	}
}

// Running returns the runs in progress, in no order.
func (s *Scheduler) Running() []Running {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Running
	for _, jb := range s.jobs {
		jb.mu.Lock()
		if jb.cancel != nil && !jb.since.IsZero() {
			limit := limitOf(&jb.Job)
			out = append(out, Running{Module: jb.Module, Job: jb.Name, Since: jb.since, Limit: limit})
		}
		jb.mu.Unlock()
	}
	return out
}

// loop runs one job: run when the module is on (or always, for housekeeping), then wait Every (or a wake-up), forever.
func (s *Scheduler) loop(ctx context.Context, jb *job) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	<-timer.C // drain: the first iteration runs at once
	s.seed(ctx, jb)
	for {
		var wait <-chan time.Time
		if s.active(jb) {
			s.runOnce(ctx, jb)
			if ctx.Err() != nil {
				return
			}
			if s.active(jb) { // turned off during the run: wait for the module, not for the timer
				timer.Reset(jb.Every)
				wait = timer.C
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-jb.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-wait:
		}
	}
}

// runOnce runs the job with a context that ModuleChanged can cancel, recovers panics, and records the result.
func (s *Scheduler) runOnce(parent context.Context, jb *job) {
	ctx, cancel := context.WithCancel(parent)
	jb.mu.Lock()
	jb.cancel = cancel
	jb.mu.Unlock()
	// A module turned off between the gate check and the registration above would miss its cancel.
	if !s.active(jb) {
		cancel()
	}
	s.seed(parent, jb) // a no-op once read
	started := s.now()
	jb.mu.Lock()
	jb.since = started
	jb.mu.Unlock()
	err := s.call(ctx, jb)
	cancelled := ctx.Err() != nil && err != nil // a run that finished its work counts as ok even if the cancel came late
	jb.mu.Lock()
	jb.cancel, jb.since = nil, time.Time{}
	jb.mu.Unlock()
	cancel()

	run := Run{Module: jb.Module, Job: jb.Name, StartedAt: started, FinishedAt: s.now(), Status: StatusOK}
	switch {
	case cancelled:
		run.Status = StatusCancelled
	case err != nil:
		run.Status = StatusError
		run.Error = truncate(err.Error())
	}
	jb.count(run.Status, started)
	level := slog.LevelDebug
	if run.Status == StatusError {
		level = slog.LevelWarn
	}
	s.log.Log(parent, level, "job finished", "module", jb.Module, "job", jb.Name, "status", string(run.Status), "error", run.Error)
	if s.rec == nil {
		return
	}
	// The history of a run cancelled by shutdown still gets written: detach from the cancelled context. While the box runs the row
	// waits as long as the writer needs (at start the migrations, the recovery and the first pulls keep it busy for seconds, and a row
	// given up on is a run missing from the history); a shutdown waits only briefly.
	wait := recordWait
	if parent.Err() != nil {
		wait = recordWaitStopping
	}
	rctx, rcancel := context.WithTimeout(store.Detach(parent), wait)
	defer rcancel()
	if wait > recordWaitStopping { // a shutdown that begins while the row waits shortens the wait too
		sctx, scancel := context.WithCancel(rctx)
		defer scancel()
		stop := context.AfterFunc(parent, func() {
			t := time.NewTimer(recordWaitStopping)
			defer t.Stop()
			select {
			case <-t.C:
				scancel()
			case <-sctx.Done():
			}
		})
		defer stop()
		rctx = sctx
	}
	if err := s.rec.Record(rctx, run); err != nil {
		s.log.ErrorContext(parent, "recording job run failed", "module", jb.Module, "job", jb.Name, "error", err)
	}
}

// How long the history row of a run waits for the database writer: while the box runs, and while it stops.
const (
	recordWait         = time.Minute
	recordWaitStopping = 5 * time.Second
)

// call runs the job and turns a panic into an error (logged with its stack, never sent anywhere).
func (s *Scheduler) call(ctx context.Context, jb *job) (err error) {
	defer func() {
		if p := recover(); p != nil {
			s.log.ErrorContext(ctx, "job panicked", "module", jb.Module, "job", jb.Name, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return jb.Run(ctx)
}

func truncate(s string) string {
	r := []rune(s)
	if len(r) <= maxErrorText {
		return s
	}
	return string(r[:maxErrorText-1]) + "…"
}
