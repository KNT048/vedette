package scan

import (
	"context"
	"errors"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"

	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/nucleiout"
)

// Engine is the scanner seam: the worker in the scan container that runs the pinned nuclei binary, reached
// over the sensor protocol (S5: cmd/vedette wires the Dispatcher of sensor-active). Tests pass a fake. Without an
// Engine, or without a template pack, the scanner is unavailable and nothing is ever sent (INV-2).
type Engine interface {
	// Ready returns nil when a job can be sent now: the worker has a fresh heartbeat with nuclei and the template
	// pack present. Otherwise it says why, for the log; the user sees msgScannerDown.
	Ready(ctx context.Context) error
	// Run runs one job, already checked by core (nucleiargv.Build), and returns one result per line nuclei printed,
	// parsed fail closed against the job's templates and targets (nucleiout.Parse): a line that is not what the job
	// asked for makes the whole run an error, and output over the cap is an error too (INV-10). No line is an empty
	// result, which only means "no match reported", never "not vulnerable"; with -ms nuclei prints a non-match
	// or error line per template and target, so an empty output is unusual. Outcome.HostErrors says which targets
	// nuclei gave up on (timeouts counted from its error log): how core sees a device that died after it had
	// answered some templates (INV-6). The job may wait for the scanner first (other scans ahead of it); j.Timeout bounds it
	// from when the scanner starts it, never that wait, and a job it ended returns an error that wraps
	// context.DeadlineExceeded. Cancelling ctx stops the run (Stop now): the engine stops nuclei and returns soon after. An
	// error that wraps ErrEngineDown says the scanner itself cannot run jobs now (the worker gone, another template pack): the
	// run stops with that message instead of trying every device; one that wraps ErrWaitedTooLong says the job never reached the
	// scanner (nothing was sent); one that wraps ErrJobStopped says the scanner stopped this device's job while the run goes on (it
	// was stopped on its own on the runs page, or the device or the probing-scan settings changed).
	Run(ctx context.Context, j Job) (nucleiout.Outcome, error)
}

// Job is one nuclei run as core planned it: the argv job (template paths of the pack index, checked by
// nucleiargv.Build), the same templates by id in the same order, and the pack they come from. The worker's copy of the
// index maps the ids to its paths and refuses a job planned for another pack.
type Job struct {
	nucleiargv.Job
	IDs                     []string
	PackVersion, PackSHA256 string
	// Timeout bounds the job from when the scanner starts it (deviceTimeout); 0: none of its own.
	Timeout time.Duration
}

// ErrEngineDown is wrapped by an Engine.Run error that means the scanner cannot run any job now.
var ErrEngineDown = errors.New("scan: the scanner cannot run jobs now")

// ErrWaitedTooLong is wrapped by an Engine.Run or Identifier.Identify error whose job waited 4 hours for its scanner, behind other
// scans, and never ran: nothing was sent to the device.
var ErrWaitedTooLong = errors.New("scan: the job waited 4 hours for the scanner")

// ErrJobStopped is wrapped by an Engine.Run error whose job was stopped while the run itself goes on: the device has no result,
// its step ends stopped with the cause engine_unavailable, and the devices after it are still checked.
var ErrJobStopped = errors.New("scan: the scanner stopped this device's job")

// stepNoteKey carries the device step of a run whose note an engine call's wait is shown in (EngineWait).
type stepNoteKey struct{}

type deviceStep struct {
	x   *run.Exec
	seq int
}

// EngineWait is how an engine call made with ctx (Engine.Run, Identifier.Identify) shows its wait for its scanner on the device
// step that makes it: queued sets the step's note to the line of the queued job (its place in line, or what keeps it), granted
// clears it once the scanner runs the job. Both do nothing outside a device step.
func EngineWait(ctx context.Context) (queued func(line string), granted func()) {
	ds, ok := ctx.Value(stepNoteKey{}).(deviceStep)
	if !ok || ds.x == nil {
		return func(string) {}, func() {}
	}
	note := func(line string) { _ = ds.x.StepNote(store.Detach(ctx), ds.seq, line) } // a step that ended keeps its own note
	return note, func() { note("") }
}

// withDeviceStep is ctx for the work of device step seq of x (EngineWait).
func withDeviceStep(ctx context.Context, x *run.Exec, seq int) context.Context {
	return context.WithValue(ctx, stepNoteKey{}, deviceStep{x: x, seq: seq})
}
