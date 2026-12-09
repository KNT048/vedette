package run

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/knt048/vedette/core/store"
)

// What a run that is about to be asked for would do (GET /runs/forecast): Forecast.Starts.
const (
	StartsNow     = "now"     // it gets a place at once
	StartsAfter   = "after"   // it is queued, or waits for something that ends by itself, and starts after that
	StartsWindow  = "window"  // it waits for the scan window
	StartsRefused = "refused" // the box would not take it: Reason and Message say why
)

// Why a run does not start at once or is refused (Forecast.Reason). The engine lanes' words are here so every module and the page read
// the same ones; a module adds none of its own for a queue it does not own.
const (
	ReasonEngineFull        = "engine_full"         // every place it may use is held
	ReasonSameDevice        = "same_device"         // the lane's engine is checking the same device
	ReasonNeedsUpdate       = "needs_update"        // the scan worker runs one job at a time until its container is updated
	ReasonModuleOff         = "module_off"          // its module is turned off
	ReasonScannerRestarting = "scanner_restarting"  // the scan worker has not reported yet: it comes back by itself
	ReasonWaitsWindow       = "waits_window"        // it waits for the scan window to open
	ReasonTooSoon           = "too_soon"            // the same work ran a moment ago
	ReasonBusy              = "busy"                // the same work is queued or going already: that run is the answer
	ReasonEngineOff         = "engine_off"          // the engine's own switch is off
	ReasonScannerGone       = "scanner_unavailable" // the scanner (its container, nmap, the template pack) is not there
)

// Forecast is what a person's press of an action would do now, as GET /runs/forecast answers it. It is computed from the box's own
// state and written nowhere: a forecast creates no run and no audit row.
type Forecast struct {
	Starts string  `json:"starts"` // StartsNow, StartsAfter, StartsWindow or StartsRefused
	Reason *string `json:"reason"` // why it does not start at once or is refused; nil with StartsNow
	// After is the run it would wait behind (the one in its way); nil when none is, or the reason is not one run.
	After *Ref `json:"after_run"`
	Ahead int  `json:"ahead"` // the runs queued before it
	// WaitS is when it would start, in seconds; nil when the box cannot tell (a run in its way does not know how long it holds its
	// place). Never a guess.
	WaitS *int `json:"wait_s"`
	// RetryAfterS is, for ReasonTooSoon, in how many seconds the press is taken again.
	RetryAfterS *int `json:"retry_after_s"`
	// Message is the sentence the press would answer with in the same state: the summary of the queued run (the same function that writes
	// it), or the words of the refusal. Empty when it starts now.
	Message string `json:"message"`
}

// Refused is the forecast of a press the box would refuse, with the reason word and the sentence of the refusal.
func Refused(reason, message string) Forecast {
	return Forecast{Starts: StartsRefused, Reason: &reason, Message: message}
}

// Seconds is d as whole seconds, rounded up: a wait is never shorter than the box says.
func Seconds(d time.Duration) *int {
	n := int(math.Ceil(d.Seconds()))
	return &n
}

// Forecast says what a run made from s would do if it were created now: starts at once, waits behind a run (which, with how many are
// before it and for how long), or waits for what s.WaitingFor names. Nothing is written and nothing is kicked. It reads the lane the
// way the dispatcher does (place) and words the answer with the summary of a run in that state (summary), so what it says is the line
// the created run would show. The run's steps give its count and its parent is ignored.
func (m *Manager) Forecast(ctx context.Context, s Spec) (Forecast, error) {
	k, ok := m.kind(s.Module, s.Kind)
	if !ok {
		return Forecast{}, fmt.Errorf("%w: %s/%s", ErrUnknownKind, s.Module, s.Kind)
	}
	title, by := clip(s.Title, 200), clip(s.RequestedBy, 320)
	if title == "" || by == "" || !s.Trigger.Valid() {
		return Forecast{}, fmt.Errorf("%w: a run needs a title, who asked and a trigger", ErrInvalid)
	}
	r := Run{Module: k.Module, Kind: k.Name, Lane: k.Lane, Title: title, Trigger: s.Trigger, RequestedBy: by, Priority: ownPriority(s), Status: Queued}
	if s.Priority != nil && s.Priority.Valid() {
		r.Priority = *s.Priority
	}
	for _, p := range s.Steps {
		r.Total += p.Total
	}
	if s.Subject != nil {
		sub := *s.Subject
		r.Subject = &sub
	}
	if s.WaitingFor != "" { // created waiting: it holds no place in line until something resumes it
		w := clip(s.WaitingFor, 200)
		r.Status, r.WaitingFor = Waiting, &w
	}
	return m.ForecastRun(ctx, r), nil
}

// ForecastRun is Forecast for a run that is already made, as it would stand if it were queued (or waiting, with Status Waiting) now:
// a module that goes on with a run that waits (a person's Resume) asks it of that run. r is read, never written.
func (m *Manager) ForecastRun(ctx context.Context, r Run) Forecast {
	r.QueuedAt = store.FormatTS(m.cfg.Clock())
	r.ID, r.BlockedBy, r.Slot = "", nil, nil // it stands last of its priority, in no place yet
	if r.Status == Waiting {
		return Forecast{Starts: StartsAfter, Message: m.summary(ctx, r)}
	}
	r.Status = Queued
	p := m.place(ctx, r)
	if p.cause == "" {
		return Forecast{Starts: StartsNow}
	}
	f := Forecast{Starts: StartsAfter, Reason: &p.cause, After: p.after, Ahead: p.ahead, Message: p.message}
	if p.known {
		f.WaitS = Seconds(p.wait)
	}
	return f
}
