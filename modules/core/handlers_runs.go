package core

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/server"
)

// RunHandlers serve the runs of every engine (core/run): GET /runs, GET /runs/engines, GET /runs/forecast, GET /runs/{id}, POST
// /runs/{id}/stop and /resume. Core serves them so the Runs tab and every "Open the run" link answer while any engine's module is off.
type RunHandlers struct {
	runs      *run.Manager
	forecasts map[string]ForecastSource
}

// NewRunHandlers returns the handlers over the box's run manager.
func NewRunHandlers(m *run.Manager) *RunHandlers { return &RunHandlers{runs: m} }

// WithForecasts gives GET /runs/forecast the engines that answer for each action (core imports no module: cmd/vedette wires them).
// An action with no source answers 501.
func (h *RunHandlers) WithForecasts(src map[string]ForecastSource) *RunHandlers {
	h.forecasts = src
	return h
}

// ScanningGetRuns implements GET /runs (viewer): one page of runs, newest first.
func (h *RunHandlers) ScanningGetRuns(ctx context.Context, params oas.ScanningGetRunsParams) (*oas.ScanningGetRunsOK, error) {
	f := run.Filter{
		Module: params.Module.Or(""), Kind: params.Kind.Or(""), SubjectKind: params.SubjectKind.Or(""), SubjectID: params.SubjectID.Or(""),
		Q: params.Q.Or(""), Status: run.Status(params.Status.Or("")),
	}
	f.Offset, _ = strconv.Atoi(params.Offset.Or("0")) // the contract allows digits only
	f.Limit, _ = strconv.Atoi(params.Limit.Or("0"))
	items, total, err := h.runs.List(ctx, f)
	if err != nil {
		return nil, err
	}
	for i := range items {
		h.forViewer(ctx, &items[i])
	}
	return encode[oas.ScanningGetRunsOK](struct {
		Items []run.Run `json:"items"`
		Total int       `json:"total"`
	}{items, total})
}

// ScanningGetRunsEngines implements GET /runs/engines (viewer): what each engine lane runs now and what is queued in it.
func (h *RunHandlers) ScanningGetRunsEngines(ctx context.Context) (*oas.ScanningGetRunsEnginesOK, error) {
	items, err := h.runs.Engines(ctx)
	if err != nil {
		return nil, err
	}
	return encode[oas.ScanningGetRunsEnginesOK](struct {
		Items []run.Engine `json:"items"`
	}{items})
}

// ForecastSource answers one action of GET /runs/forecast for the person asking.
type ForecastSource struct {
	// Admin says only an administrator may press the action (an operator is answered 403): the role is the one of the action's own route.
	Admin bool
	// Subject says what subject_id the action takes.
	Subject ForecastSubject
	// Forecast is what pressing the action for subject (a device or target id; "" when it takes none) as person by would do now. It
	// writes nothing. An error that is an *apierr.Error with a refusal's status (400, 409, 429, 503) is a refused forecast with that
	// error's code and message, so the page shows the words the press answers with; any other error is the call's own.
	Forecast func(ctx context.Context, by, subject string) (run.Forecast, error)
}

// ForecastSubject is what subject_id an action of GET /runs/forecast takes.
type ForecastSubject int

// The subjects of the actions.
const (
	SubjectRequired ForecastSubject = iota // a device or target id: 400 invalid without it
	SubjectNone                            // none: it is ignored
)

// The actions of GET /runs/forecast.
const (
	ActionDeviceCheck  = "device_check"
	ActionLANSweep     = "lan_sweep"
	ActionExternalScan = "external_scan"
	ActionSNMPRead     = "snmp_read"
	ActionVulnCheck    = "vuln_check"
)

// ScanningGetRunsForecast implements GET /runs/forecast (operator; administrator for the actions only an administrator presses): what
// pressing the "… now" button of an action would do right now. It asks the engine behind the action, which reads the same refusals and
// the same queue as the press and words the answer with the summary a queued run shows, and it changes nothing: no run, no audit row.
func (h *RunHandlers) ScanningGetRunsForecast(ctx context.Context, params oas.ScanningGetRunsForecastParams) (*oas.ScanningGetRunsForecastOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	src, ok := h.forecasts[string(params.Action)]
	if !ok || src.Forecast == nil {
		return nil, apierr.NotImplemented()
	}
	if src.Admin && p.Role != routes.Admin {
		return nil, apierr.Forbidden()
	}
	subject := ""
	if src.Subject == SubjectRequired {
		if subject = strings.TrimSpace(params.SubjectID.Or("")); subject == "" {
			return nil, apierr.Invalid("subject_id is needed for " + string(params.Action) + ": the device or target it is for.")
		}
	}
	f, err := src.Forecast(ctx, p.Email, subject)
	var ae *apierr.Error
	if errors.As(err, &ae) && refusalStatus(ae.Status) && ae.Code != apierr.CodeInvalid {
		f = run.Refused(ae.Code, ae.Message)
		if secs, ok := ae.Extra["retry_after"].(int); ok && secs > 0 {
			f.RetryAfterS = &secs
		}
	} else if err != nil {
		return nil, err
	}
	return encode[oas.ScanningGetRunsForecastOK](f)
}

// refusalStatus says an answer with this status is a press the box refuses (not a failure of the box or of the request).
func refusalStatus(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusConflict || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

// ScanningGetRunsID implements GET /runs/{id} (viewer): the run page.
func (h *RunHandlers) ScanningGetRunsID(ctx context.Context, params oas.ScanningGetRunsIDParams) (*oas.ScanningGetRunsIDOK, error) {
	d, err := h.runs.Get(ctx, params.ID)
	if err != nil {
		return nil, runErr(err)
	}
	h.forViewer(ctx, &d.Run)
	for i := range d.Children {
		h.forViewer(ctx, &d.Children[i])
	}
	return encode[oas.ScanningGetRunsIDOK](d)
}

// ScanningPostRunsIDStop implements POST /runs/{id}/stop (operator): audited scanning.run_stop by core/run in the same transaction.
func (h *RunHandlers) ScanningPostRunsIDStop(ctx context.Context, params oas.ScanningPostRunsIDStopParams) (*oas.ScanningPostRunsIDStopOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := h.runs.Stop(ctx, params.ID, p.Email, ""); err != nil {
		return nil, runErr(err)
	}
	r, err := h.runs.Read(ctx, params.ID)
	if err != nil {
		return nil, runErr(err)
	}
	h.forViewer(ctx, &r)
	return encode[oas.ScanningPostRunsIDStopOK](r)
}

// ScanningPostRunsIDResume implements POST /runs/{id}/resume (operator; admin for a kind with AdminResume): audited
// scanning.run_resume by core/run.
func (h *RunHandlers) ScanningPostRunsIDResume(ctx context.Context, params oas.ScanningPostRunsIDResumeParams) (*oas.ScanningPostRunsIDResumeOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	cur, err := h.runs.Read(ctx, params.ID)
	if err != nil {
		return nil, runErr(err)
	}
	if h.runs.AdminResume(cur) && p.Role != routes.Admin { // its kind's start is an administrator's, so is going on with it
		return nil, apierr.Forbidden()
	}
	if err := h.runs.Resume(ctx, params.ID, p.Email); err != nil {
		return nil, runErr(err)
	}
	r, err := h.runs.Read(ctx, params.ID)
	if err != nil {
		return nil, runErr(err)
	}
	h.forViewer(ctx, &r)
	return encode[oas.ScanningPostRunsIDResumeOK](r)
}

// forViewer makes can_stop and can_resume the asking person's: Stop needs an operator, and Resume an operator, or an administrator for
// a kind whose start is an administrator's (a LAN sweep). The page shows the buttons these say, so it never guesses a role per kind.
func (h *RunHandlers) forViewer(ctx context.Context, r *run.Run) {
	p, ok := server.PrincipalFrom(ctx)
	operator := ok && (p.Role == routes.Operator || p.Role == routes.Admin)
	r.CanStop = r.CanStop && operator
	r.CanResume = r.CanResume && operator && (!h.runs.AdminResume(*r) || p.Role == routes.Admin)
}

// runErr maps the errors of core/run to answers.
func runErr(err error) error {
	switch {
	case errors.Is(err, run.ErrNotFound):
		return apierr.NotFound()
	case errors.Is(err, run.ErrEnded):
		return apierr.New(http.StatusConflict, "not_running", "This run has already ended, so there is nothing to stop.")
	case errors.Is(err, run.ErrNotResumable):
		return apierr.New(http.StatusConflict, "not_resumable", "This run cannot be resumed: it has no work left, or its engine cannot go on from where it stopped.")
	}
	return err
}
