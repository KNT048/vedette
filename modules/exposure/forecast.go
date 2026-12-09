package exposure

import (
	"context"
	"fmt"

	corerun "github.com/knt048/vedette/core/run"
)

// ForecastScan says what Scan now on target id would do for who (GET /runs/forecast, action external_scan): the refusals StartScan
// makes, else where the scan would stand in its lane. A refusal is returned as the error the press answers with (an *APIError that
// ToAPIError turns into the answer), except a scan of the target that is queued or going and one within ScanEvery of the last: those are
// refused forecasts (busy with the run in its way, rate_limited with the time until it may). An administrator's first scan of a target
// whose commitment is missing is not refused here: that press is the confirmation (confirmByScan), so the forecast goes on to the queue.
// Nothing is written: no run, no audit row, no commitment.
func (s *Service) ForecastScan(ctx context.Context, who Actor, id string) (corerun.Forecast, error) {
	t, reason, err := s.gate(ctx, who.Email, id)
	if err != nil {
		return corerun.Forecast{}, fmt.Errorf("exposure: scanning: %w", err)
	}
	if reason == BlockedNoCommitment && who.Admin {
		reason = ""
	}
	if err := s.scanBlock(ctx, t, reason); err != nil {
		return corerun.Forecast{}, fmt.Errorf("exposure: scanning %s: %w", t.Value, err)
	}
	if err := s.scanQueueable(); err != nil {
		return corerun.Forecast{}, fmt.Errorf("exposure: scanning %s: %w", t.Value, err)
	}
	if rep := s.scanRepeat(ctx, s.cfg.DB.Reader(), t, s.clock()); rep != nil {
		f := corerun.Refused(rep.err.Code, rep.err.Message) // the press's own code: busy, or rate_limited with the time until it may
		if rep.retry > 0 {
			f.RetryAfterS = corerun.Seconds(rep.retry)
		}
		if rep.active != "" {
			var title string
			if r, err := s.cfg.Runs.Read(ctx, rep.active); err == nil {
				title = r.Title
			}
			f.After = &corerun.Ref{ID: rep.active, Title: title}
		}
		return f, nil
	}
	spec := scanSpec(t, corerun.Manual, who.Email, "")
	return s.cfg.Runs.Forecast(ctx, spec)
}
