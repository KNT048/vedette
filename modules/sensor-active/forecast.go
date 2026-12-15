package sensoractive

import (
	"context"

	"github.com/knt048/vedette/core/run"
)

// ---- What a press of "… now" would do (GET /runs/forecast) ----
//
// Every forecast here is the start path of its action run up to the point where something is written: the same refusals (manualGate,
// manualSweepGate, snmpCheckTarget, snmpRefusal) and the same run (checkSpec, sweepSpec, snmpCheckSpec), asked of core/run's
// Forecast, which places the run with the dispatcher's own rules and words it with the summary a queued run shows. A forecast writes no
// run, no audit row, no consent and publishes no event (INV-39).

// ForecastCheck says what "Check this device now" on target (a device id or its address) would do for person by: the refusals
// StartManual makes (as the same errors), else where the check would stand. A device that already has a person's check queued or going
// keeps that one: the forecast says it waits for it (same_device) and gives that run's own line. Nothing is written.
func (s *Service) ForecastCheck(ctx context.Context, by, target string) (run.Forecast, error) {
	g, err := s.manualGate(ctx, []string{target}, nil) // no consent: a device that needs it is refused needs_consent, and the page asks
	if err != nil {
		return run.Forecast{}, err
	}
	id := g.ids[0]
	have, err := s.personChecks(ctx, s.db.Reader())
	if err != nil {
		return run.Forecast{}, err
	}
	if rid := have[id]; rid != "" {
		r, err := s.runs.Read(ctx, rid)
		if err != nil {
			return run.Forecast{}, err
		}
		reason := run.ReasonSameDevice
		return run.Forecast{Starts: run.StartsAfter, Reason: &reason, After: &run.Ref{ID: r.ID, Title: r.Title}, Message: r.Summary}, nil
	}
	spec := checkSpec(by, s.deviceLabel(ctx, id), id, g.wait)
	spec.Module = ModuleID
	f, err := s.runs.Forecast(ctx, spec)
	if err != nil {
		return run.Forecast{}, err
	}
	if g.wait != "" { // created waiting for the scan worker, which comes back by itself
		reason := run.ReasonScannerRestarting
		f.Reason = &reason
	}
	return f, nil
}

// ForecastSweep says what "Scan the LAN now" would do for person by: the refusals StartManual makes (a sweep going on, one within
// SweepGap, the scope, the scanner), else where the sweep would stand. A pass that waits and is too long for a person's hour goes on
// instead of a new one, as the press does, and the forecast says it in the press's words. Nothing is written.
func (s *Service) ForecastSweep(ctx context.Context, by string) (run.Forecast, error) {
	g, err := s.manualGate(ctx, nil, nil)
	if err != nil {
		return run.Forecast{}, err
	}
	sw, err := s.manualSweepGate(ctx)
	if err != nil {
		return run.Forecast{}, err
	}
	if sw != nil && !s.passFitsAnHour(ctx, g.st) { // goes on from its cursor, as a person's Resume makes it
		r := *sw
		r.Priority, r.Status = run.Person, run.Queued
		f := s.runs.ForecastRun(ctx, r)
		if f.Message != "" {
			f.Message = join([]string{goesOnWith(*sw), f.Message})
		}
		return f, nil
	}
	spec, err := s.sweepSpec(ctx, g.st, run.Spec{Trigger: run.Manual, RequestedBy: by})
	if err != nil {
		return run.Forecast{}, err
	}
	spec.Module = ModuleID
	return s.runs.Forecast(ctx, spec)
}

// ForecastSNMP says what "Check now" on the SNMP of device id would do for person by: the refusals CheckSNMP makes (an apierr error for
// those it answers as an error, else a refused forecast with the reason and the words the press answers with), else where the read would
// stand. Nothing is written, sent or published.
func (s *Service) ForecastSNMP(ctx context.Context, by, id string) (run.Forecast, error) {
	a, row, err := s.snmpCheckTarget(ctx, id)
	if err != nil {
		return run.Forecast{}, err
	}
	res, _, err := s.snmpRefusal(ctx, row)
	if err != nil {
		return run.Forecast{}, err
	}
	if res.Reason != "" {
		return run.Refused(snmpForecastReason(res.Reason), snmpMessage(res.Reason, deviceName(a), a.IP, row, res.Message)), nil
	}
	spec := snmpCheckSpec(by, label(a), row.AssetID)
	spec.Module = ModuleID
	return s.runs.Forecast(ctx, spec)
}

// snmpForecastReason is the reason word of a refusal of Check now in a forecast: the words the lanes share where there is one, else the
// refusal's own (SnmpReason in contract.ts).
func snmpForecastReason(reason string) string {
	switch reason {
	case reasonScanningOff:
		return run.ReasonEngineOff
	case SNMPUnavailable:
		return run.ReasonScannerGone
	}
	return reason
}
