package sensorpassive

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/orgtime"
)

// HealthChecks returns the module's checks for the system log: the sensor itself and its mirror port. Both read the stored
// row and the last heartbeat only.
func (s *Service) HealthChecks() []health.Check {
	needs := []health.Need{health.NeedSensor}
	return []health.Check{
		{Name: "sensor-passive/sensor", Area: health.AreaSensors, Module: "sensor-passive", Needs: needs, Codes: []health.Code{"sensor.offline"}, Run: s.checkSensor},
		{Name: "sensor-passive/mirror", Area: health.AreaSensors, Module: "sensor-passive", Needs: needs, Codes: []health.Code{"mirror.silent"}, Run: s.checkMirror, Ended: s.mirrorEnded},
	}
}

// checkSensor reports a sensor that sends no heartbeat, or that cannot capture. A sensor whose container the host is still
// starting is left as it is.
func (s *Service) checkSensor(ctx context.Context) ([]health.Problem, bool, error) {
	r, err := s.row(ctx, s.db.Reader())
	if errors.Is(err, ErrNotFound) {
		return nil, true, nil // never set up
	}
	if err != nil {
		return nil, false, err
	}
	p := health.Problem{Code: "sensor.offline", ObjectID: SensorID, Object: r.name.String, Link: "/devices/setup"}
	switch {
	case s.online(r):
		hb := s.lastBeat()
		if hb == nil { // online by the stored time; what it captures is known from its next report
			return []health.Problem{{Code: p.Code, ObjectID: p.ObjectID, Unknown: true}}, true, nil
		}
		if hb.captureErr == "" {
			return nil, true, nil
		}
		p.Detail = "It cannot capture: " + hb.captureErr + "."
	case s.starting != nil && s.starting():
		return []health.Problem{{Code: p.Code, ObjectID: p.ObjectID, Unknown: true}}, true, nil
	case !r.lastSeen.Valid:
		p.Detail = "It has not reported since it was set up."
	default:
		p.Detail = "Its last report was at " + r.lastSeen.String + "."
		if t, err := time.Parse(time.RFC3339Nano, r.lastSeen.String); err == nil {
			p.Detail = "Its last report was at " + orgtime.StampZone(t, orgtime.At(ctx, s.zone)) + "."
		}
	}
	return []health.Problem{p}, true, nil
}

// checkMirror reports a mirror port with no link, no traffic or only the box's own. While the sensor does not report, the
// sensor is the problem and the port is left as it is.
func (s *Service) checkMirror(ctx context.Context) ([]health.Problem, bool, error) {
	r, err := s.row(ctx, s.db.Reader())
	if errors.Is(err, ErrNotFound) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !r.span {
		return nil, true, nil
	}
	p := health.Problem{Code: "mirror.silent", ObjectID: SensorID, Link: "/devices/setup"}
	if hb := s.lastBeat(); !s.online(r) || hb == nil || hb.captureErr != "" {
		p.Unknown = true
		return []health.Problem{p}, true, nil
	}
	st, err := s.spanStats(ctx, r)
	if err != nil {
		return nil, false, fmt.Errorf("sensorpassive: mirror port: %w", err)
	}
	switch st.Verdict {
	case VerdictNoLink:
		p.Detail = "The mirror port has no cable link."
	case VerdictNoTraffic:
		p.Detail = "No packet arrives on the mirror port."
	case VerdictOwnOnly:
		p.Detail = "Only the box's own traffic arrives on the mirror port."
	default:
		return nil, true, nil
	}
	p.Object = "Mirror port"
	if r.iface.String != "" {
		p.Object += " " + r.iface.String
	}
	return []health.Problem{p}, true, nil
}

// mirrorEnded tells a mirror port that was turned off from one that carries traffic again.
func (s *Service) mirrorEnded(ctx context.Context, _ health.Code, _ string) (health.EndReason, error) {
	_, span, err := s.SpanPort(ctx)
	if err != nil {
		return "", err
	}
	if !span {
		return health.EndTurnedOff, nil
	}
	return health.EndRecovered, nil
}
