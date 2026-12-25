package honeypot

import (
	"context"
	"slices"

	"github.com/knt048/vedette/core/health"
)

// HealthChecks returns the module's check for the system log: the traps that are on and do not listen. It reads the Trap IPs
// and what the last Apply learned.
func (s *Service) HealthChecks() []health.Check {
	return []health.Check{{Name: "honeypot/traps", Area: health.AreaTraps, Module: "honeypot", Needs: []health.Need{health.NeedHost},
		Codes: []health.Code{"honeypot.down", "honeypot.degraded"}, Run: s.checkTraps, Ended: s.trapEnded}}
}

// checkTraps reports: every trap down for one reason (the host, the container) as one problem; else a trap that is down by
// itself; a trap whose address is taken as degraded. A trap that is starting or stopping is left as it is.
func (s *Service) checkTraps(ctx context.Context) ([]health.Problem, bool, error) {
	// The whole picture (every device) is read only when a trap is on: this runs at every pass.
	tips, err := loadTrapIPs(ctx, s.db.Reader())
	if err != nil {
		return nil, false, err
	}
	if !slices.ContainsFunc(tips, func(d trapIPRow) bool { return d.Enabled }) {
		return nil, true, nil
	}
	w, err := s.load(ctx)
	if err != nil {
		return nil, false, err
	}
	hv := s.hostView()
	var on []TrapIP
	for _, d := range w.trapIPs {
		if d.Enabled {
			on = append(on, w.withState(d, hv))
		}
	}
	if len(on) == 0 {
		return nil, true, nil
	}
	if ips, _, _ := w.desired(); len(ips) > 0 && !hv.pending && !hv.starting && (!hv.available || !hv.running) {
		out := []health.Problem{{Code: "honeypot.down", Object: "All traps", Detail: reasonOrDefault(hv.reason) + ".", Link: "/honeypot"}}
		for _, d := range on { // behind the one reason: each trap's own problem is left as it was
			out = append(out, health.Problem{Code: "honeypot.down", ObjectID: d.ID, Unknown: true},
				health.Problem{Code: "honeypot.degraded", ObjectID: d.ID, Unknown: true})
		}
		return out, true, nil
	}
	var out []health.Problem
	if hv.pending || hv.starting { // the host has not answered yet: nothing says the traps as a whole listen
		out = append(out, health.Problem{Code: "honeypot.down", Unknown: true})
	}
	for _, d := range on {
		p := health.Problem{ObjectID: d.ID, Object: d.Name + " (" + d.IP + ")", Link: "/honeypot"}
		if d.Reason != nil {
			p.Detail = *d.Reason
		}
		switch d.State {
		case StateFailed:
			p.Code = "honeypot.down"
		case StateConflict:
			p.Code = "honeypot.degraded"
		case StateStarting, StateStopping:
			out = append(out, health.Problem{Code: "honeypot.down", ObjectID: d.ID, Unknown: true},
				health.Problem{Code: "honeypot.degraded", ObjectID: d.ID, Unknown: true})
			continue
		default:
			continue
		}
		out = append(out, p)
	}
	return out, true, nil
}

// trapEnded tells a trap that was removed or turned off from one that listens again.
func (s *Service) trapEnded(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
	tips, err := loadTrapIPs(ctx, s.db.Reader())
	if err != nil {
		return "", err
	}
	if id == "" {
		return health.EndRecovered, nil
	}
	for _, d := range tips {
		if d.ID == id {
			if !d.Enabled {
				return health.EndTurnedOff, nil
			}
			return health.EndRecovered, nil
		}
	}
	return health.EndRemoved, nil
}
