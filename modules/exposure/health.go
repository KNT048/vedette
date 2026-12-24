package exposure

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/schedule"
)

const (
	healthRuns  = 2             // runs in a row
	healthApart = 6 * time.Hour // and at least this far apart
	// gbHealthProbeEvery is how old the last answer of OpenVAS may be before the health check asks again.
	gbHealthProbeEvery = time.Hour
)

// HealthChecks reports the automatic scans of the targets (exposure.failed, exposure.partial, exposure.blocked, and the report
// mail that did not go, report.not_sent) and OpenVAS (openvas.failing). It reads stored state and memory only.
func (s *Service) HealthChecks() []health.Check {
	return []health.Check{
		{
			Name: "exposure/targets", Area: health.AreaExposure, Module: ModuleID,
			Codes: []health.Code{"exposure.failed", "exposure.partial", "exposure.blocked", "report.not_sent"}, Run: s.targetProblems,
			Ended: func(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
				t, err := loadTarget(ctx, s.cfg.DB.Reader(), id)
				if errors.Is(err, ErrNotFound) {
					return health.EndRemoved, nil
				}
				if err != nil {
					return "", err
				}
				st, ok, err := schedule.ReadState(ctx, s.cfg.DB.Reader(), ScheduleKey(id))
				if err != nil {
					return "", err
				}
				if !t.Enabled || !ok || !st.Enabled {
					return health.EndTurnedOff, nil
				}
				return health.EndRecovered, nil
			},
		},
		{
			Name: "exposure/openvas", Area: health.AreaScanning, Module: ModuleID, Codes: []health.Code{"openvas.failing"}, Run: s.openVASProblems,
			Ended: func(ctx context.Context, _ health.Code, _ string) (health.EndReason, error) {
				if want, _, _, err := s.gbWanted(ctx); err != nil || want {
					return health.EndRecovered, err
				}
				return health.EndTurnedOff, nil
			},
		},
	}
}

func (s *Service) targetProblems(ctx context.Context) ([]health.Problem, bool, error) {
	q := s.cfg.DB.Reader()
	targets, err := listTargets(ctx, q)
	if err != nil {
		return nil, false, fmt.Errorf("exposure: the targets: %w", err)
	}
	now := s.clock()
	var out []health.Problem
	for _, t := range targets {
		st, ok, err := schedule.ReadState(ctx, q, ScheduleKey(t.ID))
		if err != nil {
			return nil, false, err
		}
		if !t.Enabled || !ok || !st.Enabled {
			continue // only the scans the box makes by itself: a person who scans sees the result
		}
		p := health.Problem{ObjectID: t.ID, Object: t.Value, Link: "/exposure/" + t.ID}
		runs, err := schedule.Trail(ctx, q, ModuleID, RunKind, t.ID)
		if err != nil {
			return nil, false, err
		}
		if reason := t.blocked(now); reason != "" {
			if len(runs) == 0 {
				continue // never scanned: a target still being set up, not one that stopped working
			}
			p.Code = "exposure.blocked"
			var ae *APIError
			if errors.As(s.refusal(t, reason, now), &ae) {
				p.Detail = clipText(ae.Message, 300)
			}
			out = append(out, p)
		} else {
			failed, partial := schedule.Unfinished(runs, nil)
			for _, c := range []struct {
				code health.Code
				runs []schedule.Ended
			}{{"exposure.failed", failed}, {"exposure.partial", partial}} {
				if len(c.runs) >= healthRuns && c.runs[0].At.Sub(c.runs[len(c.runs)-1].At) >= healthApart {
					p.Code, p.Detail = c.code, clipText(c.runs[0].Error, 300)
					out = append(out, p)
				}
			}
		}
		if t.Deep.ReportEmail {
			var sent sql.NullBool
			err := q.QueryRowContext(ctx, `SELECT json_extract(x.summary, '$.report.emailed.ok') FROM exp_scan x JOIN core_run r ON r.id = x.run_id
				WHERE x.target_id = ? AND json_extract(x.summary, '$.report.emailed') IS NOT NULL ORDER BY r.ended_at DESC, r.id DESC LIMIT 1`, t.ID).Scan(&sent)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, false, fmt.Errorf("exposure: the last report mail: %w", err)
			}
			if sent.Valid && !sent.Bool {
				p.Code, p.Detail = "report.not_sent", "The report of the last scan was not mailed."
				out = append(out, p)
			}
		}
	}
	return out, true, nil
}

func (s *Service) openVASProblems(ctx context.Context) ([]health.Problem, bool, error) {
	if s.cfg.Greenbone == nil {
		return nil, true, nil
	}
	want, _, _, err := s.gbWanted(ctx)
	if err != nil || !want {
		return nil, err == nil, err
	}
	g := s.gb()
	g.mu.Lock()
	// Nothing else may ask for days (the page closed, no scan due): ask it here, the local container, once an hour.
	due := !g.upAt.IsZero() && !g.upping && !g.syncing && g.upErr == "" && (g.probeAt.IsZero() || s.clock().Sub(g.probeAt) >= gbHealthProbeEvery)
	g.mu.Unlock()
	if due {
		s.gbStatus(ctx, true)
	}
	g.mu.Lock()
	upErr, state, reason := g.upErr, g.state, g.reason
	g.mu.Unlock()
	switch {
	case upErr != "":
		reason = upErr
	case state == GBReady:
		return nil, true, nil
	case state != GBError: // starting or loading: not yet known to work
		return []health.Problem{{Code: "openvas.failing", Unknown: true}}, true, nil
	}
	return []health.Problem{{Code: "openvas.failing", Detail: clipText(reason, 300), Link: "/scans?tab=engines"}}, true, nil
}
