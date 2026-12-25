package findings

import (
	"context"
	"sync"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/jobs"
)

const (
	stoppedAfter = 3 * time.Hour
	watchGap     = 10 * time.Minute // a longer pause between two checks: the box slept, or the module was off
)

// HealthChecks reports matching that no longer finishes (matching.stopped): no successful run of the match pass, or of the
// urgency pass, for three hours of the box being up with the module on.
func (s *Service) HealthChecks() []health.Check {
	var mu sync.Mutex
	var since, seen time.Time
	history := jobs.NewHistory(s.cfg.DB)
	return []health.Check{{
		Name: "findings/matching", Area: health.AreaThreatData, Module: "findings", Codes: []health.Code{"matching.stopped"},
		Run: func(ctx context.Context) ([]health.Problem, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			now := s.now()
			if since.IsZero() || now.Sub(seen) > watchGap {
				since = now
			}
			seen = now
			waiting := false
			for _, job := range []string{"reconcile", UrgencyJob} {
				last, ok, err := history.LastOK(ctx, "findings", job)
				if err != nil {
					return nil, false, err
				}
				if ok && now.Sub(last) < stoppedAfter {
					continue
				}
				if !ok || last.Before(since) {
					last = since
				}
				if now.Sub(last) >= stoppedAfter {
					return []health.Problem{{Code: "matching.stopped", Link: "/findings"}}, true, nil
				}
				waiting = true
			}
			if waiting { // no recent run, and not yet up long enough to say it stopped
				return []health.Problem{{Code: "matching.stopped", Unknown: true}}, true, nil
			}
			return nil, true, nil
		},
	}}
}
