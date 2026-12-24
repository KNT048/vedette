package reports

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/schedule"
)

// HealthChecks reports a scheduled report that did not reach its recipients (report.not_sent): skipped, dropped or failed with
// no retry left.
func (s *Service) HealthChecks() []health.Check {
	return []health.Check{{
		Name: "reports/scheduled", Area: health.AreaNotifications, Module: ModuleID, Codes: []health.Code{"report.not_sent"}, Run: s.sendProblems,
		Ended: func(ctx context.Context, _ health.Code, _ string) (health.EndReason, error) {
			st, ok, err := schedule.ReadState(ctx, s.cfg.DB.Reader(), ScheduleKey(DefinitionID))
			if err != nil || (ok && st.Enabled) {
				return health.EndRecovered, err
			}
			return health.EndTurnedOff, nil
		},
	}}
}

func (s *Service) sendProblems(ctx context.Context) ([]health.Problem, bool, error) {
	q := s.cfg.DB.Reader()
	st, ok, err := schedule.ReadState(ctx, q, ScheduleKey(DefinitionID))
	if err != nil {
		return nil, false, err
	}
	if !ok || !st.Enabled {
		return nil, true, nil
	}
	p := health.Problem{Code: "report.not_sent", ObjectID: DefinitionID, Object: "Scheduled report", Link: "/reports"}
	var waiting bool // a send is due or waits to be tried again: nothing says yet how it goes
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM rep_definition WHERE id = ? AND send_due_at IS NOT NULL)`, DefinitionID).Scan(&waiting); err != nil {
		return nil, false, fmt.Errorf("reports: read a waiting send: %w", err)
	}
	if waiting {
		p.Unknown = true
		return []health.Problem{p}, true, nil
	}
	// The newest scheduled attempt, unless a report was sent after it.
	var reason sql.NullString
	err = q.QueryRowContext(ctx, `SELECT h.error FROM rep_history h WHERE h.definition_id = ?1 AND h.trigger = 'schedule' AND h.status = 'failed'
		AND NOT EXISTS (SELECT 1 FROM rep_history n WHERE n.definition_id = ?1 AND n.status = 'sent' AND n.ts >= h.ts)
		ORDER BY h.ts DESC, h.id DESC LIMIT 1`, DefinitionID).Scan(&reason)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, false, fmt.Errorf("reports: read the last send: %w", err)
	default:
		p.Detail = reason.String
		return []health.Problem{p}, true, nil
	}
	if st.FaultStreak > 0 {
		p.Detail = st.SkipReason
		return []health.Problem{p}, true, nil
	}
	return nil, true, nil
}
