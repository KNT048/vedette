package response

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/knt048/vedette/core/health"
)

const (
	// failedFor is how long a request that failed stays a problem: after that the person has seen it in the app's list.
	failedFor = 30 * 24 * time.Hour
	// blocklistQuiet is how long a firewall that used to fetch the list may stay away. No interval is stored, and firewalls
	// fetch at most daily.
	blocklistQuiet = 24 * time.Hour
	// failedShown bounds the problems of one pass.
	failedShown = 20
)

// HealthChecks returns the module's checks for the system log.
func (s *Service) HealthChecks() []health.Check {
	check := func(name string, code health.Code, run func(context.Context) ([]health.Problem, bool, error)) health.Check {
		return health.Check{Name: ModuleID + "/" + name, Area: health.AreaResponse, Module: ModuleID, Codes: []health.Code{code}, Run: run}
	}
	failed := check("requests", "response.failed", s.checkFailed)
	failed.Ended = s.failedEnded
	return []health.Check{failed, check("breaker", "response.breaker", s.checkBreakerState), check("blocklist", "response.blocklist_unavailable", s.checkBlocklist)}
}

// hasFailedItem is the SQL that says a request has an action that failed.
const hasFailedItem = `EXISTS (SELECT 1 FROM json_each(resp_actions.items) WHERE json_extract(value, '$.status') = 'failed')`

func (s *Service) checkFailed(ctx context.Context) ([]health.Problem, bool, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT id, title, asset_id, asset_name FROM resp_actions
		WHERE status IN ('failed', 'executed') AND requested_at >= ? AND `+hasFailedItem+` ORDER BY requested_at DESC LIMIT ?`, //nolint:gosec // G202: a constant of this file
		s.now().Add(-failedFor).UTC().Format(time.RFC3339), failedShown)
	if err != nil {
		return nil, false, fmt.Errorf("response: read the failed requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []health.Problem
	for rows.Next() {
		var id, title, name string
		var asset sql.NullString
		if err := rows.Scan(&id, &title, &asset, &name); err != nil {
			return nil, false, fmt.Errorf("response: read the failed requests: %w", err)
		}
		p := health.Problem{Code: "response.failed", ObjectID: id, Object: title, Link: "/response?tab=requests&view=history"}
		if asset.Valid && asset.String != "" {
			p.Devices = []health.Device{{ID: asset.String, Name: name}}
		}
		out = append(out, p)
	}
	return out, true, rows.Err()
}

// failedEnded: applied now is recovered; cancelled, rolled back, gone or old is not.
func (s *Service) failedEnded(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
	r, ok, err := loadReq(ctx, s.cfg.DB.Reader(), id)
	if err != nil {
		return "", err
	}
	if !ok || r.Status == StatusRolledBack || r.Status == StatusRejected ||
		slices.ContainsFunc(r.recs, func(i itemRec) bool { return i.Status == ItemFailed }) {
		return health.EndRemoved, nil
	}
	return health.EndRecovered, nil
}

func (s *Service) checkBreakerState(ctx context.Context) ([]health.Problem, bool, error) {
	st, err := loadSettings(ctx, s.cfg.DB.Reader())
	if err != nil {
		return nil, false, err
	}
	if st.BreakerTrippedAt == nil {
		return nil, true, nil
	}
	return []health.Problem{{Code: "response.breaker", Object: "Response", Detail: "Tripped at " + *st.BreakerTrippedAt + ".", Link: "/settings/response#resp-breaker"}}, true, nil
}

// checkBlocklist reports a block list that could not be served, or that no firewall fetched for a day while it holds entries.
func (s *Service) checkBlocklist(ctx context.Context) ([]health.Problem, bool, error) {
	p := health.Problem{Code: "response.blocklist_unavailable", Object: "Block list", Link: "/response?tab=blocklist"}
	if s.blocklistFailed.Load() {
		p.Detail = "The box could not serve the list at the last request."
		return []health.Problem{p}, true, nil
	}
	var at sql.NullString
	var entries bool
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT last_fetch_at, EXISTS (SELECT 1 FROM resp_block_entries) FROM resp_blocklist WHERE id = 1`).Scan(&at, &entries)
	if errors.Is(err, sql.ErrNoRows) {
		return s.blocklistFine()
	}
	if err != nil {
		return nil, false, fmt.Errorf("response: read the block list: %w", err)
	}
	if !at.Valid || !entries { // nothing ever fetched it, or nothing is blocked
		return s.blocklistFine()
	}
	var last time.Time
	if err := json.Unmarshal([]byte(`"`+at.String+`"`), &last); err != nil {
		return nil, false, fmt.Errorf("response: read the block list: %w", err)
	}
	if s.now().Sub(last) < blocklistQuiet {
		return s.blocklistFine()
	}
	p.Detail = "No firewall has fetched it since " + last.UTC().Format("2006-01-02 15:04 UTC") + "."
	return []health.Problem{p}, true, nil
}

// blocklistFine is "nothing wrong with the block list", once it was served since the start: until then a failure to serve it
// that was told before the start is not known to be over.
func (s *Service) blocklistFine() ([]health.Problem, bool, error) {
	if s.blocklistServed.Load() {
		return nil, true, nil
	}
	return []health.Problem{{Code: "response.blocklist_unavailable", Unknown: true}}, true, nil
}
