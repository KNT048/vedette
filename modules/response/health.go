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
	"github.com/knt048/vedette/core/orgtime"
)

const (
	// failedFor is how long a request that failed stays a problem: after that the person has seen it in the app's list.
	failedFor = 30 * 24 * time.Hour
	// blocklistQuiet is how long a firewall that used to fetch the list may stay away. No interval is stored, and firewalls
	// fetch at most daily.
	blocklistQuiet = 24 * time.Hour
	// blocklistUnused is how long without a fetch says that no firewall uses the list any more.
	blocklistUnused = 14 * 24 * time.Hour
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
	list := check("blocklist", "response.blocklist_unavailable", s.checkBlocklist)
	list.Ended = s.blocklistEnded
	return []health.Check{failed, check("breaker", "response.breaker", s.checkBreakerState), list}
}

// hasFailedItem is the SQL that says a request has an action that failed.
const hasFailedItem = `EXISTS (SELECT 1 FROM json_each(resp_actions.items) WHERE json_extract(value, '$.status') = 'failed')`

func (s *Service) checkFailed(ctx context.Context) ([]health.Problem, bool, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT id, title, asset_id, asset_name FROM resp_actions
		WHERE status IN ('failed', 'executed') AND requested_at >= ? AND `+hasFailedItem+` ORDER BY requested_at DESC LIMIT ?`,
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
	tripped := *st.BreakerTrippedAt
	if t, err := time.Parse(time.RFC3339Nano, tripped); err == nil {
		tripped = orgtime.StampZone(t, orgtime.At(ctx, s.cfg.Zone))
	}
	return []health.Problem{{Code: "response.breaker", Object: "Response", Detail: "Tripped at " + tripped + ".", Link: "/settings/response#resp-breaker"}}, true, nil
}

// checkBlocklist reports a block list that could not be served, or that the firewalls stopped fetching while it holds
// entries. A list with no entry, or that nothing fetched for blocklistUnused, is not in use.
func (s *Service) checkBlocklist(ctx context.Context) ([]health.Problem, bool, error) {
	p := health.Problem{Code: "response.blocklist_unavailable", Object: "Block list", Link: "/response?tab=blocklist"}
	last, inUse, err := s.blocklistUse(ctx)
	if err != nil {
		return nil, false, err
	}
	failed := s.blocklistFailed.Load()
	if inUse && !failed { // read as a fetch reads it: after a restart no request says whether that works
		_, err := s.blockEntries(ctx, s.cfg.DB.Reader())
		failed = err != nil
	}
	if failed {
		p.Detail = "The box could not serve the list at the last request."
		return []health.Problem{p}, true, nil
	}
	if !inUse || s.now().Sub(last) < blocklistQuiet {
		return nil, true, nil
	}
	p.Detail = "No firewall has fetched it since " + orgtime.StampZone(last, orgtime.At(ctx, s.cfg.Zone)) + "."
	return []health.Problem{p}, true, nil
}

// blocklistUse is when a firewall last fetched the list, and whether the list is in use: it has entries and was fetched
// within blocklistUnused.
func (s *Service) blocklistUse(ctx context.Context) (last time.Time, inUse bool, err error) {
	var at sql.NullString
	var entries bool
	err = s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT last_fetch_at, EXISTS (SELECT 1 FROM resp_block_entries) FROM resp_blocklist WHERE id = 1`).Scan(&at, &entries)
	if errors.Is(err, sql.ErrNoRows) {
		return last, false, nil
	}
	if err != nil {
		return last, false, fmt.Errorf("response: read the block list: %w", err)
	}
	if !at.Valid || !entries {
		return last, false, nil
	}
	if err := json.Unmarshal([]byte(`"`+at.String+`"`), &last); err != nil {
		return last, false, fmt.Errorf("response: read the block list: %w", err)
	}
	return last, s.now().Sub(last) < blocklistUnused, nil
}

// blocklistEnded tells a list that is no longer used from one that is fetched again.
func (s *Service) blocklistEnded(ctx context.Context, _ health.Code, _ string) (health.EndReason, error) {
	_, inUse, err := s.blocklistUse(ctx)
	if err != nil {
		return "", err
	}
	if !inUse {
		return health.EndRemoved, nil
	}
	return health.EndRecovered, nil
}
