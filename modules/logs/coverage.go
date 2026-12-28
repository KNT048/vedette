package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// changeTypes are the events that change something: settings, accounts, logging, copies of data.
var changeTypes = []string{
	signature.EventSettings, signature.EventAccountAdded, signature.EventAccountRights, signature.EventAccessOpened, signature.EventConfigExported,
	signature.EventLoggingOff, signature.EventMgmtChanged, signature.EventScriptAdded, signature.EventServiceAdded, signature.EventVMOff,
	signature.EventSnapshotRemoved, signature.EventBackupDeleted,
}

// coverage is what Vedette reads from each source and when it last did: the latest stored events (kept as long as the events are) and
// the counts of the last 24 hours, by the hour.
func (s *Service) coverage(ctx context.Context, sources []sourceRow) (map[string]Coverage, error) {
	out := make(map[string]Coverage, len(sources))
	for _, r := range sources {
		out[r.ID] = Coverage{Reads: s.reads(r.Kind), Learned: LearnedNone}
	}
	learned, err := s.learnedByID(ctx)
	if err != nil {
		return nil, err
	}
	for id, row := range learned {
		c, ok := out[id]
		if !ok {
			continue
		}
		if state := row.waits(); state != "" {
			c.Learned = state
		} else if len(row.used) > 0 {
			c.Learned = LearnedUsed
		}
		out[id] = c
	}
	vol := s.cfg.Volume.Reader()
	rows, err := vol.QueryContext(ctx, `SELECT source_id, class, sum(kept), sum(over) FROM logs_sec_quota WHERE hour > ? GROUP BY source_id, class`, s.now().Unix()/3600-24)
	if err != nil {
		return nil, fmt.Errorf("logs: counting events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, class string
		var kept, over int
		if err := rows.Scan(&id, &class, &kept, &over); err != nil {
			return nil, fmt.Errorf("logs: counting events: %w", err)
		}
		c, ok := out[id]
		if !ok {
			continue
		}
		if class == quotaLines {
			c.Events24h = kept
		} else {
			c.Over24h += over
		}
		out[id] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: counting events: %w", err)
	}
	latest := func(into **time.Time, q string, args ...any) error {
		var at string
		err := vol.QueryRowContext(ctx, `SELECT at FROM logs_sec_events WHERE `+q+` ORDER BY at DESC LIMIT 1`, args...).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("logs: reading the latest event: %w", err)
		}
		t, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return fmt.Errorf("logs: reading the latest event: %w", err)
		}
		if *into == nil || t.After(**into) {
			*into = &t
		}
		return nil
	}
	for id, c := range out {
		if err := latest(&c.SigninAt, `source_id = ? AND type = 'signin' AND ok = 1`, id); err != nil {
			return nil, err
		}
		if err := latest(&c.RefusedAt, `source_id = ? AND type = 'signin' AND ok = 0`, id); err != nil {
			return nil, err
		}
		for _, typ := range changeTypes { // one look into the index per type
			if err := latest(&c.ChangeAt, `source_id = ? AND type = ?`, id, typ); err != nil {
				return nil, err
			}
		}
		out[id] = c
	}
	return out, nil
}
