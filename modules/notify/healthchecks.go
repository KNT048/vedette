package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/modules/notify/channel"
)

// HealthChecks is what notify tells core/health about itself (INV-44): a channel that is on and does not deliver.
func (s *Service) HealthChecks() []health.Check {
	return []health.Check{{Name: "notify/channel", Area: health.AreaNotifications, Module: ModuleID, Codes: []health.Code{codeChannelFailing},
		Run: s.failingChannels, Ended: s.channelEnded}}
}

// failingChannels reports each channel that is on whose last two messages failed, or whose last one was refused the
// sign-in, with no test message that passed since. A message to one approver, a rate limit and a send the box interrupted
// do not count.
func (s *Service) failingChannels(ctx context.Context) ([]health.Problem, bool, error) {
	db := s.cfg.DB.Reader()
	channels, err := channelsNow(ctx, db)
	if err != nil {
		return nil, false, err
	}
	var out []health.Problem
	for _, c := range channels {
		if !c.on {
			continue
		}
		rows, err := db.QueryContext(ctx, `SELECT at, ok, ifnull(error, ''), signin_refused FROM notify_send
			WHERE channel = ? AND delayed = 0 AND recipient IS NULL AND ifnull(error, '') <> ? ORDER BY at DESC, rowid DESC LIMIT 2`, string(c.t), interruptedText)
		if err != nil {
			return nil, false, fmt.Errorf("notify: read a channel's last messages: %w", err)
		}
		var failed int
		var newest, text string
		var refused bool
		for first := true; rows.Next(); first = false {
			var at, e string
			var ok, r bool
			if err := rows.Scan(&at, &ok, &e, &r); err != nil {
				_ = rows.Close()
				return nil, false, fmt.Errorf("notify: read a channel's last messages: %w", err)
			}
			if first {
				newest, text, refused = at, e, r && !ok
			}
			if ok {
				break
			}
			failed++
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, false, fmt.Errorf("notify: read a channel's last messages: %w", err)
		}
		if failed < 2 && !refused {
			continue
		}
		var tested sql.NullString
		if err := db.QueryRowContext(ctx, `SELECT CASE WHEN json_extract(last_test, '$.ok') THEN json_extract(last_test, '$.at') END
			FROM notify_channel WHERE type = ?`, string(c.t)).Scan(&tested); err != nil {
			return nil, false, fmt.Errorf("notify: read a channel's last test: %w", err)
		}
		if tested.Valid && tested.String > newest {
			continue
		}
		out = append(out, health.Problem{Code: codeChannelFailing, ObjectID: string(c.t), Object: channelLabel[c.t], Detail: text, Link: "/settings/channels"})
	}
	return out, true, nil
}

var channelLabel = map[channel.Type]string{
	channel.Telegram: "Telegram", channel.Slack: "Slack", channel.Zalo: "Zalo", channel.ZaloPersonal: "Zalo (personal)",
	channel.Email: "Email", channel.Webhook: "Webhook",
}

func (s *Service) channelEnded(ctx context.Context, _ health.Code, objectID string) (health.EndReason, error) {
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), channel.Type(objectID))
	switch {
	case err != nil:
		return "", err
	case !c.Configured:
		return health.EndRemoved, nil
	case !c.Enabled:
		return health.EndTurnedOff, nil
	}
	return health.EndRecovered, nil
}
