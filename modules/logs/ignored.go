package logs

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

// MaxIgnoredSenders bounds the list of ignored addresses (a UDP address is easy to forge, so the list must not grow without end).
const MaxIgnoredSenders = 200

// ignoredSenders are the addresses an administrator ignored, the latest first.
func (s *Service) ignoredSenders(ctx context.Context) ([]IgnoredSender, error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT ip, ignored_at FROM logs_ignored_senders ORDER BY ignored_at DESC, ip`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading the ignored senders: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []IgnoredSender{}
	for rows.Next() {
		var ip, at string
		if err := rows.Scan(&ip, &at); err != nil {
			return nil, fmt.Errorf("logs: reading the ignored senders: %w", err)
		}
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return nil, fmt.Errorf("logs: the time an address was ignored: %w", err)
		}
		out = append(out, IgnoredSender{IP: ip, IgnoredAt: t})
	}
	return out, rows.Err()
}

// IgnoreSender stops (ignore) or resumes reporting one address among the dropped senders. It changes nothing about what the box
// accepts: the address is still not a source, and its messages are still dropped.
func (s *Service) IgnoreSender(ctx context.Context, user, ip string, ignore bool) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return apierr.New(400, "invalid_ip", "Enter an IP address.")
	}
	ip = addr.Unmap().String()
	return s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		var res sql.Result
		var err error
		action := "logs.sender_unignore"
		if ignore {
			action = "logs.sender_ignore"
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM logs_ignored_senders WHERE ip <> ?`, ip).Scan(&n); err != nil {
				return fmt.Errorf("logs: counting the ignored senders: %w", err)
			}
			if n >= MaxIgnoredSenders {
				return apierr.New(409, "too_many", "Too many addresses are ignored. Show one of them again first.")
			}
			res, err = tx.ExecContext(ctx, `INSERT INTO logs_ignored_senders (ip, ignored_at, ignored_by) VALUES (?, ?, ?) ON CONFLICT (ip) DO NOTHING`, ip, store.FormatTS(s.now()), user)
		} else {
			res, err = tx.ExecContext(ctx, `DELETE FROM logs_ignored_senders WHERE ip = ?`, ip)
		}
		if err != nil {
			return fmt.Errorf("logs: changing the ignored senders: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 { // already so: no audit row
			return err
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: action, Target: ip})
	})
}
