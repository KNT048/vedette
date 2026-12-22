package logs

import (
	"context"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/store"
)

// IocDays counts the connections to listed destinations over the seven 24-hour days that end now (index 0 is the oldest day, 6 the last
// 24 hours): every one, and the ones seen on the mirror port. It counts in the database, so it has no cap (IocHits stops at MaxIocRead).
func (s *Service) IocDays(ctx context.Context, now time.Time) (all, mirror [7]int, err error) {
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT 6 - max(0, min(6, cast(julianday(?1) - julianday(ts) AS INTEGER))) AS day,
		count(*), sum(seen_via LIKE 'span\_%' ESCAPE '\') FROM logs_ioc_hits WHERE ts >= ?2 GROUP BY day`, store.FormatTS(now), store.FormatTS(now.Add(-7*24*time.Hour)))
	if err != nil {
		return all, mirror, fmt.Errorf("logs: counting the bad connections by day: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var day, n, m int
		if err := rows.Scan(&day, &n, &m); err != nil {
			return all, mirror, fmt.Errorf("logs: counting the bad connections by day: %w", err)
		}
		all[day], mirror[day] = n, m
	}
	if err := rows.Err(); err != nil {
		return all, mirror, fmt.Errorf("logs: counting the bad connections by day: %w", err)
	}
	return all, mirror, nil
}
