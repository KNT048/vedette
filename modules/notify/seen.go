package notify

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// A message that did not arrive stays counted for days, also when the person responsible knows and has nothing to send again. The seen
// mark says so: per message, so a failure after it counts again (INV-37).

// maxSeen is how many messages one call may name (contract.ts MAX_SEEN): more than the history lists, so that what `until` marked in a bad
// week can be taken back in one call. seenDays is the window of the count a person marks with `until` (findings' alertDays).
const (
	maxSeen  = 5000
	seenDays = 7
)

// waitingFailure selects the alerts (incidents and vulnerabilities; an approval request and the daily summary, ref_id sum-, are not
// alerts) that did not arrive, are not waiting to be sent again (a "Delayed" row resends by itself) and were not resent with success
// later to the same channel for the same item. The resend check is a lookup on notify_send_ref_ix.
const waitingFailure = `s.ok = 0 AND s.delayed = 0 AND s.kind IN ('incident', 'vuln') AND substr(s.ref_id, 1, 4) <> 'sum-'
  AND NOT EXISTS (SELECT 1 FROM notify_send r INDEXED BY notify_send_ref_ix WHERE r.kind = s.kind AND r.ref_id = s.ref_id AND r.channel = s.channel AND r.ok = 1 AND r.at >= s.at)`

// SentSince counts the alert messages since a time (Home's "alerts sent", #825): sent = attempts that arrived; failed = the ones that
// did not (waitingFailure) and nobody marked as seen; seen = the marked ones; lastFailed = when the newest of failed was tried ("" none),
// what a person who marks them all names. It is read at every request of Home and the shell, also while a broken channel fails by the
// thousand: the range is walked on notify_send_at_ix and each failure judged once (sentSinceSQL, TestSentSinceReadsItsRangeOnly).
func (s *Service) SentSince(ctx context.Context, since time.Time) (sent, failed, seen int, lastFailed string, err error) {
	if err = s.cfg.DB.Reader().QueryRowContext(ctx, sentSinceSQL, store.FormatTS(since)).Scan(&sent, &failed, &seen, &lastFailed); err != nil {
		return 0, 0, 0, "", fmt.Errorf("notify: count sent messages: %w", err)
	}
	return sent, failed, seen, lastFailed, nil
}

// Without the hints SQLite reads a year of rows by kind, and for each failure every later row of its channel.
const sentSinceSQL = `WITH x AS MATERIALIZED (SELECT s.ok, s.at, s.seen_at, (` + waitingFailure + `) AS bad
  FROM notify_send s INDEXED BY notify_send_at_ix WHERE s.at >= ? AND s.kind IN ('incident', 'vuln') AND substr(s.ref_id, 1, 4) <> 'sum-')
SELECT ifnull(sum(ok = 1), 0), ifnull(sum(bad AND seen_at IS NULL), 0), ifnull(sum(bad AND seen_at IS NOT NULL), 0),
  ifnull(max(CASE WHEN bad AND seen_at IS NULL THEN at END), '') FROM x`

// MarkSeen sets (or, seen false, takes back) the seen mark (POST /notify/history/seen). ids names the messages; or until names every
// alert the count holds (the last seenDays days) whose attempt is not after it, so one that failed after the person looked stays counted.
// The API writes times to the second and an attempt is kept to the millisecond: until stands for its whole second, or the newest failure,
// the one it was read from, would never be marked. Only a message that did not arrive can carry the mark; any other id is left alone.
// It returns the messages it changed, so the same call can be taken back. One audit row for the call.
func (s *Service) MarkSeen(ctx context.Context, actor string, ids []string, until time.Time, seen bool) ([]string, error) {
	if (len(ids) == 0) == until.IsZero() || len(ids) > maxSeen || !until.IsZero() && !seen {
		return nil, apierr.New(http.StatusBadRequest, "invalid", "Name the messages, or the time up to which every failed one is seen.")
	}
	where, args, by := `s.ok = 0 AND s.delayed = 0`, []any{}, ""
	if !until.IsZero() {
		where, args = waitingFailure+` AND s.at >= ? AND s.at < ?`, append(args, store.FormatTS(s.now().AddDate(0, 0, -seenDays)), store.FormatTS(until.Truncate(time.Second).Add(time.Second)))
		by = `INDEXED BY notify_send_at_ix`
	} else {
		where += ` AND s.id IN (?` + strings.Repeat(", ?", len(ids)-1) + `)`
		for _, id := range ids {
			args = append(args, id)
		}
	}
	set, setArgs := `seen_at = NULL, seen_by = NULL`, []any{}
	if seen {
		set, setArgs = `seen_at = ?, seen_by = ?`, []any{store.FormatTS(s.now()), actor}
		where += ` AND s.seen_at IS NULL`
	} else {
		where += ` AND s.seen_at IS NOT NULL`
	}
	changed := []string{}
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		changed = changed[:0]
		rows, err := tx.QueryContext(ctx, `UPDATE notify_send SET `+set+` WHERE id IN (SELECT s.id FROM notify_send s `+by+` WHERE `+where+`) RETURNING id`, append(setArgs, args...)...) //nolint:gosec // G202: the parts are constants above and one ? per id, every value is bound
		if err != nil {
			return fmt.Errorf("notify: mark messages as seen: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("notify: mark messages as seen: %w", err)
			}
			changed = append(changed, id)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("notify: mark messages as seen: %w", err)
		}
		if len(changed) == 0 {
			return nil
		}
		action := "notify.failed_seen"
		if !seen {
			action = "notify.failed_unseen"
		}
		return s.record(ctx, tx, actor, action, "Messages that did not arrive: "+strconv.Itoa(len(changed)), "")
	})
	if err != nil {
		return nil, err
	}
	return changed, nil
}
