package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/store"
)

// movedRetention is how long the id of a joined device still leads to the device it is now (INV-76). A phone that changes its private
// address joins again and again, so the rows are not kept for ever.
const movedRetention = 400 * 24 * time.Hour

// rememberMoved records, in the join's transaction and before from's row goes, that device from is into now. What was joined into from
// earlier follows it.
func rememberMoved(ctx context.Context, tx *sql.Tx, from, into, now string) error {
	// into is a device that is there, so it went nowhere: an older build, which does not know this table, may have split it off again
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_moved WHERE old_id = ?`, into); err != nil {
		return fmt.Errorf("inventory: forget where a device went: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_moved SET asset_id = ? WHERE asset_id = ?`, into, from); err != nil {
		return fmt.Errorf("inventory: move the ids joined before: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_moved (old_id, asset_id, moved_at) VALUES (?, ?, ?)
		ON CONFLICT (old_id) DO UPDATE SET asset_id = excluded.asset_id, moved_at = excluded.moved_at`, from, into, now); err != nil {
		return fmt.Errorf("inventory: remember where a device went: %w", err)
	}
	return nil
}

// goneDevice is the 404 of the device page for id: with merged_into, the device id was joined into, when it was (INV-76). A device a
// person deleted has none.
func (s *Service) goneDevice(ctx context.Context, id string) error {
	var into string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT asset_id FROM inv_moved WHERE old_id = ?`, id).Scan(&into)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return notFoundDevice()
	case err != nil:
		return fmt.Errorf("inventory: find where a device went: %w", err)
	}
	return notFoundDevice().With("merged_into", into)
}

// pruneMoved deletes the rows past movedRetention.
func (s *Service) pruneMoved(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx, _ *outbox) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_moved WHERE moved_at < ?`, store.FormatTS(s.clock().Add(-movedRetention))); err != nil {
			return fmt.Errorf("inventory: prune the ids of joined devices: %w", err)
		}
		return nil
	})
}
