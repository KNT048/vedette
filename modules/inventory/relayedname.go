package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/observe"
)

// relayQuiet is how long after a device last carried a browse name another device must still be announcing it before the first copy
// counts as a relay's (INV-72): Windows announces every 12 minutes once it runs, so the computer itself is never an hour behind.
const relayQuiet = time.Hour

// browseName is one passive host name read from a Windows browse announcement (confidence observe.BrowseConfidence).
type browseName struct {
	id, asset, value, seen, first string
}

// relayedCopy says x, a browse name of one device, is a copy a switch or router relayed of y's, the same name on another device
// (INV-72): y was still heard announcing it relayQuiet after x last was (the relay stopped passing it on, or the sensor stopped taking
// its copies; the computer goes on), or both were written by the same frame (the same instant to the millisecond) and y had the name
// first.
func relayedCopy(x, y browseName) bool {
	xs, errX := time.Parse(time.RFC3339Nano, x.seen)
	ys, errY := time.Parse(time.RFC3339Nano, y.seen)
	if errX != nil || errY != nil {
		return false
	}
	if !ys.Before(xs.Add(relayQuiet)) {
		return true
	}
	return x.seen == y.seen && x.first != "" && y.first != "" && y.first < x.first
}

// relayedNames are the browse names, by device, that relayedCopy finds a relay's copy of another device's.
func relayedNames(ctx context.Context, q querier) (map[string][]browseName, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, asset_id, value, seen_at, coalesce(first_seen, '') FROM inv_observation
		WHERE field = 'hostname' AND source = 'passive' AND confidence = ?`, observe.BrowseConfidence)
	if err != nil {
		return nil, fmt.Errorf("inventory: read browse names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	byValue := map[string][]browseName{}
	for rows.Next() {
		var n browseName
		if err := rows.Scan(&n.id, &n.asset, &n.value, &n.seen, &n.first); err != nil {
			return nil, fmt.Errorf("inventory: read browse names: %w", err)
		}
		byValue[n.value] = append(byValue[n.value], n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("inventory: read browse names: %w", err)
	}
	out := map[string][]browseName{}
	for _, same := range byValue {
		for _, x := range same {
			for _, y := range same {
				if y.asset != x.asset && relayedCopy(x, y) {
					out[x.asset] = append(out[x.asset], x)
					break
				}
			}
		}
	}
	return out, nil
}

// dropRelayedNames deletes the browse names a switch or router got as a relay of a computer's announcements, with the OS and the type
// the same announcement wrote on it (INV-72), and folds each such device again. The sensor refuses such copies now (sensor-passive
// INV-16); this removes the ones it took before. Part of the job passive-kind-prune, so it runs at start and every 6 hours. A person's
// name is never touched (source manual); a row heard again since the list was read stays; a device whose scanning the change would make
// less careful keeps its rows (INV-8). One transaction per device, an audit row when its name changed.
func (s *Service) dropRelayedNames(ctx context.Context) error {
	found, err := relayedNames(ctx, s.db.Reader())
	if err != nil {
		return err
	}
	for id, names := range found {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := s.write(ctx, func(tx *sql.Tx, o *outbox) error { return s.dropRelayedName(ctx, tx, o, id, names) })
		if err != nil && !errors.Is(err, errStaysCareful) {
			return err
		}
	}
	return nil
}

func (s *Service) dropRelayedName(ctx context.Context, tx *sql.Tx, o *outbox, id string, names []browseName) error {
	before, st, err := s.scanFactsIn(ctx, tx, id)
	if errors.Is(err, ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	var beforeHost sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT hostname FROM inv_asset WHERE id = ?`, id).Scan(&beforeHost); err != nil {
		return fmt.Errorf("inventory: read device: %w", err)
	}
	beforeMatch, err := matchView(ctx, tx, id)
	if err != nil {
		return err
	}
	dropped := 0
	for _, n := range names {
		r, err := tx.ExecContext(ctx, `DELETE FROM inv_observation WHERE id = ? AND seen_at = ?`, n.id, n.seen)
		if err != nil {
			return fmt.Errorf("inventory: delete a relayed name: %w", err)
		}
		if k, _ := r.RowsAffected(); k == 0 {
			continue // heard again since the list was read
		}
		dropped++
		// the OS and the type the same announcement wrote: the same instant, at the browse OS's confidence or the Windows type's
		if _, err := tx.ExecContext(ctx, `DELETE FROM inv_observation WHERE asset_id = ? AND source = 'passive' AND field IN ('os', 'kind')
			AND seen_at = ? AND confidence <= ?`, id, n.seen, observe.BrowseConfidence); err != nil {
			return fmt.Errorf("inventory: delete a relayed name: %w", err)
		}
	}
	if dropped == 0 {
		return nil
	}
	moved, err := s.RecomputeAsset(ctx, tx, id)
	if err != nil {
		return err
	}
	after, _, err := s.scanFactsIn(ctx, tx, id)
	if err != nil {
		return err
	}
	if lessCareful(before, after, st) {
		return errStaysCareful
	}
	if !moved {
		return nil
	}
	afterMatch, err := matchView(ctx, tx, id)
	if err != nil {
		return err
	}
	o.add(EventAssetUpdated, AssetEvent{AssetID: id, Match: afterMatch != beforeMatch})
	var afterHost sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT hostname FROM inv_asset WHERE id = ?`, id).Scan(&afterHost); err != nil {
		return fmt.Errorf("inventory: read device: %w", err)
	}
	if afterHost == beforeHost {
		return nil
	}
	return s.auditTx(ctx, tx, systemActor, "inventory.relayed_name_dropped", deviceName(ctx, tx, id),
		fmt.Sprintf("%s: the name came from another computer's announcement that this device passed on", beforeHost.String))
}
