package inventory

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/knt048/vedette/core/store"
)

// PassiveKindTTL is how long a type a device announced about itself (an observation of the kind by the passive sensor: its LLDP
// capabilities, an mDNS service, an SSDP or WS-Discovery device type, a maker's discovery answer) counts after it was last heard:
// the 30 days of the texts a device says about itself (SaysTTL). A device on the network announces again within minutes (the
// sensor sends a statement again every 15 minutes it is heard, and asks every 30), and each announcement moves the row's seen_at
// forward (insertObs); a type not heard for 30 days is no longer the device's word for what it is (INV-44).
const PassiveKindTTL = SaysTTL

// PrunePassiveKinds is the job "passive-kind-prune": it deletes the passive type observations not heard within PassiveKindTTL and
// folds each device again (RecomputeAsset), so its type falls back to the next source, or to unknown, which the scan treats as
// carefully as a device never typed (INV-8). One transaction per device, with an audit row when its type changed and
// inventory.asset.updated when anything of it did. At most pruneBatch devices a run: a larger backlog is done over a few runs. A
// normal job, not housekeeping: it deletes by the silence of the device, and while the inventory is off nothing is heard.
func (s *Service) PrunePassiveKinds(ctx context.Context) error {
	cut := store.FormatTS(s.clock().UTC().Add(-PassiveKindTTL))
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT asset_id FROM inv_observation WHERE field = 'kind' AND source = 'passive' AND seen_at < ? LIMIT ?`,
		cut, pruneBatch)
	if err != nil {
		return fmt.Errorf("inventory: read expired passive types: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("inventory: read expired passive types: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("inventory: read expired passive types: %w", err)
	}
	_ = rows.Close()
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.write(ctx, func(tx *sql.Tx, o *outbox) error { return s.expirePassiveKind(ctx, tx, o, id, cut) }); err != nil {
			return err
		}
	}
	return nil
}

// expirePassiveKind deletes device id's passive type observations heard before cut and folds the device again.
func (s *Service) expirePassiveKind(ctx context.Context, tx *sql.Tx, o *outbox, id, cut string) error {
	var before string
	if err := tx.QueryRowContext(ctx, `SELECT kind FROM inv_asset WHERE id = ?`, id).Scan(&before); err != nil {
		return fmt.Errorf("inventory: read device: %w", err)
	}
	beforeMatch, err := matchView(ctx, tx, id)
	if err != nil {
		return err
	}
	r, err := tx.ExecContext(ctx, `DELETE FROM inv_observation WHERE asset_id = ? AND field = 'kind' AND source = 'passive' AND seen_at < ?`, id, cut)
	if err != nil {
		return fmt.Errorf("inventory: delete expired passive types: %w", err)
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return nil // announced again since the list was read
	}
	moved, err := s.RecomputeAsset(ctx, tx, id)
	if err != nil || !moved {
		return err
	}
	afterMatch, err := matchView(ctx, tx, id)
	if err != nil {
		return err
	}
	o.add(EventAssetUpdated, AssetEvent{AssetID: id, Match: afterMatch != beforeMatch})
	var after string
	if err := tx.QueryRowContext(ctx, `SELECT kind FROM inv_asset WHERE id = ?`, id).Scan(&after); err != nil {
		return fmt.Errorf("inventory: read device: %w", err)
	}
	if after == before {
		return nil
	}
	return s.auditTx(ctx, tx, systemActor, "inventory.kind_expired", deviceName(ctx, tx, id),
		fmt.Sprintf("%s → %s: the type the device announced was not heard for 30 days", before, after))
}
