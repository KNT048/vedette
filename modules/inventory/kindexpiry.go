package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/store"
)

// PassiveKindTTL is how long a type a device announced about itself (an observation of the kind by the passive sensor: its LLDP
// capabilities, an mDNS service, an SSDP or WS-Discovery device type, a maker's discovery answer) counts after it was last heard:
// the 30 days of the texts a device says about itself (SaysTTL). A device on the network announces again within minutes (the
// sensor sends a statement again every 15 minutes it is heard, and asks every 30), and each announcement moves the row's seen_at
// forward (insertObs); a type not heard for 30 days is no longer the device's word for what it is (INV-44).
const PassiveKindTTL = SaysTTL

// sensorListening is how recent the passive sensor's newest report must be for silence to count: a sensor that is off, has no
// card or hears nothing on it says nothing about the devices.
const sensorListening = 24 * time.Hour

// errStaysCareful rolls back the expiry of a device whose scanning it would make less careful (expirePassiveKind).
var errStaysCareful = errors.New("inventory: the expired type keeps the device careful")

// PrunePassiveKinds is the job "passive-kind-prune": it deletes the passive type observations not heard within PassiveKindTTL and
// folds each device again (RecomputeAsset), so its type falls back to the next source, or to unknown. It never makes a device's
// scanning less careful (INV-8, lessCareful: fragile > unknown > neither): when the fallback would (a statement of a fragile type
// over a scan's guess of one that is not, or over nothing, since unknown is scanned less gently than fragile), the device keeps the
// expired row and its type. Silence counts only
// while the passive sensor listens: the pass is skipped unless the sensor-passive module is on and its newest report is less than
// sensorListening old. One transaction per device, with an audit row when its type changed and inventory.asset.updated when
// anything of it did. A normal job, not housekeeping: while the inventory is off nothing is heard. It then deletes the browse names a
// switch or router passed on from a computer's announcements (dropRelayedNames, INV-72).
func (s *Service) PrunePassiveKinds(ctx context.Context) error {
	now := s.clock().UTC()
	listening, err := s.passiveListening(ctx, now)
	if err != nil {
		return err
	}
	if !listening {
		if !s.kindWait.Swap(true) {
			s.log.InfoContext(ctx, "inventory: announced types do not expire while the passive sensor is off or has reported nothing for a day")
		}
		return nil
	}
	s.kindWait.Store(false)
	cut := store.FormatTS(now.Add(-PassiveKindTTL))
	ids, err := expiredKindDevices(ctx, s.db.Reader(), cut)
	if err != nil {
		return err
	}
	kept := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := s.write(ctx, func(tx *sql.Tx, o *outbox) error { return s.expirePassiveKind(ctx, tx, o, id, cut) })
		switch {
		case errors.Is(err, errStaysCareful):
			kept++
		case err != nil:
			return err
		}
	}
	if kept > 0 {
		s.log.InfoContext(ctx, "inventory: expired announced types kept: the type behind them would scan the device less carefully", "devices", kept)
	}
	return s.dropRelayedNames(ctx) // and the browse names a relay passed on (INV-72)
}

// expiredKindDevices are the devices with a passive type observation heard before cut.
func expiredKindDevices(ctx context.Context, q querier, cut string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT asset_id FROM inv_observation WHERE field = 'kind' AND source = 'passive' AND seen_at < ?`, cut)
	if err != nil {
		return nil, fmt.Errorf("inventory: read expired passive types: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("inventory: read expired passive types: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// passiveListening says the passive sensor listens: its module is on and it reported within sensorListening.
func (s *Service) passiveListening(ctx context.Context, now time.Time) (bool, error) {
	if s.modules == nil || !s.modules.Enabled("sensor-passive") {
		return false, nil
	}
	var newest sql.NullString
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT max(seen_at) FROM inv_observation WHERE source = 'passive'`).Scan(&newest); err != nil {
		return false, fmt.Errorf("inventory: read the passive sensor's last report: %w", err)
	}
	return newest.Valid && newest.String >= store.FormatTS(now.Add(-sensorListening)), nil
}

// expirePassiveKind deletes device id's passive type observations heard before cut and folds the device again, unless that scans
// it less carefully (errStaysCareful: the write rolls back). A device merged or deleted since the list was read is skipped.
func (s *Service) expirePassiveKind(ctx context.Context, tx *sql.Tx, o *outbox, id, cut string) error {
	before, st, err := s.scanFactsIn(ctx, tx, id)
	if errors.Is(err, ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	var beforeKind string
	if err := tx.QueryRowContext(ctx, `SELECT kind FROM inv_asset WHERE id = ?`, id).Scan(&beforeKind); err != nil {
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
	var afterKind string
	if err := tx.QueryRowContext(ctx, `SELECT kind FROM inv_asset WHERE id = ?`, id).Scan(&afterKind); err != nil {
		return fmt.Errorf("inventory: read device: %w", err)
	}
	if afterKind == beforeKind {
		return nil
	}
	return s.auditTx(ctx, tx, systemActor, "inventory.kind_expired", deviceName(ctx, tx, id),
		fmt.Sprintf("%s → %s: the type the device announced was not heard for 30 days", beforeKind, afterKind))
}
