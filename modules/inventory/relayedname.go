package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

// relayedCopy says the timing of x, a browse name of one device, fits a copy a switch or router relayed of y's, the same name on
// another device (INV-72; relayedNames also needs the device's own word that it is no Windows computer): y was still heard announcing it relayQuiet after x last was (the relay stopped passing it on, or the sensor stopped taking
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

// relayedNames are the browse names, by device, that relayedCopy finds a relay's copy of another device's, on a device that states it
// is no Windows computer (relayEvidence). Timing alone never decides: two PCs cloned with one name, one off at night, a laptop's dock
// and Wi-Fi cards used in turn, or a PC replaced under its old name are all real holders of the name.
// value limits the read to one name ("" reads every one).
func relayedNames(ctx context.Context, q querier, value string) (map[string][]browseName, error) {
	read := `SELECT id, asset_id, value, seen_at, coalesce(first_seen, '') FROM inv_observation
		WHERE field = 'hostname' AND source = 'passive' AND confidence = ?`
	args := []any{observe.BrowseConfidence}
	if value != "" { // one name: inv_observation_name_ix, not a scan of every observation
		read += ` AND value = ?`
		args = append(args, value)
	}
	rows, err := q.QueryContext(ctx, read, args...)
	if err != nil {
		return nil, fmt.Errorf("inventory: read browse names: %w", err)
	}
	byValue := map[string][]browseName{}
	for rows.Next() {
		var n browseName
		if err := rows.Scan(&n.id, &n.asset, &n.value, &n.seen, &n.first); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read browse names: %w", err)
		}
		byValue[n.value] = append(byValue[n.value], n)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read browse names: %w", err)
	}
	out := map[string][]browseName{}
	relay := map[string]bool{} // relayEvidence by device, read once
	for _, same := range byValue {
		for _, x := range same {
			for _, y := range same {
				if y.asset == x.asset || !relayedCopy(x, y) {
					continue
				}
				is, ok := relay[x.asset]
				if !ok {
					if is, err = relayEvidence(ctx, q, x.asset); err != nil {
						return nil, err
					}
					relay[x.asset] = is
				}
				if is {
					out[x.asset] = append(out[x.asset], x)
				}
				break
			}
		}
	}
	return out, nil
}

// relayKinds are the types that pass frames on for other machines: a device that states one of them about itself may hold a relay's
// copy of a computer's name. A proxy, a load balancer or a VPN gateway can be a Windows server, so they are not among them.
var relayKinds = []string{"switch", "router", "modem", "sd_wan", "firewall", "ap", "wireless_controller", "wifi_extender", "mesh_node"}

// relayEvidence says the device states, through a source of its own, that it is a network device that passes frames on: a type of
// relayKinds from a person, SNMP or what it announces itself (LLDP, CDP or MNDP capabilities, a maker's announcement; above the
// Windows type hint). An OS is no such statement: a NAS, a Linux Samba server or a printer states a system that is not Windows and
// announces its own NetBIOS name. A network scan's guess is none either. A Juniper EX switch, for example, states "switch" over LLDP.
func relayEvidence(ctx context.Context, q querier, id string) (bool, error) {
	list, err := json.Marshal(relayKinds)
	if err != nil {
		return false, fmt.Errorf("inventory: read a device's own statements: %w", err)
	}
	var n int
	err = q.QueryRowContext(ctx, `SELECT count(*) FROM inv_observation WHERE asset_id = ?1 AND field = 'kind'
		AND value IN (SELECT value FROM json_each(?2)) AND (source IN ('manual', 'snmp') OR source = 'passive' AND confidence > ?3)`,
		id, string(list), observe.WindowsHintConfidence).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("inventory: read a device's own statements: %w", err)
	}
	return n > 0, nil
}

// dropRelayedNames deletes the browse names a switch or router got as a relay of a computer's announcements, with the OS and the type
// the same announcement wrote on it (INV-72), and folds each such device again. The sensor refuses such copies now (sensor-passive
// INV-16); this removes the ones it took before. Part of the job passive-kind-prune, so it runs at start and every 6 hours. A person's
// name is never touched (source manual); a row heard again since the list was read stays; a device whose scanning the change would make
// less careful keeps its rows (INV-8). One transaction per device, an audit row when its name changed.
func (s *Service) dropRelayedNames(ctx context.Context) error { return s.dropRelayedNamesOf(ctx, "") }

// relayCheckEvery is how often one browse name is checked for a relay's copy after the sensor wrote it: a burst of announcements (a PC
// announces every 12 minutes, the sensor sends the same row at most every 15) is one check.
const relayCheckEvery = time.Minute

// checkRelayedNames runs after a batch of observations is stored (Record, only when the write committed): each browse name the batch holds (a computer's announcement)
// is checked at once for a copy a relay holds (dropRelayedNamesOf), at most every relayCheckEvery per name (a check that failed
// takes no slot), so the switch loses the
// name when the computer announces it, not at the job's next run. A failure is logged: the batch is stored either way, and the job
// passive-kind-prune sweeps every name at start and every 6 hours.
func (s *Service) checkRelayedNames(ctx context.Context, batch []cleanObs) {
	now := s.clock()
	var names []string
	s.relayMu.Lock()
	for _, c := range batch {
		if c.field != string(observe.Hostname) || c.source != string(observe.Passive) || c.conf != observe.BrowseConfidence || slices.Contains(names, c.value) {
			continue
		}
		if at, ok := s.relayAt[c.value]; ok && now.Sub(at) < relayCheckEvery && !now.Before(at) {
			continue
		}
		names = append(names, c.value)
	}
	s.relayMu.Unlock()
	for _, n := range names {
		if err := s.dropRelayedNamesOf(ctx, n); err != nil {
			if ctx.Err() == nil {
				s.log.WarnContext(ctx, "inventory: checking a computer's name for a relay's copy failed; the next sweep checks it", "error", err)
			}
			continue // the name's slot stays free: its next write checks it
		}
		s.relayMu.Lock()
		if s.relayAt == nil || len(s.relayAt) > 4096 { // a bound: a name not checked within the minute needs no entry
			s.relayAt = map[string]time.Time{}
		}
		s.relayAt[n] = now
		s.relayMu.Unlock()
	}
}

// dropRelayedNamesOf is dropRelayedNames for one name ("" for every one).
func (s *Service) dropRelayedNamesOf(ctx context.Context, value string) error {
	found, err := relayedNames(ctx, s.db.Reader(), value)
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
