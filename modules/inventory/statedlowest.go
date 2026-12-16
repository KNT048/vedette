package inventory

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// statedSpan is how long before a device's newest announcement of its OS an older one still counts: of the versions the device
// announced within it, the lowest of each OS is the one matching reads. The sensor sees a device's LLDP, CDP and MNDP frames every 30
// to 60 seconds, so a version the device still announces is always inside it.
const statedSpan = 24 * time.Hour

// AnnouncedOS is one OS a device announces about itself on the network that counts for matching (announcedOS): the text a row of
// content/catalog/network-os.json reads ("JUNOS 15.1R7.9") and when the device last announced that version (RFC 3339).
type AnnouncedOS struct {
	OS, At string
}

// announcedOS is what a device announces about itself on the network (LLDP, CDP, MNDP: source passive) that counts for matching: one
// entry per OS (readAnnounced). It is the one reading of the announcements for both MatchInput (StatedOS, which findings compares) and
// the device's "os" software lines (syncStatedOS). SNMP is not read here: the device's answer to Vedette's own SNMP read always wins
// (SNMPOS, syncStatedOS).
func announcedOS(ctx context.Context, q querier, id, mac string) ([]AnnouncedOS, error) {
	st, err := readAnnounced(ctx, q, id, mac)
	return st.entries, err
}

// announced is one statement of a device's OS with the text it was read from and when.
type announced struct {
	st            productid.Statement
	value, seenAt string
}

// announcedState is a device's announcements as they count (readAnnounced): its entries, and while it is guarded the floor of each OS.
type announcedState struct {
	entries []AnnouncedOS
	guarded bool
	floors  map[string]announced // group → its floor (guarded only)
}

// readAnnounced reads what counts of a device's announcements. A frame can name any MAC and say anything, and a forged frame cannot be
// told from a real one, so an announcement may only add what is checked, never take away a line, a version or a CVE another
// announcement supports:
//   - only a value that a row of content/catalog/network-os.json reads, whose version that row's scheme orders, and whose row names the
//     maker of mac among its card_ouis (mac: the card a sighting confirmed at the device's address, inv_asset.ip_mac) counts;
//   - the window: the values announced within statedSpan of the newest one that counts (or of the sensor's newest refusal, below). It
//     follows the device's own announcements, not the clock, so a sensor that stops does not make the device's OS disappear a day later;
//   - every OS (productid Statement.Group: the product, and for Junos the train) with a value in the window is an entry, at the lowest
//     version of it in the window. A forged other OS adds an entry (more findings), never replaces the real one; a forged newer
//     version closes nothing while the device still announces its real one; a real upgrade counts once the older version has not been
//     announced for statedSpan; a forged older version opens findings (the side Vedette errs on);
//   - a device whose confirmed card is gone (mac "": its address moved, or another card answered there for a moment) keeps the lines
//     its announcements hold until they have not been announced for statedSpan before its newest announcement: losing the card
//     alone removes nothing;
//   - guarded: while the sensor refused an OS value of the device in the window (inv_asset.os_refused_at: more new values than its
//     budget, so the device's real one may be among those dropped), each OS of a floor or a line keeps the lowest of its floor, its
//     line and the window's lowest, and does not go; an OS with neither (first seen while guarded) makes no line. The floors are kept
//     on the device (inv_os_floor, keepFloors), read before the card, so a person's OS set and cleared, the address moving to another
//     card for a moment, or a join (which keeps the lower floor) never lets a forged higher version in. The floors go when the guard
//     lapses.
func readAnnounced(ctx context.Context, q querier, id, mac string) (announcedState, error) {
	var refused sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT os_refused_at FROM inv_asset WHERE id = ?`, id).Scan(&refused); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	floors, err := osFloors(ctx, q, id)
	if err != nil {
		return announcedState{}, err
	}
	held, err := heldAnnouncements(ctx, q, id)
	if err != nil {
		return announcedState{}, err
	}
	rows, err := q.QueryContext(ctx, `SELECT value, seen_at FROM inv_observation WHERE asset_id = ? AND field = 'os' AND source = 'passive'
		ORDER BY ifnull(first_seen, seen_at), id`, id)
	if err != nil {
		return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	var list []announced // the values that count
	newest, newestAny := refused.String, refused.String
	for rows.Next() {
		var a announced
		if err := rows.Scan(&a.value, &a.seenAt); err != nil {
			_ = rows.Close()
			return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
		}
		newestAny = max(newestAny, a.seenAt)
		st, ok := productid.ReadStatement(a.value)
		if !ok || !st.Orderable() || mac == "" || !st.OnCard(mac) {
			continue
		}
		a.st = st
		list = append(list, a)
		newest = max(newest, a.seenAt)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	lowest := map[string]announced{} // group → its lowest value in the window
	lower := func(m map[string]announced, a announced) {
		g := a.st.Group()
		if b, ok := m[g]; !ok {
			m[g] = a
		} else if c, ok := a.st.Compare(b.st); ok && c < 0 {
			m[g] = a
		}
	}
	from := ""
	if newest != "" {
		t, err := time.Parse(time.RFC3339Nano, newest)
		if err != nil {
			return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
		}
		from = store.FormatTS(t.Add(-statedSpan))
	}
	for _, a := range list {
		if a.seenAt >= from {
			lower(lowest, a)
		}
	}
	if mac == "" { // the card is gone, not the OS: what the lines hold stays until it ages out of the device's announcements
		keepFrom := ""
		if t, err := time.Parse(time.RFC3339Nano, newestAny); err == nil {
			keepFrom = store.FormatTS(t.Add(-statedSpan))
		}
		for _, h := range held {
			if h.seenAt >= keepFrom {
				lower(lowest, h)
			}
		}
	}
	st := announcedState{guarded: refused.Valid && from != "" && refused.String >= from}
	if st.guarded {
		st.floors = map[string]announced{}
		for _, f := range floors {
			lower(st.floors, f)
		}
		for _, h := range held {
			lower(st.floors, h)
		}
		for g, a := range lowest {
			if _, ok := st.floors[g]; ok { // an OS first seen while guarded makes no line
				lower(st.floors, a)
			}
		}
		lowest = st.floors
	}
	for _, g := range slices.Sorted(maps.Keys(lowest)) {
		st.entries = append(st.entries, AnnouncedOS{OS: lowest[g].value, At: lowest[g].seenAt})
	}
	return st, nil
}

// osFloors are the floors kept on the device (inv_os_floor), each as a statement.
func osFloors(ctx context.Context, q querier, id string) ([]announced, error) {
	rows, err := q.QueryContext(ctx, `SELECT os, set_at FROM inv_os_floor WHERE asset_id = ? ORDER BY grp`, id)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the OS floors: %w", err)
	}
	var out []announced
	for rows.Next() {
		var a announced
		if err := rows.Scan(&a.value, &a.seenAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the OS floors: %w", err)
		}
		if st, ok := productid.ReadStatement(a.value); ok && st.Orderable() {
			a.st = st
			out = append(out, a)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the OS floors: %w", err)
	}
	return out, nil
}

// keepFloors writes the floors of a guarded device's announcements (readAnnounced), or clears them when it is not guarded.
func keepFloors(ctx context.Context, tx *sql.Tx, id string, st announcedState, now string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_os_floor WHERE asset_id = ?`, id); err != nil {
		return fmt.Errorf("inventory: keep the OS floors: %w", err)
	}
	if !st.guarded {
		return nil
	}
	for _, g := range slices.Sorted(maps.Keys(st.floors)) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_os_floor (asset_id, grp, os, set_at) VALUES (?, ?, ?, ?)`, id, g, st.floors[g].value, now); err != nil {
			return fmt.Errorf("inventory: keep the OS floors: %w", err)
		}
	}
	return nil
}

// joinFloors gives device into the refusal time and the floors of device from, which joins it: the later refusal, the lower floor
// of each OS, so a join never lifts a guarded device's floor.
func joinFloors(ctx context.Context, tx *sql.Tx, from, into string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET os_refused_at = NULLIF(max(coalesce(os_refused_at, ''),
		coalesce((SELECT os_refused_at FROM inv_asset WHERE id = ?2), '')), '') WHERE id = ?1`, into, from); err != nil {
		return fmt.Errorf("inventory: join the OS floors: %w", err)
	}
	a, err := osFloors(ctx, tx, into)
	if err != nil {
		return err
	}
	b, err := osFloors(ctx, tx, from)
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	floors := map[string]announced{}
	for _, f := range slices.Concat(a, b) {
		g := f.st.Group()
		if c, ok := floors[g]; !ok {
			floors[g] = f
		} else if o, ok := f.st.Compare(c.st); ok && o < 0 {
			floors[g] = f
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_os_floor WHERE asset_id IN (?, ?)`, into, from); err != nil {
		return fmt.Errorf("inventory: join the OS floors: %w", err)
	}
	for _, g := range slices.Sorted(maps.Keys(floors)) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_os_floor (asset_id, grp, os, set_at) VALUES (?, ?, ?, ?)`, into, g, floors[g].value, floors[g].seenAt); err != nil {
			return fmt.Errorf("inventory: join the OS floors: %w", err)
		}
	}
	return nil
}

// heldAnnouncements are the OSes the device's "os" lines hold from its announcements (readings of source passive, instance os, written
// by syncStatedOS), each with a text its row reads and when it was last read.
func heldAnnouncements(ctx context.Context, q querier, id string) ([]announced, error) {
	rows, err := q.QueryContext(ctx, `SELECT w.product_key, ifnull(r.version, ''), r.seen_at FROM inv_software_reading r JOIN inv_software w ON w.id = r.software_id
		WHERE w.asset_id = ? AND (r.instance = ?2 OR r.instance LIKE ?2 || ' %') AND r.source = 'passive'`, id, instanceOS)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the announced OS lines: %w", err)
	}
	var out []announced
	for rows.Next() {
		var key, version, at string
		if err := rows.Scan(&key, &version, &at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the announced OS lines: %w", err)
		}
		if st, text, ok := productid.StatementOf(key, version); ok && st.Orderable() {
			out = append(out, announced{st: st, value: text, seenAt: at})
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the announced OS lines: %w", err)
	}
	slices.SortFunc(out, func(a, b announced) int { return cmp.Compare(a.value, b.value) })
	return out, nil
}

// announcedText is what the matcher's view of a device keeps of its announcements (matchView): a change of any entry matches the
// device again.
func announcedText(list []AnnouncedOS) string {
	var b strings.Builder
	for _, a := range list {
		b.WriteString(a.OS)
		b.WriteByte('\x1f')
	}
	return b.String()
}

// refusedAt is the device a refusal mark (observe.Refused) is about: the device the MAC is the card of (its MAC, one of its other
// addresses, or the chassis MAC a join left on it), "" when none. A mark never makes a device: the sensor refuses values only of a
// MAC whose earlier values it passed on.
func refusedAt(ctx context.Context, tx *sql.Tx, c cleanObs) (string, error) {
	var id string
	switch err := tx.QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE mac = ?`, c.mac).Scan(&id); {
	case err == nil:
		return id, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", fmt.Errorf("inventory: find device by MAC: %w", err)
	}
	if x, ok, err := extraByMAC(ctx, tx, c.mac); err != nil || ok {
		return x.assetID, err
	}
	return chassisOwner(ctx, tx, c.mac)
}
