package inventory

import (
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

// announcedState is a device's announcements as they count (readAnnounced): its entries and, by OS group, the floors they make.
type announcedState struct {
	entries []AnnouncedOS
	floors  map[string]announced
}

// readAnnounced reads what counts of a device's announcements. One invariant: the floors (inv_os_floor) are the device's last checked
// set of announced OSes, written at every sync from announcements only (keepFloors, never from a line, and never touched by a person's
// OS, SNMP or an agent winning the line), and the entries (and so the "os" lines) are a projection of the floors and the window. A
// frame can name any MAC and say anything, and a forged frame cannot be told from a real one, so an announcement may only add what is
// checked, never take away a line, a version or a CVE another announcement supports:
//   - a value counts when a row of content/catalog/network-os.json reads it, the row's scheme orders its version, and the row names
//     the maker of mac among its card_ouis (mac: the card a sighting confirmed at the device's address, inv_asset.ip_mac);
//   - the window: the values that count announced within statedSpan of the newest one (or of the sensor's newest refusal, below). It
//     follows the device's own announcements, not the clock, so a sensor that stops does not make the device's OS disappear a day later;
//   - an OS (productid Statement.Group: the product, and for Junos the train) whose card counts is, unguarded, its lowest version in
//     the window, its floor included while the floor's own time is in the window (a flood of new values prunes the row a floor came
//     from, never the floor), and goes when it has left the window. A forged other OS adds an entry (more findings), never replaces the real one; a
//     forged newer version closes nothing while the device still announces its real one; a real upgrade counts once the older version
//     has not been announced for statedSpan; a forged older version opens findings (the side Vedette errs on);
//   - guarded, while the sensor refused an OS value of the device in the window (inv_asset.os_refused_at: more new values than its
//     budget, so the device's real one may be among those dropped): an OS with a floor is the lower of its floor and its window's
//     lowest, and never goes; an OS with no floor (first seen while guarded) makes no entry, and the device asks what it runs;
//   - an OS whose card does not count now (the confirmed card is gone, or it is the device's but not that OS vendor's) is its floor,
//     frozen: no new announcement of it counts, and it does not age, until the card counts again or the device goes. A stale low
//     version is the side Vedette errs on.
func readAnnounced(ctx context.Context, q querier, id, mac string) (announcedState, error) {
	var refused sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT os_refused_at FROM inv_asset WHERE id = ?`, id).Scan(&refused); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	stored, err := osFloors(ctx, q, id)
	if err != nil {
		return announcedState{}, err
	}
	maker, model, err := makerModel(ctx, q, id)
	if err != nil {
		return announcedState{}, err
	}
	counts := func(st productid.Statement) bool { return mac != "" && st.OnCard(mac) }
	rows, err := q.QueryContext(ctx, `SELECT value, seen_at FROM inv_observation WHERE asset_id = ? AND field = 'os' AND source = 'passive'
		ORDER BY ifnull(first_seen, seen_at), id`, id)
	if err != nil {
		return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	var list []announced // the values that count
	newest := refused.String
	for rows.Next() {
		var a announced
		if err := rows.Scan(&a.value, &a.seenAt); err != nil {
			_ = rows.Close()
			return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
		}
		st, ok := productid.ReadStatementFor(maker, model, a.value)
		if !ok || !st.Orderable() || !counts(st) {
			continue
		}
		a.st = st
		list = append(list, a)
		newest = max(newest, a.seenAt)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	from := ""
	if newest != "" {
		t, err := time.Parse(time.RFC3339Nano, newest)
		if err != nil {
			return announcedState{}, fmt.Errorf("inventory: read the announced OS: %w", err)
		}
		from = store.FormatTS(t.Add(-statedSpan))
	}
	lowest, floors := map[string]announced{}, map[string]announced{}
	for _, a := range list {
		if a.seenAt >= from {
			lowerOf(lowest, a)
		}
	}
	for _, f := range stored {
		lowerOf(floors, f)
	}
	guarded := refused.Valid && from != "" && refused.String >= from
	out := map[string]announced{}
	for g, f := range floors {
		// frozen while its card does not count; kept while guarded; unguarded, until its own last announcement leaves the window (the
		// row it came from may be pruned already: the newest 32 of each value per device)
		if !counts(f.st) || guarded || from != "" && f.seenAt >= from {
			out[g] = f
		}
	}
	for g, a := range lowest {
		f, floor := floors[g]
		switch {
		case !guarded: // the window's lowest, or the floor when it is lower (window first: a tie keeps the window's newer time)
			kept, ok := out[g]
			out[g] = a
			if ok {
				lowerOf(out, kept)
			}
		case floor: // guarded: the lower of the floor and the window, never higher
			out[g] = f
			lowerOf(out, a)
		}
	}
	st := announcedState{floors: out}
	for _, g := range slices.Sorted(maps.Keys(out)) {
		st.entries = append(st.entries, AnnouncedOS{OS: out[g].value, At: out[g].seenAt})
	}
	return st, nil
}

// lowerOf puts a in m under its group when the group has none yet or a is lower than what it has.
func lowerOf(m map[string]announced, a announced) {
	g := a.st.Group()
	if b, ok := m[g]; !ok {
		m[g] = a
	} else if c, ok := a.st.Compare(b.st); ok && c < 0 {
		m[g] = a
	}
}

// osFloors are the floors kept on the device (inv_os_floor), each as a statement.
func osFloors(ctx context.Context, q querier, id string) ([]announced, error) {
	maker, model, err := makerModel(ctx, q, id)
	if err != nil {
		return nil, err
	}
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
		if st, ok := productid.ReadStatementFor(maker, model, a.value); ok && st.Orderable() {
			a.st = st
			out = append(out, a)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the OS floors: %w", err)
	}
	return out, nil
}

// keepFloors writes the device's floors as readAnnounced made them (the projection the entries are): at every sync, whatever wins
// the device's "os" line.
func keepFloors(ctx context.Context, tx *sql.Tx, id string, st announcedState) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_os_floor WHERE asset_id = ?`, id); err != nil {
		return fmt.Errorf("inventory: keep the OS floors: %w", err)
	}
	for _, g := range slices.Sorted(maps.Keys(st.floors)) {
		f := st.floors[g]
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_os_floor (asset_id, grp, os, set_at) VALUES (?, ?, ?, ?)`, id, g, f.value, f.seenAt); err != nil {
			return fmt.Errorf("inventory: keep the OS floors: %w", err)
		}
	}
	return nil
}

// copyFloors gives device to the floors of device from whose OS the card split off (mac) vouches for, and from's refusal time when
// it got one: a device split off from one whose announcements were guarded stays guarded, and never takes an OS its card's maker
// does not make (frozen there for good: its card never counts for it). The device split from keeps its own; an OS it no longer
// announces goes at its next unguarded sync.
func copyFloors(ctx context.Context, tx *sql.Tx, from, to, mac string) error {
	floors, err := osFloors(ctx, tx, from)
	if err != nil {
		return err
	}
	n := 0
	for _, f := range floors {
		if mac == "" || !f.st.OnCard(mac) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO inv_os_floor (asset_id, grp, os, set_at) VALUES (?, ?, ?, ?)`, to, f.st.Group(), f.value, f.seenAt); err != nil {
			return fmt.Errorf("inventory: copy the OS floors: %w", err)
		}
		n++
	}
	if n == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET os_refused_at = (SELECT os_refused_at FROM inv_asset WHERE id = ?1) WHERE id = ?2`, from, to); err != nil {
		return fmt.Errorf("inventory: copy the OS floors: %w", err)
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
		lowerOf(floors, f)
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

// makerModel is the maker and the model of a device as its record gives them: the name its card or its own announcements gave
// (inv_asset.vendor) and the model it states. A statement no row of network-os.json reads is the maker's firmware
// (productid.ReadStatementFor): a device with no maker or no model states no firmware of its own, and the model is no part of the line.
func makerModel(ctx context.Context, q querier, id string) (maker, model string, err error) {
	var v, m sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT vendor, model FROM inv_asset WHERE id = ?`, id).Scan(&v, &m); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("inventory: read the device's maker and model: %w", err)
	}
	return v.String, m.String, nil
}
