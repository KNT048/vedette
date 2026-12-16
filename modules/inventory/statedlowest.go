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
// entry per OS, and disputed when no announcement may rule other systems out for the device. It is the one reading of the
// announcements for both MatchInput (StatedOS, which findings compares) and the device's "os" software lines (syncStatedOS). A frame
// can name any MAC and say anything, and a forged frame cannot be told from a real one, so an announcement may only add what is
// checked, never take away a line, a version or a CVE another announcement supports:
//   - only a value that a row of network-os.json reads, whose version that row's scheme orders, and whose row names the maker of mac
//     among its card_ouis (mac: the card a sighting confirmed at the device's address, inv_asset.ip_mac; "" never counts);
//   - the window: the values announced within statedSpan of the newest one (or of the sensor's newest refusal, below). It follows
//     the device's own announcements, not the clock, so a sensor that stops does not make the device's OS disappear a day later;
//   - every OS (productid Statement.Group: the row, and for Junos the train) with a value in the window is an entry, at the lowest
//     version of it in the window. A forged other OS adds an entry (more findings), never replaces the real one; a forged newer
//     version closes nothing while the device still announces its real one; a real upgrade counts once the older version has not been
//     announced for statedSpan; a forged older version opens findings (the side Vedette errs on);
//   - while the sensor refused an OS value of the device inside the window (inv_asset.os_refused_at: more new values than its budget,
//     so the device's real one may have been dropped), an OS the device's "os" line holds keeps its version or goes down, never up,
//     and is never removed;
//   - disputed: more than one entry, a value in the window an entry's row must not be taken for (ruled_out_by: Junos OS Evolved),
//     or a refusal in the window. Findings lets an announcement rule other systems out (closed_platform) only when it is not.
//
// SNMP is not read here: the device's answer to Vedette's own SNMP read always wins (SNMPOS, syncStatedOS).
func announcedOS(ctx context.Context, q querier, id, mac string) (out []AnnouncedOS, disputed bool, err error) {
	if mac == "" {
		return nil, false, nil
	}
	var refused sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT os_refused_at FROM inv_asset WHERE id = ?`, id).Scan(&refused); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	rows, err := q.QueryContext(ctx, `SELECT value, seen_at FROM inv_observation WHERE asset_id = ? AND field = 'os' AND source = 'passive'
		ORDER BY ifnull(first_seen, seen_at), id`, id)
	if err != nil {
		return nil, false, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	type announced struct {
		st            productid.Statement
		value, seenAt string
	}
	var all, list []announced // every passive OS of the device; the ones that count
	newest := refused.String
	for rows.Next() {
		var a announced
		if err := rows.Scan(&a.value, &a.seenAt); err != nil {
			_ = rows.Close()
			return nil, false, fmt.Errorf("inventory: read the announced OS: %w", err)
		}
		all = append(all, a)
		st, ok := productid.ReadStatement(a.value)
		if !ok || !st.Orderable() || !st.OnCard(mac) {
			continue
		}
		a.st = st
		list = append(list, a)
		newest = max(newest, a.seenAt)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, false, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	if newest == "" {
		return nil, false, nil
	}
	t, err := time.Parse(time.RFC3339Nano, newest)
	if err != nil {
		return nil, false, fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	from := store.FormatTS(t.Add(-statedSpan))
	lowest := map[string]announced{} // group → its lowest value in the window
	for _, a := range list {
		if a.seenAt < from {
			continue
		}
		g := a.st.Group()
		if b, ok := lowest[g]; !ok {
			lowest[g] = a
		} else if c, ok := a.st.Compare(b.st); ok && c < 0 {
			lowest[g] = a
		}
	}
	guarded := refused.Valid && refused.String >= from
	if guarded { // the sensor dropped an OS value of the device lately: what its lines hold may only stay or go down
		held, err := heldAnnouncements(ctx, q, id)
		if err != nil {
			return nil, false, err
		}
		for _, h := range held {
			g := h.st.Group()
			if a, ok := lowest[g]; ok {
				if c, ok := a.st.Compare(h.st); !ok || c <= 0 {
					continue // the window's lowest is the held version or below it
				}
			}
			lowest[g] = announced(h)
		}
	}
	for _, g := range slices.Sorted(maps.Keys(lowest)) {
		out = append(out, AnnouncedOS{OS: lowest[g].value, At: lowest[g].seenAt})
	}
	disputed = len(out) > 1 || guarded || slices.ContainsFunc(all, func(o announced) bool {
		if o.seenAt < from {
			return false
		}
		for _, a := range lowest {
			if a.st.RuledOutBy(o.value) {
				return true
			}
		}
		return false
	})
	return out, disputed, nil
}

// heldAnnouncement is an OS a device's "os" line holds from its announcements, as a statement (productid StatementOf).
type heldAnnouncement struct {
	st            productid.Statement
	value, seenAt string
}

// heldAnnouncements are the OSes the device's "os" lines hold from its announcements (readings of source passive, instance os, written
// by syncStatedOS), each with a text its row reads and when it was last read.
func heldAnnouncements(ctx context.Context, q querier, id string) ([]heldAnnouncement, error) {
	rows, err := q.QueryContext(ctx, `SELECT w.product_key, ifnull(r.version, ''), r.seen_at FROM inv_software_reading r JOIN inv_software w ON w.id = r.software_id
		WHERE w.asset_id = ? AND (r.instance = ?2 OR r.instance LIKE ?2 || ' %') AND r.source = 'passive'`, id, instanceOS)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the announced OS lines: %w", err)
	}
	var out []heldAnnouncement
	for rows.Next() {
		var key, version, at string
		if err := rows.Scan(&key, &version, &at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the announced OS lines: %w", err)
		}
		if st, text, ok := productid.StatementOf(key, version); ok && st.Orderable() {
			out = append(out, heldAnnouncement{st: st, value: text, seenAt: at})
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the announced OS lines: %w", err)
	}
	slices.SortFunc(out, func(a, b heldAnnouncement) int { return cmp.Compare(a.value, b.value) })
	return out, nil
}

// announcedText is what the matcher's view of a device keeps of its announcements (matchView): a change of any entry or of disputed
// matches the device again.
func announcedText(list []AnnouncedOS, disputed bool) string {
	var b strings.Builder
	for _, a := range list {
		b.WriteString(a.OS)
		b.WriteByte('\x1f')
	}
	if disputed {
		b.WriteString("disputed")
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
