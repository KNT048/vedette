package inventory

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// statedSpan is how long before a device's newest announcement of its OS an older one still counts: of the versions the device
// announced within it, the lowest is the one matching reads. The sensor sees a device's LLDP, CDP and MNDP frames every 30 to 60
// seconds, so a version the device still announces is always inside it.
const statedSpan = 24 * time.Hour

// announcedOS is the OS a device announces about itself on the network (LLDP, CDP, MNDP: source passive) that counts for matching,
// with when it last announced it ("" when none counts). It is the one reading of the announcement for both MatchInput (StatedOS,
// which findings compares) and the device's "os" software line (syncStatedOS):
//   - only a value that a row of content/catalog/network-os.json reads, whose version that row's scheme orders, and whose row names
//     the maker of mac among its card_ouis (mac: the card a sighting confirmed at the device's address, inv_asset.ip_mac; "" never
//     counts: a frame names any MAC it likes);
//   - of those, the values announced within statedSpan of the newest one; the window follows the device's own announcements, not the
//     clock, so a sensor that stops does not make the device's OS (and its findings) disappear a day later;
//   - of the row the device has announced longest (the earliest first_seen: another OS of the same maker, forged from now on, does
//     not displace it while the real one is still announced), the lowest version. A frame forged with a newer version therefore
//     closes no finding while the device still announces its real one; a real upgrade counts once the older version has not been
//     announced for statedSpan; a forged older version opens findings (the side Vedette errs on). Two versions the scheme does not
//     order against each other (two Junos trains of one release) keep the one announced first.
//
// SNMP is not read here: the device's answer to Vedette's own SNMP read always wins (SNMPOS, syncStatedOS).
func announcedOS(ctx context.Context, q querier, id, mac string) (v, at string, err error) {
	if mac == "" {
		return "", "", nil
	}
	rows, err := q.QueryContext(ctx, `SELECT value, seen_at FROM inv_observation WHERE asset_id = ? AND field = 'os' AND source = 'passive'
		ORDER BY ifnull(first_seen, seen_at), id`, id)
	if err != nil {
		return "", "", fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	type announced struct {
		st            productid.Statement
		value, seenAt string
	}
	var list []announced
	newest := ""
	for rows.Next() {
		var a announced
		if err := rows.Scan(&a.value, &a.seenAt); err != nil {
			_ = rows.Close()
			return "", "", fmt.Errorf("inventory: read the announced OS: %w", err)
		}
		st, ok := productid.ReadStatement(a.value)
		if !ok || !st.Orderable() || !st.OnCard(mac) {
			continue
		}
		a.st = st
		list = append(list, a)
		newest = max(newest, a.seenAt)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return "", "", fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	if len(list) == 0 {
		return "", "", nil
	}
	t, err := time.Parse(time.RFC3339Nano, newest)
	if err != nil {
		return "", "", fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	from := store.FormatTS(t.Add(-statedSpan))
	var best *announced
	for i := range list {
		a := &list[i]
		if a.seenAt < from {
			continue
		}
		if best == nil {
			best = a // the row announced longest
			continue
		}
		if c, ok := a.st.Compare(best.st); ok && c < 0 {
			best = a
		}
	}
	return best.value, best.seenAt, nil
}
