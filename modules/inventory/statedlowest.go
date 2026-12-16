package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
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
//   - the window: the values announced within statedSpan of the newest one. It follows the device's own announcements, not the
//     clock, so a sensor that stops does not make the device's OS (and its findings) disappear a day later;
//   - which OS: the values fall into groups (productid Statement.Group: the row, and for Junos the train), each one OS. A group
//     counts only with a value in the window, and not while the device announces, in the window, an OS the row must not be taken
//     for (ruled_out_by: Junos OS Evolved). Of those, the group of the device's "os" line (the OS already counted: kept while the
//     device still announces it, so frames of another OS of the same maker, forged from any time on, do not displace it), else the
//     group announced first (the earliest first_seen of any of its values the series still holds, inside the window or not);
//   - of that group, the lowest version in the window. A frame forged with a newer version therefore closes no finding while the
//     device still announces its real one; a real upgrade counts once the older version has not been announced for statedSpan; a
//     forged older version opens findings (the side Vedette errs on).
//
// SNMP is not read here: the device's answer to Vedette's own SNMP read always wins (SNMPOS, syncStatedOS).
func announcedOS(ctx context.Context, q querier, id, mac string) (v, at string, err error) {
	if mac == "" {
		return "", "", nil
	}
	rows, err := q.QueryContext(ctx, `SELECT value, seen_at, ifnull(first_seen, seen_at) FROM inv_observation WHERE asset_id = ? AND field = 'os'
		AND source = 'passive' ORDER BY ifnull(first_seen, seen_at), id`, id)
	if err != nil {
		return "", "", fmt.Errorf("inventory: read the announced OS: %w", err)
	}
	type announced struct {
		st                       productid.Statement
		group                    string
		value, seenAt, firstSeen string
	}
	var all, list []announced // every passive OS of the device; the ones that count
	newest := ""
	for rows.Next() {
		var a announced
		if err := rows.Scan(&a.value, &a.seenAt, &a.firstSeen); err != nil {
			_ = rows.Close()
			return "", "", fmt.Errorf("inventory: read the announced OS: %w", err)
		}
		all = append(all, a)
		st, ok := productid.ReadStatement(a.value)
		if !ok || !st.Orderable() || !st.OnCard(mac) {
			continue
		}
		a.st, a.group = st, st.Group()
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
	held, err := heldOSGroup(ctx, q, id)
	if err != nil {
		return "", "", err
	}
	type group struct {
		first string       // the earliest first_seen of its values
		in    []*announced // its values in the window, in first_seen order
	}
	groups := map[string]*group{}
	for i := range list {
		a := &list[i]
		g := groups[a.group]
		if g == nil {
			g = &group{first: a.firstSeen}
			groups[a.group] = g
		}
		g.first = min(g.first, a.firstSeen)
		if a.seenAt >= from {
			g.in = append(g.in, a)
		}
	}
	counts := func(name string) bool {
		g := groups[name]
		if g == nil || len(g.in) == 0 {
			return false
		}
		return !slices.ContainsFunc(all, func(o announced) bool { return o.seenAt >= from && g.in[0].st.RuledOutBy(o.value) })
	}
	pick := ""
	if counts(held) {
		pick = held
	} else {
		for _, name := range slices.Sorted(maps.Keys(groups)) {
			if counts(name) && (pick == "" || groups[name].first < groups[pick].first) {
				pick = name
			}
		}
	}
	if pick == "" {
		return "", "", nil
	}
	best := groups[pick].in[0]
	for _, a := range groups[pick].in[1:] {
		if c, ok := a.st.Compare(best.st); ok && c < 0 {
			best = a
		}
	}
	return best.value, best.seenAt, nil
}

// heldOSGroup is the group (productid Statement.Group) of the OS the device's "os" line holds from its announcement (a reading of
// source passive, instance os, syncStatedOS), "" when it holds none.
func heldOSGroup(ctx context.Context, q querier, id string) (string, error) {
	var key, version string
	err := q.QueryRowContext(ctx, `SELECT w.product_key, ifnull(r.version, '') FROM inv_software_reading r JOIN inv_software w ON w.id = r.software_id
		WHERE w.asset_id = ? AND r.instance = ? AND r.source = 'passive' LIMIT 1`, id, instanceOS).Scan(&key, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inventory: read the announced OS line: %w", err)
	}
	g, _ := productid.GroupOf(key, version)
	return g, nil
}
