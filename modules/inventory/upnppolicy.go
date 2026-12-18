package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The policy of the UPnP description reads (sensor-active INV-47): which device the box may ask for the description its root device
// announced, and the device of a card. The reading of the answer is upnpdesc.go's.

// UPnPSettle is how long a device of unknown kind waits in the inventory before its description may be asked: the passive sources
// (DHCP, mDNS, LLDP, WS-Discovery) usually give the kind within minutes, and a kind that is fragile then stops the request.
const UPnPSettle = 30 * time.Minute

// UPnPDecision is the answer of UPnPPolicy: whether the box may ask the device for its UPnP description now, else why not, with the
// device's card and address of the same read.
type UPnPDecision struct {
	Allowed bool
	// Reason: "" when allowed; "settling" (kind unknown, under UPnPSettle in the inventory) and "suggestions_off" are waits (the request
	// may come later); every other is the scope's reason (box, ignored, no_ip, not_local, excluded, turned_off, by_hand,
	// address_doubt, agent_address) or "fragile", "never", "no_card".
	Reason string
	MAC    string
	IP     netip.Addr
}

// UPnPPolicy decides whether sensor-active may ask a device for its UPnP description: a device known by its card, with a local address
// that is not the box's or a decoy's, not ignored, not excluded, whose network scan no person turned off or set to never, not added by
// hand (unless a person turned its network scan on), whose address is not in doubt, and that is not fragile (a person's mark, or a
// kind of the fragile kinds). A device of unknown kind waits UPnPSettle in the inventory. Suggestions off refuse it (nothing would
// read the answer). The LAN ranges, the active-scanning switch and the scan window do not apply: the request follows the device's
// own announcement on the box's own network (sensor-active INV-3's discovery exception).
func (s *Service) UPnPPolicy(ctx context.Context, assetID string) (UPnPDecision, error) {
	f, st, err := s.scanFacts(ctx, assetID)
	if err != nil {
		return UPnPDecision{}, err
	}
	box, err := s.BoxIPs(ctx)
	if err != nil {
		return UPnPDecision{}, err
	}
	var mac sql.NullString
	var first string
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT mac, first_seen FROM inv_asset WHERE id = ?`, assetID).Scan(&mac, &first); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UPnPDecision{}, ErrNotFound
		}
		return UPnPDecision{}, fmt.Errorf("inventory: read device: %w", err)
	}
	on, err := s.recogEnabled(ctx, s.db.Reader())
	if err != nil {
		return UPnPDecision{}, err
	}
	d := decideUPnP(f, st, box, mac.String, first, on, store.FormatTS(s.clock().UTC().Add(-UPnPSettle)))
	return d, nil
}

// decideUPnP is UPnPPolicy's rule over the device row: settled is the first_seen a device of unknown kind must be at or before.
func decideUPnP(f scanFacts, st Settings, box []netip.Addr, mac, firstSeen string, suggestions bool, settled string) UPnPDecision {
	d := UPnPDecision{MAC: mac, IP: f.addr}
	sc := ScopeOf(f, st, box)
	switch sc.Reason {
	case ScopeInsideNetwork, ScopeIncluded, ScopeIncludedInside, ScopeOutside:
	default:
		d.Reason = sc.Reason // the box, ignored, no or a non-local address, excluded, turned off, by hand, in doubt
		return d
	}
	switch {
	case mac == "":
		d.Reason = "no_card"
	case f.fragile:
		d.Reason = "fragile"
	case f.regular == "never":
		d.Reason = "never"
	case f.kind == "unknown" && firstSeen > settled:
		d.Reason = "settling"
	case !suggestions:
		d.Reason = "suggestions_off"
	default:
		d.Allowed = true
	}
	return d
}

// DeviceOfCard is the device that has the card mac (its own card, or one of its cards), and the address the inventory bound to that
// card: the device's address for its own card, the card's address for another. "" when no device has the card; the box is none.
func (s *Service) DeviceOfCard(ctx context.Context, mac string) (string, netip.Addr, error) {
	m, ok := normMAC(mac)
	if !ok {
		return "", netip.Addr{}, nil
	}
	var id string
	var ip sql.NullString
	err := s.db.Reader().QueryRowContext(ctx, `SELECT id, ip FROM inv_asset WHERE mac = ?1 AND is_box = 0
		UNION ALL SELECT aa.asset_id, aa.ip FROM inv_asset_address aa JOIN inv_asset a ON a.id = aa.asset_id
			WHERE aa.mac = ?1 AND a.is_box = 0 AND aa.ip IS NOT NULL AND (a.mac IS NULL OR a.mac <> ?1)
		LIMIT 1`, m).Scan(&id, &ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", netip.Addr{}, nil
	}
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("inventory: find the device of a card: %w", err)
	}
	var a netip.Addr
	if ip.Valid {
		a, _ = netip.ParseAddr(ip.String)
	}
	return id, a, nil
}
