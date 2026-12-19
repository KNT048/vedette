package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
)

// The policy of the UPnP description reads (sensor-active INV-47): which device the box may ask for the description its root device
// announced, and the device of a card. The reading of the answer is upnpdesc.go's.

// UPnPDecision is the answer of UPnPPolicy: whether the box may ask the device for its UPnP description now, else why not, with the
// device's card and address of the same read.
type UPnPDecision struct {
	Allowed bool
	// Reason: "" when allowed; "suggestions_off" is a wait (the request may come later); every other is the scope's reason (box,
	// ignored, no_ip, not_local, excluded, turned_off, address_doubt, agent_address) or "never", "no_card", "ask_off", "not_printer".
	Reason string
	MAC    string
	IP     netip.Addr
}

// UPnPPolicy decides whether sensor-active may ask a device for its UPnP description: AskPolicy with reader upnp (INV-70). Reading a
// device's firmware is no scan: a fragile device and one of unknown kind are read too, at most once a day, unless an admin turned it off
// for the device. The request follows the device's own announcement on the box's own network (sensor-active INV-3's exception).
func (s *Service) UPnPPolicy(ctx context.Context, assetID string) (UPnPDecision, error) {
	d, err := s.AskPolicy(ctx, assetID, ReaderUPnP)
	return UPnPDecision(d), err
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
