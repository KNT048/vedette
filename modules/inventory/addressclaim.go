package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/knt048/vedette/content/oui"
	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/observe"
)

// An address a device states about itself (observe.SelfIP, observe.StatedIP, observe.IntendedIP; INV-63). Inventory knows one kind of address evidence
// besides these: a binding (an ARP reply or request, a DHCP acknowledgement, a scan, an agent), which moves an address to the MAC seen
// at it, from any other device. A claim is weaker by design, because any machine on the LAN can send one about any MAC and address:
//
//   - it never finds a device by its address and is never an attribute of the device (no observation, no column);
//   - it acts only on a device that has no main address: that device takes the address when no device holds it and it is a local
//     address (self: confirmed, the card at the address is the claiming MAC; stated: unconfirmed, no card), and a later binding at the
//     address takes it as from any device;
//   - on a device that has a main address, or when another device holds the address, it is evidence only: the join rules read a
//     self or stated claim (sameDevice rule (a): stated only; claimCard), never an intended one (an address a device is about to
//     take: a probe of an address another device holds is an address conflict between two machines), and the To review row says
//     why the device has no address (noAddresses).
//
// So a forged claim moves no address and confirms no card another device answers with: the vendor-card checks of matching read the
// card a sighting confirmed at the address (ip_mac, setIPMAC), never a claim.

// The kinds of inv_address_claim.
const (
	claimSelf     = "self"     // the device's own IP packet says it is at the address
	claimStated   = "stated"   // a frame states the address (LLDP management address, CDP address)
	claimIntended = "intended" // the address the device is about to take (ARP probe target, DHCP SELECTING): never read by a join
)

// addressClaimsPerDevice is how many claims one device keeps; the oldest (by last sighting) go first, so a MAC that states a new
// address every second cannot grow the table without limit.
const addressClaimsPerDevice = 16

// claim reports whether c is an address a device states about itself rather than an observation of a field.
func (c cleanObs) claim() bool { return observe.AddressField(observe.Field(c.field)) }

// claimedAddr parses the value of a claim: an address a host can hold (observe.ClaimableAddr, the sensor's rule too).
func claimedAddr(v string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(v)
	if err != nil || !observe.ClaimableAddr(a) {
		return netip.Addr{}, false
	}
	return a, true
}

// claimAddress stores the claim c of device id (inv_address_claim, at most addressClaimsPerDevice per device) and gives the device
// the address when it has none and the address is a free local one. A self claim confirms the address with the claiming MAC as its
// card (confirmIP); a stated or intended one leaves it unconfirmed. Never the box, never an address another device holds (no freeMainIP).
func (s *Service) claimAddress(ctx context.Context, tx *sql.Tx, id string, c cleanObs) error {
	kind := claimStated
	switch c.field {
	case string(observe.SelfIP):
		kind = claimSelf
	case string(observe.IntendedIP):
		kind = claimIntended
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_address_claim (asset_id, ip, kind, source, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (asset_id, ip, kind) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)`,
		id, c.value, kind, c.source, c.seenAt, c.seenAt); err != nil {
		return fmt.Errorf("inventory: record a claimed address: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inv_address_claim WHERE asset_id = ?1 AND (ip, kind) NOT IN
		(SELECT ip, kind FROM inv_address_claim WHERE asset_id = ?1 ORDER BY last_seen DESC, ip, kind LIMIT ?2)`, id, addressClaimsPerDevice); err != nil {
		return fmt.Errorf("inventory: prune the claimed addresses: %w", err)
	}
	ip := netip.MustParseAddr(c.value) // checkOne parsed it
	if !localnet.Addr(ip) {
		return nil // a public address a router states (its WAN side): recorded, never the device's address here
	}
	var cur sql.NullString
	var isBox bool
	if err := tx.QueryRowContext(ctx, `SELECT ip, is_box FROM inv_asset WHERE id = ?`, id).Scan(&cur, &isBox); err != nil {
		return fmt.Errorf("inventory: read device: %w", err)
	}
	if cur.Valid || isBox {
		return nil
	}
	if holder, err := addressHolder(ctx, tx, ip.String()); err != nil || holder != "" {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inv_asset SET ip = ?1, ip_confirmed_at = NULL, ip_agent_at = NULL WHERE id = ?2 AND ip IS NULL
		AND NOT EXISTS (SELECT 1 FROM inv_asset WHERE ip = ?1)`, ip.String(), id); err != nil {
		return fmt.Errorf("inventory: set the claimed address: %w", err)
	}
	if kind == claimSelf {
		return confirmIP(ctx, tx, id, ip, c.mac, c.source, c.seenAt)
	}
	return nil
}

// anchored reports whether mac is of device id's own block of MACs: it shares its first five bytes with the card a sighting confirmed
// at the device's address (ip_mac), with the device's MAC, or with a chassis mark a join left on it. Each of these has the maker of
// the device's own card (a chassis mark of rule (a) only when its maker is the confirmed card's: sameDevice), so a MAC that passes is
// never another maker's. A private MAC never does.
func anchored(ctx context.Context, q querier, id, mac string) (bool, error) {
	if len(mac) != 17 || localMAC(mac) {
		return false, nil
	}
	var ok bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM inv_asset WHERE id = ?1 AND (substr(ip_mac, 1, 14) = ?2 OR substr(mac, 1, 14) = ?2))
		OR EXISTS (SELECT 1 FROM inv_observation WHERE asset_id = ?1 AND field = 'mac' AND evidence = ?3 AND substr(value, 1, 14) = ?2)`,
		id, mac[:14], chassisEvidence).Scan(&ok); err != nil {
		return false, fmt.Errorf("inventory: read the device's cards: %w", err)
	}
	return ok, nil
}

// sameMaker reports whether two MACs have one IEEE maker (content/oui). An unknown or private MAC has none.
func sameMaker(a, b string) bool {
	va, ok := makerOf(a)
	if !ok {
		return false
	}
	vb, ok := makerOf(b)
	return ok && va == vb
}

func makerOf(mac string) (string, bool) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return oui.Lookup([6]byte(hw))
}

// claimCard finds the device a device without an address is a network card of, by the address it claims (INV-29): a router's port
// that announces itself (MikroTik MNDP from a port MAC) or is the source of a CDP frame, at the address the router answers ARP on with
// another card. Only a discovered device that is not the box, has a burned-in MAC, no address and no agent bound; only into the one
// device that holds a claimed address (as its main address or another one), when this MAC is of that device's own block (anchored:
// any other MAC is recorded only, so a forged announcement never makes a card of a device); and when the two state no other name,
// model or OS. "" when none fits.
func claimCard(ctx context.Context, tx *sql.Tx, id string) (into, why string, err error) {
	var ip, mac sql.NullString
	var origin string
	var isBox, agent bool
	if err := tx.QueryRowContext(ctx, `SELECT ip, mac, origin, is_box, agent_key IS NOT NULL FROM inv_asset WHERE id = ?`, id).Scan(&ip, &mac, &origin, &isBox, &agent); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", nil
		}
		return "", "", fmt.Errorf("inventory: read device: %w", err)
	}
	if ip.Valid || !mac.Valid || origin != "discovered" || isBox || agent || localMAC(mac.String) {
		return "", "", nil
	}
	holders, err := candidates(ctx, tx, `SELECT DISTINCT h FROM (SELECT e.id AS h FROM inv_address_claim c JOIN inv_asset e ON e.ip = c.ip WHERE c.asset_id = ?1 AND c.kind <> ?2
		UNION SELECT x.asset_id FROM inv_address_claim c JOIN inv_asset_address x ON x.ip = c.ip WHERE c.asset_id = ?1 AND c.kind <> ?2)
		WHERE h <> ?1 AND h NOT IN (SELECT id FROM inv_asset WHERE is_box = 1)`, id, claimIntended)
	if err != nil || len(holders) != 1 {
		return "", "", err
	}
	if ok, err := anchored(ctx, tx, holders[0], mac.String); err != nil || !ok {
		return "", "", err
	}
	own, err := facts(ctx, tx, id)
	if err != nil {
		return "", "", err
	}
	theirs, err := facts(ctx, tx, holders[0])
	if err != nil || differ(own, theirs) {
		return "", "", err
	}
	return holders[0], "its network card " + mac.String + " announces an address of the device and is of the device's own block of MACs", nil
}

// withClaimants adds to joinable the devices without an address that claim the main address of a device in touched: a binding of this
// batch put that device there, so a claim heard before it (and not repeated in this batch) is decided now.
func withClaimants(ctx context.Context, tx *sql.Tx, joinable, touched []string) ([]string, error) {
	if len(touched) == 0 {
		return joinable, nil
	}
	list, err := json.Marshal(touched)
	if err != nil {
		return nil, fmt.Errorf("inventory: list the devices: %w", err)
	}
	ids, err := candidates(ctx, tx, `SELECT DISTINCT c.asset_id FROM inv_address_claim c JOIN inv_asset e ON e.ip = c.ip JOIN inv_asset d ON d.id = c.asset_id
		WHERE e.id IN (SELECT value FROM json_each(?)) AND d.id <> e.id AND d.ip IS NULL AND c.kind <> ? ORDER BY c.asset_id`, string(list), claimIntended)
	if err != nil {
		return nil, err
	}
	for _, x := range ids {
		if !slices.Contains(joinable, x) {
			joinable = append(joinable, x)
		}
	}
	return joinable, nil
}

// The reasons of NoAddress.
const (
	noAddressNone     = "none"      // it claims no address: only its network card was seen
	noAddressHeld     = "held"      // it claims an address another device holds (IP, Holder)
	noAddressNotLocal = "not_local" // it claims an address outside the local networks (IP)
)

// NoAddress says why a device a sensor found has no address (GET /inventory/devices, contract.ts DeviceRow.no_address).
type NoAddress struct {
	Reason string `json:"reason"`
	// IP is the address the device claims (its newest claim, one another device holds first): "" for reason none.
	IP string `json:"ip,omitempty"`
	// HolderID and HolderName name the device that holds IP, as every page names it (reason held).
	HolderID   string `json:"holder_id,omitempty"`
	HolderName string `json:"holder_name,omitempty"`
}

// noAddresses says why each listed device a sensor found without an address has none, from the addresses it claims (INV-63). A
// device with an address, one added by hand and the box get none.
func noAddresses(ctx context.Context, q querier, items []Device) (map[string]*NoAddress, error) {
	var ids []string
	for _, d := range items {
		if d.IP == noIP && d.Origin == "discovered" && !d.IsBox {
			ids = append(ids, d.ID)
		}
	}
	out := map[string]*NoAddress{}
	if len(ids) == 0 {
		return out, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, fmt.Errorf("inventory: list the devices: %w", err)
	}
	// per device, an address another device holds first, then the newest claim
	rows, err := q.QueryContext(ctx, `SELECT c.asset_id, c.ip, coalesce((SELECT e.id FROM inv_asset e WHERE e.ip = c.ip UNION ALL
		SELECT x.asset_id FROM inv_asset_address x WHERE x.ip = c.ip LIMIT 1), '') AS holder
		FROM inv_address_claim c WHERE c.asset_id IN (SELECT value FROM json_each(?)) ORDER BY c.asset_id, holder = '', c.last_seen DESC, c.ip`, string(list))
	if err != nil {
		return nil, fmt.Errorf("inventory: read the claimed addresses: %w", err)
	}
	for rows.Next() {
		var id, ip, holder string
		if err := rows.Scan(&id, &ip, &holder); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the claimed addresses: %w", err)
		}
		if out[id] != nil || holder == id {
			continue
		}
		n := &NoAddress{Reason: noAddressHeld, IP: ip, HolderID: holder}
		if holder == "" {
			n.Reason = noAddressNotLocal
			if a, err := netip.ParseAddr(ip); err == nil && localnet.Addr(a) {
				continue // a free local address it would have taken: none of the reasons (the next claim, or none)
			}
		}
		out[id] = n
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the claimed addresses: %w", err)
	}
	for _, id := range ids {
		switch n := out[id]; {
		case n == nil:
			out[id] = &NoAddress{Reason: noAddressNone}
		case n.HolderID != "":
			n.HolderName = deviceName(ctx, q, n.HolderID)
		}
	}
	return out, nil
}
