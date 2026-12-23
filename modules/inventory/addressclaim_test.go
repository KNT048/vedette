package inventory_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/selfcheck"
	"github.com/knt048/vedette/modules/inventory"
)

// A MikroTik router as a passive sensor hears it (INV-63): LLDP under its chassis MAC :86, which states the management address; ARP
// answered at that address by its bridge card :88; MNDP announcements from its port :8a, whose IP source is the address, and CDP
// frames from the same port stating it.
const (
	rbChassis = "d0:ea:11:03:59:86"
	rbBridge  = "d0:ea:11:03:59:88"
	rbPort    = "d0:ea:11:03:59:8a"
	rbIP      = "192.168.40.175"
)

func byMAC(mac string, f observe.Field, v string, conf float64) observe.Observation {
	return observe.Observation{AssetHint: observe.AssetHint{MAC: mac}, Field: f, Value: v, Source: observe.Passive, Confidence: conf}
}

func rbLLDP() []observe.Observation {
	return []observe.Observation{byMAC(rbChassis, observe.MAC, rbChassis, 0.9), byMAC(rbChassis, observe.Vendor, "Routerboard.com", 0.4),
		byMAC(rbChassis, observe.Kind, "router", 0.6), byMAC(rbChassis, observe.Hostname, "ISP", 0.7), byMAC(rbChassis, observe.StatedIP, rbIP, 0.5)}
}

func rbARP() []observe.Observation {
	return []observe.Observation{byMAC(rbBridge, observe.Vendor, "Routerboard.com", 0.4),
		{AssetHint: observe.AssetHint{MAC: rbBridge, IP: netip.MustParseAddr(rbIP)}, Field: observe.MAC, Value: rbBridge, Source: observe.Passive, Confidence: 0.9}}
}

func rbMNDP() []observe.Observation {
	return []observe.Observation{byMAC(rbPort, observe.MAC, rbPort, 0.9), byMAC(rbPort, observe.Vendor, "Routerboard.com", 0.4),
		byMAC(rbPort, observe.SelfIP, rbIP, 0.5), byMAC(rbPort, observe.StatedIP, rbIP, 0.5)}
}

// ipMAC is the card confirmed at device id's address ("" when none).
func (e *env) ipMAC(id string) string {
	e.t.Helper()
	return e.str(`SELECT coalesce(ip_mac, '') FROM inv_asset WHERE id = ?`, id)
}

// selfchecksClean fails the test on any inventory self-check that counts a broken row.
func (e *env) selfchecksClean() {
	e.t.Helper()
	for _, r := range selfcheck.Run(e.ctx(), e.db.Reader(), selfcheck.Registered()) {
		if r.Count != 0 {
			e.t.Errorf("self-check %s counts %d", r.Name, r.Count)
		}
	}
}

// INV-63, INV-29: the router's three MACs, heard in any order, end as one device at its address, with the bridge card that answers
// ARP there as the card at the address. Nothing is left without an address.
func TestClaims_TheRouterIsOneDeviceInEveryOrder(t *testing.T) {
	t.Parallel()
	steps := map[string]func() []observe.Observation{"lldp": rbLLDP, "arp": rbARP, "mndp": rbMNDP}
	orders := [][]string{{"lldp", "arp", "mndp"}, {"lldp", "mndp", "arp"}, {"arp", "lldp", "mndp"}, {"arp", "mndp", "lldp"},
		{"mndp", "lldp", "arp"}, {"mndp", "arp", "lldp"}}
	for _, order := range orders {
		t.Run(order[0]+"-"+order[1]+"-"+order[2], func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			for _, s := range order {
				e.tick(time.Minute)
				e.record(steps[s]()...)
			}
			e.tick(time.Minute)
			e.record(rbLLDP()...) // frames repeat: still one device
			e.record(rbMNDP()...)
			if n := e.devices(); n != 1 {
				t.Fatalf("%d devices, want the router as one", n)
			}
			id := e.idOf(rbIP)
			if got := e.ipMAC(id); got != rbBridge {
				t.Errorf("card at the address %q, want the bridge card %s that answers ARP there", got, rbBridge)
			}
			if n := e.homeless(); n != 0 {
				t.Errorf("%d addresses with two homes", n)
			}
			e.selfchecksClean()
		})
	}
}

// INV-29 rule (a): a switch heard by LLDP under a chassis MAC outside the block of the card it answers ARP with joins the device at
// the management address it states, when that card is confirmed there and of the same maker. A frame of another maker stating the
// same address, and a statement of an address no confirmed card answers at, join nothing.
func TestClaims_AManagementAddressJoinsTheDeviceThatAnswersThere(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(seenAt(jnprMgmt, jnprIP, "")...)
	e.tick(time.Minute)
	chassis := "3c:8a:b0:11:22:00" // Juniper, another block
	e.record(append(lldp(chassis, ""), byMAC(chassis, observe.StatedIP, jnprIP, 0.5))...)
	if n := e.devices(); n != 1 {
		t.Fatalf("%d devices, want the switch joined into the device at its management address", n)
	}
	forged := "00:09:0f:aa:bb:cc" // Fortinet's OUI
	e.tick(time.Minute)
	e.record(append(lldp(forged, ""), byMAC(forged, observe.StatedIP, jnprIP, 0.5))...)
	if n := e.devices(); n != 2 {
		t.Fatalf("%d devices: a frame of another maker stating the address joined", n)
	}
	if got := e.ipMAC(e.idOf(jnprIP)); got != jnprMgmt {
		t.Errorf("card at the address %q, want %s", got, jnprMgmt)
	}
	// a device whose address only a frame stated has no confirmed card: nothing joins it by its address
	e.tick(time.Minute)
	e.record(append(lldp("3c:8a:b0:33:00:00", ""), byMAC("3c:8a:b0:33:00:00", observe.StatedIP, "10.142.0.60", 0.5))...)
	e.record(append(lldp("3c:8a:b0:44:00:00", ""), byMAC("3c:8a:b0:44:00:00", observe.StatedIP, "10.142.0.60", 0.5))...)
	if n := e.devices(); n != 4 {
		t.Fatalf("%d devices, want 4: a stated address is no anchor for a join", n)
	}
	e.selfchecksClean()
}

// INV-63: a claim never moves an address. A port of another maker announcing the router's address stays a device of its own without
// an address; a device with an address keeps it whatever it states; an address another device holds stays there.
func TestClaims_NeverMoveAnAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(rbARP()...)
	id := e.idOf(rbIP)
	confirmed := e.str(`SELECT ip_confirmed_at FROM inv_asset WHERE id = ?`, id)
	e.tick(time.Minute)
	foreign := "3c:8a:b0:00:00:01" // Juniper's OUI: not of the router's block
	e.record(byMAC(foreign, observe.MAC, foreign, 0.9), byMAC(foreign, observe.Kind, "switch", 0.6),
		byMAC(foreign, observe.SelfIP, rbIP, 0.5), byMAC(foreign, observe.StatedIP, rbIP, 0.5))
	if n := e.devices(); n != 2 {
		t.Fatalf("%d devices: the foreign announcement joined the router", n)
	}
	if e.idOf(rbIP) != id || e.ipMAC(id) != rbBridge || e.str(`SELECT ip_confirmed_at FROM inv_asset WHERE id = ?`, id) != confirmed {
		t.Fatalf("the router's address, card or confirmation changed")
	}
	if n := e.count(`SELECT count(*) FROM inv_asset_address WHERE mac = ?`, foreign); n != 0 {
		t.Fatalf("the foreign MAC became a card of the router")
	}
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE mac = ? AND ip IS NULL`, foreign); n != 1 {
		t.Fatalf("the announcing device should stay without an address")
	}
	// a device with an address states another, free one: evidence only
	e.tick(time.Minute)
	e.record(byMAC(rbBridge, observe.StatedIP, "192.168.40.60", 0.5), byMAC(rbBridge, observe.SelfIP, "192.168.40.61", 0.5))
	if e.idOf(rbIP) != id || e.count(`SELECT count(*) FROM inv_asset WHERE ip IN ('192.168.40.60', '192.168.40.61')`) != 0 {
		t.Fatalf("a claim moved the address of a device that has one")
	}
	if n := e.count(`SELECT count(*) FROM inv_address_claim WHERE asset_id = ?`, id); n != 2 {
		t.Fatalf("%d claims kept on the router, want 2 (evidence)", n)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE field NOT IN ('kind', 'hostname', 'mac', 'vendor', 'model', 'os')`); n != 0 {
		t.Fatalf("a claim became an observation")
	}
	e.selfchecksClean()
}

// INV-63: a device without an address takes a free local address it claims. Its own announcement confirms it, with its card at the
// address; a statement leaves it unconfirmed, with no card, so the vendor-card checks fail. A binding of another card at the address
// takes it as from any device, and the claimer is without an address again; its own card seen there confirms it.
func TestClaims_AFreeAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	self, stated := "d0:ea:11:00:00:01", "d0:ea:11:00:00:20"
	e.record(byMAC(self, observe.SelfIP, "192.168.40.10", 0.5))
	e.record(byMAC(stated, observe.StatedIP, "192.168.40.20", 0.5))
	a, b := e.idOf("192.168.40.10"), e.idOf("192.168.40.20")
	if e.ipMAC(a) != self || e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND ip_confirmed_at IS NOT NULL`, a) != 1 {
		t.Fatalf("an announced address is confirmed with the announcing card")
	}
	if e.ipMAC(b) != "" || e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND ip_confirmed_at IS NULL`, b) != 1 {
		t.Fatalf("a stated address stays unconfirmed, with no card")
	}
	if m, ok, err := e.svc.MatchInput(e.ctx(), b); err != nil || !ok || m.MAC != "" {
		t.Fatalf("matching reads the card %q at a stated address (%v, %v)", m.MAC, ok, err)
	}
	e.tick(time.Minute)
	e.record(arp("00:11:22:33:44:55", "192.168.40.20")...)
	if e.idOf("192.168.40.20") == b || e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND ip IS NULL`, b) != 1 {
		t.Fatalf("a binding at a stated address takes it")
	}
	// the claimer's own card at its stated address confirms it
	e.record(byMAC("d0:ea:11:00:00:30", observe.StatedIP, "192.168.40.30", 0.5))
	c := e.idOf("192.168.40.30")
	e.tick(time.Minute)
	e.record(arp("d0:ea:11:00:00:30", "192.168.40.30")...)
	if e.idOf("192.168.40.30") != c || e.ipMAC(c) != "d0:ea:11:00:00:30" {
		t.Fatalf("its own card confirms a stated address")
	}
	if m, _, _ := e.svc.MatchInput(e.ctx(), c); m.MAC != "d0:ea:11:00:00:30" {
		t.Fatalf("matching reads %q, want the confirmed card", m.MAC)
	}
	// a public address is recorded, never taken
	e.record(byMAC("d0:ea:11:00:00:40", observe.StatedIP, "203.0.113.7", 0.5))
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE mac = 'd0:ea:11:00:00:40' AND ip IS NULL`); n != 1 {
		t.Fatalf("a public address became a device's address")
	}
	e.selfchecksClean()
}

// The boundary: only the passive sensor sends a claim, by MAC alone, with a unicast IPv4 address; a claim of an address the box
// answers on is dropped (INV-17).
func TestClaims_TheBoundary(t *testing.T) {
	t.Parallel()
	decoy := netip.MustParseAddr("192.168.40.250")
	e := newEnv(t, func(c *inventory.Config) {
		c.BoxOwnedIPs = func(context.Context) []netip.Addr { return []netip.Addr{decoy} }
	})
	bad := []observe.Observation{
		{AssetHint: observe.AssetHint{MAC: rbPort}, Field: observe.SelfIP, Value: rbIP, Source: observe.Nmap, Confidence: 0.5},
		{AssetHint: observe.AssetHint{MAC: rbPort, IP: netip.MustParseAddr(rbIP)}, Field: observe.SelfIP, Value: rbIP, Source: observe.Passive, Confidence: 0.5},
		{AssetHint: observe.AssetHint{IP: netip.MustParseAddr(rbIP)}, Field: observe.StatedIP, Value: rbIP, Source: observe.Passive, Confidence: 0.5},
		byMAC(rbPort, observe.StatedIP, "224.0.0.251", 0.5), byMAC(rbPort, observe.StatedIP, "255.255.255.255", 0.5),
		byMAC(rbPort, observe.StatedIP, "0.1.2.3", 0.5), byMAC(rbPort, observe.StatedIP, "127.0.0.1", 0.5),
		byMAC(rbPort, observe.StatedIP, "fe80::1", 0.5), byMAC(rbPort, observe.StatedIP, "::ffff:192.168.40.175", 0.5),
		byMAC(rbPort, observe.StatedIP, "192.168.40.175 ", 0.5), byMAC(rbPort, observe.SelfIP, "169.254.10.20", 0.5),
		byMAC(rbPort, observe.IntendedIP, "169.254.10.20", 0.5),
		{AssetHint: observe.AssetHint{MAC: rbPort}, Field: observe.IntendedIP, Value: rbIP, Source: observe.SNMP, Confidence: 0.5},
	}
	for i, o := range bad {
		var rej *observe.ErrRejected
		if err := e.svc.Record(e.ctx(), []observe.Observation{o}); !errors.As(err, &rej) {
			t.Errorf("case %d: %v, want the item rejected", i, err)
		}
	}
	e.record(byMAC(rbPort, observe.SelfIP, decoy.String(), 0.5))
	if n := e.devices(); n != 0 {
		t.Fatalf("%d devices from a claim of a decoy address", n)
	}
}

// INV-64: a card of the device's own block seen at its main address confirms it and becomes the card at the address; a card a
// person's merge put on the device with another maker's MAC confirms nothing. A new address clears the card (the trigger).
func TestClaims_ACardAtTheMainAddressConfirmsIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	other := "00:11:22:33:44:66" // another maker's machine, seen before the router: a merge keeps the router's main address
	e.record(arp(other, "192.168.40.99")...)
	e.tick(time.Minute)
	e.record(rbARP()...)
	id := e.idOf(rbIP)
	e.tick(time.Minute)
	e.record(rbMNDP()...) // the port joins as a card (claimCard)
	if n := e.count(`SELECT count(*) FROM inv_asset_address WHERE asset_id = ? AND mac = ?`, id, rbPort); n != 1 {
		t.Fatalf("the port is not a card of the router")
	}
	e.tick(96 * time.Hour)
	e.record(arp(rbPort, rbIP)...)
	if e.ipMAC(id) != rbPort || e.str(`SELECT ip_confirmed_at FROM inv_asset WHERE id = ?`, id) < e.str(`SELECT last_seen FROM inv_asset WHERE id = ?`, id) {
		t.Fatalf("the port seen at the main address did not confirm it")
	}
	// another maker's card merged by a person
	if err := e.svc.Merge(e.ctx(), admin, id, e.idOf("192.168.40.99")); err != nil {
		t.Fatal(err)
	}
	e.tick(time.Minute)
	before := e.str(`SELECT ip_confirmed_at FROM inv_asset WHERE id = ?`, id)
	e.record(arp(other, rbIP)...)
	if e.ipMAC(id) != rbPort || e.str(`SELECT ip_confirmed_at FROM inv_asset WHERE id = ?`, id) != before {
		t.Fatalf("a card of another block confirmed the address")
	}
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `UPDATE inv_asset SET ip = '192.168.40.176' WHERE id = ?`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if e.ipMAC(id) != "" {
		t.Fatalf("a new address kept the old one's card")
	}
	e.selfchecksClean()
}

// INV-64: the LLDP OS statement of a switch is a software line only once a sighting confirmed its own card at its address; a stated
// address alone is no card.
func TestClaims_TheCardCheckReadsTheConfirmedCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(append(lldp(jnprBase, ""), byMAC(jnprBase, observe.StatedIP, jnprIP, 0.5))...)
	id := e.idOf(jnprIP)
	osLines := func() int {
		return e.count(`SELECT count(*) FROM inv_software_reading r JOIN inv_software w ON w.id = r.software_id WHERE w.asset_id = ? AND r.instance = 'os' AND r.source = 'passive'`, id)
	}
	if n := osLines(); n != 0 {
		t.Fatalf("a stated address made the LLDP statement a line")
	}
	e.tick(time.Minute)
	e.record(arp(jnprBase, jnprIP)...)
	if n := osLines(); n != 1 || e.ipMAC(id) != jnprBase {
		t.Fatalf("%d OS lines, card %q after the switch's own card answered at its address", n, e.ipMAC(id))
	}
}

// S-INV-3: To review keeps a device without an address and says why.
func TestClaims_ToReviewSaysWhy(t *testing.T) {
	t.Parallel()
	a := newAPI(t)
	a.record(rbARP()...)
	holder := a.idOf(rbIP)
	foreign := "3c:8a:b0:00:00:01"
	a.record(byMAC(foreign, observe.MAC, foreign, 0.9), byMAC(foreign, observe.StatedIP, rbIP, 0.5))
	a.record(byMAC("3c:8a:b0:00:00:02", observe.MAC, "3c:8a:b0:00:00:02", 0.9))
	list := a.want("GET", "/inventory/devices?approved=false", "viewer", "", 200, "")
	why := map[string]map[string]any{}
	for _, it := range list["items"].([]any) {
		r := it.(map[string]any)
		if mac, _ := r["mac"].(string); mac != "" {
			why[mac], _ = r["no_address"].(map[string]any)
		}
	}
	if w := why[foreign]; w["reason"] != "held" || w["ip"] != rbIP || w["holder_id"] != holder || w["holder_name"] == "" {
		t.Fatalf("the claimer's reason %v", w)
	}
	if w := why["3c:8a:b0:00:00:02"]; w["reason"] != "none" {
		t.Fatalf("a device that states nothing: %v", w)
	}
	if w := why[rbBridge]; w != nil {
		t.Fatalf("a device with an address has a reason: %v", w)
	}
	if !slices.ContainsFunc(list["items"].([]any), func(it any) bool { return it.(map[string]any)["mac"] == foreign }) {
		t.Fatalf("a device without an address left To review")
	}
}

// INV-29, INV-63: a device about to take an address another device holds (an ARP probe, a DHCP request in the selecting state) is
// another machine, even with a MAC of the holder's own block (two cameras of one batch, one set by hand to the other's address): it
// stays a device of its own, without an address. The same MAC stating the address as its management address would be a card.
// A probe of a free address gives an IP-less device that address, unconfirmed.
func TestClaims_AProbeOfAHeldAddressKeepsTwoDevices(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(rbARP()...)
	id := e.idOf(rbIP)
	twin := "d0:ea:11:03:59:8c" // the holder's block
	e.tick(time.Minute)
	e.record(byMAC(twin, observe.MAC, twin, 0.9), byMAC(twin, observe.IntendedIP, rbIP, 0.6))
	e.tick(time.Minute)
	e.record(rbARP()...) // the holder's next binding runs the join rules on the claimants too (withClaimants)
	if n := e.devices(); n != 2 {
		t.Fatalf("%d devices: a probe of the holder's address joined the prober", n)
	}
	if e.idOf(rbIP) != id || e.count(`SELECT count(*) FROM inv_asset WHERE mac = ? AND ip IS NULL`, twin) != 1 {
		t.Fatalf("the holder lost its address, or the prober is not a device of its own without one")
	}
	if n := e.count(`SELECT count(*) FROM inv_address_claim WHERE kind = 'intended' AND ip = ?`, rbIP); n != 1 {
		t.Fatalf("%d intended claims recorded, want 1", n)
	}
	e.tick(time.Minute)
	e.record(byMAC(twin, observe.IntendedIP, "192.168.40.40", 0.6))
	if got := e.idOf("192.168.40.40"); e.ipMAC(got) != "" || e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND mac = ? AND ip_confirmed_at IS NULL`, got, twin) != 1 {
		t.Fatalf("a probe of a free address gives it unconfirmed, with no card")
	}
	e.selfchecksClean()
}

// A person adds a router known by the port that announces its address; the first SNMP answer makes the bridge card answer ARP there, and
// the port's row joins the bridge's, which nobody added. The router stays added: a join never sends a device back to Not added. No
// approved event goes out (no person approved it now) and the merge audit row says why the kept row is approved.
func TestClaims_AnAddedRouterStaysAddedWhenItsCardsJoin(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		mark         func(e *env, port, bridge string) error // before the join
		wantApproved bool
	}{
		"added":                        {wantApproved: true},
		"the added row marked unknown": {mark: func(e *env, port, _ string) error { return e.svc.SetSuspicious(e.ctx(), "anna", port, true) }},
		"the kept row marked unknown":  {mark: func(e *env, _, bridge string) error { return e.svc.SetSuspicious(e.ctx(), "anna", bridge, true) }},
		"the added row ignored since":  {mark: func(e *env, port, _ string) error { return e.svc.SetIgnored(e.ctx(), "anna", port, true) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.record(byMAC(rbBridge, observe.MAC, rbBridge, 0.9), byMAC(rbBridge, observe.Vendor, "Routerboard.com", 0.4)) // no address yet
			e.tick(time.Minute)
			e.record(rbMNDP()...)
			port, bridge := e.idByMAC(rbPort), e.idByMAC(rbBridge)
			if e.devices() != 2 || e.mainIP(port) != rbIP {
				t.Fatalf("before: %d devices, the port's row at %q; want two, the port's row at %s", e.devices(), e.mainIP(port), rbIP)
			}
			if err := e.svc.Approve(e.ctx(), "anna", port); err != nil {
				t.Fatal(err)
			}
			at := e.device(port).ApprovedAt
			if c.mark != nil {
				if err := c.mark(e, port, bridge); err != nil {
					t.Fatal(err)
				}
			}
			e.ev.reset()
			e.tick(time.Minute)
			e.record(rbARP()...)
			d := e.only()
			if d.ID != bridge || d.IP != rbIP || d.Approved != c.wantApproved {
				t.Fatalf("after the join: id %s (want %s) ip %s approved %v, want %v", d.ID, bridge, d.IP, d.Approved, c.wantApproved)
			}
			if c.wantApproved && (d.ApprovedAt == nil || at == nil || *d.ApprovedAt != *at) {
				t.Errorf("approved at %v, want the person's %v", d.ApprovedAt, at)
			}
			want := 0
			if c.wantApproved {
				want = 1
			}
			if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.merge' AND detail LIKE '%was approved, so%'`); n != want {
				t.Errorf("%d merge audit rows say the approval was kept, want %d", n, want)
			}
			if ev := e.ev.named(inventory.EventAssetApproved); len(ev) != 0 {
				t.Errorf("the join published %v", ev)
			}
			if e.updatedFor(bridge) == 0 { // notify closes the kept row's new-device incident on it
				t.Error("no inventory.asset.updated for the kept row")
			}
			e.selfchecksClean()
		})
	}
}

// Why a join may carry the approval: the MAC a sensor hears is already the approved row's identity. Whoever can forge the pair of cards
// that joins can send the approved row's own MAC from an address, and that reaches the approved row with no join at all.
func TestClaims_TheApprovedRowsOwnMACAlreadyReachesIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(lldp(jnprBase, "")...)
	id := e.idByMAC(jnprBase)
	if err := e.svc.Approve(e.ctx(), "anna", id); err != nil {
		t.Fatal(err)
	}
	e.tick(time.Minute)
	e.record(seenAt(jnprBase, jnprIP, "")...)
	if d := e.only(); d.ID != id || d.IP != jnprIP || !d.Approved {
		t.Errorf("id %s ip %s approved %v, want the approved row %s at %s", d.ID, d.IP, d.Approved, id, jnprIP)
	}
}

// The same join when the answering card was never seen before: its new row is added with the router in the batch that makes it, so it is
// announced to the readers of new devices, but not as an unknown device a person should look at.
func TestClaims_AnAddedRouterIsNotAnnouncedAgain(t *testing.T) {
	t.Parallel()
	for _, added := range []bool{true, false} {
		e := newEnv(t)
		e.record(rbMNDP()...)
		if added {
			if err := e.svc.Approve(e.ctx(), "anna", e.idByMAC(rbPort)); err != nil {
				t.Fatal(err)
			}
		}
		e.ev.reset()
		e.tick(time.Minute)
		e.record(rbARP()...)
		d := e.only()
		if d.IP != rbIP || d.Approved != added {
			t.Fatalf("added %v: after the join: ip %s approved %v", added, d.IP, d.Approved)
		}
		ev := e.ev.named(inventory.EventAssetDiscovered)
		if len(ev) != 1 || ev[0].Data.(inventory.AssetEvent).AssetID != d.ID || ev[0].Data.(inventory.AssetEvent).Notify == added {
			t.Errorf("added %v: discovered events %+v, want one for %s with notify %v", added, ev, d.ID, !added)
		}
	}
}
