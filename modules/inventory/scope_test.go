package inventory_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/inventory"
)

// The device page and the Devices list show the automatic scope the box applies: scan_scope is decided by the one function ScanPolicy
// and VulnScanPolicy read, for every row of the scope table (inside a network, outside, added by hand or from the found ones, included, turned off, excluded,
// ignored, the box, not local, no address, an address in doubt, an address only the device's agent reported). A refusal a
// person's pick may cross with consent is exactly turned off, outside the scope and an address in doubt.
func TestContract_ScanScopeEqualsThePolicies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	in := okSettings("192.168.30.0/24")
	in.Active.Enabled, in.ScopeConfirmed = true, true
	in.Active.Exclusions = []string{"192.168.30.99", "100.66.0.9"}
	if _, err := e.svc.SaveSettings(e.ctx(), "admin@acme.example", in); err != nil {
		t.Fatal(err)
	}
	const who = "admin@acme.example"
	on, off := inventory.SourceOn, inventory.SourceOff
	found := func(n int, ip, kind string) string {
		mac := "aa:bb:cc:00:30:" + string("abcdefghijklmnop"[n/16%16]) + string("0123456789abcdef"[n%16])
		e.record(obs(netip.MustParseAddr(ip), mac, observe.Kind, kind, observe.Passive, 0.9))
		return e.idByMAC(mac)
	}
	set := func(id string, v string) {
		t.Helper()
		if _, err := e.svc.SetSources(e.ctx(), who, id, &v, nil); err != nil {
			t.Fatal(err)
		}
	}
	box, err := e.svc.EnsureBox(e.ctx(), inventory.BoxInfo{Hostname: "vedette-hq", IP: "192.168.30.2"})
	if err != nil {
		t.Fatal(err)
	}
	inside := found(1, "192.168.30.20", "pc")
	outside := found(2, "100.66.0.20", "pc")
	hand := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "192.168.30.30"})
	handDefaultFar := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "100.66.0.31"})
	approve := func(id string) string {
		t.Helper()
		if err := e.svc.Approve(e.ctx(), who, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	addedInside, addedFar := approve(found(10, "192.168.30.50", "pc")), approve(found(11, "100.66.0.51", "pc"))
	addedOff := found(12, "100.66.0.52", "pc")
	set(addedOff, off)
	approve(addedOff)
	handFar := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "100.66.0.30"})
	set(handFar, on)
	onInside := found(3, "192.168.30.40", "pc")
	set(onInside, on)
	turnedOff := found(4, "192.168.30.41", "pc")
	set(turnedOff, off)
	excluded := found(5, "192.168.30.99", "pc")
	set(excluded, on)
	ignored := found(6, "192.168.30.42", "pc")
	set(ignored, on)
	if err := e.svc.SetIgnored(e.ctx(), who, ignored, true); err != nil {
		t.Fatal(err)
	}
	notLocal := found(8, "8.8.8.8", "pc")
	set(notLocal, on)
	noIP := func() string {
		e.record(obsv("aa:bb:cc:00:30:ff", observe.Kind, "pc", observe.Agent, 0.9))
		return e.idByMAC("aa:bb:cc:00:30:ff")
	}()
	set(noIP, on)
	// known only by its address, included, and two cards answered there within three days
	doubt := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "100.66.0.40"})
	set(doubt, on)
	now := store.FormatTS(e.now)
	e.exec(`INSERT INTO inv_hand_seen (asset_id, mac, first_seen, last_seen) VALUES (?, 'aa:bb:cc:dd:00:01', ?, ?), (?, 'aa:bb:cc:dd:00:02', ?, ?)`, doubt, now, now, doubt, now, now)
	// bound to an agent whose report alone moved it outside the networks
	agentFar := found(9, "100.66.0.50", "pc")
	set(agentFar, on)
	e.exec(`UPDATE inv_asset SET agent_key = 'osquery:node-far', ip_agent_at = ? WHERE id = ?`, now, agentFar)

	// an agent that reports by address alone (no key: Wazuh), at an address nothing else saw, and a person added the device
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: netip.MustParseAddr("100.66.0.60")}, Field: observe.Kind, Value: "pc", Source: observe.Agent, Confidence: 0.9})
	byAddressAgent := approve(e.idOf("100.66.0.60"))

	cases := []struct {
		name, id, reason string
		on, consent      bool
		cidr             string
	}{
		{"inside a network", inside, inventory.ScopeInsideNetwork, true, false, "192.168.30.0/24"},
		{"outside every network", outside, inventory.ScopeOutside, false, true, ""},
		{"added by hand inside", hand, inventory.ScopeIncludedInside, true, false, "192.168.30.0/24"},
		{"added by hand outside", handDefaultFar, inventory.ScopeIncluded, true, false, ""},
		{"found and added inside", addedInside, inventory.ScopeInsideNetwork, true, false, "192.168.30.0/24"},
		{"found and added outside", addedFar, inventory.ScopeIncluded, true, false, ""},
		{"turned off, then added", addedOff, inventory.ScopeTurnedOff, false, true, ""},
		{"included outside", handFar, inventory.ScopeIncluded, true, false, ""},
		{"included inside", onInside, inventory.ScopeIncludedInside, true, false, "192.168.30.0/24"},
		{"turned off inside", turnedOff, inventory.ScopeTurnedOff, false, true, "192.168.30.0/24"},
		{"excluded beats on", excluded, inventory.ScopeExcluded, false, false, "192.168.30.0/24"},
		{"ignored beats on", ignored, inventory.ScopeIgnored, false, false, "192.168.30.0/24"},
		{"the box", box, inventory.ScopeBox, false, false, "192.168.30.0/24"},
		{"not a local address", notLocal, inventory.ScopeNotLocal, false, false, ""},
		{"no address", noIP, inventory.ScopeNoIP, false, false, ""},
		{"address in doubt", doubt, inventory.ScopeAddressDoubt, false, true, ""},
		{"added, address only a keyless agent reported", byAddressAgent, inventory.ScopeAgentAddress, false, true, ""},
		{"address only its agent reported", agentFar, inventory.ScopeAgentAddress, false, true, ""},
	}
	list, err := e.svc.DevicesPage(e.ctx(), inventory.DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]inventory.Device{}
	for _, d := range list.Items {
		rows[d.ID] = d
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := e.svc.DetailPage(e.ctx(), c.id)
			if err != nil {
				t.Fatal(err)
			}
			got := d.Asset.ScanScope
			if got == nil || got.Reason != c.reason || got.On != c.on || got.InsideCIDR != c.cidr {
				t.Fatalf("scan_scope = %+v, want %s on=%v inside %q", got, c.reason, c.on, c.cidr)
			}
			if r, ok := rows[c.id]; ok && (r.ScanScope == nil || *r.ScanScope != *got) {
				t.Fatalf("the list row says %+v, the page %+v", r.ScanScope, got)
			}
			dec, err := e.svc.ScanPolicy(e.ctx(), c.id)
			if err != nil {
				t.Fatal(err)
			}
			if dec.Scope != c.reason || dec.Allowed != c.on || dec.Consentable != c.consent {
				t.Fatalf("ScanPolicy = %+v; scan_scope %s on=%v, consent %v", dec, c.reason, c.on, c.consent)
			}
			if c.consent && dec.IP.String() != d.Asset.IP {
				t.Fatalf("a refusal a person may cross names the address it is for: %+v", dec)
			}
			vd, err := e.svc.VulnScanPolicy(e.ctx(), c.id, false, false)
			if err != nil {
				t.Fatal(err)
			}
			if vd.Allowed != c.on || vd.Consentable != c.consent {
				t.Fatalf("VulnScanPolicy = %+v; scan_scope on=%v, consent %v", vd, c.on, c.consent)
			}
			if c.reason != inventory.ScopeBox { // the box itself is a person's own vulnerability pick
				vd, err = e.svc.VulnScanPolicy(e.ctx(), c.id, true, true)
				if err != nil || vd.Allowed != (c.on || c.consent) {
					t.Fatalf("VulnScanPolicy with consent = %+v, %v; want allowed %v", vd, err, c.on || c.consent)
				}
			}
		})
	}
	// "never scan" is never crossed, not even with consent
	never := "never"
	if err := e.svc.PatchDevice(e.ctx(), who, outside, inventory.Patch{RegularScan: &never}); err != nil {
		t.Fatal(err)
	}
	if dec, _ := e.svc.ScanPolicy(e.ctx(), outside); dec.Consentable || !dec.Never {
		t.Fatalf("never scan, outside: %+v", dec)
	}
	if vd, _ := e.svc.VulnScanPolicy(e.ctx(), outside, true, true); vd.Allowed {
		t.Fatalf("never scan with consent: %+v", vd)
	}
	// the Devices search's scan filter, on the server: included = network scan turned on, off = not scanned by itself
	ids := func(scan string) map[string]bool {
		t.Helper()
		l, err := e.svc.DevicesPage(e.ctx(), inventory.DeviceFilter{Scan: scan})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, d := range l.Items {
			out[d.ID] = true
		}
		return out
	}
	inc := ids(inventory.ScanFilterIncluded)
	for _, id := range []string{hand, handDefaultFar, addedFar, handFar, onInside, excluded, notLocal, noIP, doubt, agentFar} {
		if !inc[id] {
			t.Errorf("scan=included leaves out %s, which is included as a device", id)
		}
	}
	if inc[inside] || inc[addedInside] || inc[outside] || inc[turnedOff] || inc[addedOff] {
		t.Errorf("scan=included lists a device only a network covers, not added or turned off: %v", inc)
	}
	offs := ids(inventory.ScanFilterOff)
	if offs[inside] || offs[handFar] || offs[onInside] || !offs[outside] || offs[hand] || offs[addedFar] || !offs[addedOff] || !offs[turnedOff] || !offs[doubt] {
		t.Errorf("scan=off = %v", offs)
	}
}

// A device bound to an agent whose report alone moved its address outside the networks waits for another source: a sensor that sees
// its card at that address confirms it.
func TestContract_AnAddressOnlyTheAgentReportedIsPaused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.30.0/24")
	const mac = "aa:bb:cc:00:31:01"
	e.record(obs(netip.MustParseAddr("192.168.30.20"), mac, observe.Kind, "pc", observe.Passive, 0.9))
	id := e.idByMAC(mac)
	on := inventory.SourceOn
	if _, err := e.svc.SetSources(e.ctx(), "admin@acme.example", id, &on, nil); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE inv_asset SET agent_key = 'osquery:node-a', agent_ip = ip WHERE id = ?`, id)
	scope := func() string {
		t.Helper()
		d, err := e.svc.DetailPage(e.ctx(), id)
		if err != nil || d.Asset.ScanScope == nil {
			t.Fatal(err)
		}
		return d.Asset.ScanScope.Reason
	}
	if got := scope(); got != inventory.ScopeIncludedInside {
		t.Fatalf("bound where a sensor saw it: %s", got)
	}
	// the agent reports from an address outside the networks: it moves the device there, alone
	e.tick(1)
	e.record(observe.Observation{AssetHint: observe.AssetHint{Agent: "osquery:node-a", IP: netip.MustParseAddr("100.66.0.20")}, Field: observe.OS,
		Value: "Windows 11", Source: observe.Agent, Confidence: 0.9})
	if e.mainIP(id) != "100.66.0.20" {
		t.Fatalf("the agent's report did not move the device: %s", e.mainIP(id))
	}
	if got := scope(); got != inventory.ScopeAgentAddress {
		t.Fatalf("moved outside by its agent alone: %s, want %s", got, inventory.ScopeAgentAddress)
	}
	// a sensor sees its card there: confirmed
	e.tick(1)
	e.record(obs(netip.MustParseAddr("100.66.0.20"), mac, observe.Hostname, "pc-a", observe.Passive, 0.9))
	if got := scope(); got != inventory.ScopeIncluded {
		t.Fatalf("confirmed by a sensor: %s, want %s", got, inventory.ScopeIncluded)
	}
}

// Address doubt (a device known only by its address, included): two different cards at the address within three days pause it; one
// card nobody else owns does not; a card of a device the person kept separate from it does; older sightings do not count; a person's
// merge clears it.
func TestContract_AddressDoubtPausesAnIncludedAddressOnlyDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.30.0/24")
	const who = "admin@acme.example"
	on := inventory.SourceOn
	add := func(ip string) string {
		id := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: ip})
		if _, err := e.svc.SetSources(e.ctx(), who, id, &on, nil); err != nil {
			t.Fatal(err)
		}
		return id
	}
	scope := func(id string) string {
		t.Helper()
		d, err := e.svc.DetailPage(e.ctx(), id)
		if err != nil || d.Asset.ScanScope == nil {
			t.Fatal(err)
		}
		return d.Asset.ScanScope.Reason
	}
	seen := func(id, mac, at string) {
		e.exec(`INSERT INTO inv_hand_seen (asset_id, mac, first_seen, last_seen) VALUES (?, ?, ?, ?)`, id, mac, at, at)
	}
	now, old := store.FormatTS(e.now), store.FormatTS(e.now.Add(-96*time.Hour))
	one := add("192.168.30.10")
	seen(one, "aa:bb:cc:dd:01:01", now)
	if got := scope(one); got != inventory.ScopeIncludedInside {
		t.Fatalf("one card nobody else owns: %s", got)
	}
	seen(one, "aa:bb:cc:dd:01:02", old)
	if got := scope(one); got != inventory.ScopeIncludedInside {
		t.Fatalf("a second card seen four days ago: %s", got)
	}
	e.exec(`UPDATE inv_hand_seen SET last_seen = ? WHERE asset_id = ?`, now, one)
	if got := scope(one); got != inventory.ScopeAddressDoubt {
		t.Fatalf("two cards within three days: %s", got)
	}
	// a card of a device the person kept separate from it
	sep := add("192.168.30.11")
	e.record(obs(netip.MustParseAddr("192.168.30.60"), macA, observe.Kind, "pc", observe.Passive, 0.9))
	other := e.idByMAC(macA)
	seen(sep, macA, now)
	if got := scope(sep); got != inventory.ScopeIncludedInside {
		t.Fatalf("a card owned by another device, not kept separate: %s", got)
	}
	if err := e.svc.KeepSeparate(e.ctx(), who, sep, other); err != nil {
		t.Fatal(err)
	}
	if got := scope(sep); got != inventory.ScopeAddressDoubt {
		t.Fatalf("a card of a device kept separate: %s", got)
	}
	// the person merges the found device into it: the doubt is cleared
	if err := e.svc.Merge(e.ctx(), who, one, sep); err != nil {
		t.Fatal(err)
	}
	if got := scope(one); got == inventory.ScopeAddressDoubt {
		t.Fatalf("after a person's merge: %s", got)
	}
}

// INV-7: the setup's commitment with no network turns active scanning on: the automatic scope then holds the devices a person
// includes one by one, and a device included is in it.
func TestContract_INV7_SetupWithNoNetworkTurnsScanningOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.setupScope(nil, true, false); err != nil {
		t.Fatal(err)
	}
	st, err := e.svc.Settings(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.LANRanges) != 0 || st.ScopeConfirmedAt == nil || !st.Active.Enabled {
		t.Fatalf("settings after a setup with no network: %+v", st)
	}
	id := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "192.168.30.1"})
	if d, _ := e.svc.ScanPolicy(e.ctx(), id); !d.Allowed || d.Scope != inventory.ScopeIncluded {
		t.Fatalf("an included device with no network: %+v", d)
	}
}

// The box itself is a person's own vulnerability pick inside the networks only: outside them it is refused as before, and no consent
// takes it there (it is not a consent reason).
func TestContract_TheBoxOutsideTheNetworksIsNoConsentReason(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.10.0/24")
	box, err := e.svc.EnsureBox(e.ctx(), inventory.BoxInfo{Hostname: "vedette-hq", IP: "10.9.9.2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, consented := range []bool{false, true} {
		d, err := e.svc.VulnScanPolicy(e.ctx(), box, true, consented)
		if err != nil || d.Allowed || d.Consentable || d.Reason != inventory.ReasonOutOfScope {
			t.Fatalf("a pick of the box outside the networks (consent %v): %+v, %v", consented, d, err)
		}
	}
	inside, err := e.svc.EnsureBox(e.ctx(), inventory.BoxInfo{Hostname: "vedette-hq", IP: "192.168.10.2"})
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := e.svc.VulnScanPolicy(e.ctx(), inside, true, false); !d.Allowed {
		t.Fatalf("a pick of the box inside the networks: %+v", d)
	}
}
