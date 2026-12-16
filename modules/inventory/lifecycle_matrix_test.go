package inventory_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// sightedBy records what a report sends before its lists (agent-intake's pull and a device check record the device's facts first): a
// list by address only attaches to the device its report's observations made, never makes one (INV-59, TestContract_INV59_AListWithNoCardAndNoKeyMakesNoDevice).
func sightedBy(ctx context.Context, t testing.TB, svc *inventory.Service, hint observe.AssetHint, src observe.Source) {
	t.Helper()
	if err := svc.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.Kind, Value: "unknown", Source: observe.ClassOf(src), Confidence: 0.1}}); err != nil {
		t.Fatal(err)
	}
}

// ok fails the test on an error.
func (e *env) ok(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// auditDetails are the details of the audit rows of one action, oldest first.
func (e *env) auditDetails(action string) []string {
	e.t.Helper()
	rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT detail FROM core_audit WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// The lifecycle of a found device, as one table (INV-9, INV-49, INV-59): every way a device comes in, and the one state each ends in.
// Every reader agrees with that state: the Devices list holds the added devices only, To review the review ones (its count, its notice
// list ToReviewIDs), its Seen briefly group the quiet ones, and a deleted device that is seen again is a new device in To review.
func TestContract_DeviceLifecycleMatrix(t *testing.T) {
	t.Parallel()
	const (
		ip      = "10.0.10.31"
		burnt   = "3c:22:fb:00:00:31" // a MAC a maker burned in
		private = "c2:31:86:3f:8c:31" // a private Wi-Fi address
	)
	addr := netip.MustParseAddr(ip)
	scan := func(mac string) []observe.Observation {
		return []observe.Observation{obs(addr, mac, observe.Hostname, "host-31", observe.Nmap, 0.6)}
	}
	service := func(e *env, mac string) {
		e.t.Helper()
		if err := e.svc.AddServices(e.ctx(), observe.AssetHint{IP: addr, MAC: mac}, observe.Nmap, []observe.Service{{Port: 22, Proto: "tcp", Name: "ssh", Confidence: 0.9}}); err != nil {
			e.t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		// in brings the device in and returns its id
		in   func(e *env) string
		want inventory.DeviceState
	}{
		{"found by a scan only", func(e *env) string { e.record(scan(burnt)...); return e.idByMAC(burnt) }, inventory.DeviceReview},
		{"heard by the passive sensor only", func(e *env) string { e.record(dhcp(burnt, ip, "")...); return e.idByMAC(burnt) }, inventory.DeviceReview},
		{"scan and passive", func(e *env) string {
			e.record(dhcp(burnt, ip, "printer")...)
			e.record(scan(burnt)...)
			return e.idByMAC(burnt)
		}, inventory.DeviceReview},
		{"found by a scan with an open service", func(e *env) string { e.record(scan(burnt)...); service(e, burnt); return e.idByMAC(burnt) }, inventory.DeviceReview},
		{"private address, nothing to look at, under a day", func(e *env) string { e.record(dhcp(private, ip, "iPhone")...); return e.idByMAC(private) }, inventory.DeviceSeen},
		{"private address with an open service", func(e *env) string {
			e.record(dhcp(private, ip, "iPhone")...)
			service(e, private)
			return e.idByMAC(private)
		}, inventory.DeviceReview},
		{"private address seen over more than a day", func(e *env) string {
			e.record(dhcp(private, ip, "iPhone")...)
			e.tick(25 * time.Hour)
			e.record(dhcp(private, ip, "iPhone")...)
			return e.idByMAC(private)
		}, inventory.DeviceReview},
		{"found, then added by a person", func(e *env) string {
			e.record(dhcp(private, ip, "iPhone")...)
			id := e.idByMAC(private)
			e.ok(e.svc.Approve(e.ctx(), "it@acme.example", id))
			return id
		}, inventory.DeviceAdded},
		{"added by hand", func(e *env) string {
			return e.addDevice(inventory.AddInput{Vendor: "Contoso", Product: "Gizmo 2", Version: "2", IP: ip})
		}, inventory.DeviceAdded},
		{"its agent enrolled and reported", func(e *env) string {
			e.record(osq(ip)...)
			id := e.idByMAC(burnt1)
			if _, err := e.svc.ApproveEnrolled(e.ctx(), observe.AssetHint{IP: addr, Agent: "osquery:node-a"}, burnt1, "osquery on \"build01\" enrolled", true); err != nil {
				e.t.Fatal(err)
			}
			return id
		}, inventory.DeviceAdded},
		{"SNMP turned on by a person, not added", func(e *env) string {
			e.record(scan(burnt)...)
			id := e.idByMAC(burnt)
			on := inventory.SourceOn
			if _, err := e.svc.ChangeSources(e.ctx(), "it@acme.example", id, inventory.SourcesChange{SNMP: &on}); err != nil {
				e.t.Fatal(err)
			}
			return id
		}, inventory.DeviceReview},
		{"ignored", func(e *env) string {
			e.record(scan(burnt)...)
			id := e.idByMAC(burnt)
			e.ok(e.svc.SetIgnored(e.ctx(), "it@acme.example", id, true))
			return id
		}, inventory.DeviceIgnored},
		{"deleted, then seen again by scan and passive", func(e *env) string {
			e.record(dhcp(burnt, ip, "printer")...)
			e.ok(e.svc.DeleteDevice(e.ctx(), "it@acme.example", e.idByMAC(burnt), ""))
			e.ev.reset()
			e.tick(time.Hour)
			e.record(dhcp(burnt, ip, "printer")...)
			e.record(scan(burnt)...)
			service(e, burnt)
			if n := len(e.ev.named(inventory.EventAssetDiscovered)); n != 1 {
				e.t.Fatalf("%d new-device events for a deleted device seen again, want 1", n)
			}
			return e.idByMAC(burnt)
		}, inventory.DeviceReview},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t).quietEnv()
			id := tc.in(e)
			devices, review, seen := ids(e.list("", "true")), ids(e.review()), e.seenBriefly()
			queue, err := e.svc.ToReviewIDs(e.ctx())
			if err != nil {
				t.Fatal(err)
			}
			total, pending, err := e.svc.DeviceCounts(e.ctx())
			if err != nil {
				t.Fatal(err)
			}
			if total != len(devices) { // Home's "devices watched" tile links to the Devices list: the same count
				t.Errorf("DeviceCounts total %d, the Devices list holds %d", total, len(devices))
			}
			d := e.detail(id)
			if d.Asset.State != tc.want {
				t.Fatalf("state %q, want %q", d.Asset.State, tc.want)
			}
			is := func(s inventory.DeviceState) bool { return tc.want == s }
			for _, c := range []struct {
				where string
				in    bool
				want  bool
			}{
				{"Devices", slices.Contains(devices, id), is(inventory.DeviceAdded)},
				{"To review", slices.Contains(review, id), is(inventory.DeviceReview)},
				{"Seen briefly", slices.Contains(seen, id), is(inventory.DeviceSeen)},
				{"ToReviewIDs", slices.Contains(queue, id), is(inventory.DeviceReview)},
				{"the To review count", pending == 1, is(inventory.DeviceReview)},
				{"approved", d.Asset.Approved, is(inventory.DeviceAdded)},
			} {
				if c.in != c.want {
					t.Errorf("%s: %v, want %v (state %s)", c.where, c.in, c.want, tc.want)
				}
			}
		})
	}
}

// Removing a device deletes it and everything known about it, and nothing keeps it out (INV-59): the same card seen again is a new
// device under To review, and the sweep counts the card as unknown again.
func TestContract_INV59_ADeletedDeviceSeenAgainIsANewDevice(t *testing.T) {
	t.Parallel()
	const ip = "10.0.10.41"
	const burnt = "3c:22:fb:00:00:41"
	e := newEnv(t)
	e.record(dhcp(burnt, ip, "printer")...)
	first := e.idByMAC(burnt)
	e.ok(e.svc.DeleteDevice(e.ctx(), "it@acme.example", first, ""))
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE is_box = 0`); n != 0 {
		t.Fatalf("%d devices after the delete", n)
	}
	if known, err := e.svc.KnownMACs(e.ctx()); err != nil || slices.Contains(known, burnt) {
		t.Fatalf("KnownMACs = %v, %v: a deleted device's card is unknown again", known, err)
	}
	e.tick(time.Minute)
	e.record(dhcp(burnt, ip, "printer")...)
	id := e.idByMAC(burnt)
	if id == "" || id == first {
		t.Fatalf("seen again: device %q (was %q), want a new one", id, first)
	}
	if d := e.detail(id); d.Asset.State != inventory.DeviceReview {
		t.Fatalf("a returning device is %q, want To review", d.Asset.State)
	}
}

// The ESXi shape: a device is deleted, a person adds a device by hand at its address, and the deleted device's burned-in card is then
// seen there. The card binds to the hand-added device (no hidden rule keeps it out), and a software list from a device check, which
// names no card, lands on that device.
func TestContract_INV59_AHandAddedDeviceTakesTheCardOfADeletedOne(t *testing.T) {
	t.Parallel()
	const ip = "10.0.10.67"
	const burnt = "3c:22:fb:00:00:67"
	e := newEnv(t)
	e.record(dhcp(burnt, ip, "esxi")...)
	e.ok(e.svc.DeleteDevice(e.ctx(), "it@acme.example", e.idByMAC(burnt), ""))
	e.tick(time.Minute)
	hand := e.addDevice(inventory.AddInput{Vendor: "VMware", Product: "ESXi", Version: "8.0", IP: ip})
	e.tick(time.Minute)
	e.record(dhcp(burnt, ip, "esxi")...)
	if got := e.idByMAC(burnt); got != hand {
		t.Fatalf("the card is on device %q, want the hand-added %q", got, hand)
	}
	h := observe.AssetHint{IP: netip.MustParseAddr(ip)}
	sightedBy(e.ctx(), t, e.svc, h, observe.Nmap)
	e.ok(e.svc.ReplaceSoftware(e.ctx(), h, observe.Nmap, nil,
		[]observe.Software{{Display: "VMware ESXi 8.0.3", Vendor: "vmware", Product: "esxi", Version: "8.0.3", Confidence: 0.9}}))
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE is_box = 0`); n != 1 {
		t.Fatalf("%d devices, want the one hand-added device", n)
	}
	if n := e.count(`SELECT count(*) FROM inv_software WHERE asset_id = ?`, hand); n == 0 {
		t.Fatal("the device check's list did not land on the hand-added device")
	}
}

// A list of software or services with neither a card nor an agent key never makes a device: a list is what a device runs, not who it
// is. It attaches only to a device the same report's observations made.
func TestContract_INV59_AListWithNoCardAndNoKeyMakesNoDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := observe.AssetHint{IP: netip.MustParseAddr("10.0.10.81")}
	e.ok(e.svc.ReplaceSoftware(e.ctx(), h, observe.Wazuh, nil,
		[]observe.Software{{Display: "7-Zip 24.08", Vendor: "7-zip", Product: "7-zip", Version: "24.08", Confidence: 0.9}}))
	e.ok(e.svc.ReplaceServices(e.ctx(), h, observe.Nmap, observe.ServiceScope{}, []observe.Service{{Port: 631, Proto: "tcp", Name: "ipp", Confidence: 0.9}}))
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE is_box = 0`); n != 0 {
		t.Fatalf("a list made %d devices", n)
	}
}

// With the Agents module off nothing reports for a device's agent, so the device page offers no agent choice (Detail.agent false).
func TestContract_INV59_AnAgentOfAModuleThatIsOffIsNoChoice(t *testing.T) {
	t.Parallel()
	g := &gate{on: map[string]bool{"agent-intake": true}}
	e := newEnv(t, func(c *inventory.Config) { c.Modules = g })
	e.record(osq("10.0.10.61")...)
	id := e.idByMAC(burnt1)
	if !e.detail(id).Agent {
		t.Fatal("with the module on, the device's agent is a choice")
	}
	g.set("agent-intake", false)
	if e.detail(id).Agent {
		t.Fatal("with the module off, the device page offers an agent choice")
	}
}
