package inventory_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A device's type: what the device states about itself (every passive type: its LLDP capabilities, an mDNS service, an SSDP or
// WS-Discovery device type) ranks above a network scan's guess (nmap's fingerprint class, its OS-family and NTLM hints, the port
// rule), whatever the confidences (INV-44). A person, an agent and SNMP still rank above both; within a tier the confidence decides.
func TestKindStatementOutranksScanGuess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, c := range []struct {
		mac  string
		obs  [][3]any // kind, source, confidence
		want string
		src  string
	}{
		// a multi-product JUNOS fingerprint's first class is router; the EX4200's LLDP says it is a switch
		{"02:00:00:00:01:01", [][3]any{{"router", observe.Nmap, 0.76}, {"switch", observe.Passive, 0.6}}, "switch", "passive"},
		{"02:00:00:00:01:02", [][3]any{{"printer", observe.Nmap, 0.76}, {"ap", observe.Passive, 0.5}}, "ap", "passive"},
		{"02:00:00:00:01:03", [][3]any{{"server", observe.Scan, 0.4}, {"printer", observe.Passive, 0.5}}, "printer", "passive"},
		{"02:00:00:00:01:04", [][3]any{{"router", observe.SNMP, 0.5}, {"switch", observe.Passive, 0.6}}, "router", "snmp"},
		{"02:00:00:00:01:05", [][3]any{{"pc", observe.Agent, 0.4}, {"printer", observe.Passive, 0.5}}, "pc", "agent"},
		{"02:00:00:00:01:06", [][3]any{{"printer", observe.Passive, 0.5}, {"iot", observe.Passive, 0.3}}, "printer", "passive"},
		{"02:00:00:00:01:07", [][3]any{{"router", observe.Nmap, 0.76}, {"server", observe.Scan, 0.4}}, "router", "nmap"},
	} {
		for _, o := range c.obs {
			e.record(obsv(c.mac, observe.Kind, o[0].(string), o[1].(observe.Source), o[2].(float64)))
		}
		d := e.device(e.idByMAC(c.mac))
		if d.Kind != c.want || d.KindSource == nil || *d.KindSource != c.src {
			t.Errorf("%s: kind %q from %q, want %q from %s", c.mac, d.Kind, deref(d.KindSource), c.want, c.src)
		}
	}
}

// The scan's safety only gets stricter under that rank (INV-8): the fragile flag reads both the winning type and the type the order by
// source alone picks (the scan's guess), on every observation (recomputeColumns) and when a person changes the fragile types
// (applyFragilePolicy). A device that states a switch where the scan guessed a printer stays fragile; one that states an access point
// where the scan guessed a switch becomes fragile.
func TestFragileNeverDropsWhenAStatementOutranksTheScan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const guessedPrinter, statedAP, onlySwitch = "02:00:00:00:02:01", "02:00:00:00:02:02", "02:00:00:00:02:03"
	e.record(obsv(guessedPrinter, observe.Kind, "printer", observe.Nmap, 0.76), obsv(guessedPrinter, observe.Kind, "switch", observe.Passive, 0.6))
	e.record(obsv(statedAP, observe.Kind, "switch", observe.Nmap, 0.76), obsv(statedAP, observe.Kind, "ap", observe.Passive, 0.5))
	e.record(obsv(onlySwitch, observe.Kind, "switch", observe.Passive, 0.6))
	check := func(when string) {
		t.Helper()
		for mac, want := range map[string][2]any{guessedPrinter: {"switch", true}, statedAP: {"ap", true}, onlySwitch: {"switch", false}} {
			if d := e.device(e.idByMAC(mac)); d.Kind != want[0] || d.Fragile != want[1] {
				t.Errorf("%s: %s is %q fragile %v, want %q fragile %v", when, mac, d.Kind, d.Fragile, want[0], want[1])
			}
		}
	}
	check("observed")
	st, err := e.svc.Settings(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(st.FragileKinds, "printer") || !slices.Contains(st.FragileKinds, "ap") || slices.Contains(st.FragileKinds, "switch") {
		t.Fatalf("the default fragile types changed: %v", st.FragileKinds)
	}
	// a person's change of the fragile types sets every flag again: once without printer, then with it again
	in := inventory.SettingsInput{Settings: st}
	in.FragileKinds = slices.DeleteFunc(slices.Clone(st.FragileKinds), func(k string) bool { return k == "printer" })
	if _, err := e.svc.SaveSettings(e.ctx(), "it@acme.example", in); err != nil {
		t.Fatal(err)
	}
	if d := e.device(e.idByMAC(guessedPrinter)); d.Fragile {
		t.Error("printers are no longer fragile, yet the device the scan guessed a printer still is")
	}
	now, err := e.svc.Settings(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	in = inventory.SettingsInput{Settings: now}
	in.FragileKinds = st.FragileKinds
	if _, err := e.svc.SaveSettings(e.ctx(), "it@acme.example", in); err != nil {
		t.Fatal(err)
	}
	check("fragile types saved again")
}

// The never-touch gateways keep a device a trusted source typed router or firewall (approved nmap included), whatever type wins its
// display: a switch's LLDP statement that outranks an approved nmap "router" does not take it off the list (response INV-10,
// inventory INV-20). A passive type alone still never lists a device.
func TestNeverTouchKeepsAScanRouterAStatementOutranks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const ex, statedOnly, notApproved = "02:00:00:00:03:01", "02:00:00:00:03:02", "02:00:00:00:03:03"
	e.record(obsv(ex, observe.Kind, "router", observe.Nmap, 0.76), obsv(ex, observe.Kind, "switch", observe.Passive, 0.6))
	e.record(obsv(statedOnly, observe.Kind, "router", observe.Passive, 0.6))
	e.record(obsv(notApproved, observe.Kind, "router", observe.Nmap, 0.76), obsv(notApproved, observe.Kind, "switch", observe.Passive, 0.6))
	for _, mac := range []string{ex, statedOnly} {
		if err := e.svc.Approve(e.ctx(), "it@acme.example", e.idByMAC(mac)); err != nil {
			t.Fatal(err)
		}
	}
	if d := e.device(e.idByMAC(ex)); d.Kind != "switch" {
		t.Fatalf("the premise: the statement wins the type, got %q", d.Kind)
	}
	l, err := e.svc.DevicesOfKind(e.ctx(), []string{"router", "firewall"})
	if err != nil {
		t.Fatal(err)
	}
	gateways := map[string]inventory.KindDevice{}
	for _, d := range l {
		if d.TrustedKind() { // what the response module's directory keeps (cmd/vedette responseDirectory)
			gateways[*d.MAC] = d
		}
	}
	if d, ok := gateways[ex]; !ok || d.Kind != "router" || d.KindSource != "nmap" {
		t.Errorf("an approved device nmap typed router left the never-touch list when its LLDP said switch: %+v %v", d, ok)
	}
	for _, mac := range []string{statedOnly, notApproved} {
		if d, ok := gateways[mac]; ok {
			t.Errorf("%s is never-touch from an untrusted type: %+v", mac, d)
		}
	}
}

// A person's regular-scan types (scan this fragile type on schedule) read both types too: a device whose statement "ap" outranks the
// scan's guess "printer" is scanned on schedule only when both types are picked, never more often than before the statement won.
func TestRegularScanTypesReadTheScanGuessToo(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.10.0/24")
	guessed, stated := netip.MustParseAddr("192.168.10.50"), netip.MustParseAddr("192.168.10.51")
	e.record(obs(guessed, macA, observe.Kind, "printer", observe.Nmap, 0.76), obs(guessed, macA, observe.Kind, "ap", observe.Passive, 0.5))
	e.record(obs(stated, macB, observe.Kind, "ap", observe.Passive, 0.5))
	follow := "follow"
	for _, mac := range []string{macA, macB} {
		id := e.idByMAC(mac)
		if err := e.svc.MarkFirstScan(e.ctx(), id); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", id, inventory.Patch{RegularScan: &follow}); err != nil {
			t.Fatal(err)
		}
	}
	allowed := func(regular ...string) map[string]bool {
		t.Helper()
		st, err := e.svc.Settings(e.ctx())
		if err != nil {
			t.Fatal(err)
		}
		in := inventory.SettingsInput{Settings: st, ScopeConfirmed: true}
		in.RegularScanKinds = regular
		if _, err := e.svc.SaveSettings(e.ctx(), "admin@acme.example", in); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, mac := range []string{macA, macB} {
			d, err := e.svc.ScanPolicy(e.ctx(), e.idByMAC(mac))
			if err != nil {
				t.Fatal(err)
			}
			out[mac] = d.Allowed
		}
		return out
	}
	if got := allowed("ap"); got[macA] || !got[macB] {
		t.Errorf("access points picked: the device the scan guessed a printer allowed %v (want false), the stated one %v (want true)", got[macA], got[macB])
	}
	if got := allowed("ap", "printer"); !got[macA] {
		t.Error("access points and printers picked: the device is still not scanned on schedule")
	}
}
