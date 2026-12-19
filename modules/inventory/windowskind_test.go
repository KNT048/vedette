package inventory_test

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// windowsHint is the confidence of the type a Windows DHCP client or browse announcement gives (sensor-passive capture.ConfWindowsKind
// is this constant): raising it above another passive type turns these tests red.
const windowsHint = observe.WindowsHintConfidence

// A Windows hint (INV-69) types a device pc or server only where nothing else does: every other type wins over it, and it never makes a
// device's scanning less careful than another type would, whichever arrives first. A fragile type the hint outranks (a scan's guess)
// keeps the device fragile, a person's fragile flag and "never" hold, and a device it types is scanned as before after its gentle
// scan whenever another statement made it careful.
func TestWindowsHintNeverOverridesAFragileOrCarefulKind(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.20.0/24")
	type kindObs struct {
		kind string
		src  observe.Source
		conf float64
	}
	host := byte(10)
	for _, c := range []struct {
		name    string
		other   []kindObs
		hint    string
		kind    string
		fragile bool
	}{
		{"an mDNS iot type", []kindObs{{"iot", observe.Passive, 0.3}}, "pc", "iot", true},
		{"an mDNS printer", []kindObs{{"printer", observe.Passive, 0.5}}, "pc", "printer", true},
		{"a WS-Discovery camera", []kindObs{{"camera", observe.Passive, 0.5}}, "server", "camera", true},
		{"an LLDP access point", []kindObs{{"ap", observe.Passive, 0.6}}, "pc", "ap", true},
		{"a scan's printer guess", []kindObs{{"printer", observe.Nmap, 0.76}}, "pc", "pc", true},
		{"a scan's camera guess by the port rule", []kindObs{{"camera", observe.Scan, 0.4}}, "server", "server", true},
		{"an agent's type", []kindObs{{"server", observe.Agent, 0.95}}, "pc", "server", false},
		{"SNMP's switch", []kindObs{{"switch", observe.SNMP, 0.5}}, "pc", "switch", false},
		{"a passive switch", []kindObs{{"switch", observe.Passive, 0.6}}, "pc", "switch", false},
		{"nothing else", nil, "pc", "pc", false},
		{"nothing else, a server", nil, "server", "server", false},
	} {
		for _, hintFirst := range []bool{true, false} {
			host++
			ip := netip.AddrFrom4([4]byte{192, 168, 20, host})
			mac := fmt.Sprintf("02:00:00:00:68:%02x", ip.As4()[3])
			hint := obs(ip, mac, observe.Kind, c.hint, observe.Passive, windowsHint)
			if hintFirst {
				e.record(hint)
			}
			for _, o := range c.other {
				e.record(obs(ip, mac, observe.Kind, o.kind, o.src, o.conf))
			}
			if !hintFirst {
				e.record(hint)
			}
			id := e.idByMAC(mac)
			if d := e.device(id); d.Kind != c.kind || d.Fragile != c.fragile {
				t.Errorf("%s (hint first %v): kind %q fragile %v, want %q fragile %v", c.name, hintFirst, d.Kind, d.Fragile, c.kind, c.fragile)
			}
			// after its one gentle scan a device another type made careful is not scanned again; one the hint alone typed is
			if err := e.svc.MarkFirstScan(e.ctx(), id); err != nil {
				t.Fatal(err)
			}
			d, err := e.svc.ScanPolicy(e.ctx(), id)
			if err != nil {
				t.Fatal(err)
			}
			if d.Allowed == c.fragile {
				t.Errorf("%s (hint first %v): after the gentle scan allowed %v (%s), want %v", c.name, hintFirst, d.Allowed, d.Reason, !c.fragile)
			}
		}
	}
}

// A person's type, fragile flag and "never scan" hold over a device the Windows hint types: the hint changes its type, never its care.
func TestWindowsHintKeepsAPersonsScanChoices(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.confirmScope("192.168.21.0/24")
	fragileIP, neverIP := netip.MustParseAddr("192.168.21.10"), netip.MustParseAddr("192.168.21.11")
	e.record(obs(fragileIP, macA, observe.Hostname, "desk-1", observe.Passive, 0.6))
	e.record(obs(neverIP, macB, observe.Hostname, "desk-2", observe.Passive, 0.6))
	yes, never := true, "never"
	if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", e.idByMAC(macA), inventory.Patch{Fragile: &yes}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", e.idByMAC(macB), inventory.Patch{RegularScan: &never}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ip  netip.Addr
		mac string
	}{{fragileIP, macA}, {neverIP, macB}} {
		e.record(obs(c.ip, c.mac, observe.Kind, "pc", observe.Passive, windowsHint))
		id := e.idByMAC(c.mac)
		if err := e.svc.MarkFirstScan(e.ctx(), id); err != nil {
			t.Fatal(err)
		}
		d, err := e.svc.ScanPolicy(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		if dev := e.device(id); dev.Kind != "pc" || d.Allowed {
			t.Errorf("%s: kind %q, scanned after its gentle scan %v (%s): a person's choice must hold", c.mac, dev.Kind, d.Allowed, d.Reason)
		}
	}
	if !e.device(e.idByMAC(macA)).Fragile {
		t.Error("the person's fragile flag was dropped")
	}
	// a person's type: the hint never replaces it
	const typed = "02:00:00:00:69:01"
	typedIP := netip.MustParseAddr("192.168.21.12")
	e.record(obs(typedIP, typed, observe.Hostname, "kiosk", observe.Passive, 0.6))
	printer := "printer"
	if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", e.idByMAC(typed), inventory.Patch{Kind: &printer}); err != nil {
		t.Fatal(err)
	}
	e.record(obs(typedIP, typed, observe.Kind, "pc", observe.Passive, windowsHint))
	if dev := e.device(e.idByMAC(typed)); dev.Kind != "printer" || !dev.Fragile {
		t.Errorf("a person's printer became %q (fragile %v)", dev.Kind, dev.Fragile)
	}
}

// A device any source types a router or a firewall (a gateway, also a type that acts as one: a modem) keeps that type over the Windows
// hint, whatever the hint outranks otherwise (INV-69): a router that passes on a Windows frame is never typed pc or server.
func TestWindowsHintNeverRetypesAGateway(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i, c := range []struct {
		src  observe.Source
		kind string
		conf float64
	}{
		{observe.Nmap, "router", 0.76},
		{observe.Scan, "firewall", 0.4},
		{observe.Nmap, "modem", 0.5},
		{observe.Passive, "router", 0.5},
	} {
		for _, hintFirst := range []bool{true, false} {
			mac := fmt.Sprintf("02:00:00:00:70:%02x", 2*i+map[bool]int{true: 0, false: 1}[hintFirst])
			hint := obsv(mac, observe.Kind, "pc", observe.Passive, windowsHint)
			gw := obsv(mac, observe.Kind, c.kind, c.src, c.conf)
			if hintFirst {
				e.record(hint, gw)
			} else {
				e.record(gw, hint)
			}
			if d := e.device(e.idByMAC(mac)); d.Kind != c.kind {
				t.Errorf("%s %s (hint first %v): kind %q", c.src, c.kind, hintFirst, d.Kind)
			}
		}
	}
	// the hint with no gateway still types a device another scan guess names (not a gateway): pc over the scan's server
	const mac = "02:00:00:00:70:ff"
	e.record(obsv(mac, observe.Kind, "server", observe.Nmap, 0.76), obsv(mac, observe.Kind, "pc", observe.Passive, windowsHint))
	if d := e.device(e.idByMAC(mac)); d.Kind != "pc" {
		t.Errorf("the hint over a scan's server: kind %q, want pc", d.Kind)
	}
}
