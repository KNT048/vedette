package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

const firewallMAC = "00:1b:17:00:01:02" // an IEEE block of Palo Alto Networks

// A device that states its system in its SNMP answer has that system as a software line, for a maker no row of network-os.json names;
// an announcement of a system counts on its maker's card only.
func TestStatedSystemIsALine(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.0.2.40")
	at := func(f observe.Field, v string, src observe.Source) observe.Observation {
		return observe.Observation{AssetHint: observe.AssetHint{IP: ip}, Field: f, Value: v, Source: src, Confidence: 0.9}
	}
	e.record(at(observe.Vendor, "Palo Alto Networks", observe.SNMP), at(observe.OS, "PAN-OS 11.1.4-h1", observe.SNMP))
	id := e.idOf(ip.String())
	line := func(want string) {
		t.Helper()
		m, ok, err := e.svc.MatchInput(e.ctx(), id)
		if err != nil || !ok {
			t.Fatalf("%v %v", ok, err)
		}
		if len(m.Software) != 1 || m.Software[0].Product != "PAN-OS" || m.Software[0].Version != want ||
			m.Software[0].CPE != "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*" {
			t.Fatalf("software %+v, want PAN-OS %s", m.Software, want)
		}
	}
	line("11.1.4-h1")

	// an announcement on another maker's card is no line
	announce(e, vmwareMAC, "PA-440", "Palo Alto Networks PAN-OS 9.0.0")
	other := e.idByMAC(vmwareMAC)
	if m, ok, err := e.svc.MatchInput(e.ctx(), other); err != nil || !ok || len(m.Software) != 0 {
		t.Errorf("a card of another maker vouched: %v %v %+v", ok, err, m.Software)
	}
}
