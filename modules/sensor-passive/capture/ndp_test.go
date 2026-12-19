package capture

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// IPv6 link messages: an IPv6 host is heard on the box's link even when it says nothing over IPv4.

var (
	llPC     = netip.MustParseAddr("fe80::a8bb:ccff:fe00:11")
	allNodes = netip.MustParseAddr("ff02::1")
	mldv2    = netip.MustParseAddr("ff02::16")
)

// ipv6Frame is an Ethernet frame from src holding an IPv6 packet with the given hop limit; hbh puts a hop-by-hop header with a
// router alert in front of the ICMPv6 message, as a listener report carries.
func ipv6Frame(src pktgen.MAC, sip, dip netip.Addr, hop uint8, hbh bool, icmp []byte) []byte {
	payload, next := icmp, byte(protoICMPv6)
	if hbh {
		payload = append([]byte{protoICMPv6, 0, 5, 2, 0, 0, 1, 0}, icmp...)
		next = 0
	}
	h := make([]byte, 40, 40+len(payload))
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(payload))) //nolint:gosec // test packets are small
	h[6], h[7] = next, hop
	s, d := sip.As16(), dip.As16()
	copy(h[8:24], s[:])
	copy(h[24:40], d[:])
	dst := pktgen.MAC{0x33, 0x33, 0, 0, 0, 1}
	return pktgen.Eth(dst, src, etherIPv6, append(h, payload...))
}

// mldv2Report is a listener report naming no group (its records are not read).
func mldv2Report() []byte { return []byte{icmp6MLDv2Report, 0, 0, 0, 0, 0, 0, 0} }

// neighbour is a neighbour solicitation (or advertisement) for target with a link-layer address option holding lla (none
// when lla is the zero MAC).
func neighbour(typ uint8, target netip.Addr, lla pktgen.MAC) []byte {
	b := make([]byte, 24)
	b[0] = typ
	t := target.As16()
	copy(b[8:24], t[:])
	if lla != (pktgen.MAC{}) {
		opt := uint8(ndpOptSource)
		if typ == icmp6NeighAdv {
			opt = ndpOptTarget
		}
		b = append(b, opt, 1)
		b = append(b, lla[:]...)
	}
	return b
}

func routerAdvert(lla pktgen.MAC) []byte {
	b := make([]byte, 16)
	b[0], b[4] = icmp6RouterAdv, 64
	return append(b, ndpOptSource, 1, lla[0], lla[1], lla[2], lla[3], lla[4], lla[5])
}

func macReported(obs []observe.Observation, m pktgen.MAC) bool {
	for _, o := range obs {
		if o.AssetHint.MAC == m.String() && o.Field == observe.MAC && !o.AssetHint.IP.IsValid() {
			return true
		}
	}
	return false
}

// A host heard only through its IPv6 link messages (a listener report, a neighbour solicitation or advertisement, a router's
// advertisement) becomes a device by its MAC, with no address; with the vendor of its card like any new MAC.
func TestIPv6LinkMessagesReportTheirSender(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		frame []byte
	}{
		{"listener report", ipv6Frame(pktgen.Laptop, llPC, mldv2, 1, true, mldv2Report())},
		{"listener query", ipv6Frame(pktgen.Laptop, llPC, allNodes, 1, true, []byte{icmp6MLDQuery, 0, 0, 0, 0x27, 0x10, 0, 0})},
		{"listener report before an address", ipv6Frame(pktgen.Laptop, netip.IPv6Unspecified(), mldv2, 1, true, mldv2Report())},
		{"duplicate address check", ipv6Frame(pktgen.Laptop, netip.IPv6Unspecified(), allNodes, 255, false, neighbour(icmp6NeighSol, llPC, pktgen.MAC{}))},
		{"neighbour solicitation", ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, neighbour(icmp6NeighSol, llPC, pktgen.Laptop))},
		{"neighbour advertisement", ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, neighbour(icmp6NeighAdv, llPC, pktgen.Laptop))},
		{"router advertisement", ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, routerAdvert(pktgen.Laptop))},
	} {
		e, _ := newEngine(own)
		e.Handle(Packet{At: pktgen.T0, Data: c.frame})
		obs, _ := e.Drain(pktgen.T0, true)
		if !macReported(obs, pktgen.Laptop) {
			t.Errorf("%s: the sender was not reported: %+v (counters %v)", c.name, obs, e.Counters())
		}
		if countObs(obs, pktgen.Laptop.String(), observe.Vendor) != 1 {
			t.Errorf("%s: no vendor for the new MAC: %+v", c.name, obs)
		}
	}
}

// What is not a host's own message on the box's link says nothing: a forwarded copy (another hop limit), a router
// advertisement from a global address, a link-layer address that is not the frame's source (counted), the box itself, a
// group source MAC, other ICMPv6 and IPv6 traffic; malformed bytes are counted.
func TestIPv6LinkMessagesThatSayNothing(t *testing.T) {
	t.Parallel()
	global := netip.MustParseAddr("2001:db8::11")
	boxLL := netip.MustParseAddr("fe80::1")
	short := ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, neighbour(icmp6NeighSol, llPC, pktgen.MAC{}))
	short = short[:len(short)-4]
	badOpt := ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, append(neighbour(icmp6NeighSol, llPC, pktgen.MAC{}), ndpOptSource, 0, 0, 0, 0, 0, 0, 0))
	echo := []byte{128, 0, 0, 0, 0, 1, 0, 1}
	for _, c := range []struct {
		name, counter string
		frame         []byte
	}{
		{"forwarded solicitation", "", ipv6Frame(pktgen.Laptop, llPC, allNodes, 254, false, neighbour(icmp6NeighSol, llPC, pktgen.Laptop))},
		{"forwarded report", "", ipv6Frame(pktgen.Laptop, llPC, mldv2, 2, true, mldv2Report())},
		{"report from a global address", "", ipv6Frame(pktgen.Laptop, global, mldv2, 1, true, mldv2Report())},
		{"advertisement from a global address", "", ipv6Frame(pktgen.Laptop, global, allNodes, 255, false, routerAdvert(pktgen.Laptop))},
		{"another link-layer address", "ndp_mac_mismatch", ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, neighbour(icmp6NeighSol, llPC, pktgen.PC))},
		{"the box", "", ipv6Frame(pktgen.Box, boxLL, mldv2, 1, true, mldv2Report())},
		{"a group source", "", ipv6Frame(pktgen.MAC{0x33, 0x33, 0, 0, 0, 2}, llPC, mldv2, 1, true, mldv2Report())},
		{"an echo request", "", ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, echo)},
		{"UDP", "", pktgen.Eth(pktgen.Bcast, pktgen.Laptop, etherIPv6, append([]byte{0x60, 0, 0, 0, 0, 8, protoUDP, 255}, make([]byte, 40)...))},
		{"truncated message", "malformed_ipv6", short},
		{"zero-length option", "malformed_ipv6", badOpt},
		{"short header", "malformed_ipv6", pktgen.Eth(pktgen.Bcast, pktgen.Laptop, etherIPv6, []byte{0x60, 0, 0})},
		{"version 4 in an IPv6 frame", "malformed_ipv6", pktgen.Eth(pktgen.Bcast, pktgen.Laptop, etherIPv6, make([]byte, 48))},
	} {
		e, _ := newEngine(own)
		e.Handle(Packet{At: pktgen.T0, Data: c.frame})
		obs, _ := e.Drain(pktgen.T0, true)
		if len(obs) != 0 {
			t.Errorf("%s: %+v", c.name, obs)
		}
		if c.counter != "" && e.Counters()[c.counter] != 1 {
			t.Errorf("%s: counters %v, want %s", c.name, e.Counters(), c.counter)
		}
	}
}

// IPv6 link messages carry no IPv4 address for the exclusion filters (INV-7); a MAC heard from an excluded address is left
// out of them too, so an excluded host does not come back as a device through IPv6.
func TestIPv6LinkMessagesOfAnExcludedHostAreLeftOut(t *testing.T) {
	t.Parallel()
	cfg := own
	cfg.Filters = []Filter{{"host", pktgen.LaptopIP.String()}}
	e, err := newEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	report := ipv6Frame(pktgen.Laptop, llPC, mldv2, 1, true, mldv2Report())
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.Laptop, pktgen.LaptopIP, pktgen.MAC{}, pktgen.RouterIP)})
	e.Handle(Packet{At: pktgen.T0, Data: report})
	e.Handle(Packet{At: pktgen.T0, Data: ipv6Frame(pktgen.PC, netip.MustParseAddr("fe80::2"), mldv2, 1, true, mldv2Report())})
	obs, _ := e.Drain(pktgen.T0, true)
	if macReported(obs, pktgen.Laptop) {
		t.Errorf("an excluded host was reported through IPv6: %+v", obs)
	}
	if !macReported(obs, pktgen.PC) {
		t.Errorf("a host the filters do not name was left out: %+v", obs)
	}
}

func FuzzParseIPv6Link(f *testing.F) {
	seeds(f, ipv6Frame(pktgen.Laptop, llPC, mldv2, 1, true, mldv2Report())[14:],
		ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, neighbour(icmp6NeighAdv, llPC, pktgen.Laptop))[14:],
		ipv6Frame(pktgen.Laptop, llPC, allNodes, 255, false, routerAdvert(pktgen.Laptop))[14:])
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseIPv6Link(b)
		if err != nil {
			return
		}
		switch m.typ {
		case icmp6MLDQuery, icmp6MLDReport, icmp6MLDv2Report, icmp6RouterSol, icmp6RouterAdv, icmp6NeighSol, icmp6NeighAdv:
		default:
			t.Fatalf("type %d read as a link message", m.typ)
		}
		if b[7] != 1 && b[7] != 255 {
			t.Fatalf("hop limit %d read", b[7])
		}
	})
}
