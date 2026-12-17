package capture

// The discovery membership (membership.go) and the discovery card read beside a SPAN card: which card, when the membership is
// renewed, what the kernel filter of that card keeps, and what its frames may feed.

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linkclass"

	"golang.org/x/net/bpf"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

func card(name, addr string) Interface {
	c := Interface{Kind: linkclass.Ethernet, Name: name, MAC: "02:00:00:00:00:" + fmt.Sprintf("%02x", len(name)), Link: true}
	if addr != "" {
		c.Addresses = []netip.Prefix{netip.MustParsePrefix(addr)}
	}
	return c
}

func routed(c Interface, metric uint32) Interface {
	c.DefaultRoute, c.RouteMetric = true, metric
	return c
}

// Every row of the rule: the listened card without SPAN, never the SPAN card, the lowest-metric default route, the wired card on a
// tie, internal addresses only, no virtual link.
func TestDiscoveryCardRule(t *testing.T) {
	t.Parallel()
	lan := card("enp4s0", "192.168.1.10/24")
	span := card("enp1s0", "")
	wifi := card("wlp2s0", "192.168.1.30/24")
	wifi.Kind = linkclass.Wireless
	kindOf := func(c Interface, k linkclass.Kind, master string, upper bool) Interface {
		c.Kind, c.Master, c.Upper = k, master, upper
		return c
	}
	for _, c := range []struct {
		name  string
		st    Settings
		cards []Interface
		want  string
	}{
		{"nothing listened", Settings{}, []Interface{lan}, ""},
		{"no SPAN: the listened card", Settings{Interface: "enp4s0"}, []Interface{lan, span}, "enp4s0"},
		{"no SPAN: another chosen card with an internal address", Settings{Interface: "wlp2s0"}, []Interface{lan, wifi}, "wlp2s0"},
		{"no SPAN: the listened card has no address", Settings{Interface: "enp1s0"}, []Interface{lan, span}, ""},
		{"no SPAN: only a public address (a server)", Settings{Interface: "eth0"}, []Interface{card("eth0", "203.0.113.10/24")}, ""},
		{"no SPAN: 100.64/10 is internal", Settings{Interface: "eth0"}, []Interface{card("eth0", "100.72.1.5/16")}, "eth0"},
		{"no SPAN: a card the machine does not have", Settings{Interface: "eth9"}, []Interface{lan}, ""},
		{"SPAN: the card with the default route", Settings{Interface: "enp1s0", Span: true}, []Interface{span, routed(lan, 100), card("enp5s0", "10.0.0.2/24")}, "enp4s0"},
		{"SPAN: wired 100 before Wi-Fi 600", Settings{Interface: "enp1s0", Span: true}, []Interface{span, routed(wifi, 600), routed(lan, 100)}, "enp4s0"},
		{"SPAN: Wi-Fi with the lower metric wins", Settings{Interface: "enp1s0", Span: true}, []Interface{span, routed(wifi, 50), routed(lan, 100)}, "wlp2s0"},
		{"SPAN: an equal metric, wired before Wi-Fi", Settings{Interface: "enp1s0", Span: true}, []Interface{span, routed(wifi, 100), routed(lan, 100)}, "enp4s0"},
		{"SPAN: an equal metric on two wired cards", Settings{Interface: "enp1s0", Span: true}, []Interface{span, routed(lan, 100), routed(card("enp5s0", "10.0.0.2/24"), 100)}, ""},
		{"SPAN: no default route, one wired card", Settings{Interface: "enp1s0", Span: true}, []Interface{span, lan, wifi}, "enp4s0"},
		{"SPAN: no default route, two wired cards", Settings{Interface: "enp1s0", Span: true}, []Interface{span, lan, card("enp5s0", "10.0.0.2/24")}, ""},
		{"SPAN: the default route on a public card only", Settings{Interface: "enp1s0", Span: true}, []Interface{span, routed(card("enp5s0", "203.0.113.10/24"), 0), lan}, "enp4s0"},
		{"SPAN: the SPAN card claims the default route", Settings{Interface: "enp1s0", Span: true}, []Interface{routed(card("enp1s0", "192.168.1.9/24"), 0), lan}, "enp4s0"},
		{"SPAN: only the SPAN card", Settings{Interface: "enp1s0", Span: true}, []Interface{span}, ""},
		{"SPAN: addresses on a bridge only", Settings{Interface: "enp1s0", Span: true}, []Interface{span, kindOf(card("enp4s0", ""), linkclass.Ethernet, "br0", true), routed(kindOf(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 0)}, "br0"},
		{"no SPAN: the listened port of a bridge: the address link is the bridge", Settings{Interface: "enp4s0"}, []Interface{kindOf(card("enp4s0", ""), linkclass.Ethernet, "br0", true), kindOf(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true)}, "br0"},
		{"no SPAN: a port of a bond under a bridge: two hops", Settings{Interface: "eno1"}, []Interface{kindOf(card("eno1", ""), linkclass.Ethernet, "bond0", true), kindOf(card("bond0", ""), linkclass.Bond, "br0", true), kindOf(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true)}, "br0"},
		{"no SPAN: the card is the bridge itself", Settings{Interface: "br0"}, []Interface{kindOf(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true)}, "br0"},
		{"no SPAN: the parent of a VLAN holds no address: no one link", Settings{Interface: "eno1"}, []Interface{kindOf(card("eno1", ""), linkclass.Ethernet, "", true), kindOf(card("eno1.10", "192.168.1.10/24"), linkclass.VLAN, "", false)}, ""},
		{"no SPAN: five masters up is too far", Settings{Interface: "a"}, []Interface{kindOf(card("a", ""), linkclass.Ethernet, "b", true), kindOf(card("b", ""), linkclass.Bond, "c", true), kindOf(card("c", ""), linkclass.Bridge, "d", true), kindOf(card("d", ""), linkclass.Bridge, "e", true), kindOf(card("e", ""), linkclass.Bridge, "f", true), kindOf(card("f", "192.168.1.10/24"), linkclass.Bridge, "", true)}, ""},
		{"a link that is not a card is never the discovery card", Settings{Interface: "docker0"}, []Interface{kindOf(card("docker0", "172.17.0.1/16"), linkclass.None, "", true)}, ""},
		{"SPAN: addresses on a VLAN link only", Settings{Interface: "enp1s0", Span: true}, []Interface{span, routed(kindOf(card("enp4s0.10", "192.168.1.10/24"), linkclass.VLAN, "", false), 0)}, "enp4s0.10"},
	} {
		got, why := discoveryCard(c.st, c.cards)
		if got != c.want {
			t.Errorf("%s: %q (%s), want %q", c.name, got, why, c.want)
		}
		if got == "" && why == "" {
			t.Errorf("%s: no card and no reason", c.name)
		}
	}
}

// Whatever the cards and the settings, the discovery card is never the SPAN card, neither for the membership nor for the reader
// beside it.
func TestNeverJoinsOnTheSpanCard(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a fixed seed: the same card lists on every run
	names := []string{"eth0", "eth1", "enp4s0", "wlp2s0", "br0", "eth0.10"}
	addrs := []string{"", "192.168.1.5/24", "10.1.2.3/8", "203.0.113.4/24", "172.20.0.1/16"}
	g := &fakeGroup{}
	for range 5000 {
		var cards []Interface
		for _, n := range names {
			if rng.IntN(3) == 0 {
				continue
			}
			c := card(n, addrs[rng.IntN(len(addrs))])
			if rng.IntN(2) == 0 {
				c = routed(c, uint32(rng.IntN(3)*100)) //nolint:gosec // 0, 100 or 200
			}
			cards = append(cards, c)
		}
		if len(cards) == 0 {
			continue
		}
		st := Settings{Interface: cards[rng.IntN(len(cards))].Name, Span: true}
		r := &Runner{links: &fakeLinks{}, join: g.join, openLAN: func(string) (Source, error) { return nil, ErrNoLiveCapture }, ifaces: func(context.Context) ([]Interface, error) { return cards, nil },
			clock: time.Now, heard: &heardClock{}, totals: map[string]int64{}, log: slog.New(slog.DiscardHandler)}
		r.setWant(st)
		r.tendDiscovery(t.Context())
		for _, rd := range r.sideReaders(st, cards) {
			if rd.card == st.Interface {
				t.Fatalf("the reader beside the SPAN card %s is the SPAN card (cards %+v)", st.Interface, cards)
			}
		}
		for _, j := range g.joined() {
			if j == st.Interface {
				t.Fatalf("joined on the SPAN card %s (cards %+v)", j, cards)
			}
		}
		r.leaveDiscovery()
		g.reset()
	}
}

// renewDue: only while the discovery card's capture runs, only after 150 s without a general query, then every 120 s.
func TestRenewalOnlyWithoutAQuerierAndWithALiveReader(t *testing.T) {
	t.Parallel()
	t0 := pktgen.T0
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	for _, c := range []struct {
		name                   string
		now, renewed, frame, q time.Time
		want                   bool
	}{
		{"a querier heard 100 s ago", at(400), at(0), at(399), at(300), false},
		{"no query since the join, 149 s", at(149), at(0), at(148), time.Time{}, false},
		{"no query since the join, 150 s", at(150), at(0), at(149), time.Time{}, true},
		{"renewed 119 s ago", at(269), at(150), at(268), time.Time{}, false},
		{"renewed 120 s ago", at(270), at(150), at(269), time.Time{}, true},
		{"the querier went away 150 s ago", at(500), at(0), at(499), at(350), true},
		{"the reader is dead: no frame for 61 s", at(400), at(0), at(339), time.Time{}, false},
		{"the reader never delivered", at(400), at(0), time.Time{}, time.Time{}, false},
	} {
		if got := renewDue(c.now, t0, c.renewed, c.frame, c.q); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	// The same through the Runner: a fake clock, the frames and queries as the Engine records them.
	var mu sync.Mutex
	now := t0
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	g := &fakeGroup{}
	r, err := New(Config{Link: newFakeLink(), Join: g.join, Links: &fakeLinks{}, Clock: clock,
		Interfaces: func(context.Context) ([]Interface, error) { return []Interface{card("eth0", "192.168.10.2/24")}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	r.setWant(Settings{Interface: "eth0"})
	tick := func(frame bool) {
		if frame {
			r.heard.noteFrame(clock())
		}
		r.tendDiscovery(ctx)
	}
	tick(true)
	for range 4 { // 120 s
		advance(30 * time.Second)
		tick(true)
	}
	if g.renewals() != 0 {
		t.Fatalf("renewed %d times within 150 s of the join", g.renewals())
	}
	advance(30 * time.Second) // 150 s, no query
	tick(true)
	if g.renewals() != 1 {
		t.Fatalf("renewals %d at 150 s without a querier, want 1", g.renewals())
	}
	for range 4 {
		advance(30 * time.Second)
		tick(true)
	}
	if g.renewals() != 2 {
		t.Fatalf("renewals %d 120 s later, want 2", g.renewals())
	}
	// a querier: the Engine hears it, and the kernel answers it alone
	eng, _ := newEngine(engineConfig{Clock: clock, Heard: r.heard, OwnMACs: own.OwnMACs, OwnIPs: own.OwnIPs, OwnPrefixes: own.OwnPrefixes,
		Filters: []Filter{{Type: "host", Value: pktgen.RouterIP.String()}}}) // a querier the admin excluded still counts
	for range 10 {
		advance(30 * time.Second)
		eng.Handle(Packet{At: clock(), Data: generalQuery(pktgen.RouterIP)})
		tick(true)
	}
	if g.renewals() != 2 {
		t.Errorf("renewals %d while a querier asks every 30 s, want still 2", g.renewals())
	}
	// the querier goes, and so does the reader: nothing is renewed on a dead capture
	advance(10 * time.Minute)
	tick(false)
	if g.renewals() != 2 {
		t.Errorf("renewals %d with a capture that delivers nothing, want still 2", g.renewals())
	}
	if g.joins() != 1 {
		t.Errorf("%d joins: the membership was dropped and made again", g.joins())
	}
}

// generalQuery is an IGMPv2 general query from src to 224.0.0.1.
func generalQuery(src netip.Addr) []byte {
	return pktgen.Eth(pktgen.MAC{0x01, 0x00, 0x5e, 0, 0, 1}, pktgen.Router, 0x0800,
		pktgen.IPv4(src, netip.MustParseAddr("224.0.0.1"), 2, []byte{0x11, 100, 0xee, 0x9b, 0, 0, 0, 0}))
}

// Only a general query on the discovery card counts: with SPAN, a query on the SPAN card is another segment's.
func TestQueriesAreHeardOnlyOnTheDiscoveryCard(t *testing.T) {
	t.Parallel()
	report := pktgen.Eth(pktgen.MAC{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, pktgen.PC, 0x0800,
		pktgen.IPv4(pktgen.PCIP, netip.MustParseAddr("239.255.255.250"), 2, []byte{0x16, 0, 0xfa, 0x04, 239, 255, 255, 250}))
	for _, c := range []struct {
		name string
		span bool
		p    Packet
		want bool
	}{
		{"no SPAN: the listened card", false, Packet{At: pktgen.T0, Data: generalQuery(pktgen.RouterIP)}, true},
		{"SPAN: the SPAN card", true, Packet{At: pktgen.T0, Data: generalQuery(pktgen.RouterIP)}, false},
		{"SPAN: the card beside it", true, Packet{At: pktgen.T0, Data: generalQuery(pktgen.RouterIP), Lan: true}, true},
		{"a report is no query", false, Packet{At: pktgen.T0, Data: report}, false},
		{"a short IGMP message", false, Packet{At: pktgen.T0, Data: generalQuery(pktgen.RouterIP)[:14+20+4]}, false},
	} {
		h := &heardClock{}
		cfg := own
		cfg.Span, cfg.Heard = c.span, h
		e, _ := newEngine(cfg)
		e.Handle(c.p)
		if _, q := h.times(); q.IsZero() == c.want {
			t.Errorf("%s: query heard %v, want %v", c.name, !q.IsZero(), c.want)
		}
	}
}

// The kernel filter of the discovery card beside a SPAN card, run in a BPF machine with the query socket on port 50000: what
// discovery reads passes, the box's own unicast traffic does not.
func TestLanFilter(t *testing.T) {
	t.Parallel()
	var prog []bpf.Instruction
	for i, in := range lanFilterFor(50000) {
		d := bpf.RawInstruction{Op: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}.Disassemble()
		if _, raw := d.(bpf.RawInstruction); raw {
			t.Fatalf("instruction %d (%+v) is not one the machine knows", i, in)
		}
		prog = append(prog, d)
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatal(err)
	}
	box := pktgen.Box
	udpTo := func(dst pktgen.MAC, src pktgen.MAC, sip, dip netip.Addr, sport, dport uint16, payload []byte) []byte {
		return pktgen.UDPFrame(dst, src, sip, dip, sport, dport, payload)
	}
	ok200 := []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0\r\n\r\n")
	fragment := udpTo(box, pktgen.Router, pktgen.RouterIP, pktgen.BoxIP, 49152, 50000, ok200)
	fragment[14+6] = 0x00
	fragment[14+7] = 0x10 // fragment offset 16: a later fragment
	tagged := pktgen.EthVLAN(box, pktgen.Router, 10, 0x0800, pktgen.IPv4(pktgen.RouterIP, pktgen.BoxIP, 17, pktgen.UDP(1900, 50000, ok200)))
	withOptions := pktgen.IPv4(pktgen.RouterIP, pktgen.BoxIP, 17, pktgen.UDP(1900, 50000, ok200))
	withOptions = append(append(append([]byte{0x46}, withOptions[1:20]...), 0x94, 0x04, 0, 0), withOptions[20:]...) // IHL 6: a router alert option
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"ARP request (broadcast)", pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.BoxIP), true},
		{"ARP reply to the box (unicast)", pktgen.ARP(box, 2, pktgen.Router, pktgen.RouterIP, box, pktgen.BoxIP), true},
		{"LLDP", pktgen.LLDP(pktgen.Switch, pktgen.LLDPInfo{Chassis: pktgen.Switch, Port: "ge-0/0/22", SysName: "sw"}), true},
		{"CDP (802.3 to 01:00:0c:cc:cc:cc)", append([]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc, 0xaa, 0xbb, 0xcc, 0, 0, 0x14, 0, 8}, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0), true},
		{"MNDP (broadcast)", udpTo(pktgen.Bcast, pktgen.Router, pktgen.RouterIP, netip.MustParseAddr("255.255.255.255"), 5678, 5678, []byte{0, 0, 0, 0}), true},
		{"DHCP (broadcast)", udpTo(pktgen.Bcast, pktgen.PC, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"), 68, 67, pktgen.DHCP(1, pktgen.PC, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1})), true},
		{"mDNS", udpTo(pktgen.Mcast4, pktgen.Printer, pktgen.PrinterIP, netip.MustParseAddr("224.0.0.251"), 5353, 5353, []byte{0, 0, 0x84, 0}), true},
		{"SSDP NOTIFY to the group", udpTo(pktgen.MAC{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, pktgen.Router, pktgen.RouterIP, netip.MustParseAddr("239.255.255.250"), 1900, 1900, pktgen.SSDPNotify("HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0", "upnp:rootdevice", "uuid:x::upnp:rootdevice", "http://192.168.10.1/")), true},
		{"SSDP answer to the box from 1900", udpTo(box, pktgen.Router, pktgen.RouterIP, pktgen.BoxIP, 1900, 50000, ok200), true},
		{"SSDP answer to the box from an ephemeral port", udpTo(box, pktgen.Router, pktgen.RouterIP, pktgen.BoxIP, 49152, 50000, ok200), true},
		{"SSDP answer with IP options", pktgen.Eth(box, pktgen.Router, 0x0800, withOptions), true},
		{"browse (broadcast)", udpTo(pktgen.Bcast, pktgen.PC, pktgen.PCIP, netip.MustParseAddr("192.168.10.255"), 138, 138, []byte{0x11, 0x02}), true},
		{"IGMP query", generalQuery(pktgen.RouterIP), true},
		{"WS-Discovery Hello to the group", udpTo(pktgen.MAC{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, pktgen.PC, pktgen.PCIP, netip.MustParseAddr("239.255.255.250"), 3702, 3702, []byte("<?xml")), true},
		{"LLMNR (224.0.0.252)", udpTo(pktgen.MAC{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfc}, pktgen.PC, pktgen.PCIP, netip.MustParseAddr("224.0.0.252"), 50000, 5355, []byte{0, 1}), true},
		{"IPv6 multicast (33:33)", pktgen.Eth(pktgen.MAC{0x33, 0x33, 0, 0, 0, 0xfb}, pktgen.PC, 0x86dd, make([]byte, 40)), true},
		{"a flooded camera stream to 239.1.1.1", udpTo(pktgen.MAC{0x01, 0x00, 0x5e, 0x01, 0x01, 0x01}, pktgen.PC, pktgen.PCIP, netip.MustParseAddr("239.1.1.1"), 5004, 5004, make([]byte, 1200)), false},
		{"IPTV to 232.10.0.1", udpTo(pktgen.MAC{0x01, 0x00, 0x5e, 0x0a, 0x00, 0x01}, pktgen.PC, pktgen.PCIP, netip.MustParseAddr("232.10.0.1"), 5000, 5000, make([]byte, 1316)), false},
		{"another group next to the discovery one (239.255.255.251)", udpTo(pktgen.MAC{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfb}, pktgen.PC, pktgen.PCIP, netip.MustParseAddr("239.255.255.251"), 37810, 37810, []byte{1}), false},
		{"a group of 224.0.1.x (01:00:5e:00:01:xx)", udpTo(pktgen.MAC{0x01, 0x00, 0x5e, 0x00, 0x01, 0x81}, pktgen.PC, pktgen.PCIP, netip.MustParseAddr("224.0.1.129"), 319, 319, []byte{1}), false},
		{"a web request to the box", pktgen.TCPFrame(box, pktgen.PC, pktgen.PCIP, pktgen.BoxIP, 50000, 443, []byte("\x16\x03\x01")), false},
		{"a DNS answer to the box", udpTo(box, pktgen.Router, pktgen.DNSIP, pktgen.BoxIP, 53, 40000, []byte{0, 1, 0x81, 0x80}), false},
		{"an HTTP answer to another port of the box", udpTo(box, pktgen.Router, pktgen.RouterIP, pktgen.BoxIP, 1900, 40000, ok200), false},
		{"a later fragment", fragment, false},
		{"a tagged unicast answer", tagged, false},
		{"a runt", []byte{0x02, 0, 0, 0, 0, 1}, false},
	} {
		n, err := vm.Run(c.frame)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s: kept %v, want %v", c.name, n > 0, c.want)
		}
		if c.want && n < len(c.frame) {
			t.Errorf("%s: cut to %d of %d bytes", c.name, n, len(c.frame))
		}
	}
}

// Frames of the card beside a SPAN card feed discovery, never the SPAN health numbers or the metadata.
func TestLanFramesAreDiscoveryOnly(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(spanCfg())
	for _, f := range append(pktgen.SpanMetadata(), lanTwice()...) {
		e.Handle(Packet{At: f.At, Data: f.Data, Lan: true})
	}
	obs, meta := e.Drain(pktgen.T0.Add(time.Hour), true)
	if len(meta) != 0 {
		t.Errorf("%d metadata items from the discovery card, e.g. %+v", len(meta), meta[0])
	}
	if pps, others, last := e.Stats(pktgen.T0.Add(40 * time.Second)); pps != 0 || others != 0 || !last.IsZero() {
		t.Errorf("SPAN statistics from the discovery card: pps %d, other MACs %d, last %v", pps, others, last)
	}
	if countObs(obs, pktgen.PC.String(), observe.Hostname) != 1 || countObs(obs, pktgen.Printer.String(), observe.Model) == 0 {
		t.Errorf("discovery from the card beside the SPAN card is missing: %v", obsSet(obs))
	}
	if e.DevicesSeen(pktgen.T0.Add(time.Hour)) == 0 {
		t.Error("devices_seen does not count the discovery card")
	}
}

func lanTwice() []pktgen.Frame {
	fr := pktgen.LANDiscovery()
	shift := fr[len(fr)-1].At.Sub(fr[0].At) + 3*time.Second
	out := slices.Clone(fr)
	for _, f := range fr {
		out = append(out, pktgen.Frame{At: f.At.Add(shift), Data: f.Data})
	}
	return out
}

// A frame heard on both cards (a broadcast reaches the SPAN mirror and the box's own port) is one observation, one device seen,
// and a sender of new values gets the same budget and the same one refusal mark as on one card.
func TestOneFrameOnBothCardsIsOneObservation(t *testing.T) {
	t.Parallel()
	forger := func(i int) []byte {
		req := pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, Hostname: fmt.Sprintf("name-%d", i)})
		return pktgen.UDPFrame(pktgen.Bcast, pktgen.Phone, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"), 68, 67, req)
	}
	var frames []pktgen.Frame
	frames = append(frames, lanTwice()...)
	for i := range 12 {
		frames = append(frames, pktgen.Frame{At: pktgen.T0.Add(time.Minute + time.Duration(i)*time.Second), Data: forger(i)})
	}
	run := func(both bool) ([]string, []observe.Observation, int, uint64) {
		e, _ := newEngine(spanCfg())
		for _, f := range frames {
			e.Handle(Packet{At: f.At, Data: f.Data})
			if both {
				e.Handle(Packet{At: f.At.Add(time.Millisecond), Data: f.Data, Lan: true})
			}
		}
		obs, _ := e.Drain(pktgen.T0.Add(time.Hour), true)
		var out []string
		for k := range obsSet(obs) {
			out = append(out, k)
		}
		sort.Strings(out)
		return out, obs, e.DevicesSeen(pktgen.T0.Add(time.Hour)), e.Counters()["values_dropped"]
	}
	one, obsOne, seenOne, _ := run(false)
	two, obs, seenTwo, dropped := run(true)
	if !slices.Equal(one, two) || len(obsOne) != len(obs) {
		t.Errorf("one card, %d observations:\n%v\nboth cards, %d:\n%v", len(obsOne), one, len(obs), two)
	}
	if seenOne != seenTwo || seenOne == 0 {
		t.Errorf("devices_seen %d on one card, %d on both", seenOne, seenTwo)
	}
	names, refusals := countObs(obs, pktgen.Phone.String(), observe.Hostname), countObs(obs, pktgen.Phone.String(), observe.Refused)
	if names != maxNewValuesPerHour || refusals != 1 || dropped == 0 {
		t.Errorf("the forger got %d names and %d refusal marks (want %d and 1), %d values dropped", names, refusals, maxNewValuesPerHour, dropped)
	}
}

// fakeGroup records the memberships the Runner makes.
type fakeGroup struct {
	mu      sync.Mutex
	cards   []string
	renews  int
	closes  int
	open    int
	failing bool
}

type fakeMember struct {
	g    *fakeGroup
	card string
}

func (g *fakeGroup) join(card string) (Membership, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cards = append(g.cards, card)
	if g.failing {
		return nil, fmt.Errorf("join on %s: no such device", card)
	}
	g.open++
	return &fakeMember{g: g, card: card}, nil
}

func (m *fakeMember) Renew() error { m.g.mu.Lock(); m.g.renews++; m.g.mu.Unlock(); return nil }
func (m *fakeMember) Close() error {
	m.g.mu.Lock()
	m.g.closes++
	m.g.open--
	m.g.mu.Unlock()
	return nil
}

func (g *fakeGroup) joined() []string { g.mu.Lock(); defer g.mu.Unlock(); return slices.Clone(g.cards) }
func (g *fakeGroup) joins() int       { g.mu.Lock(); defer g.mu.Unlock(); return len(g.cards) }
func (g *fakeGroup) renewals() int    { g.mu.Lock(); defer g.mu.Unlock(); return g.renews }
func (g *fakeGroup) closed() int      { g.mu.Lock(); defer g.mu.Unlock(); return g.closes }
func (g *fakeGroup) members() int     { g.mu.Lock(); defer g.mu.Unlock(); return g.open }
func (g *fakeGroup) reset() {
	g.mu.Lock()
	g.cards, g.renews, g.closes, g.open = nil, 0, 0, 0
	g.mu.Unlock()
}

// The group is the SSDP/WS-Discovery one and no other.
func TestTheGroupIsTheDiscoveryGroup(t *testing.T) {
	t.Parallel()
	if discoveryGroup != [4]byte{239, 255, 255, 250} {
		t.Errorf("group %v", discoveryGroup)
	}
}

// A card that went away and came back under its name has a new index, and the membership made on the old one is gone: it is made
// again, even with a querier on the LAN (when nothing would ever renew it).
func TestMembershipFollowsTheCardIndex(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	eth0 := card("eth0", "192.168.10.2/24")
	eth0.Index = 3
	g := &fakeGroup{}
	r, err := New(Config{Link: newFakeLink(), Join: g.join, Links: &fakeLinks{},
		Interfaces: func(context.Context) ([]Interface, error) {
			mu.Lock()
			defer mu.Unlock()
			return []Interface{eth0}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	r.setWant(Settings{Interface: "eth0"})
	r.tendDiscovery(t.Context())
	r.tendDiscovery(t.Context())
	if g.joins() != 1 || g.closed() != 0 {
		t.Fatalf("joins %v, closes %d with the same card", g.joined(), g.closed())
	}
	mu.Lock()
	eth0.Index = 7 // unplugged and plugged again
	mu.Unlock()
	r.tendDiscovery(t.Context())
	if g.joins() != 2 || g.closed() != 1 || g.members() != 1 {
		t.Errorf("joins %v, closes %d, members %d after the card came back with a new index", g.joined(), g.closed(), g.members())
	}
	r.tendDiscovery(t.Context())
	if g.joins() != 2 {
		t.Errorf("joined again with the index unchanged: %v", g.joined())
	}
}
