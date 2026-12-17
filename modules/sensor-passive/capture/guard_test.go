package capture

// The SPAN card guard, the discovery card on a link above a card, the readers beside the listened card, and what the heartbeat and
// the box's own address list make of the links.

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

func kinded(c Interface, k linkclass.Kind, master string, upper bool) Interface {
	c.Kind, c.Master, c.Upper = k, master, upper
	return c
}

// guardRunner is a Runner with a join, an asker and the given cards, for the beat-by-beat tests.
func guardRunner(t *testing.T, cards []Interface, links *fakeLinks, st Settings) (*Runner, *fakeGroup, *fakeAskers) {
	t.Helper()
	g, f := &fakeGroup{}, &fakeAskers{}
	r, err := New(Config{Link: newFakeLink(), Join: g.join, Links: links, OpenAsker: f.openAsker, Log: slog.New(slog.DiscardHandler),
		Interfaces: func(context.Context) ([]Interface, error) { return cards, nil }})
	if err != nil {
		t.Fatal(err)
	}
	r.setWant(st)
	return r, g, f
}

// A discovery card whose lower chain holds the SPAN card, or whose chain cannot be read, is no discovery card: no join, no
// question, in every shape an aggregate can take.
func TestDiscoveryNeverEgressesThroughTheSpanCard(t *testing.T) {
	t.Parallel()
	lan := func(name string, k linkclass.Kind) Interface {
		return routed(kinded(card(name, "192.168.1.10/24"), k, "", true), 100)
	}
	for _, c := range []struct {
		name  string
		lan   Interface
		links *fakeLinks
	}{
		{"br0 over the SPAN card", lan("br0", linkclass.Bridge), &fakeLinks{chains: map[string][]string{"br0": {"eno2"}}}},
		{"br0 with the SPAN card as one of two ports", lan("br0", linkclass.Bridge), &fakeLinks{chains: map[string][]string{"br0": {"eno1", "eno2"}}}},
		{"bond0 over the SPAN card", lan("bond0", linkclass.Bond), &fakeLinks{chains: map[string][]string{"bond0": {"eno2"}}}},
		{"team0 over the SPAN card", lan("team0", linkclass.Team), &fakeLinks{chains: map[string][]string{"team0": {"eno2"}}}},
		{"eno1.10 on the SPAN card", lan("eno2.10", linkclass.VLAN), &fakeLinks{chains: map[string][]string{"eno2.10": {"eno2"}}}},
		{"a VLAN on br0 over the SPAN card", lan("br0.20", linkclass.VLAN), &fakeLinks{chains: map[string][]string{"br0.20": {"br0", "eno2"}}}},
		{"an OVS port whose ports cannot be listed, the SPAN card is a port", lan("ovsbr0", linkclass.OVS), &fakeLinks{ovs: map[string]bool{"ovsbr0": true}, upper: map[string]bool{"eno2": true}}},
		{"the chain cannot be read", lan("br0", linkclass.Bridge), &fakeLinks{err: errors.New("input/output error")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			span := card("eno2", "")
			r, g, f := guardRunner(t, []Interface{span, c.lan}, c.links, Settings{Interface: "eno2", Span: true})
			r.tendDiscovery(t.Context())
			if len(g.joined()) != 0 {
				t.Errorf("joined %v", g.joined())
			}
			if opened, _, _ := f.state(); len(opened) != 0 {
				t.Errorf("opened a query socket %v", opened)
			}
			if got := r.sideReaders(Settings{Interface: "eno2", Span: true}, []Interface{span, c.lan}); len(got) != 0 {
				t.Errorf("readers %v", got)
			}
		})
	}
	t.Run("the same cards with the SPAN card not under it", func(t *testing.T) {
		t.Parallel()
		span := card("eno2", "")
		br := lan("br0", linkclass.Bridge)
		r, g, _ := guardRunner(t, []Interface{span, br}, &fakeLinks{chains: map[string][]string{"br0": {"eno1"}}}, Settings{Interface: "eno2", Span: true})
		r.tendDiscovery(t.Context())
		if !slices.Equal(g.joined(), []string{"br0"}) {
			t.Errorf("joined %v, want br0", g.joined())
		}
	})
	t.Run("an OVS bridge when the SPAN card has nothing built on it", func(t *testing.T) {
		t.Parallel()
		span := card("eno2", "")
		r, g, _ := guardRunner(t, []Interface{span, lan("ovsbr0", linkclass.OVS)}, &fakeLinks{ovs: map[string]bool{"ovsbr0": true}}, Settings{Interface: "eno2", Span: true})
		r.tendDiscovery(t.Context())
		if !slices.Equal(g.joined(), []string{"ovsbr0"}) {
			t.Errorf("joined %v", g.joined())
		}
	})
}

// The SPAN card is enslaved after the membership was made: the membership ends at the next beat, and a question already due is not
// sent when the kernel changed between the beat and the ask.
func TestSpanCardEnslavedAfterTheJoinEndsDiscovery(t *testing.T) {
	t.Parallel()
	span := card("eno2", "")
	br := routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100)
	links := &fakeLinks{}
	st := Settings{Interface: "eno2", Span: true}
	r, g, f := guardRunner(t, []Interface{span, br}, links, st)
	ctx := t.Context()
	r.tendDiscovery(ctx)
	if g.members() != 1 {
		t.Fatalf("no membership to start with: %v", g.joined())
	}
	_, open, _ := f.state()
	if open != 1 {
		t.Fatalf("query sockets open: %d", open)
	}
	// between the beat and the ask
	links.set(func(l *fakeLinks) { l.chains = map[string][]string{"br0": {"eno2"}} })
	r.dmu.Lock()
	r.lastAsk = time.Time{}
	r.disc.askerSince = r.clock().Add(-time.Hour)
	r.dmu.Unlock()
	a := r.askPass(ctx, nil, askPasses[0])
	if a != nil || len(f.times(time.Now())) != 0 {
		t.Errorf("a question was sent through br0 over the SPAN card (%d asks)", len(f.times(time.Now())))
	}
	if g.members() != 0 {
		t.Error("the membership stayed after the guard refused at the ask")
	}
	if _, open, _ := f.state(); open != 0 {
		t.Errorf("%d query sockets open", open)
	}
	// and the beat: it stays off
	r.tendDiscovery(ctx)
	if g.members() != 0 || g.joins() != 1 {
		t.Errorf("joined again: %v", g.joined())
	}
	// the renewal also asks the guard
	links.set(func(l *fakeLinks) { l.chains = nil })
	r.tendDiscovery(ctx)
	if g.members() != 1 {
		t.Fatalf("no membership once the chain is clear")
	}
	links.set(func(l *fakeLinks) { l.err = errors.New("EIO") })
	r.heard.noteFrame(r.clock())
	r.tendDiscovery(ctx)
	if g.members() != 0 {
		t.Error("the membership stayed while the chain cannot be read")
	}
}

// No Links given with a Join: the guard can show nothing, and with a SPAN card nothing is joined.
func TestNoLinkFactsMeansNoDiscoveryBesideASpanCard(t *testing.T) {
	t.Parallel()
	g := &fakeGroup{}
	cards := []Interface{card("eno2", ""), routed(card("eno1", "192.168.1.10/24"), 100)}
	r, err := New(Config{Link: newFakeLink(), Join: g.join, Interfaces: func(context.Context) ([]Interface, error) { return cards, nil }})
	if err != nil {
		t.Fatal(err)
	}
	r.setWant(Settings{Interface: "eno2", Span: true})
	r.tendDiscovery(t.Context())
	if len(g.joined()) != 0 {
		t.Errorf("joined %v", g.joined())
	}
	r.setWant(Settings{Interface: "eno1"}) // no SPAN card: nothing to guard
	r.tendDiscovery(t.Context())
	if !slices.Equal(g.joined(), []string{"eno1"}) {
		t.Errorf("joined %v without a SPAN card", g.joined())
	}
}

// The listened port of a bridge: the capture stays on the port, the membership is on the bridge that holds the address.
func TestMembershipFollowsTheAddressLink(t *testing.T) {
	t.Parallel()
	cards := []Interface{
		kinded(card("eno1", ""), linkclass.Ethernet, "br0", true),
		kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true),
	}
	r, g, f := guardRunner(t, cards, &fakeLinks{chains: map[string][]string{"br0": {"eno1"}}}, Settings{Interface: "eno1"})
	r.tendDiscovery(t.Context())
	if !slices.Equal(g.joined(), []string{"br0"}) {
		t.Errorf("joined %v, want br0", g.joined())
	}
	if opened, _, _ := f.state(); !slices.Equal(opened, []string{"br0|192.168.1.10"}) {
		t.Errorf("query socket %v", opened)
	}
}

// A stored choice of the port under br0 (the workaround an older release recommended) keeps listening on it; discovery goes to br0.
func TestStoredPortUnderABridgeKeepsListening(t *testing.T) {
	t.Parallel()
	cards := []Interface{
		kinded(card("eno1", ""), linkclass.Ethernet, "br0", true),
		kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true),
	}
	g := &fakeGroup{}
	lan := lanOpener()
	e := newRunEnv(t, sensorlink.Config{Interface: "eno1", Filters: []sensorlink.Filter{}}, func(c *Config) {
		c.Join, c.Links = g.join, &fakeLinks{chains: map[string][]string{"br0": {"eno1"}}}
		c.OpenLAN = lan.open
		c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
	})
	e.start(t)
	eventually(t, "listening on the stored port and joined on the bridge", func() bool {
		return slices.Equal(e.src.opens(), []string{"eno1"}) && slices.Equal(g.joined(), []string{"br0"})
	})
	if len(lan.opens()) != 0 {
		t.Errorf("an extra reader %v without a SPAN card", lan.opens())
	}
	eventually(t, "a heartbeat", func() bool { e.link.mu.Lock(); defer e.link.mu.Unlock(); return e.link.lastHB != nil })
	e.link.mu.Lock()
	defer e.link.mu.Unlock()
	for _, i := range e.link.lastHB.Interfaces {
		if i.Name == "eno1" {
			t.Errorf("the address-less port is in the heartbeat: %+v", e.link.lastHB.Interfaces)
		}
	}
}

// The listened card is opened as it is today (promiscuous, no filter: cfg.Open) on a bridge, a bond, a VLAN, an OVS port too; only
// the extra reader beside a SPAN card (OpenLAN) and the LLDP readers (OpenLLDP) are the filtered ones.
func TestPrimaryReaderKeepsTodaysMode(t *testing.T) {
	t.Parallel()
	for _, k := range []linkclass.Kind{linkclass.Ethernet, linkclass.Bridge, linkclass.Bond, linkclass.Team, linkclass.VLAN, linkclass.OVS} {
		t.Run(string(k), func(t *testing.T) {
			t.Parallel()
			cards := []Interface{routed(kinded(card("x0", "192.168.1.10/24"), k, "", false), 100)}
			g, lan, lldp := &fakeGroup{}, lanOpener(), lanOpener()
			e := newRunEnv(t, sensorlink.Config{Interface: "x0", Filters: []sensorlink.Filter{}}, func(c *Config) {
				c.Join, c.Links, c.OpenLAN, c.OpenLLDP = g.join, &fakeLinks{bridge: map[string][]string{"x0": {"p0"}}}, lan.open, lldp.open
				c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
			})
			e.start(t)
			eventually(t, "the listened card read and joined", func() bool { return slices.Equal(e.src.opens(), []string{"x0"}) && g.members() == 1 })
			if len(lan.opens()) != 0 {
				t.Errorf("the discovery-filtered reader %v opened without a SPAN card", lan.opens())
			}
		})
	}
}

// Beside a SPAN card the discovery card is read through OpenLAN (all-multicast, filtered), and its frames are marked Lan.
func TestExtraReaderIsAllMultiWithTheFilter(t *testing.T) {
	t.Parallel()
	cards := []Interface{card("eno2", ""), routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100), kinded(card("eno1", ""), linkclass.Ethernet, "br0", true)}
	r := &Runner{links: &fakeLinks{chains: map[string][]string{"br0": {"eno1"}}}, openLAN: lanOpener().open}
	got := r.sideReaders(Settings{Interface: "eno2", Span: true}, cards)
	if len(got) != 1 || got[0] != (lanReader{card: "br0"}) {
		t.Errorf("readers %v", got)
	}
	r.openLAN = nil
	if got := r.sideReaders(Settings{Interface: "eno2", Span: true}, cards); len(got) != 0 {
		t.Errorf("readers %v without OpenLAN", got)
	}
	r.openLAN = lanOpener().open
	if got := r.sideReaders(Settings{Interface: "br0"}, cards); len(got) != 0 {
		t.Errorf("readers %v without a SPAN card", got)
	}
}

// LLDP never reaches a bridge: the uplink ports under the discovery card's bridge are read for LLDP only, two at most by name, never
// the listened card.
func TestLldpReaderOnBridgePorts(t *testing.T) {
	t.Parallel()
	cards := []Interface{card("eno9", ""), routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100)}
	links := &fakeLinks{chains: map[string][]string{"br0": {"eno1", "eno2", "eno3", "wlan0"}}, bridge: map[string][]string{"br0": {"eno1", "eno2", "eno3"}}}
	r := &Runner{links: links, openLLDP: lanOpener().open, log: slog.New(slog.DiscardHandler)}
	want := []lanReader{{"eno1", true}, {"eno2", true}}
	if got := r.sideReaders(Settings{Interface: "br0"}, cards); !slices.Equal(got, want) {
		t.Errorf("readers %v, want %v", got, want)
	}
	// the listened card is a port: it is read already
	if got := r.sideReaders(Settings{Interface: "eno1"}, append(cards, kinded(card("eno1", ""), linkclass.Ethernet, "br0", true))); !slices.Equal(got, []lanReader{{"eno2", true}, {"eno3", true}}) {
		t.Errorf("readers %v when eno1 is the listened card", got)
	}
	// beside a SPAN card they sit beside the extra reader
	r.openLAN = lanOpener().open
	got := r.sideReaders(Settings{Interface: "eno9", Span: true}, cards)
	if !slices.Equal(got, []lanReader{{"br0", false}, {"eno1", true}, {"eno2", true}}) {
		t.Errorf("readers %v beside a SPAN card", got)
	}
	// no bridge in the chain: none
	links.bridge = nil
	if got := r.sideReaders(Settings{Interface: "br0"}, cards); len(got) != 0 {
		t.Errorf("readers %v without a bridge", got)
	}
	// a port that is the SPAN card, or under the SPAN card's chain, is never read
	links.bridge = map[string][]string{"br0": {"eno1", "eno9"}}
	links.chains = map[string][]string{"br0": {"eno1", "eno9"}}
	if got := r.sideReaders(Settings{Interface: "eno9", Span: true}, cards); len(got) != 0 {
		t.Errorf("readers %v although the SPAN card is a port of the bridge", got)
	}
}

// The LLDP filter keeps LLDP and nothing else.
func TestLldpFilterKeepsOnlyLLDP(t *testing.T) {
	t.Parallel()
	var prog []bpf.Instruction
	for i, in := range lldpFilter {
		d := bpf.RawInstruction{Op: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}.Disassemble()
		if _, raw := d.(bpf.RawInstruction); raw {
			t.Fatalf("instruction %d is not one the machine knows", i)
		}
		prog = append(prog, d)
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"LLDP", pktgen.LLDP(pktgen.Switch, pktgen.LLDPInfo{Chassis: pktgen.Switch, Port: "ge-0/0/22", SysName: "sw"}), true},
		{"ARP", pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.BoxIP), false},
		{"SSDP to the group", pktgen.UDPFrame(pktgen.MAC{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, pktgen.Router, pktgen.RouterIP, netip.MustParseAddr("239.255.255.250"), 1900, 1900, []byte("x")), false},
		{"a runt", []byte{1, 2, 3}, false},
	} {
		n, err := vm.Run(c.frame)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s: kept %v, want %v", c.name, n > 0, c.want)
		}
	}
}

// Frames of a side reader are marked Lan only beside a SPAN card.
func TestSideReaderFramesAreMarkedLanOnlyBesideSpan(t *testing.T) {
	t.Parallel()
	for _, span := range []bool{false, true} {
		cards := []Interface{card("eno9", ""), routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100)}
		g, lldp := &fakeGroup{}, lanOpener()
		listened := "br0"
		if span {
			listened = "eno9"
		}
		e := newRunEnv(t, sensorlink.Config{Interface: listened, Span: span, Filters: []sensorlink.Filter{}}, func(c *Config) {
			c.Join, c.OpenLLDP = g.join, lldp.open
			c.Links = &fakeLinks{chains: map[string][]string{"br0": {"eno1"}}, bridge: map[string][]string{"br0": {"eno1"}}}
			c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
		})
		e.src.frames = nil // the listened card says nothing: whatever is stored came from the LLDP reader
		e.start(t)
		eventually(t, "the LLDP reader opened", func() bool { return slices.Equal(lldp.opens(), []string{"eno1"}) })
		eventually(t, "devices from the LLDP reader", func() bool { return e.link.storedCount() > 0 })
		if span {
			if pps, others, last := engineOf(e.r).Stats(time.Now()); pps != 0 || others != 0 || !last.IsZero() {
				t.Errorf("beside SPAN the LLDP frames reached the SPAN statistics: %d %d %v", pps, others, last)
			}
		}
	}
}

// The heartbeat lists cards only, and not an address-less card that has something built on it.
func TestHeartbeatHidesPortsWithoutAddress(t *testing.T) {
	t.Parallel()
	cards := []Interface{
		kinded(card("eno1", ""), linkclass.Ethernet, "br0", true),            // a port: hidden
		kinded(card("eno2", ""), linkclass.Ethernet, "", false),              // the SPAN card: listed
		kinded(card("eno3", "10.1.1.2/24"), linkclass.Ethernet, "br0", true), // a port with an address: listed
		kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true),   // listed
		kinded(card("eno4", ""), linkclass.Ethernet, "", true),               // the parent of VLANs: hidden
		kinded(card("docker0", "172.17.0.1/16"), linkclass.None, "", true),   // not a card
		kinded(card("veth12", ""), linkclass.None, "docker0", true),          // not a card
	}
	r, err := New(Config{Link: newFakeLink(), Interfaces: func(context.Context) ([]Interface, error) { return cards, nil }})
	if err != nil {
		t.Fatal(err)
	}
	hb, err := r.heartbeat(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, i := range hb.Interfaces {
		names = append(names, i.Name)
	}
	if want := []string{"eno2", "eno3", "br0"}; !slices.Equal(names, want) {
		t.Errorf("heartbeat cards %v, want %v", names, want)
	}
}

// The box's own MACs hold every link; its own addresses only those of cards: a container bridge's 172.17.0.1 never hides a router.
func TestOwnAddressesIncludeTheAddressLink(t *testing.T) {
	t.Parallel()
	cards := []Interface{
		kinded(card("eno1", ""), linkclass.Ethernet, "br0", true),
		kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true),
		kinded(card("docker0", "172.17.0.1/16"), linkclass.None, "", true),
	}
	cards[2].ContainerSide = true
	cards[0].MAC = "02:aa:00:00:00:01"
	cards[1].MAC = "02:aa:00:00:00:02"
	cards[2].MAC = "02:aa:00:00:00:03"
	var seen *Engine
	e := newRunEnv(t, sensorlink.Config{Interface: "br0", Filters: []sensorlink.Filter{}}, func(c *Config) {
		c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
	})
	e.start(t)
	eventually(t, "a session", func() bool { seen = engineOf(e.r); return seen != nil })
	for _, ms := range []string{"02:aa:00:00:00:01", "02:aa:00:00:00:02", "02:aa:00:00:00:03"} {
		hw, _ := net.ParseMAC(ms)
		var m mac
		copy(m[:], hw)
		if !seen.ownMAC[m] {
			t.Errorf("%s is not the box itself", ms)
		}
	}
	if !seen.ownIP[netip.MustParseAddr("192.168.1.10")] || seen.ownIP[netip.MustParseAddr("172.17.0.1")] {
		t.Error("own addresses: br0's must be in, docker0's out")
	}
}

// Containers coming and going do not restart the capture: a link that is not a card is not in the key.
func TestCardsKeyIgnoresAContainerBridge(t *testing.T) {
	t.Parallel()
	base := []Interface{routed(card("eno1", "192.168.1.10/24"), 100)}
	with := append(slices.Clone(base), kinded(card("docker0", "172.17.0.1/16"), linkclass.None, "", true), kinded(card("veth9", ""), linkclass.None, "docker0", true))
	if a, b := cardsKey(base), cardsKey(with); a != b {
		t.Errorf("the key changed when only container links appeared:\n%s\n%s", a, b)
	}
	moved := slices.Clone(with)
	moved[1].Addresses = []netip.Prefix{netip.MustParsePrefix("172.18.0.1/16")}
	if a, b := cardsKey(with), cardsKey(moved); a != b {
		t.Error("the key changed when a container bridge's address changed")
	}
	if !strings.Contains(cardsKey(base), "eno1|") {
		t.Error("a card is not in the key")
	}
}

func engineOf(r *Runner) *Engine {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.eng
}

// The same recorded LAN heard by a box whose address is on br0 (its port has its own MAC) gives the same observations as by a plain
// card: the box's own frames, whichever of its links they carry, are never devices.
func TestBridgeBoxReplay(t *testing.T) {
	t.Parallel()
	run := func(cards []Interface, listened string) map[string]int {
		e := newRunEnv(t, sensorlink.Config{Interface: listened, Filters: []sensorlink.Filter{}}, func(c *Config) {
			c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
		})
		e.start(t)
		eventually(t, "the devices of the LAN", func() bool { return e.link.storedCount() >= 10 })
		quiet(t, 150*time.Millisecond)
		e.link.mu.Lock()
		defer e.link.mu.Unlock()
		out := map[string]int{}
		for k, v := range e.link.stored {
			out[k] = v
		}
		return out
	}
	box := []netip.Prefix{netip.PrefixFrom(pktgen.BoxIP, 24)}
	plain := run([]Interface{{Kind: linkclass.Ethernet, Name: "eth0", MAC: pktgen.Box.String(), Link: true, Addresses: box}}, "eth0")
	bridge := run([]Interface{
		{Kind: linkclass.Bridge, Name: "br0", MAC: pktgen.Box.String(), Link: true, Addresses: box, Upper: true},
		{Kind: linkclass.Ethernet, Name: "eno1", MAC: "02:aa:00:00:00:09", Link: true, Master: "br0", Upper: true},
		{Name: "docker0", MAC: "02:aa:00:00:00:0a", Link: true, Addresses: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}},
	}, "br0")
	if len(plain) != len(bridge) {
		t.Fatalf("%d observations on a plain card, %d on a bridge box", len(plain), len(bridge))
	}
	for k := range plain {
		if _, ok := bridge[k]; !ok {
			t.Errorf("%q is missing on the bridge box", k)
		}
	}
}

// One look at the kernel's lower links that fails does not end the capture session (the listened card is not closed and opened
// again), on a plain bridge box (the LLDP readers) and beside a SPAN card (the guard), and while it fails nothing is sent.
func TestATransientChainErrorDoesNotEndTheSession(t *testing.T) {
	t.Parallel()
	t.Run("a bridge box", func(t *testing.T) {
		t.Parallel()
		cards := []Interface{routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100)}
		links := &fakeLinks{chains: map[string][]string{"br0": {"eno1"}}, bridge: map[string][]string{"br0": {"eno1"}}}
		g, lldp := &fakeGroup{}, lanOpener()
		e := newRunEnv(t, sensorlink.Config{Interface: "br0", Filters: []sensorlink.Filter{}}, func(c *Config) {
			c.Join, c.Links, c.OpenLLDP = g.join, links, lldp.open
			c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
		})
		e.start(t)
		eventually(t, "the LLDP reader", func() bool { return len(lldp.opens()) == 1 })
		links.set(func(l *fakeLinks) { l.err = errors.New("input/output error") })
		calls := func() int { links.mu.Lock(); defer links.mu.Unlock(); return links.calls }
		n := calls()
		eventually(t, "a few looks that fail", func() bool { return calls() >= n+3 })
		links.set(func(l *fakeLinks) { l.err = nil })
		eventually(t, "the LLDP reader again", func() bool { return len(lldp.opens()) >= 2 })
		if got := e.src.opens(); !slices.Equal(got, []string{"br0"}) {
			t.Errorf("the listened card was opened %v: a failed look restarted the session", got)
		}
	})
	t.Run("beside a SPAN card", func(t *testing.T) {
		t.Parallel()
		cards := []Interface{card("eth1", ""), routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100)}
		links := &fakeLinks{}
		g, lan := &fakeGroup{}, lanOpener()
		e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{}}, func(c *Config) {
			c.Join, c.Links, c.OpenLAN = g.join, links, lan.open
			c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
		})
		e.start(t)
		eventually(t, "the membership and the reader on br0", func() bool { return g.members() == 1 && len(lan.opens()) == 1 })
		links.set(func(l *fakeLinks) { l.err = errors.New("input/output error") })
		// the membership and the reader are tended by two loops of their own: both must have seen the failed look before it heals,
		// else the reader's loop may never look while it fails and has no reason to open the card again
		eventually(t, "the membership and the reader ended while the chain cannot be read", func() bool { return g.members() == 0 && lan.closes() >= 1 })
		links.set(func(l *fakeLinks) { l.err = nil })
		eventually(t, "the membership and the reader again", func() bool { return g.members() == 1 && len(lan.opens()) >= 2 })
		if got := e.src.opens(); !slices.Equal(got, []string{"eth1"}) {
			t.Errorf("the SPAN card was opened %v: a failed look restarted the session", got)
		}
	})
}

// A link that is no card but holds a real LAN address of the box (a macvlan shim of a Docker macvlan network, a dummy or vrf service
// address) is the box itself: its frames are not a device. A container bridge's address is not (a router may hold 172.17.0.1).
func TestOwnAddressesKeepANonCardLinkThatHoldsALanAddress(t *testing.T) {
	t.Parallel()
	cards := []Interface{
		kinded(card("eno1", "192.168.1.10/24"), linkclass.Ethernet, "", false),
		card("shim0", "192.168.1.200/24"),
		card("dummy0", "192.168.1.201/32"),
		card("docker0", "172.17.0.1/16"),
		card("veth9", "10.88.0.1/16"),
	}
	cards[1].Kind, cards[2].Kind, cards[3].Kind, cards[4].Kind = "", "", "", ""
	cards[3].ContainerSide, cards[4].ContainerSide = true, true
	e := newRunEnv(t, sensorlink.Config{Interface: "eno1", Filters: []sensorlink.Filter{}}, func(c *Config) {
		c.Interfaces = func(context.Context) ([]Interface, error) { return cards, nil }
	})
	e.start(t)
	var eng *Engine
	eventually(t, "a session", func() bool { eng = engineOf(e.r); return eng != nil })
	for ip, want := range map[string]bool{"192.168.1.10": true, "192.168.1.200": true, "192.168.1.201": true, "172.17.0.1": false, "10.88.0.1": false} {
		if got := eng.ownIP[netip.MustParseAddr(ip)]; got != want {
			t.Errorf("own address %s = %v, want %v", ip, got, want)
		}
	}
	// the shim's ARP and mDNS announcements make no device
	shimMAC := cards[1].MAC
	hw, _ := net.ParseMAC(shimMAC)
	var src pktgen.MAC
	copy(src[:], hw)
	eng.Handle(Packet{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, src, netip.MustParseAddr("192.168.1.200"), pktgen.MAC{}, netip.MustParseAddr("192.168.1.1"))})
	eng.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Mcast4, src, netip.MustParseAddr("192.168.1.200"), netip.MustParseAddr("224.0.0.251"), 5353, 5353, []byte{0, 0, 0x84, 0})})
	obs, _ := eng.Drain(pktgen.T0.Add(time.Hour), true)
	for _, o := range obs {
		if o.AssetHint.MAC == shimMAC || (o.AssetHint.IP.IsValid() && o.AssetHint.IP.String() == "192.168.1.200") {
			t.Errorf("the shim made an observation: %+v", o)
		}
	}
}

// The guard is asked before every datagram of a pass, not once per pass: a SPAN card enslaved between two datagrams stops the
// rest, and the membership and the query socket end.
func TestGuardIsAskedBeforeEveryQuestion(t *testing.T) {
	t.Parallel()
	span := card("eno2", "")
	br := routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100)
	links := &fakeLinks{}
	r, g, f := guardRunner(t, []Interface{span, br}, links, Settings{Interface: "eno2", Span: true})
	ctx := t.Context()
	r.tendDiscovery(ctx)
	f.onAsk = func(Question) error { // the first datagram goes, then the SPAN card is enslaved to br0
		links.set(func(l *fakeLinks) { l.chains = map[string][]string{"br0": {"eno2"}} })
		return nil
	}
	r.dmu.Lock()
	r.disc.askerSince = r.clock().Add(-time.Hour)
	r.dmu.Unlock()
	r.askPass(ctx, nil, askPasses[0])
	if qs, _ := f.questions(); !slices.Equal(qs, []Question{QSSDP}) {
		t.Errorf("asked %v after the SPAN card was enslaved, want only the first question", qs)
	}
	if _, open, _ := f.state(); open != 0 || g.members() != 0 {
		t.Errorf("query sockets open %d, memberships %d after the guard refused", open, g.members())
	}
}
