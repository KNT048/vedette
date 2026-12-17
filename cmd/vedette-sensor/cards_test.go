package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"testing"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/linkclass/linkclasstest"
	"github.com/knt048/vedette/modules/sensor-passive/capture"
)

// linksOf turns a built machine into what net.Interfaces and the route table would say about it.
func linksOf(m *linkclasstest.Machine) ([]osLink, map[string]uint32) {
	var out []osLink
	routes := map[string]uint32{}
	for _, l := range m.Links {
		ol := osLink{name: l.Name, index: l.Index, up: true, loopback: l.Name == "lo"}
		if l.Name != "lo" && l.Type == 1 {
			ol.mac = net.HardwareAddr{0x02, 0, 0, 0, 0, byte(l.Index)} //nolint:gosec // a fixture index below 256
		}
		for _, a := range l.Addrs {
			ol.addrs = append(ol.addrs, netip.MustParsePrefix(a))
		}
		if l.DefaultMetric != nil {
			routes[l.Name] = uint32(*l.DefaultMetric) //nolint:gosec // a fixture metric
		}
		out = append(out, ol)
	}
	return out, routes
}

func interfacesOfMachine(t *testing.T, m *linkclasstest.Machine) []capture.Interface {
	t.Helper()
	b := m.Build(t)
	links, routes := linksOf(m)
	out, err := interfacesOf(b.Classifier(), links, routes, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// twoNIC is a plain box as the kernel shows it: a LAN card with the address and the default route, a SPAN card with none, two idle
// cards, the box's own container bridges with their veth ports. The same facts the heartbeat reported before links were
// classified by the kernel: documentation-style addresses and MACs.
func twoNIC() *linkclasstest.Machine {
	m := linkclasstest.New().NIC("enp1s0").NIC("enp2s0").NIC("enp3s0").NIC("enp4s0", "192.168.1.10/24").Route("enp4s0").
		Bridge("vedette0", "172.30.0.1/24").Bridge("podman1", "10.89.0.1/24")
	for i := 0; i < 10; i++ {
		n := fmt.Sprintf("veth%d", i)
		m.Kind(n, "veth")
		if i < 3 {
			m.Enslave("vedette0", n)
		} else {
			m.Enslave("podman1", n)
		}
	}
	return m
}

// A plain two-card box keeps exactly its cards: the heartbeat lists the NICs, and the discovery card is the LAN card, with and
// without a SPAN card.
func TestPlainTwoCardBoxKeepsItsCards(t *testing.T) {
	t.Parallel()
	list := interfacesOfMachine(t, twoNIC())
	var cards, all []string
	for _, c := range list {
		all = append(all, c.Name)
		if c.Kind != linkclass.None {
			cards = append(cards, c.Name)
		}
	}
	if fmt.Sprint(cards) != "[enp1s0 enp2s0 enp3s0 enp4s0]" {
		t.Errorf("cards %v", cards)
	}
	if len(all) != 4+2+10 {
		t.Errorf("own links %v: every link with a MAC is the box itself", all)
	}
	st := capture.Settings{Interface: "enp4s0"}
	if got, why := capture.DiscoveryCard(st, list); got != "enp4s0" {
		t.Errorf("without SPAN: %q (%s)", got, why)
	}
	st = capture.Settings{Interface: "enp1s0", Span: true}
	if got, why := capture.DiscoveryCard(st, list); got != "enp4s0" {
		t.Errorf("with SPAN: %q (%s)", got, why)
	}
	for _, c := range list {
		if c.Upper && c.Kind != linkclass.None && len(c.Addresses) == 0 {
			t.Errorf("%s: a plain NIC has nothing built on it", c.Name)
		}
	}
}

// The name rule of before, kept here as a copy to say what it accepted: every link that was a card by it and has the facts of a
// card is still one.
var oldVirtualRE = regexp.MustCompile(`^(lo|veth|podman|cni|docker|br|virbr|vdh|bond|tun|tap|wg|dummy|vnet|macvtap|ifb|vedette)|[.@]`)

func TestNothingThatWasACardStopsBeingOne(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"eth0", "eth1", "eno1", "eno2", "enp2s0", "enp0s31f6", "ens18", "ens192", "enx0a1b2c3d4e5f", "wlan0", "wlp3s0", "wlo1", "wwan0", "ww0p1", "p1p1", "em1", "ethernet0", "usb0", "enP7p1s0", "bnx0"} {
		if oldVirtualRE.MatchString(name) {
			t.Fatalf("%s was not a card before", name)
		}
		m := linkclasstest.New()
		if name[0] == 'w' && name != "wwan0" && name != "ww0p1" {
			m.Wifi(name, "192.168.1.10/24")
		} else {
			m.NIC(name, "192.168.1.10/24")
		}
		got := interfacesOfMachine(t, m.Route(name))
		if len(got) != 1 || got[0].Kind == linkclass.None {
			t.Errorf("%s is no card now: %+v", name, got)
		}
	}
}

// Names that the old rule dropped as virtual and the kernel says are cards, and the reverse.
func TestTheKernelDecidesNotTheName(t *testing.T) {
	t.Parallel()
	m := linkclasstest.New().NIC("brother0", "192.168.1.10/24").Route("brother0").
		Bridge("br0").NIC("eno1").Enslave("br0", "eno1").
		Bridge("lxdbr0", "10.35.0.1/24").Kind("veth5", "veth").Enslave("lxdbr0", "veth5").
		Kind("docker_gwbridge", "dummy", "172.18.0.1/16")
	got := map[string]linkclass.Kind{}
	for _, c := range interfacesOfMachine(t, m) {
		got[c.Name] = c.Kind
	}
	want := map[string]linkclass.Kind{"brother0": linkclass.Ethernet, "br0": linkclass.Bridge, "eno1": linkclass.Ethernet, "lxdbr0": linkclass.None, "veth5": linkclass.None, "docker_gwbridge": linkclass.None}
	for n, k := range want {
		if got[n] != k {
			t.Errorf("%s: %q, want %q", n, got[n], k)
		}
	}
}

// A Proxmox host: vmbr0 holds the address and is the card; guests' links and the firewall bridges are the box's links, not cards.
func TestProxmoxHostCards(t *testing.T) {
	t.Parallel()
	m := linkclasstest.New().NIC("eno1").Bridge("vmbr0", "192.168.1.10/24").Route("vmbr0").Enslave("vmbr0", "eno1").
		Tap("tap100i0").Kind("fwln100i0", "veth").Kind("fwpr100p0", "veth").Bridge("fwbr100i0").
		Enslave("fwbr100i0", "tap100i0", "fwln100i0").Enslave("vmbr0", "fwpr100p0").
		Bridge("vmbr1").Tap("tap101i0").Enslave("vmbr1", "tap101i0")
	got := map[string]capture.Interface{}
	for _, c := range interfacesOfMachine(t, m) {
		got[c.Name] = c
	}
	for n, k := range map[string]linkclass.Kind{"vmbr0": linkclass.Bridge, "eno1": linkclass.Ethernet, "fwbr100i0": linkclass.None, "vmbr1": linkclass.None, "fwpr100p0": linkclass.None, "fwln100i0": linkclass.None} {
		if got[n].Kind != k {
			t.Errorf("%s: %q, want %q", n, got[n].Kind, k)
		}
	}
	if !got["eno1"].Upper || got["eno1"].Master != "vmbr0" {
		t.Errorf("eno1: %+v", got["eno1"])
	}
	list := make([]capture.Interface, 0, len(got))
	for _, c := range got {
		list = append(list, c)
	}
	if card, why := capture.DiscoveryCard(capture.Settings{Interface: "vmbr0"}, list); card != "vmbr0" {
		t.Errorf("discovery card %q (%s)", card, why)
	}
	if card, why := capture.DiscoveryCard(capture.Settings{Interface: "eno1"}, list); card != "vmbr0" {
		t.Errorf("a stored choice of the port: discovery card %q (%s)", card, why)
	}
}

// A link that is no card is a container's side (a veth, a bridge without an uplink) or the box itself (a macvlan shim, a dummy or vrf
// service address): only the first kind keeps its addresses out of the box's own list.
func TestContainerSideLinks(t *testing.T) {
	t.Parallel()
	m := linkclasstest.New().NIC("eno1", "192.168.1.10/24").Route("eno1").
		Kind("shim0", "macvlan", "192.168.1.200/32").Kind("dummy0", "dummy", "192.168.1.201/32").
		Bridge("docker0", "172.17.0.1/16").Kind("veth1", "veth", "10.88.0.2/16").Enslave("docker0", "veth1")
	got := map[string]capture.Interface{}
	for _, c := range interfacesOfMachine(t, m) {
		got[c.Name] = c
	}
	for n, side := range map[string]bool{"eno1": false, "shim0": false, "dummy0": false, "docker0": true, "veth1": true} {
		if got[n].ContainerSide != side {
			t.Errorf("%s: container side %v, want %v (%+v)", n, got[n].ContainerSide, side, got[n])
		}
	}
	if got["shim0"].Kind != linkclass.None || got["dummy0"].Kind != linkclass.None {
		t.Error("a shim or a dummy is no card")
	}
}
