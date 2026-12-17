package linkclass

import (
	"maps"
	"testing"
)

const (
	lanAddr  = "10.0.0.5/24"
	lanAddr2 = "10.0.0.6/24"
	pub      = "203.0.113.7/24"
)

// cards runs the classifier on a topology and returns the links that are cards, with their kinds.
func cards(t *testing.T, p *topo) map[string]Kind {
	t.Helper()
	b := p.build(t)
	res, err := b.classifier().Classify(b.in)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Kind{}
	for n, c := range res.Links {
		if c.Kind != None {
			out[n] = c.Kind
		}
	}
	return out
}

func TestClassifyTable(t *testing.T) {
	t.Parallel()
	nics := func() *topo { return newTopo().lo() }
	cases := []struct {
		name string
		topo *topo
		want map[string]Kind
	}{
		{"plain NIC", nics().nic("eth0", lanAddr).route("eth0"), map[string]Kind{"eth0": Ethernet}},
		{"Wi-Fi by its facts, not by wl", nics().wifi("ath0", lanAddr).route("ath0").nic("eno1"), map[string]Kind{"ath0": Wireless, "eno1": Ethernet}},
		{"a NIC called brother0 is a NIC", nics().nic("brother0", lanAddr).route("brother0"), map[string]Kind{"brother0": Ethernet}},
		{"a NIC with a dot in its name", nics().nic("en.x1", lanAddr), map[string]Kind{"en.x1": Ethernet}},
		{"Ubuntu br0 over eno1", nics().nic("eno1").bridge("br0", lanAddr).enslave("br0", "eno1").route("br0"), map[string]Kind{"br0": Bridge, "eno1": Ethernet}},
		{"bond0 over two NICs", nics().nic("eno1").nic("eno2").bond("bond0", lanAddr).enslave("bond0", "eno1", "eno2"), map[string]Kind{"bond0": Bond, "eno1": Ethernet, "eno2": Ethernet}},
		{"bond0 under br0", nics().nic("eno1").nic("eno2").bond("bond0").bridge("br0", lanAddr).enslave("bond0", "eno1", "eno2").enslave("br0", "bond0"),
			map[string]Kind{"br0": Bridge, "bond0": Bond, "eno1": Ethernet, "eno2": Ethernet}},
		{"team0 over two NICs", nics().nic("eno1").nic("eno2").team("team0", lanAddr).enslave("team0", "eno1", "eno2"), map[string]Kind{"team0": Team, "eno1": Ethernet, "eno2": Ethernet}},
		{"team0 without a slave is nothing", nics().team("team0", lanAddr), map[string]Kind{}},
		{"bond0 without a slave is nothing", nics().bond("bond0", lanAddr), map[string]Kind{}},
		{"eno1.10 and vmbr0.20", nics().nic("eno1").vlan("eno1.10", "eno1", lanAddr).bridge("vmbr0").nic("eno2").enslave("vmbr0", "eno2").vlan("vmbr0.20", "vmbr0", lanAddr2),
			map[string]Kind{"eno1": Ethernet, "eno1.10": VLAN, "vmbr0": Bridge, "eno2": Ethernet, "vmbr0.20": VLAN}},
		{"a VLAN on a bridge without an uplink is nothing", nics().bridge("vmbr1").kind("tap1", "tun").enslave("vmbr1", "tap1").vlan("vmbr1.5", "vmbr1", lanAddr), map[string]Kind{}},
		{"a VLAN on a dummy is nothing", nics().kind("dummy0", "dummy").vlan("dummy0.5", "dummy0", lanAddr), map[string]Kind{}},
		{"OVS bridge internal port with an address", nics().nic("eno1").kind("ovs-system", "openvswitch").enslaveKind("ovs-system", "eno1").ovs("ovsbr0", lanAddr), map[string]Kind{"eno1": Ethernet, "ovsbr0": OVS}},
		{"OVS port without an address is nothing", nics().kind("ovs-system", "openvswitch").ovs("ovsbr0"), map[string]Kind{}},
		{"empty bridge", nics().bridge("br9", lanAddr), map[string]Kind{}},
		{"libvirt virbr0 with a dummy and vnet taps", nics().nic("eno1", lanAddr).route("eno1").bridge("virbr0", "192.168.122.1/24").kind("virbr0-nic", "dummy").tun("vnet0", "tun").enslave("virbr0", "virbr0-nic", "vnet0"),
			map[string]Kind{"eno1": Ethernet}},
		{"docker0 and its veths", nics().nic("eno1", lanAddr).route("eno1").bridge("docker0", "172.17.0.1/16").kind("veth1a", "veth").kind("veth2b", "veth").enslave("docker0", "veth1a", "veth2b"), map[string]Kind{"eno1": Ethernet}},
		{"SDN vxlan bridge with a tap", nics().nic("eno1", lanAddr).bridge("vnet1").kind("vx1", "vxlan").tun("tap1", "tun").enslave("vnet1", "vx1", "tap1"), map[string]Kind{"eno1": Ethernet}},
		{"a vxlan made with dev is not an uplink", nics().nic("eno1", lanAddr).bridge("vnet1", "10.9.9.1/24").kind("vx1", "vxlan").lowerOf("vx1", "eno1").enslave("vnet1", "vx1"), map[string]Kind{"eno1": Ethernet}},
		{"WireGuard full tunnel", nics().nic("eth0", lanAddr).wg("wg0", "10.8.0.2/24").route("wg0"), map[string]Kind{"eth0": Ethernet}},
		{"tun and tap with addresses", nics().tun("tun0", "tun", lanAddr).tun("tap0", "tun", lanAddr2), map[string]Kind{}},
		// containers
		{"LXC eth0 (veth) with a gateway", nics().kind("eth0", "veth", lanAddr).route("eth0"), map[string]Kind{"eth0": Endpoint}},
		{"LXC eth0 (veth) without a gateway", nics().kind("eth0", "veth", lanAddr), map[string]Kind{"eth0": Endpoint}},
		{"LXC with two veths and no gateway", nics().kind("eth0", "veth", lanAddr).kind("eth1", "veth", lanAddr2), map[string]Kind{"eth0": Endpoint, "eth1": Endpoint}},
		{"LXC with a full-tunnel default on wg0", nics().kind("eth0", "veth", lanAddr).wg("wg0", "10.8.0.2/24").route("wg0"), map[string]Kind{"eth0": Endpoint}},
		{"ipvlan LAN link", nics().kind("eth0", "ipvlan", lanAddr).route("eth0"), map[string]Kind{"eth0": Endpoint}},
		{"macvlan that is the host's only LAN address", nics().nic("eno1").kind("mv0", "macvlan", lanAddr).route("mv0"), map[string]Kind{"eno1": Ethernet, "mv0": Endpoint}},
		{"docker macvlan shim on a host is not a card", nics().nic("eno1", lanAddr).route("eno1").kind("shim", "macvlan", "10.0.0.200/32"), map[string]Kind{"eno1": Ethernet}},
		{"an enslaved veth is not an endpoint", nics().bridge("docker0", "172.17.0.1/16").kind("veth1", "veth", lanAddr).enslave("docker0", "veth1"), map[string]Kind{}},
		// critique cases: a recognised container link never becomes the only card
		{"docker0 and a LAN NIC without an internal address (DHCP pending)", nics().nic("eno1").bridge("docker0", "172.17.0.1/16"), map[string]Kind{"eno1": Ethernet}},
		{"the same with the cable out", nics().nic("eno1").bridge("docker0", "172.17.0.1/16").kind("veth9", "veth").enslave("docker0", "veth9"), map[string]Kind{"eno1": Ethernet}},
		{"a LAN on public addresses", nics().nic("eno1", pub).route("eno1").bridge("docker0", "172.17.0.1/16"), map[string]Kind{"eno1": Ethernet}},
		{"a VPS with a public address, docker0 and virbr0", nics().nic("ens3", pub).route("ens3").bridge("docker0", "172.17.0.1/16").bridge("virbr0", "192.168.122.1/24"), map[string]Kind{"ens3": Ethernet}},
		{"kube-ipvs0, flannel.1 and gretap0", nics().nic("eno1", lanAddr).route("eno1").kind("kube-ipvs0", "dummy", "10.96.0.1/32").kind("flannel.1", "vxlan", "10.244.0.0/32").kind("gretap0", "gretap", "10.1.1.1/24").kind("ifb0", "ifb"),
			map[string]Kind{"eno1": Ethernet}},
		{"only container-ish links and a docker0 address", nics().bridge("docker0", "172.17.0.1/16").kind("kube-ipvs0", "dummy", lanAddr), map[string]Kind{}},
		{"a link with no facts at all", nics().add2("mystery0", lanAddr), map[string]Kind{}},
		{"an unknown netlink kind with an address", nics().kind("foo0", "somenewkind", lanAddr).route("foo0"), map[string]Kind{}},
		// Proxmox
		{"Proxmox host: vmbr0 over eno1, guest taps, fwbr firewall bridges", proxmox(), map[string]Kind{"eno1": Ethernet, "vmbr0": Bridge}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := cards(t, tc.topo)
			if !maps.Equal(got, tc.want) {
				t.Errorf("cards = %v, want %v", got, tc.want)
			}
		})
	}
}

func proxmox() *topo {
	p := newTopo().lo().nic("eno1").bridge("vmbr0", lanAddr).route("vmbr0").enslave("vmbr0", "eno1")
	// a guest: tap100i0 and fwln100i0 in the firewall bridge fwbr100i0, whose other end fwpr100p0 is a port of vmbr0
	p.tun("tap100i0", "tun").kind("fwln100i0", "veth").kind("fwpr100p0", "veth").bridge("fwbr100i0")
	p.enslave("fwbr100i0", "tap100i0", "fwln100i0").enslave("vmbr0", "fwpr100p0")
	p.bridge("vmbr1").tun("tap101i0", "tun").enslave("vmbr1", "tap101i0") // a private bridge
	return p
}

func (p *topo) add2(name string, a ...string) *topo {
	p.add(factLink{Name: name, Addrs: a})
	return p
}

func (p *topo) lowerOf(upper, lower string) *topo { p.lower(upper, lower); return p }

// enslaveKind records a port of an Open vSwitch datapath: sysfs shows only master and upper_, the datapath has no lower link.
func (p *topo) enslaveKind(master string, ports ...string) *topo { return p.enslave(master, ports...) }

// A plain machine with two NICs, a container bridge and veths: the same cards as before.
func TestTwoNICBoxKeepsItsCards(t *testing.T) {
	t.Parallel()
	p := newTopo().lo().nic("eth-lan", lanAddr).route("eth-lan").nic("eth-span").
		bridge("podman1", "10.89.0.1/24").bridge("vedette0", "172.30.0.1/24").
		kind("veth0", "veth").kind("veth1", "veth").kind("veth2", "veth").enslave("podman1", "veth0", "veth1").enslave("vedette0", "veth2")
	if got, want := cards(t, p), (map[string]Kind{"eth-lan": Ethernet, "eth-span": Ethernet}); !maps.Equal(got, want) {
		t.Errorf("cards = %v, want %v", got, want)
	}
}
