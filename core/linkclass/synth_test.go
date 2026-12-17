package linkclass_test

import (
	"maps"
	"testing"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/linkclass/linkclasstest"
)

const (
	lanAddr  = "10.0.0.5/24"
	lanAddr2 = "10.0.0.6/24"
	pub      = "203.0.113.7/24"
)

// cards runs the classifier on a topology and returns the links that are cards, with their kinds.
func cards(t *testing.T, p *linkclasstest.Machine) map[string]linkclass.Kind {
	t.Helper()
	b := p.Build(t)
	res, err := b.Classifier().Classify(b.In)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]linkclass.Kind{}
	for n, c := range res.Links {
		if c.Kind != linkclass.None {
			out[n] = c.Kind
		}
	}
	return out
}

func TestClassifyTable(t *testing.T) {
	t.Parallel()
	nics := func() *linkclasstest.Machine { return linkclasstest.New() }
	cases := []struct {
		name string
		topo *linkclasstest.Machine
		want map[string]linkclass.Kind
	}{
		{"plain NIC", nics().NIC("eth0", lanAddr).Route("eth0"), map[string]linkclass.Kind{"eth0": linkclass.Ethernet}},
		{"Wi-Fi by its facts, not by wl", nics().Wifi("ath0", lanAddr).Route("ath0").NIC("eno1"), map[string]linkclass.Kind{"ath0": linkclass.Wireless, "eno1": linkclass.Ethernet}},
		{"a NIC called brother0 is a NIC", nics().NIC("brother0", lanAddr).Route("brother0"), map[string]linkclass.Kind{"brother0": linkclass.Ethernet}},
		{"a NIC with a dot in its name", nics().NIC("en.x1", lanAddr), map[string]linkclass.Kind{"en.x1": linkclass.Ethernet}},
		{"Ubuntu br0 over eno1", nics().NIC("eno1").Bridge("br0", lanAddr).Enslave("br0", "eno1").Route("br0"), map[string]linkclass.Kind{"br0": linkclass.Bridge, "eno1": linkclass.Ethernet}},
		{"bond0 over two NICs", nics().NIC("eno1").NIC("eno2").Bond("bond0", lanAddr).Enslave("bond0", "eno1", "eno2"), map[string]linkclass.Kind{"bond0": linkclass.Bond, "eno1": linkclass.Ethernet, "eno2": linkclass.Ethernet}},
		{"bond0 under br0", nics().NIC("eno1").NIC("eno2").Bond("bond0").Bridge("br0", lanAddr).Enslave("bond0", "eno1", "eno2").Enslave("br0", "bond0"),
			map[string]linkclass.Kind{"br0": linkclass.Bridge, "bond0": linkclass.Bond, "eno1": linkclass.Ethernet, "eno2": linkclass.Ethernet}},
		{"team0 over two NICs", nics().NIC("eno1").NIC("eno2").Team("team0", lanAddr).Enslave("team0", "eno1", "eno2"), map[string]linkclass.Kind{"team0": linkclass.Team, "eno1": linkclass.Ethernet, "eno2": linkclass.Ethernet}},
		{"team0 without a slave is nothing", nics().Team("team0", lanAddr), map[string]linkclass.Kind{}},
		{"bond0 without a slave is nothing", nics().Bond("bond0", lanAddr), map[string]linkclass.Kind{}},
		{"eno1.10 and vmbr0.20", nics().NIC("eno1").VLAN("eno1.10", "eno1", lanAddr).Bridge("vmbr0").NIC("eno2").Enslave("vmbr0", "eno2").VLAN("vmbr0.20", "vmbr0", lanAddr2),
			map[string]linkclass.Kind{"eno1": linkclass.Ethernet, "eno1.10": linkclass.VLAN, "vmbr0": linkclass.Bridge, "eno2": linkclass.Ethernet, "vmbr0.20": linkclass.VLAN}},
		{"a VLAN on a bridge without an uplink is nothing", nics().Bridge("vmbr1").Kind("tap1", "tun").Enslave("vmbr1", "tap1").VLAN("vmbr1.5", "vmbr1", lanAddr), map[string]linkclass.Kind{}},
		{"a VLAN on a dummy is nothing", nics().Kind("dummy0", "dummy").VLAN("dummy0.5", "dummy0", lanAddr), map[string]linkclass.Kind{}},
		{"OVS bridge internal port with an address", nics().NIC("eno1").Kind("ovs-system", "openvswitch").Enslave("ovs-system", "eno1").OVS("ovsbr0", lanAddr), map[string]linkclass.Kind{"eno1": linkclass.Ethernet, "ovsbr0": linkclass.OVS}},
		{"OVS port without an address is nothing", nics().Kind("ovs-system", "openvswitch").OVS("ovsbr0"), map[string]linkclass.Kind{}},
		{"empty bridge", nics().Bridge("br9", lanAddr), map[string]linkclass.Kind{}},
		{"libvirt virbr0 with a dummy and vnet taps", nics().NIC("eno1", lanAddr).Route("eno1").Bridge("virbr0", "192.168.122.1/24").Kind("virbr0-nic", "dummy").Tap("vnet0").Enslave("virbr0", "virbr0-nic", "vnet0"),
			map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"docker0 and its veths", nics().NIC("eno1", lanAddr).Route("eno1").Bridge("docker0", "172.17.0.1/16").Kind("veth1a", "veth").Kind("veth2b", "veth").Enslave("docker0", "veth1a", "veth2b"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"SDN vxlan bridge with a tap", nics().NIC("eno1", lanAddr).Bridge("vnet1").Kind("vx1", "vxlan").Tap("tap1").Enslave("vnet1", "vx1", "tap1"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"a vxlan made with dev is not an uplink", nics().NIC("eno1", lanAddr).Bridge("vnet1", "10.9.9.1/24").Kind("vx1", "vxlan").LowerOf("vx1", "eno1").Enslave("vnet1", "vx1"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"WireGuard full tunnel", nics().NIC("eth0", lanAddr).WireGuard("wg0", "10.8.0.2/24").Route("wg0"), map[string]linkclass.Kind{"eth0": linkclass.Ethernet}},
		{"tun and tap with addresses", nics().Tap("tun0", lanAddr).Tap("tap0", lanAddr2), map[string]linkclass.Kind{}},
		// containers
		{"LXC eth0 (veth) with a gateway", nics().Kind("eth0", "veth", lanAddr).Route("eth0"), map[string]linkclass.Kind{"eth0": linkclass.Endpoint}},
		{"LXC eth0 (veth) without a gateway", nics().Kind("eth0", "veth", lanAddr), map[string]linkclass.Kind{"eth0": linkclass.Endpoint}},
		{"LXC with two veths and no gateway", nics().Kind("eth0", "veth", lanAddr).Kind("eth1", "veth", lanAddr2), map[string]linkclass.Kind{"eth0": linkclass.Endpoint, "eth1": linkclass.Endpoint}},
		{"LXC with a full-tunnel default on wg0", nics().Kind("eth0", "veth", lanAddr).WireGuard("wg0", "10.8.0.2/24").Route("wg0"), map[string]linkclass.Kind{"eth0": linkclass.Endpoint}},
		{"ipvlan LAN link", nics().Kind("eth0", "ipvlan", lanAddr).Route("eth0"), map[string]linkclass.Kind{"eth0": linkclass.Endpoint}},
		{"macvlan that is the host's only LAN address", nics().NIC("eno1").Kind("mv0", "macvlan", lanAddr).Route("mv0"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet, "mv0": linkclass.Endpoint}},
		{"docker macvlan shim on a host is not a card", nics().NIC("eno1", lanAddr).Route("eno1").Kind("shim", "macvlan", "10.0.0.200/32"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"an enslaved veth is not an endpoint", nics().Bridge("docker0", "172.17.0.1/16").Kind("veth1", "veth", lanAddr).Enslave("docker0", "veth1"), map[string]linkclass.Kind{}},
		// a recognised container link never becomes the only card, in any condition
		{"docker0 and a LAN NIC without an internal address (DHCP pending)", nics().NIC("eno1").Bridge("docker0", "172.17.0.1/16"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"the same with the cable out", nics().NIC("eno1").Bridge("docker0", "172.17.0.1/16").Kind("veth9", "veth").Enslave("docker0", "veth9"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"a LAN on public addresses", nics().NIC("eno1", pub).Route("eno1").Bridge("docker0", "172.17.0.1/16"), map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"a VPS with a public address, docker0 and virbr0", nics().NIC("ens3", pub).Route("ens3").Bridge("docker0", "172.17.0.1/16").Bridge("virbr0", "192.168.122.1/24"), map[string]linkclass.Kind{"ens3": linkclass.Ethernet}},
		{"kube-ipvs0, flannel.1 and gretap0", nics().NIC("eno1", lanAddr).Route("eno1").Kind("kube-ipvs0", "dummy", "10.96.0.1/32").Kind("flannel.1", "vxlan", "10.244.0.0/32").Kind("gretap0", "gretap", "10.1.1.1/24").Kind("ifb0", "ifb"),
			map[string]linkclass.Kind{"eno1": linkclass.Ethernet}},
		{"only container-ish links and a docker0 address", nics().Bridge("docker0", "172.17.0.1/16").Kind("kube-ipvs0", "dummy", lanAddr), map[string]linkclass.Kind{}},
		{"a link with no facts at all", nics().Bare("mystery0", lanAddr), map[string]linkclass.Kind{}},
		{"an unknown netlink kind with an address", nics().Kind("foo0", "somenewkind", lanAddr).Route("foo0"), map[string]linkclass.Kind{}},
		// Proxmox
		{"Proxmox host: vmbr0 over eno1, guest taps, fwbr firewall bridges", proxmox(), map[string]linkclass.Kind{"eno1": linkclass.Ethernet, "vmbr0": linkclass.Bridge}},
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

func proxmox() *linkclasstest.Machine {
	p := linkclasstest.New().NIC("eno1").Bridge("vmbr0", lanAddr).Route("vmbr0").Enslave("vmbr0", "eno1")
	// a guest: tap100i0 and fwln100i0 in the firewall bridge fwbr100i0, whose other end fwpr100p0 is a port of vmbr0
	p.Tap("tap100i0").Kind("fwln100i0", "veth").Kind("fwpr100p0", "veth").Bridge("fwbr100i0")
	p.Enslave("fwbr100i0", "tap100i0", "fwln100i0").Enslave("vmbr0", "fwpr100p0")
	p.Bridge("vmbr1").Tap("tap101i0").Enslave("vmbr1", "tap101i0") // a private bridge
	return p
}

// A plain machine with two NICs, a container bridge and veths: the same cards as before.
func TestTwoNICBoxKeepsItsCards(t *testing.T) {
	t.Parallel()
	p := linkclasstest.New().NIC("eth-lan", lanAddr).Route("eth-lan").NIC("eth-span").
		Bridge("podman1", "10.89.0.1/24").Bridge("vedette0", "172.30.0.1/24").
		Kind("veth0", "veth").Kind("veth1", "veth").Kind("veth2", "veth").Enslave("podman1", "veth0", "veth1").Enslave("vedette0", "veth2")
	if got, want := cards(t, p), (map[string]linkclass.Kind{"eth-lan": linkclass.Ethernet, "eth-span": linkclass.Ethernet}); !maps.Equal(got, want) {
		t.Errorf("cards = %v, want %v", got, want)
	}
}
