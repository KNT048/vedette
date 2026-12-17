package ops

import (
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/linkclass/linkclasstest"
	"github.com/knt048/vedette/host/api"
)

// kindOps is an Ops over a machine's links as the kernel shows them (a built sysfs tree, the netlink kinds, the addresses).
func kindOps(t *testing.T, m *linkclasstest.Machine) *Ops {
	t.Helper()
	b := m.Build(t)
	var ifs []HostIface
	var route string
	for _, l := range m.Links {
		h := HostIface{Name: l.Name, Index: l.Index, Loopback: l.Name == "lo"}
		if l.Type == 1 {
			h.MAC = "02:00:00:00:00:" + string(rune('0'+l.Index/10)) + string(rune('0'+l.Index%10))
		}
		for _, a := range l.Addrs {
			h.Addrs = append(h.Addrs, netip.MustParsePrefix(a))
		}
		ifs = append(ifs, h)
		if l.DefaultMetric != nil {
			route += l.Name + "\t00000000\t010AA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
		}
	}
	state := t.TempDir()
	o, err := NewWithDeps(Config{StateDir: state, OwnerUID: os.Getuid()}, Deps{Root: b.Root, NeighDump: func() ([]byte, error) { return nil, nil },
		Interfaces: func() ([]HostIface, error) { return ifs, nil }, LinkKinds: func() ([]linkclass.NetlinkLink, error) { return b.Netlink, nil }})
	if err != nil {
		t.Fatal(err)
	}
	put(t, b.Root, "proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+route)
	return o
}

// Every link the kernel says is a card carries its kind; the links that only hold an address have none.
func TestNetStateKind(t *testing.T) {
	t.Parallel()
	m := linkclasstest.New().NIC("eno1").NIC("eno2").Bond("bond0").Enslave("bond0", "eno1", "eno2").Bridge("br0", "192.168.10.5/24").Route("br0").Enslave("br0", "bond0").
		VLAN("br0.20", "br0", "10.20.0.5/24").
		Bridge("docker0", "172.17.0.1/16").Kind("veth1", "veth").Enslave("docker0", "veth1").
		WireGuard("wg0", "10.8.0.2/24")
	st := readState(t, kindOps(t, m))
	got := map[string]string{}
	for _, i := range st.Interfaces {
		got[i.Name] = i.Kind
	}
	want := map[string]string{"br0": "bridge", "bond0": "bond", "eno1": "ethernet", "eno2": "ethernet", "br0.20": "vlan", "docker0": "", "wg0": ""}
	for n, k := range want {
		if g, ok := got[n]; !ok || g != k {
			t.Errorf("%s: kind %q (listed %v), want %q", n, g, ok, k)
		}
	}
	side := map[string]bool{}
	for _, i := range st.Interfaces {
		side[i.Name] = i.ContainerSide
	}
	if side["docker0"] != true || side["wg0"] != false || side["br0"] != false {
		t.Errorf("container_side: %v", side)
	}
	if _, listed := got["veth1"]; listed {
		t.Error("an address-less veth is listed")
	}
	if !st.KindsKnown() {
		t.Error("KindsKnown false")
	}
}

// An address on a bond or a VLAN is "reachable by another machine": it is a card's address, a container bridge's is not.
func TestCardAddrsIncludeBondAndVlan(t *testing.T) {
	t.Parallel()
	m := linkclasstest.New().NIC("eno1").NIC("eno2").Bond("bond0", "192.168.10.5/24").Route("bond0").Enslave("bond0", "eno1").
		VLAN("eno2.30", "eno2", "10.30.0.5/24").
		Bridge("docker0", "172.17.0.1/16").Kind("veth1", "veth").Enslave("docker0", "veth1")
	got := kindOps(t, m).cardAddrs()
	for _, a := range []string{"192.168.10.5", "10.30.0.5"} {
		if !got[netip.MustParseAddr(a)] {
			t.Errorf("%s is not a card address", a)
		}
	}
	if got[netip.MustParseAddr("172.17.0.1")] {
		t.Error("docker0's address counts as a card's")
	}
}

// The bridges that get a firewall ACCEPT are the same as before: br-… bridges with a card, a bond or a link on a link as a port.
func TestBoxBridgesUnchanged(t *testing.T) {
	t.Parallel()
	m := linkclasstest.New().NIC("eno1").Bridge("br-lan").Enslave("br-lan", "eno1").
		Bridge("br-int").Kind("veth1", "veth").Enslave("br-int", "veth1").
		NIC("eno2").Bond("bond1").Enslave("bond1", "eno2").Bridge("br-bond").Enslave("br-bond", "bond1").
		NIC("eno3").VLAN("eno3.5", "eno3").Bridge("br-vlan").Enslave("br-vlan", "eno3.5").
		Bridge("br-empty")
	o := kindOps(t, m)
	got, err := o.boxBridges()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"br-bond", "br-lan", "br-vlan"}; !slices.Equal(got, want) {
		t.Errorf("box bridges %v, want %v", got, want)
	}
}

// An older host sends no kind: core must say so, not read it as "no card".
func TestKindsKnownOfAnOldAnswer(t *testing.T) {
	t.Parallel()
	if (api.NetState{Interfaces: []api.NetInterface{{Name: "eth0"}}}).KindsKnown() {
		t.Error("an answer with no kind is KindsKnown")
	}
}
