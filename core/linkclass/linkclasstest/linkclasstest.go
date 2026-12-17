// Package linkclasstest builds a machine's links the way the kernel shows them (a sysfs tree in a temporary directory, the
// netlink kinds, the addresses and routes) so that tests of the packages that depend on core/linkclass can use real facts
// files and hand-made topologies. Test support only: nothing in a binary imports it.
package linkclasstest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/linkclass"
)

// Machine is a set of links. A facts file (testdata/facts/*.json of core/linkclass) is one, as the kernel said it on a machine
// built by a distribution's own tool; the methods build the others.
type Machine struct {
	Distro string            `json:"distro,omitempty"`
	Kernel string            `json:"kernel,omitempty"`
	Case   string            `json:"case,omitempty"`
	Links  []Link            `json:"links"`
	Expect map[string]string `json:"expect,omitempty"`
}

// Link is one link: its sysfs markers (Entries), the netlink kind and master, its IPv4 addresses, and whether it carries the
// default route.
type Link struct {
	Name          string   `json:"name"`
	Index         int      `json:"index"`
	Type          int      `json:"type"`
	DevType       string   `json:"devtype"`
	Tun           bool     `json:"tun"`
	Entries       []string `json:"entries"`
	Kind          string   `json:"kind"`
	Master        string   `json:"master"`
	Addrs         []string `json:"addrs"`
	DefaultMetric *int     `json:"default_metric,omitempty"`
}

// Load reads a facts file.
func Load(t testing.TB, path string) *Machine {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a test's own fixture path
	if err != nil {
		t.Fatal(err)
	}
	var m Machine
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return &m
}

// New is an empty machine with its loopback.
func New() *Machine {
	m := &Machine{}
	m.Add(Link{Name: "lo", Type: 772, Addrs: []string{"127.0.0.1/8"}})
	return m
}

// Add appends a link (index and Ethernet type filled in when zero) and returns the machine.
func (m *Machine) Add(l Link) *Machine {
	l.Index = len(m.Links) + 1
	if l.Type == 0 {
		l.Type = 1
	}
	m.Links = append(m.Links, l)
	return m
}

// Get returns the named link; it panics on a name the machine does not have.
func (m *Machine) Get(name string) *Link {
	for i := range m.Links {
		if m.Links[i].Name == name {
			return &m.Links[i]
		}
	}
	panic("linkclasstest: no link " + name)
}

// NIC is a link with a hardware parent.
func (m *Machine) NIC(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Entries: []string{"device"}, Addrs: addrs})
}

// Wifi is a wireless NIC.
func (m *Machine) Wifi(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Entries: []string{"device", "wireless"}, DevType: "wlan", Addrs: addrs})
}

// Route makes the link carry the IPv4 default route.
func (m *Machine) Route(name string) *Machine {
	v := 100
	m.Get(name).DefaultMetric = &v
	return m
}

// Bridge is a bridge (its ports are made with Enslave).
func (m *Machine) Bridge(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Entries: []string{"bridge", "brif"}, DevType: "bridge", Kind: "bridge", Addrs: addrs})
}

// Bond is a bonding device.
func (m *Machine) Bond(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Entries: []string{"bonding"}, DevType: "bond", Kind: "bond", Addrs: addrs})
}

// Team is a team device (no sysfs marker: only its netlink kind says what it is).
func (m *Machine) Team(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Kind: "team", Addrs: addrs})
}

// OVS is an Open vSwitch internal port or datapath (no sysfs marker).
func (m *Machine) OVS(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Kind: "openvswitch", Addrs: addrs})
}

// VLAN is a VLAN link on parent.
func (m *Machine) VLAN(name, parent string, addrs ...string) *Machine {
	m.Add(Link{Name: name, DevType: "vlan", Kind: "vlan", Addrs: addrs})
	return m.LowerOf(name, parent)
}

// Kind is a link of the given netlink kind (veth, dummy, vxlan, macvlan, ipvlan, tun, ...) with no sysfs marker.
func (m *Machine) Kind(name, kind string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Kind: kind, Addrs: addrs})
}

// Tap is a tun/tap device (tun_flags in sysfs).
func (m *Machine) Tap(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Kind: "tun", Tun: true, Addrs: addrs})
}

// WireGuard is a WireGuard link (not Ethernet).
func (m *Machine) WireGuard(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Type: 65534, Kind: "wireguard", Addrs: addrs})
}

// Bare is a link with nothing in sysfs and no kind.
func (m *Machine) Bare(name string, addrs ...string) *Machine {
	return m.Add(Link{Name: name, Addrs: addrs})
}

// LowerOf records that upper is built on lower (a VLAN on its parent, a vxlan on its device).
func (m *Machine) LowerOf(upper, lower string) *Machine {
	u, l := m.Get(upper), m.Get(lower)
	u.Entries = append(u.Entries, "lower_"+lower)
	l.Entries = append(l.Entries, "upper_"+upper)
	return m
}

// Enslave makes ports ports or slaves of master (an Open vSwitch datapath has no lower links in sysfs).
func (m *Machine) Enslave(master string, ports ...string) *Machine {
	mm := m.Get(master)
	for _, port := range ports {
		l := m.Get(port)
		l.Master = master
		l.Entries = append(l.Entries, "master", "upper_"+master)
		if slices.Contains(mm.Entries, "brif") {
			l.Entries = append(l.Entries, "brport")
		}
		if mm.Kind != "openvswitch" {
			mm.Entries = append(mm.Entries, "lower_"+port)
		}
	}
	return m
}

// Built is a machine written to disk and to the other sources of the package.
type Built struct {
	Root    string                        // the directory that holds sys/
	Netlink []linkclass.NetlinkLink       // what the kernel's link dump says
	In      map[string]linkclass.AddrInfo // the addresses and routes, by link name
	Links   []Link
}

// Classifier is a linkclass.Classifier over the built machine.
func (b *Built) Classifier() *linkclass.Classifier {
	return linkclass.New(linkclass.Config{Root: b.Root, Netlink: func() ([]linkclass.NetlinkLink, error) { return b.Netlink, nil }})
}

// PrivateAddr says whether a CIDR string is in the ranges core/localnet calls internal.
func PrivateAddr(a string) bool {
	if strings.HasPrefix(a, "10.") || strings.HasPrefix(a, "192.168.") || strings.HasPrefix(a, "100.64.") {
		return true
	}
	if rest, ok := strings.CutPrefix(a, "172."); ok {
		n, _, _ := strings.Cut(rest, ".")
		v, err := strconv.Atoi(n)
		return err == nil && v >= 16 && v <= 31
	}
	return false
}

// Build writes the machine's sysfs tree into a temporary directory.
func (m *Machine) Build(t testing.TB) *Built {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mk := func(p string) { must(os.MkdirAll(filepath.Join(root, "sys", p), 0o750)) }
	wr := func(p, s string) { must(os.WriteFile(filepath.Join(root, "sys", p), []byte(s), 0o600)) }
	ln := func(p, target string) { must(os.Symlink(target, filepath.Join(root, "sys", p))) }
	mk("class/net")
	wr("class/net/bonding_masters", "\n")
	idx := map[string]int{}
	for _, l := range m.Links {
		idx[l.Name] = l.Index
	}
	b := &Built{Root: root, In: map[string]linkclass.AddrInfo{}, Links: m.Links}
	for _, l := range m.Links {
		dev := "devices/virtual/net/" + l.Name
		mk(dev)
		ln("class/net/"+l.Name, "../../"+dev)
		wr(dev+"/type", strconv.Itoa(l.Type)+"\n")
		u := "INTERFACE=" + l.Name + "\nIFINDEX=" + strconv.Itoa(l.Index) + "\n"
		if l.DevType != "" {
			u = "DEVTYPE=" + l.DevType + "\n" + u
		}
		wr(dev+"/uevent", u)
		if l.Tun {
			wr(dev+"/tun_flags", "0x1002\n")
		}
		for _, e := range l.Entries {
			switch {
			case e == "device":
				mk("devices/pci/" + l.Name)
				ln(dev+"/device", "../../pci/"+l.Name)
			case e == "master":
				ln(dev+"/master", "../"+l.Master)
			case strings.HasPrefix(e, "lower_") || strings.HasPrefix(e, "upper_"):
				ln(dev+"/"+e, "../"+e[6:])
			case e == "brif":
				mk(dev + "/brif")
				for _, p := range m.Links {
					if p.Master == l.Name && slices.Contains(p.Entries, "brport") {
						ln(dev+"/brif/"+p.Name, "../../"+p.Name)
					}
				}
			default: // bridge, bonding, brport, bonding_slave, wireless, phy80211
				mk(dev + "/" + e)
			}
		}
		a := linkclass.AddrInfo{DefaultRoute: l.DefaultMetric != nil}
		for _, p := range l.Addrs {
			if !strings.HasPrefix(p, "127.") {
				a.AnyIPv4 = true
			}
			a.InternalIPv4 = a.InternalIPv4 || PrivateAddr(p)
		}
		b.In[l.Name] = a
		nl := linkclass.NetlinkLink{Index: l.Index, Name: l.Name, Type: uint16(l.Type), Kind: l.Kind} //nolint:gosec // a link type from a fixture, below 65536
		if l.Master != "" {
			nl.Master = idx[l.Master]
		}
		b.Netlink = append(b.Netlink, nl)
	}
	return b
}
