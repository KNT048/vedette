package linkclass

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var updateFacts = flag.Bool("update-facts", false, "rewrite the expectations of testdata/facts from what the classifier says (review the diff)")

// A facts file is what the kernel said on a machine built by a distribution's own tool (netplan, ifupdown, Open vSwitch, team):
// per link its sysfs markers, its netlink kind and master, its IPv4 addresses and whether it carries the default route. Addresses
// are the documentation-style ones of the lab, MACs are not kept. build() writes the same tree into a temporary directory.
type factsFile struct {
	Distro string            `json:"distro"`
	Kernel string            `json:"kernel"`
	Case   string            `json:"case"`
	Links  []factLink        `json:"links"`
	Expect map[string]string `json:"expect"`
}

type factLink struct {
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

type built struct {
	root string
	nl   []NetlinkLink
	in   map[string]AddrInfo
}

func loadFacts(t testing.TB, path string) *factsFile {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f factsFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return &f
}

func privateAddr(a string) bool {
	return strings.HasPrefix(a, "10.") || strings.HasPrefix(a, "192.168.") || strings.HasPrefix(a, "100.64.") || strings.HasPrefix(a, "172.16.") || strings.HasPrefix(a, "172.17.")
}

func (f *factsFile) build(t testing.TB) built {
	t.Helper()
	root := t.TempDir()
	mk := func(p string) { must(t, os.MkdirAll(filepath.Join(root, "sys", p), 0o755)) }
	wr := func(p, s string) { must(t, os.WriteFile(filepath.Join(root, "sys", p), []byte(s), 0o644)) }
	ln := func(p, target string) { must(t, os.Symlink(target, filepath.Join(root, "sys", p))) }
	mk("class/net")
	wr("class/net/bonding_masters", "\n")
	idx := map[string]int{}
	for _, l := range f.Links {
		idx[l.Name] = l.Index
	}
	b := built{root: root, in: map[string]AddrInfo{}}
	for _, l := range f.Links {
		dev := "devices/virtual/net/" + l.Name
		mk(dev)
		ln("class/net/"+l.Name, "../../"+dev)
		wr(dev+"/type", itoa(l.Type)+"\n")
		u := "INTERFACE=" + l.Name + "\nIFINDEX=" + itoa(l.Index) + "\n"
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
				for _, p := range f.Links {
					if p.Master == l.Name && slices.Contains(p.Entries, "brport") {
						ln(dev+"/brif/"+p.Name, "../../"+p.Name)
					}
				}
			default: // bridge, bonding, brport, bonding_slave, wireless, phy80211
				mk(dev + "/" + e)
			}
		}
		a := AddrInfo{DefaultRoute: l.DefaultMetric != nil}
		for _, p := range l.Addrs {
			a.AnyIPv4 = true
			a.InternalIPv4 = a.InternalIPv4 || privateAddr(p)
		}
		b.in[l.Name] = a
		nl := NetlinkLink{Index: l.Index, Name: l.Name, Type: uint16(l.Type), Kind: l.Kind}
		if l.Master != "" {
			nl.Master = idx[l.Master]
		}
		b.nl = append(b.nl, nl)
	}
	return b
}

func (b built) classifier() *Classifier {
	return New(Config{Root: b.root, Netlink: func() ([]NetlinkLink, error) { return b.nl, nil }})
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
