package ops

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/host/api"
)

// What else uses a card (spec 7), read from the files of the tools that give a card to something other than the box itself:
// libvirt (a virtual machine's interface or passed-through device, a libvirt network's forward device) and container networks
// that build macvlan or ipvlan on a card (netavark and CNI JSON). Docker, LXD, Incus and Kubernetes keep private databases and
// are not read. 64 files of at most 256 KiB per directory; the answer is kept roleCacheAge.

const (
	roleCacheAge = 30 * time.Second
	roleMaxFiles = 64
	roleMaxFile  = 256 << 10
)

var (
	roleVMDirs  = []string{"etc/libvirt/qemu", "etc/libvirt/qemu/networks"}
	roleCtrDirs = []string{"etc/containers/networks", "var/lib/containers/storage/networks"}
)

// spanRoles is what the files say: the card names libvirt hands to a machine, the PCI addresses it passes through, and the parent
// cards of container networks.
type spanRoles struct {
	vmDev  map[string]bool
	vmPCI  map[string]bool
	ctrDev map[string]bool
}

type roleCache struct {
	mu  sync.Mutex
	at  time.Time
	val spanRoles
}

// roles reads the files, or answers from the last read when it is younger than roleCacheAge.
func (o *Ops) roles() spanRoles {
	o.roleMemo.mu.Lock()
	defer o.roleMemo.mu.Unlock()
	if now := o.d.Now(); !o.roleMemo.at.IsZero() && now.Sub(o.roleMemo.at) >= 0 && now.Sub(o.roleMemo.at) < roleCacheAge {
		return o.roleMemo.val
	}
	r := spanRoles{vmDev: map[string]bool{}, vmPCI: map[string]bool{}, ctrDev: map[string]bool{}}
	for _, d := range roleVMDirs {
		for _, b := range o.roleFiles(d, ".xml") {
			readLibvirtXML(b, &r)
		}
	}
	for _, d := range roleCtrDirs {
		for _, b := range o.roleFiles(d, ".json") {
			readContainerNet(b, &r)
		}
	}
	o.roleMemo.at, o.roleMemo.val = o.d.Now(), r
	return r
}

// roleFiles are the contents of the plain files with the suffix in dir (not followed through links), within the caps.
func (o *Ops) roleFiles(dir, suffix string) [][]byte {
	ents, err := os.ReadDir(o.path(dir))
	if err != nil {
		return nil
	}
	var out [][]byte
	for _, e := range ents {
		if len(out) >= roleMaxFiles {
			break
		}
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		if b, st := o.readNoFollowIn(dir, e.Name(), roleMaxFile); st == fileOK {
			out = append(out, b)
		}
	}
	return out
}

type libvirtDoc struct {
	Forward struct {
		Dev       string `xml:"dev,attr"`
		Interface []struct {
			Dev string `xml:"dev,attr"`
		} `xml:"interface"`
	} `xml:"forward"`
	Devices struct {
		Interface []struct {
			Source struct {
				Dev string `xml:"dev,attr"`
			} `xml:"source"`
		} `xml:"interface"`
		Hostdev []struct {
			Source struct {
				Address struct {
					Domain   string `xml:"domain,attr"`
					Bus      string `xml:"bus,attr"`
					Slot     string `xml:"slot,attr"`
					Function string `xml:"function,attr"`
				} `xml:"address"`
			} `xml:"source"`
		} `xml:"hostdev"`
	} `xml:"devices"`
}

func readLibvirtXML(b []byte, r *spanRoles) {
	var d libvirtDoc
	if xml.Unmarshal(b, &d) != nil {
		return
	}
	add := func(name string) {
		if validIfaceName(name) {
			r.vmDev[name] = true
		}
	}
	add(d.Forward.Dev)
	for _, i := range d.Forward.Interface {
		add(i.Dev)
	}
	for _, i := range d.Devices.Interface {
		add(i.Source.Dev)
	}
	for _, h := range d.Devices.Hostdev {
		if a := h.Source.Address; a.Bus != "" {
			if pci := pciName(a.Domain, a.Bus, a.Slot, a.Function); pci != "" {
				r.vmPCI[pci] = true
			}
		}
	}
}

// pciName is "0000:03:00.0" from libvirt's 0x-prefixed attributes.
func pciName(domain, bus, slot, fn string) string {
	hex := func(s string, width int) string {
		s = strings.TrimPrefix(strings.ToLower(s), "0x")
		if s == "" {
			s = "0"
		}
		for len(s) < width {
			s = "0" + s
		}
		return s
	}
	return hex(domain, 4) + ":" + hex(bus, 2) + ":" + hex(slot, 2) + "." + hex(fn, 1)
}

// readContainerNet reads a netavark network (driver and network_interface) and a CNI configuration list (plugins of type macvlan
// or ipvlan with a master).
func readContainerNet(b []byte, r *spanRoles) {
	var n struct {
		Driver  string `json:"driver"`
		Parent  string `json:"network_interface"`
		Plugins []struct {
			Type   string `json:"type"`
			Master string `json:"master"`
		} `json:"plugins"`
		Type   string `json:"type"`
		Master string `json:"master"`
	}
	if json.Unmarshal(b, &n) != nil {
		return
	}
	add := func(kind, dev string) {
		if (kind == "macvlan" || kind == "ipvlan") && validIfaceName(dev) {
			r.ctrDev[dev] = true
		}
	}
	add(n.Driver, n.Parent)
	add(n.Type, n.Master)
	for _, p := range n.Plugins {
		add(p.Type, p.Master)
	}
}

// block is the role block of card, "" when no file names it. Vedette's own honeypot parent is the management card, which a role
// never reaches (it carries the default route and an address).
func (r spanRoles) block(sys *sysfs, card string) string {
	if r.vmDev[card] {
		return api.SpanBlockRoleVM
	}
	if len(r.vmPCI) > 0 && sys.root != nil {
		if t, err := sys.root.Readlink("class/net/" + card + "/device"); err == nil && r.vmPCI[path.Base(t)] {
			return api.SpanBlockRoleVM
		}
	}
	if r.ctrDev[card] {
		return api.SpanBlockRoleContainer
	}
	return ""
}
