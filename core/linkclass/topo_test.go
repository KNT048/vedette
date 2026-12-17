package linkclass

import (
	"slices"
	"testing"
)

// topo builds a machine's links the way the kernel shows them (sysfs entries and netlink kind), for the cases no facts file has.
type topo struct{ f factsFile }

func newTopo() *topo { return &topo{} }

func (p *topo) add(l factLink) *factLink {
	l.Index = len(p.f.Links) + 1
	if l.Type == 0 {
		l.Type = 1
	}
	p.f.Links = append(p.f.Links, l)
	return &p.f.Links[len(p.f.Links)-1]
}

func (p *topo) get(name string) *factLink {
	for i := range p.f.Links {
		if p.f.Links[i].Name == name {
			return &p.f.Links[i]
		}
	}
	panic("no link " + name)
}

func addrs(a ...string) []string { return a }

func (p *topo) lo() *topo {
	p.add(factLink{Name: "lo", Type: 772, Addrs: addrs("127.0.0.1/8")})
	return p
}

// nic is a link with a hardware parent. The default route is carried by the one with route set.
func (p *topo) nic(name string, a ...string) *topo {
	p.add(factLink{Name: name, Entries: []string{"device"}, Addrs: a})
	return p
}

func (p *topo) wifi(name string, a ...string) *topo {
	p.add(factLink{Name: name, Entries: []string{"device", "wireless"}, DevType: "wlan", Addrs: a})
	return p
}

func (p *topo) route(name string) *topo {
	m := 100
	p.get(name).DefaultMetric = &m
	return p
}

func (p *topo) bridge(name string, a ...string) *topo {
	p.add(factLink{Name: name, Entries: []string{"bridge", "brif"}, DevType: "bridge", Kind: "bridge", Addrs: a})
	return p
}

func (p *topo) bond(name string, a ...string) *topo {
	p.add(factLink{Name: name, Entries: []string{"bonding"}, DevType: "bond", Kind: "bond", Addrs: a})
	return p
}

func (p *topo) team(name string, a ...string) *topo {
	p.add(factLink{Name: name, Kind: "team", Addrs: a})
	return p
}

func (p *topo) ovs(name string, a ...string) *topo {
	p.add(factLink{Name: name, Kind: "openvswitch", Addrs: a})
	return p
}

func (p *topo) vlan(name, parent string, a ...string) *topo {
	p.add(factLink{Name: name, DevType: "vlan", Kind: "vlan", Addrs: a})
	p.lower(name, parent)
	return p
}

func (p *topo) kind(name, kind string, a ...string) *topo {
	p.add(factLink{Name: name, Kind: kind, Addrs: a})
	return p
}

func (p *topo) tun(name, kind string, a ...string) *topo {
	l := p.add(factLink{Name: name, Kind: kind, Tun: true, Addrs: a})
	_ = l
	return p
}

func (p *topo) wg(name string, a ...string) *topo {
	p.add(factLink{Name: name, Type: 65534, Kind: "wireguard", Addrs: a})
	return p
}

// lower records that upper is built on lower (a VLAN on its parent, a vxlan on its device).
func (p *topo) lower(upper, lower string) {
	u, l := p.get(upper), p.get(lower)
	u.Entries = append(u.Entries, "lower_"+lower)
	l.Entries = append(l.Entries, "upper_"+upper)
}

// enslave makes port a port or slave of master.
func (p *topo) enslave(master string, ports ...string) *topo {
	m := p.get(master)
	for _, port := range ports {
		l := p.get(port)
		l.Master = master
		l.Entries = append(l.Entries, "master", "upper_"+master)
		if slices.Contains(m.Entries, "brif") {
			l.Entries = append(l.Entries, "brport")
		}
		if m.Kind != "openvswitch" {
			m.Entries = append(m.Entries, "lower_"+port)
		}
	}
	return p
}

func (p *topo) build(t testing.TB) built { return p.f.build(t) }
