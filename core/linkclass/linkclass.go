// Package linkclass says which links of this machine are network cards, by what the kernel says about them and never by their
// names. A card is a link that reaches the wire: a NIC (it has a hardware parent), a bond or team with a slave, a bridge with an
// uplink port, an Open vSwitch internal port, a VLAN on such a link, and, inside a container, a veth, macvlan or ipvlan that
// carries the default route or is the only link holding an address. Never loopback, tunnels, container bridges, dummy, vxlan.
//
// Sources: the files of <root>/sys/class/net (read through an os.Root at <root>/sys, so a link that leaves /sys is refused) and,
// where sysfs has no marker (Open vSwitch ports, team devices) or to skip the reads altogether for links that are never cards, one
// netlink RTM_GETLINK dump (netlink_linux.go: a request to the kernel, never a packet on any network). Nothing here reads
// netplan, networkd, ifupdown or NetworkManager state, so the answer is the same whichever tool built the link.
//
// Imported by the sensor binary and by vedette-host: standard library and golang.org/x/sys/unix only (leaf_test.go).
package linkclass

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Kind is what makes a link a card; "" is a link that is not one.
type Kind string

// The kinds of card.
const (
	None     Kind = ""
	Ethernet Kind = "ethernet" // a hardware parent (PCI, USB, virtio, hv_netvsc, a VF)
	Wireless Kind = "wireless" // Wi-Fi or mobile broadband
	Bond     Kind = "bond"
	Team     Kind = "team"
	Bridge   Kind = "bridge" // with an uplink port
	OVS      Kind = "ovs"    // an Open vSwitch internal port that holds an internal address
	VLAN     Kind = "vlan"
	Endpoint Kind = "endpoint" // the container end of a veth, macvlan or ipvlan that is the container's way out
)

// Structural says the kind is a link of the machine's own network (not the container end of a link).
func (k Kind) Structural() bool { return k != None && k != Endpoint }

// Bounds. A read that meets one is an error, never a silent cut.
const (
	maxSmallFile = 64    // type, tun_flags, ...
	maxUevent    = 512   // uevent: DEVTYPE comes among a few lines
	maxLinkDir   = 4096  // entries of one class/net/<link> directory
	maxLinks     = 32768 // entries of class/net
	maxLower     = 64
	maxBrif      = 256
	maxDepth     = 6
	// MaxClassified is the most links one Classify reads from sysfs; the links the netlink dump already settles cost no read.
	MaxClassified = 512
)

// Errors of Chain and HasUpper; any of them means "cannot show what is under this link".
var (
	ErrBound = errors.New("linkclass: a bound of the link walk was reached")
	ErrLoop  = errors.New("linkclass: the lower links form a loop")
)

// NetlinkLink is one link of the kernel's RTM_GETLINK dump.
type NetlinkLink struct {
	Index  int
	Name   string
	Type   uint16 // ARPHRD_*: 1 is Ethernet
	Kind   string // IFLA_INFO_KIND: veth, bridge, vlan, openvswitch, team, ... "" for a NIC
	Master int    // IFLA_MASTER index, 0: none
	// PermMAC is the card's burned-in address (IFLA_PERM_ADDRESS, kernel 5.6+), lower-case with colons; "" when the kernel gives
	// none (virtual links, some USB cards). It does not change when a name or the current address changes.
	PermMAC string
}

// AddrInfo is what the caller knows of a link's addresses and routes; the package does not read them.
type AddrInfo struct {
	InternalIPv4 bool // an address of core/localnet's private ranges
	AnyIPv4      bool // any IPv4 address (not loopback)
	DefaultRoute bool // carries the IPv4 default route
}

// Class is the verdict on one link.
type Class struct {
	Kind   Kind
	Master string // the link it is enslaved to ("" none)
	Upper  bool   // something is built on it: enslaved, or a bridge, bond, VLAN on top (a port, a VLAN parent)
	// ContainerSide: the link is a container's or a guest's side of the machine (a veth, a macvtap, a bridge without an uplink port):
	// its addresses are not the box's own on the LAN. Any other link that holds an address (a macvlan shim, a dummy or vrf service
	// address) is the box itself, card or not.
	ContainerSide bool
}

// Result is the verdict on every link of the namespace.
type Result struct {
	Links map[string]Class
	// Truncated: more than MaxClassified links needed sysfs reads; the rest are not cards.
	Truncated bool
	// NetlinkErr is why the dump was not read (the previous verdicts of the links that need it were kept).
	NetlinkErr error
}

// Card says the named link is a card.
func (r *Result) Card(name string) bool { return r.Links[name].Kind != None }

// Config is where a Classifier reads.
type Config struct {
	// Root is the directory that holds sys/ ("" = "/").
	Root string
	// Netlink returns the kernel's link dump; nil: no dump (Open vSwitch, team and the container kinds are then not
	// recognised). SystemNetlink is the real one.
	Netlink func() ([]NetlinkLink, error)

	fs func(root string) (sysFS, error) // tests count the reads
}

// Classifier classifies links and keeps the last verdict of each, so that a read that fails for a moment (EMFILE, a bridge
// being reconfigured) does not make a card vanish for a beat. The SPAN guard (Chain, HasUpper) never uses that memory.
type Classifier struct {
	cfg  Config
	mu   sync.Mutex
	prev map[string]Class
}

// New returns a Classifier.
func New(cfg Config) *Classifier {
	if cfg.Root == "" {
		cfg.Root = "/"
	}
	if cfg.fs == nil {
		cfg.fs = openRootFS
	}
	return &Classifier{cfg: cfg, prev: map[string]Class{}}
}

// raw is what is read about one link.
type raw struct {
	name    string
	nl      NetlinkLink
	hasNL   bool
	master  string
	typ     int
	devtype string

	device, wireless, phy80211, bridge, brif, bonding, tun, upper, enslaved, side bool
	lowers                                                                        []string
	err                                                                           error // a read failed (not "does not exist")
}

// Classify decides, for every link under <root>/sys/class/net, whether it is a card. in has the addresses and routes of the
// links by name (a missing name has none).
func (c *Classifier) Classify(in map[string]AddrInfo) (*Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sys, err := c.cfg.fs(c.cfg.Root)
	if err != nil {
		return nil, err
	}
	defer sys.close()
	res := &Result{Links: map[string]Class{}}
	var nl []NetlinkLink
	if c.cfg.Netlink != nil {
		if nl, err = c.cfg.Netlink(); err != nil {
			res.NetlinkErr = err
			nl = nil
		}
	}
	byName := map[string]NetlinkLink{}
	byIndex := map[int]string{}
	for _, l := range nl {
		byName[l.Name] = l
		byIndex[l.Index] = l.Name
	}
	ents, err := sys.dirEntries("class/net", maxLinks)
	if err != nil {
		return nil, fmt.Errorf("linkclass: list links: %w", err)
	}
	// blockers: links of the namespace's own network that hold an address. A macvlan or veth end is a card only when no such link
	// exists (or it carries the default route), see endpointOf.
	blocked := false
	for name, l := range byName {
		a := in[name]
		if a.AnyIPv4 && l.Type == 1 && !containerSide(l.Kind) {
			blocked = true
		}
	}
	d := &decider{sys: sys, in: in, byName: byName, memo: map[string]*decided{}, blocked: blocked, byIndex: byIndex}
	var names []string
	for _, e := range ents {
		if e.IsDir() || e.Type()&fs.ModeSymlink != 0 { // bonding_masters is a file
			if validName(e.Name()) {
				names = append(names, e.Name())
			}
		}
	}
	slices.Sort(names)
	reads := 0
	for _, name := range names {
		l, have := byName[name]
		if have && settledByKind(l, in[name]) {
			d.memo[name] = &decided{kind: None, class: Class{Master: d.masterName(l, ""), ContainerSide: l.Kind == "veth" || l.Kind == "macvtap"}, fast: true}
			if l.Master != 0 {
				d.memo[name].class.Upper = true
			}
			continue
		}
		if reads++; reads > MaxClassified {
			res.Truncated = true
			d.memo[name] = &decided{fast: true}
		}
	}
	for _, name := range names {
		dd := d.decide(name, 0)
		cl := dd.class
		cl.Kind = dd.kind
		if dd.err != nil {
			if errors.Is(dd.err, fs.ErrNotExist) {
				delete(c.prev, name)
				continue
			}
			if p, ok := c.prev[name]; ok { // a transient read error: the verdict of the last beat stands
				res.Links[name] = p
			}
			continue
		}
		res.Links[name] = cl
	}
	c.prev = cloneClasses(res.Links)
	return res, nil
}

func cloneClasses(m map[string]Class) map[string]Class {
	out := make(map[string]Class, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// containerSide: the kinds that are the container's end of a link or a guest's, not a link of the machine's own network.
func containerSide(kind string) bool {
	switch kind {
	case "veth", "macvlan", "ipvlan", "macvtap":
		return true
	}
	return false
}

// settledByKind says the dump alone decides this link is not a card (L7: a node with thousands of veths costs one dump): kinds
// that are never cards, and a container end that is enslaved or holds no internal address.
func settledByKind(l NetlinkLink, a AddrInfo) bool {
	switch l.Kind {
	case "vxlan", "dummy", "tun", "gre", "gretap", "ip6gre", "ip6gretap", "ifb", "wireguard", "sit", "ipip", "geneve", "macvtap", "vrf", "nlmon":
		return true
	case "veth", "macvlan", "ipvlan":
		return l.Master != 0 || !a.InternalIPv4 || l.Type != 1
	}
	return l.Type != 1 && l.Type != 0
}

// decided is the memo of one link.
type decided struct {
	kind  Kind
	class Class
	err   error
	fast  bool
	busy  bool
}

type decider struct {
	sys     sysFS
	in      map[string]AddrInfo
	byName  map[string]NetlinkLink
	byIndex map[int]string
	memo    map[string]*decided
	blocked bool
}

func (d *decider) masterName(l NetlinkLink, fallback string) string {
	if l.Master != 0 {
		return d.byIndex[l.Master]
	}
	return fallback
}

// entries reads what the link's directory lists: its markers, lower links and master.
func (d *decider) entries(name string) *raw {
	r := &raw{name: name}
	r.nl, r.hasNL = d.byName[name]
	fail := func(err error) *raw {
		if r.err == nil {
			r.err = err
		}
		return r
	}
	ents, err := d.sys.names("class/net/"+name, maxLinkDir)
	if err != nil {
		return fail(err)
	}
	for _, e := range ents {
		switch {
		case e == "device":
			r.device = true
		case e == "wireless":
			r.wireless = true
		case e == "phy80211":
			r.phy80211 = true
		case e == "bridge":
			r.bridge = true
		case e == "brif":
			r.brif = true
		case e == "bonding":
			r.bonding = true
		case e == "tun_flags":
			r.tun = true
		case e == "master":
			r.upper, r.enslaved = true, true
			if t, err := d.sys.readlink("class/net/" + name + "/master"); err == nil {
				r.master = lastElem(t)
			}
		case strings.HasPrefix(e, "upper_"):
			r.upper = true
		case strings.HasPrefix(e, "lower_"):
			if t := strings.TrimPrefix(e, "lower_"); validName(t) {
				r.lowers = append(r.lowers, t)
			} else {
				return fail(fmt.Errorf("linkclass: lower link %q of %s", t, name))
			}
		}
	}
	slices.Sort(r.lowers)
	if len(r.lowers) > maxLower {
		return fail(ErrBound)
	}
	if r.hasNL && r.nl.Master != 0 {
		r.master = d.byIndex[r.nl.Master]
		r.upper, r.enslaved = true, true
	}
	return r
}

// read is entries plus the type and the uevent's DEVTYPE.
func (d *decider) read(name string) *raw {
	r := d.entries(name)
	if r.err != nil {
		return r
	}
	fail := func(err error) *raw { r.err = err; return r }
	t, err := d.sys.readSmall("class/net/"+name+"/type", maxSmallFile)
	if err != nil {
		return fail(err)
	}
	r.typ, _ = strconv.Atoi(t)
	u, err := d.sys.readSmall("class/net/"+name+"/uevent", maxUevent)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(err)
	}
	for _, line := range strings.Split(u, "\n") {
		if v, ok := strings.CutPrefix(line, "DEVTYPE="); ok {
			r.devtype = v
		}
	}
	return r
}

func (d *decider) decide(name string, depth int) *decided {
	if m, ok := d.memo[name]; ok {
		if m.busy { // a loop of lower links: not a card
			return &decided{}
		}
		return m
	}
	m := &decided{busy: true}
	d.memo[name] = m
	defer func() { m.busy = false }()
	if depth > maxDepth {
		m.err = ErrBound
		return m
	}
	r := d.read(name)
	m.class = Class{Master: r.master, Upper: r.upper}
	if r.err != nil {
		m.err = r.err
		return m
	}
	m.kind, m.err = d.kindOf(r)
	m.class.ContainerSide = r.side || r.nl.Kind == "veth" || r.nl.Kind == "macvtap"
	return m
}

// kindOf applies the table of the package comment. A link whose own kind is recognised (bridge, bond, team, vlan, ovs) is decided
// by its row and, failing it, is not a card: it never falls through to Endpoint.
func (d *decider) kindOf(r *raw) (Kind, error) {
	if r.typ != 1 || r.tun {
		return None, nil
	}
	nk := r.nl.Kind
	switch {
	case r.bridge || r.devtype == "bridge" || nk == "bridge":
		ok, err := d.uplinkBridge(r.name)
		if ok {
			return Bridge, nil
		}
		r.side = err == nil // a bridge without an uplink port is a container's or a guest's
		return None, err
	case r.bonding || r.devtype == "bond" || nk == "bond":
		if len(r.lowers) >= 1 {
			return Bond, nil
		}
		return None, nil
	case nk == "team":
		if len(r.lowers) >= 1 {
			return Team, nil
		}
		return None, nil
	case nk == "openvswitch" || r.devtype == "openvswitch":
		if !r.enslaved && d.in[r.name].InternalIPv4 {
			return OVS, nil
		}
		return None, nil
	case r.devtype == "vlan" || nk == "vlan":
		if len(r.lowers) == 1 {
			ok, err := d.vlanParentOK(r.lowers[0])
			if ok {
				return VLAN, nil
			}
			return None, err
		}
		return None, nil
	case r.devtype == "wwan":
		return Wireless, nil
	case r.device:
		if r.wireless || r.phy80211 {
			return Wireless, nil
		}
		return Ethernet, nil
	}
	if r.hasNL && (nk == "veth" || nk == "macvlan" || nk == "ipvlan") {
		a := d.in[r.name]
		if !r.enslaved && a.InternalIPv4 && (a.DefaultRoute || !d.blocked) {
			return Endpoint, nil
		}
	}
	return None, nil
}

// vlanParentOK: the parent is not a bridge without an uplink port and not a link that is never a card.
func (d *decider) vlanParentOK(parent string) (bool, error) {
	if l, ok := d.byName[parent]; ok {
		switch l.Kind {
		case "dummy", "vxlan", "ifb", "gretap", "tun", "macvtap", "wireguard":
			return false, nil
		}
	}
	pr := d.read(parent)
	if pr.err != nil {
		return false, pr.err
	}
	if pr.bridge || pr.devtype == "bridge" || pr.nl.Kind == "bridge" {
		return d.uplinkBridge(parent)
	}
	return true, nil
}

// uplinkBridge: one port of the bridge (brif) has a hardware parent, is a bond, or sits on a link of its own (a VLAN or macvlan
// port: lower_*, but not a vxlan, which can be made with a device and is never an uplink). A read that fails for another reason
// than "not there" is returned: the caller keeps the last verdict.
func (d *decider) uplinkBridge(br string) (bool, error) {
	ports, err := d.sys.names("class/net/"+br+"/brif", maxBrif)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, p := range ports {
		if !validName(p) {
			continue
		}
		if l, ok := d.byName[p]; ok && (l.Kind == "vxlan" || settledByKind(l, AddrInfo{})) {
			continue // a tap, a veth, a vxlan: a guest's port, never an uplink (no read)
		}
		pr := d.entries(p)
		if pr.err != nil {
			if errors.Is(pr.err, fs.ErrNotExist) {
				continue
			}
			return false, pr.err
		}
		if pr.device || pr.bonding || len(pr.lowers) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func validName(s string) bool {
	if s == "" || len(s) > 15 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if c == '/' || c <= ' ' || c == 0x7f || c == ':' {
			return false
		}
	}
	return true
}

func lastElem(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}
