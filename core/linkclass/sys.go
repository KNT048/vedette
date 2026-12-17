package linkclass

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// sysFS is where the package reads sysfs: bounded reads below <root>/sys, nothing else. Tests wrap it to count the reads.
type sysFS interface {
	// names lists a directory (at most limit entries; more is ErrBound).
	names(rel string, limit int) ([]string, error)
	// dirEntries is names with the entry types.
	dirEntries(rel string, limit int) ([]fs.DirEntry, error)
	// readSmall reads a regular file of at most limit bytes (a longer one is an error).
	readSmall(rel string, limit int) (string, error)
	// readlink reads a symbolic link without following it.
	readlink(rel string) (string, error)
	close()
}

// rootFS reads through an os.Root opened at <root>/sys: /sys/class/net/<if> is itself a symlink into /sys/devices, and the root is
// /sys, so the kernel's own links resolve while a link that leads out of /sys (a hostile or damaged entry) is refused.
type rootFS struct{ root *os.Root }

func openRootFS(root string) (sysFS, error) {
	r, err := os.OpenRoot(filepath.Join(root, "sys"))
	if err != nil {
		return nil, fmt.Errorf("linkclass: open sysfs: %w", err)
	}
	return &rootFS{root: r}, nil
}

func (s *rootFS) close() { _ = s.root.Close() }

func (s *rootFS) dirEntries(rel string, limit int) ([]fs.DirEntry, error) {
	f, err := s.root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	ents, err := f.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(ents) > limit {
		return nil, ErrBound
	}
	return ents, nil
}

func (s *rootFS) names(rel string, limit int) ([]string, error) {
	ents, err := s.dirEntries(rel, limit)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = e.Name()
	}
	return out, nil
}

func (s *rootFS) readSmall(rel string, limit int) (string, error) {
	f, err := s.root.Open(rel)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		if err == nil {
			err = fmt.Errorf("linkclass: %s is not a regular file", rel)
		}
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return "", err
	}
	if len(b) > limit {
		return "", fmt.Errorf("linkclass: %s is longer than %d bytes", rel, limit)
	}
	return strings.TrimSpace(string(b)), nil
}

func (s *rootFS) readlink(rel string) (string, error) { return s.root.Readlink(rel) }

// Sys reads the facts of one machine's sysfs for the callers that need only a link's structure (vedette-host's bridge test).
type Sys struct{ s sysFS }

// OpenSys opens <root>/sys. A failure gives a Sys that answers "no" to everything.
func OpenSys(root string) *Sys {
	if root == "" {
		root = "/"
	}
	s, err := openRootFS(root)
	if err != nil {
		return &Sys{}
	}
	return &Sys{s: s}
}

// Close releases the directory handle.
func (x *Sys) Close() {
	if x.s != nil {
		x.s.close()
	}
}

// UplinkBridge says whether one port of the bridge br is a network card (it has a hardware parent), a bond, or a link on top of
// another (a VLAN or macvlan): never a container's veth or a guest's tap, which is all a container bridge holds. kinds, when not
// nil, names the netlink kind of a port ("vxlan" is never an uplink, even when it was made with a device).
func (x *Sys) UplinkBridge(br string, kinds func(port string) string) bool {
	if x.s == nil || !validName(br) {
		return false
	}
	d := &decider{sys: x.s, byName: map[string]NetlinkLink{}}
	ports, err := x.s.names("class/net/"+br+"/brif", maxBrif)
	if err != nil {
		return false
	}
	for _, p := range ports {
		if !validName(p) {
			continue
		}
		if kinds != nil && kinds(p) == "vxlan" {
			continue
		}
		pr := d.entries(p)
		if pr.err == nil && (pr.device || pr.bonding || len(pr.lowers) > 0) {
			return true
		}
	}
	return false
}

// Chain is everything under a link, read fresh from sysfs.
type Chain struct {
	// Self is the link the walk started from.
	Self string
	// Members are the links below the named one (its lower links; a bridge's ports; a bond's or team's slaves), sorted. Not the
	// link itself.
	Members []string
	// Bridges are the bridges in the chain, the named link included, sorted.
	Bridges []string
	// Uplinks are the ports of those bridges that are Ethernet cards or bonds (never Wi-Fi, a veth or a tap), sorted by name:
	// where a bridge's LLDP arrives.
	Uplinks []string
	// Unlistable: a link of the chain is an Open vSwitch port, whose ports are not in sysfs.
	Unlistable bool
}

// Contains says whether name is the link itself or anything under it.
func (c Chain) Contains(name string) bool { return name == c.Self || slices.Contains(c.Members, name) }

// Chain walks down from name, fresh at every call and with no memory of an earlier answer: the SPAN guard must be able to say
// the SPAN card is absent from the chain, so any read that fails, any bound reached (ErrBound), any loop (ErrLoop) is an error
// and not a shorter chain. A netlink dump is asked only when a link in the chain has no marker in sysfs at all (a bare link can be
// an Open vSwitch port, which has no lower links to see).
func (c *Classifier) Chain(name string) (Chain, error) {
	if !validName(name) {
		return Chain{}, fmt.Errorf("linkclass: %q is not a link name", name)
	}
	sys, err := c.cfg.fs(c.cfg.Root)
	if err != nil {
		return Chain{}, err
	}
	defer sys.close()
	w := &walker{sys: sys, c: c, seen: map[string]bool{}, onPath: map[string]bool{}, bridges: map[string]bool{}, uplinks: map[string]bool{}}
	if err := w.walk(name, 0); err != nil {
		return Chain{}, err
	}
	out := Chain{Self: name}
	for n := range w.seen {
		if n != name {
			out.Members = append(out.Members, n)
		}
	}
	slices.Sort(out.Members)
	for n := range w.bridges {
		out.Bridges = append(out.Bridges, n)
	}
	slices.Sort(out.Bridges)
	for n := range w.uplinks {
		out.Uplinks = append(out.Uplinks, n)
	}
	slices.Sort(out.Uplinks)
	out.Unlistable = w.ovs
	return out, nil
}

type walker struct {
	sys     sysFS
	c       *Classifier
	seen    map[string]bool
	onPath  map[string]bool
	bridges map[string]bool
	uplinks map[string]bool
	nl      map[string]NetlinkLink
	nlDone  bool
	ovs     bool
}

func (w *walker) walk(name string, depth int) error {
	if depth > maxDepth {
		return ErrBound
	}
	if w.onPath[name] {
		return ErrLoop
	}
	if w.seen[name] {
		return nil
	}
	w.onPath[name] = true
	defer delete(w.onPath, name)
	w.seen[name] = true
	ents, err := w.sys.names("class/net/"+name, maxLinkDir)
	if err != nil {
		return fmt.Errorf("linkclass: read %s: %w", name, err)
	}
	var kids []string
	marker, bridge := false, false
	for _, e := range ents {
		switch {
		case e == "device" || e == "bonding":
			marker = true
		case e == "bridge":
			marker, bridge = true, true
		case strings.HasPrefix(e, "lower_"):
			marker = true
			t := strings.TrimPrefix(e, "lower_")
			if !validName(t) {
				return fmt.Errorf("linkclass: lower link %q of %s", t, name)
			}
			kids = append(kids, t)
		}
	}
	if len(kids) > maxLower {
		return ErrBound
	}
	if bridge {
		w.bridges[name] = true
		ports, err := w.sys.names("class/net/"+name+"/brif", maxBrif)
		if err != nil {
			return fmt.Errorf("linkclass: read the ports of %s: %w", name, err)
		}
		for _, p := range ports {
			if !validName(p) {
				return fmt.Errorf("linkclass: port %q of %s", p, name)
			}
			if !slices.Contains(kids, p) {
				kids = append(kids, p)
			}
			if ok, err := w.uplink(p); err != nil {
				return err
			} else if ok {
				w.uplinks[p] = true
			}
		}
	}
	if !marker {
		// nothing in sysfs says what this is: ask the kernel (an Open vSwitch port has no lower links to see)
		nl, err := w.kinds()
		if err != nil {
			return fmt.Errorf("linkclass: kind of %s: %w", name, err)
		}
		if l, ok := nl[name]; ok && l.Kind == "openvswitch" {
			w.ovs = true
		}
	}
	slices.Sort(kids)
	for _, k := range kids {
		if err := w.walk(k, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// uplink: a bridge port that is an Ethernet card or a bond.
func (w *walker) uplink(port string) (bool, error) {
	ents, err := w.sys.names("class/net/"+port, maxLinkDir)
	if err != nil {
		return false, fmt.Errorf("linkclass: read %s: %w", port, err)
	}
	device, wireless, bonding := false, false, false
	for _, e := range ents {
		switch e {
		case "device":
			device = true
		case "wireless", "phy80211":
			wireless = true
		case "bonding":
			bonding = true
		}
	}
	if bonding {
		return true, nil
	}
	if !device || wireless {
		return false, nil
	}
	u, err := w.sys.readSmall("class/net/"+port+"/uevent", maxUevent)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	return !strings.Contains(u, "DEVTYPE=wwan") && !strings.Contains(u, "DEVTYPE=wlan"), nil
}

func (w *walker) kinds() (map[string]NetlinkLink, error) {
	if w.nlDone {
		return w.nl, nil
	}
	w.nlDone = true
	if w.c.cfg.Netlink == nil {
		return nil, errors.New("no link dump available")
	}
	ls, err := w.c.cfg.Netlink()
	if err != nil {
		return nil, err
	}
	w.nl = map[string]NetlinkLink{}
	for _, l := range ls {
		w.nl[l.Name] = l
	}
	return w.nl, nil
}

// HasUpper says whether something is built on the link: enslaved to a bridge, bond, team or Open vSwitch (a master), or the
// parent of a VLAN or macvlan (an upper_*). Fresh at every call; an unreadable link is an error.
func (c *Classifier) HasUpper(name string) (bool, error) {
	if !validName(name) {
		return false, fmt.Errorf("linkclass: %q is not a link name", name)
	}
	sys, err := c.cfg.fs(c.cfg.Root)
	if err != nil {
		return false, err
	}
	defer sys.close()
	ents, err := sys.names("class/net/"+name, maxLinkDir)
	if err != nil {
		return false, fmt.Errorf("linkclass: read %s: %w", name, err)
	}
	return slices.ContainsFunc(ents, func(e string) bool { return e == "master" || strings.HasPrefix(e, "upper_") }), nil
}
