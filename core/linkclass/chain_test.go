package linkclass

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func chainOf(t *testing.T, p *topo, name string) (Chain, error) {
	t.Helper()
	b := p.build(t)
	return b.classifier().Chain(name)
}

func TestChainWalksEverythingUnder(t *testing.T) {
	t.Parallel()
	p := newTopo().lo().nic("eno1").nic("eno2").bond("bond0").bridge("br0", lanAddr).wifi("wlan0").kind("veth9", "veth").
		enslave("bond0", "eno1", "eno2").enslave("br0", "bond0", "wlan0", "veth9").vlan("br0.20", "br0", lanAddr2)
	c, err := chainOf(t, p, "br0.20")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"bond0", "br0", "eno1", "eno2", "veth9", "wlan0"}; !slices.Equal(c.Members, want) {
		t.Errorf("members = %v, want %v", c.Members, want)
	}
	if !slices.Equal(c.Bridges, []string{"br0"}) {
		t.Errorf("bridges = %v", c.Bridges)
	}
	// the bridge's own ports that are cards or bonds: bond0 (not wlan0, not the veth)
	if !slices.Equal(c.Uplinks, []string{"bond0"}) {
		t.Errorf("uplinks = %v, want [bond0]", c.Uplinks)
	}
	if !c.Contains("eno1") || !c.Contains("br0.20") || c.Contains("eno3") || c.Unlistable {
		t.Errorf("chain = %+v", c)
	}
}

func TestChainOfAPlainCardIsItself(t *testing.T) {
	t.Parallel()
	c, err := chainOf(t, newTopo().nic("eno1", lanAddr), "eno1")
	if err != nil || len(c.Members) != 0 || !c.Contains("eno1") || len(c.Bridges) != 0 {
		t.Errorf("chain = %+v, %v", c, err)
	}
}

// An Open vSwitch port has no lower links in sysfs: the chain says it cannot list what is under it.
func TestChainOfAnOVSPortIsUnlistable(t *testing.T) {
	t.Parallel()
	p := newTopo().nic("eno1").kind("ovs-system", "openvswitch").enslave("ovs-system", "eno1").ovs("ovsbr0", lanAddr)
	c, err := chainOf(t, p, "ovsbr0")
	if err != nil || !c.Unlistable {
		t.Errorf("chain = %+v, %v; want unlistable", c, err)
	}
	if up, err := newOf(t, p).HasUpper("eno1"); err != nil || !up {
		t.Errorf("HasUpper(eno1) = %v, %v; an OVS port has a master", up, err)
	}
	if up, err := newOf(t, newTopo().nic("eno3")).HasUpper("eno3"); err != nil || up {
		t.Errorf("HasUpper(eno3) = %v, %v", up, err)
	}
}

func newOf(t *testing.T, p *topo) *Classifier { return p.build(t).classifier() }

// Chain never reads a remembered answer, and every failure is an error and not a shorter chain.
func TestChainBoundOrErrorRefusesDiscovery(t *testing.T) {
	t.Parallel()
	t.Run("loop", func(t *testing.T) {
		p := newTopo().nic("a").nic("b")
		p.lower("a", "b")
		p.lower("b", "a")
		if _, err := chainOf(t, p, "a"); !errors.Is(err, ErrLoop) {
			t.Errorf("err = %v, want ErrLoop", err)
		}
	})
	t.Run("depth", func(t *testing.T) {
		p := newTopo().nic("n0")
		for i := 1; i <= maxDepth+2; i++ {
			p.nic(fmt.Sprintf("n%d", i))
			p.lower(fmt.Sprintf("n%d", i-1), fmt.Sprintf("n%d", i))
		}
		if _, err := chainOf(t, p, "n0"); !errors.Is(err, ErrBound) {
			t.Errorf("err = %v, want ErrBound", err)
		}
	})
	t.Run("too many lower links", func(t *testing.T) {
		p := newTopo().bond("bond0")
		for i := 0; i <= maxLower; i++ {
			n := fmt.Sprintf("s%d", i)
			p.nic(n)
			p.lower("bond0", n)
		}
		if _, err := chainOf(t, p, "bond0"); !errors.Is(err, ErrBound) {
			t.Errorf("err = %v, want ErrBound", err)
		}
	})
	t.Run("too many bridge ports", func(t *testing.T) {
		p := newTopo().bridge("br0", lanAddr)
		for i := 0; i <= maxBrif; i++ {
			n := fmt.Sprintf("t%d", i)
			p.kind(n, "veth")
			p.enslave("br0", n)
		}
		// the lower_ list is also over its bound: either bound refuses
		if _, err := chainOf(t, p, "br0"); !errors.Is(err, ErrBound) {
			t.Errorf("err = %v, want ErrBound", err)
		}
	})
	t.Run("a lower link that is gone", func(t *testing.T) {
		p := newTopo().bridge("br0", lanAddr).nic("eno1").enslave("br0", "eno1")
		b := p.build(t)
		must(t, os.Remove(filepath.Join(b.root, "sys/class/net/eno1")))
		if _, err := b.classifier().Chain("br0"); err == nil {
			t.Error("a vanished port gave a chain")
		}
	})
	t.Run("the link itself is gone", func(t *testing.T) {
		if _, err := chainOf(t, newTopo().nic("eno1"), "eno9"); err == nil {
			t.Error("a missing link gave a chain")
		}
	})
	t.Run("a hostile name", func(t *testing.T) {
		for _, n := range []string{"", "../x", "a/b", "."} {
			if _, err := chainOf(t, newTopo().nic("eno1"), n); err == nil {
				t.Errorf("Chain(%q) succeeded", n)
			}
		}
	})
	t.Run("a bare link and no dump", func(t *testing.T) {
		b := newTopo().kind("ovsbr0", "openvswitch", lanAddr).build(t)
		c := New(Config{Root: b.root}) // no netlink
		if _, err := c.Chain("ovsbr0"); err == nil {
			t.Error("a link with no sysfs marker and no dump gave a chain")
		}
	})
}

// A symlink that leaves /sys is not followed.
func TestBoundedReadsRefuseASymlinkOutOfSys(t *testing.T) {
	t.Parallel()
	b := newTopo().lo().nic("eno1", lanAddr).build(t)
	outside := t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "type"), []byte("1\n"), 0o644))
	must(t, os.Symlink(outside, filepath.Join(b.root, "sys/class/net/evil0")))
	res, err := b.classifier().Classify(b.in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Links["evil0"].Kind != None {
		t.Errorf("evil0 = %q", res.Links["evil0"].Kind)
	}
	if _, err := b.classifier().Chain("evil0"); err == nil {
		t.Error("Chain followed a link out of /sys")
	}
}

func TestBoundedReadsOfALongDirectory(t *testing.T) {
	t.Parallel()
	b := newTopo().bridge("br0", lanAddr).build(t)
	dir := filepath.Join(b.root, "sys/devices/virtual/net/br0")
	for i := 0; i < 10000; i++ {
		must(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("junk%d", i)), nil, 0o644))
	}
	if _, err := b.classifier().Chain("br0"); !errors.Is(err, ErrBound) {
		t.Errorf("err = %v, want ErrBound", err)
	}
	// a file that is far too long is an error, not a truncated number
	must(t, os.WriteFile(filepath.Join(dir, "type"), []byte(strings.Repeat("1", 1000)), 0o644))
	res, err := b.classifier().Classify(b.in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Links["br0"].Kind != None {
		t.Errorf("br0 = %q after unreadable reads", res.Links["br0"].Kind)
	}
}

// countFS counts the reads.
type countFS struct {
	sysFS
	n *atomic.Int64
}

func (c countFS) names(r string, m int) ([]string, error) { c.n.Add(1); return c.sysFS.names(r, m) }
func (c countFS) readSmall(r string, m int) (string, error) {
	c.n.Add(1)
	return c.sysFS.readSmall(r, m)
}
func (c countFS) readlink(r string) (string, error) { c.n.Add(1); return c.sysFS.readlink(r) }

// A node with thousands of veths: the one dump settles them, so the reads follow the few real links.
func TestKindFirstSkipsSysfsReadsForVeths(t *testing.T) {
	t.Parallel()
	p := newTopo().lo().nic("eno1", lanAddr).route("eno1").bridge("cni0", "10.88.0.1/16")
	const veths = 5000
	for i := 0; i < veths; i++ {
		n := fmt.Sprintf("v%d", i)
		p.add(factLink{Name: n, Kind: "veth", Master: "cni0"})
	}
	b := p.build(t)
	var reads atomic.Int64
	c := b.classifier()
	c.cfg.fs = func(root string) (sysFS, error) {
		s, err := openRootFS(root)
		return countFS{s, &reads}, err
	}
	res, err := c.Classify(b.in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Truncated {
		t.Error("truncated")
	}
	if got := reads.Load(); got > 60 {
		t.Errorf("%d sysfs reads for %d veths and 3 real links, want a handful", got, veths)
	}
	if res.Links["eno1"].Kind != Ethernet || res.Links["v7"].Kind != None || !res.Links["v7"].Upper {
		t.Errorf("verdicts: eno1 %v, v7 %v", res.Links["eno1"], res.Links["v7"])
	}
}

// A link that needs sysfs reads beyond the cap is not a card, and Truncated says so.
func TestAtMostMaxClassifiedLinksAreRead(t *testing.T) {
	t.Parallel()
	p := newTopo().lo()
	for i := 0; i < MaxClassified+20; i++ {
		p.nic(fmt.Sprintf("e%04d", i))
	}
	b := p.build(t)
	res, err := b.classifier().Classify(b.in)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range res.Links {
		if c.Kind == Ethernet {
			n++
		}
	}
	if !res.Truncated || n != MaxClassified {
		t.Errorf("truncated %v, %d cards, want %d", res.Truncated, n, MaxClassified)
	}
}

// failFS makes the type file of one link fail.
type failFS struct {
	sysFS
	failType *atomic.Bool
	err      error
}

func (f failFS) readSmall(r string, m int) (string, error) {
	if f.failType.Load() && strings.HasSuffix(r, "/br0/type") {
		return "", f.err
	}
	return f.sysFS.readSmall(r, m)
}

// A read that fails for a moment keeps the last verdict; a link that is gone loses it.
func TestClassificationIsStickyOnTransientErrors(t *testing.T) {
	t.Parallel()
	b := newTopo().lo().nic("eno1").bridge("br0", lanAddr).enslave("br0", "eno1").build(t)
	var fail atomic.Bool
	var cause error = errors.New("input/output error")
	c := b.classifier()
	c.cfg.fs = func(root string) (sysFS, error) {
		s, err := openRootFS(root)
		return failFS{s, &fail, cause}, err
	}
	res, err := c.Classify(b.in)
	if err != nil || res.Links["br0"].Kind != Bridge {
		t.Fatalf("first: %v %v", res, err)
	}
	fail.Store(true)
	res, _ = c.Classify(b.in)
	if res.Links["br0"].Kind != Bridge {
		t.Errorf("after an EIO br0 = %q, want the last verdict", res.Links["br0"].Kind)
	}
	cause = fs.ErrNotExist
	res, _ = c.Classify(b.in)
	if _, ok := res.Links["br0"]; ok {
		t.Errorf("a link that is gone kept its verdict: %v", res.Links["br0"])
	}
	// a link never seen and unreadable is not a card
	c2 := b.classifier()
	c2.cfg.fs = c.cfg.fs
	cause = errors.New("input/output error")
	if res, _ := c2.Classify(b.in); res.Links["br0"].Kind != None {
		t.Errorf("unreadable and never seen: %q", res.Links["br0"].Kind)
	}
}

func TestNetlinkFailureKeepsSysfsVerdicts(t *testing.T) {
	t.Parallel()
	b := newTopo().lo().nic("eno1", lanAddr).bridge("br0").nic("eno2").enslave("br0", "eno2").kind("eth1", "veth", lanAddr2).build(t)
	c := New(Config{Root: b.root, Netlink: func() ([]NetlinkLink, error) { return nil, errors.New("no netlink") }})
	res, err := c.Classify(b.in)
	if err != nil || res.NetlinkErr == nil {
		t.Fatalf("res %v err %v", res, err)
	}
	// without the dump the physical links and plain bridges still classify; an endpoint needs the positive kind
	if res.Links["eno1"].Kind != Ethernet || res.Links["eth1"].Kind != None {
		t.Errorf("eno1 %q eth1 %q", res.Links["eno1"].Kind, res.Links["eth1"].Kind)
	}
}

// Nothing makes a link a card but a fact that says so.
func TestOnlyPositiveFactsMakeACard(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"eth0", "enp3s0", "ens18", "br0", "bond0", "wlan0", "veth12", "docker0", "x"} {
		// the name alone, with facts that say "virtual and bare", is nothing
		got := cards(t, newTopo().add2(name, lanAddr).route2(name))
		if len(got) != 0 {
			t.Errorf("%s with no facts: %v", name, got)
		}
	}
}

func (p *topo) route2(name string) *topo { return p.route(name) }

func TestNetlinkDumpIsReadOnly(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "netlink_linux.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"NetlinkRIB": true, "ParseNetlinkMessage": true, "ParseNetlinkRouteAttr": true, "RTM_GETLINK": true,
		"RTM_NEWLINK": true, "AF_UNSPEC": true, "SizeofIfInfomsg": true, "IFLA_IFNAME": true, "IFLA_MASTER": true, "IFLA_LINKINFO": true}
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == "net" || p == "os/exec" || strings.HasPrefix(p, "golang.org/x/sys") {
			t.Errorf("netlink_linux.go imports %s", p)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := s.X.(*ast.Ident); ok && x.Name == "syscall" && !allowed[s.Sel.Name] {
				t.Errorf("netlink_linux.go uses syscall.%s", s.Sel.Name)
			}
		}
		return true
	})
}

// The package is a leaf of the sensor binary: standard library only, and nothing that opens a socket or runs a process.
func TestIsALeaf(t *testing.T) {
	t.Parallel()
	files, _ := filepath.Glob("*.go")
	ok := map[string]bool{"errors": true, "fmt": true, "io": true, "io/fs": true, "os": true, "path/filepath": true, "slices": true,
		"strconv": true, "strings": true, "sync": true, "encoding/binary": true, "syscall": true}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); !ok[p] {
				t.Errorf("%s imports %q", name, p)
			}
		}
	}
}
