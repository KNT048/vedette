package linkclass_test

import (
	"errors"
	"fmt"
	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/linkclass/linkclasstest"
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

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func chainOf(t *testing.T, p *linkclasstest.Machine, name string) (linkclass.Chain, error) {
	t.Helper()
	b := p.Build(t)
	return b.Classifier().Chain(name)
}

func TestChainWalksEverythingUnder(t *testing.T) {
	t.Parallel()
	p := linkclasstest.New().NIC("eno1").NIC("eno2").Bond("bond0").Bridge("br0", lanAddr).Wifi("wlan0").Kind("veth9", "veth").
		Enslave("bond0", "eno1", "eno2").Enslave("br0", "bond0", "wlan0", "veth9").VLAN("br0.20", "br0", lanAddr2)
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
	c, err := chainOf(t, linkclasstest.New().NIC("eno1", lanAddr), "eno1")
	if err != nil || len(c.Members) != 0 || !c.Contains("eno1") || len(c.Bridges) != 0 {
		t.Errorf("chain = %+v, %v", c, err)
	}
}

// An Open vSwitch port has no lower links in sysfs: the chain says it cannot list what is under it.
func TestChainOfAnOVSPortIsUnlistable(t *testing.T) {
	t.Parallel()
	p := linkclasstest.New().NIC("eno1").Kind("ovs-system", "openvswitch").Enslave("ovs-system", "eno1").OVS("ovsbr0", lanAddr)
	c, err := chainOf(t, p, "ovsbr0")
	if err != nil || !c.Unlistable {
		t.Errorf("chain = %+v, %v; want unlistable", c, err)
	}
	if up, err := newOf(t, p).HasUpper("eno1"); err != nil || !up {
		t.Errorf("HasUpper(eno1) = %v, %v; an OVS port has a master", up, err)
	}
	if up, err := newOf(t, linkclasstest.New().NIC("eno3")).HasUpper("eno3"); err != nil || up {
		t.Errorf("HasUpper(eno3) = %v, %v", up, err)
	}
}

func newOf(t *testing.T, p *linkclasstest.Machine) *linkclass.Classifier {
	return p.Build(t).Classifier()
}

// Chain never reads a remembered answer, and every failure is an error and not a shorter chain.
func TestChainBoundOrErrorRefusesDiscovery(t *testing.T) {
	t.Parallel()
	t.Run("loop", func(t *testing.T) {
		p := linkclasstest.New().NIC("a").NIC("b")
		p.LowerOf("a", "b")
		p.LowerOf("b", "a")
		if _, err := chainOf(t, p, "a"); !errors.Is(err, linkclass.ErrLoop) {
			t.Errorf("err = %v, want linkclass.ErrLoop", err)
		}
	})
	t.Run("depth", func(t *testing.T) {
		p := linkclasstest.New().NIC("n0")
		for i := 1; i <= linkclass.MaxDepth+2; i++ {
			p.NIC(fmt.Sprintf("n%d", i))
			p.LowerOf(fmt.Sprintf("n%d", i-1), fmt.Sprintf("n%d", i))
		}
		if _, err := chainOf(t, p, "n0"); !errors.Is(err, linkclass.ErrBound) {
			t.Errorf("err = %v, want linkclass.ErrBound", err)
		}
	})
	t.Run("too many lower links", func(t *testing.T) {
		p := linkclasstest.New().Bond("bond0")
		for i := 0; i <= linkclass.MaxLower; i++ {
			n := fmt.Sprintf("s%d", i)
			p.NIC(n)
			p.LowerOf("bond0", n)
		}
		if _, err := chainOf(t, p, "bond0"); !errors.Is(err, linkclass.ErrBound) {
			t.Errorf("err = %v, want linkclass.ErrBound", err)
		}
	})
	t.Run("too many bridge ports", func(t *testing.T) {
		p := linkclasstest.New().Bridge("br0", lanAddr)
		for i := 0; i <= linkclass.MaxBrif; i++ {
			n := fmt.Sprintf("t%d", i)
			p.Kind(n, "veth")
			p.Enslave("br0", n)
		}
		// the lower_ list is also over its bound: either bound refuses
		if _, err := chainOf(t, p, "br0"); !errors.Is(err, linkclass.ErrBound) {
			t.Errorf("err = %v, want linkclass.ErrBound", err)
		}
	})
	t.Run("a lower link that is gone", func(t *testing.T) {
		p := linkclasstest.New().Bridge("br0", lanAddr).NIC("eno1").Enslave("br0", "eno1")
		b := p.Build(t)
		must(t, os.Remove(filepath.Join(b.Root, "sys/class/net/eno1")))
		if _, err := b.Classifier().Chain("br0"); err == nil {
			t.Error("a vanished port gave a chain")
		}
	})
	t.Run("the link itself is gone", func(t *testing.T) {
		if _, err := chainOf(t, linkclasstest.New().NIC("eno1"), "eno9"); err == nil {
			t.Error("a missing link gave a chain")
		}
	})
	t.Run("a hostile name", func(t *testing.T) {
		for _, n := range []string{"", "../x", "a/b", "."} {
			if _, err := chainOf(t, linkclasstest.New().NIC("eno1"), n); err == nil {
				t.Errorf("Chain(%q) succeeded", n)
			}
		}
	})
	t.Run("a bare link and no dump", func(t *testing.T) {
		b := linkclasstest.New().Kind("ovsbr0", "openvswitch", lanAddr).Build(t)
		c := linkclass.New(linkclass.Config{Root: b.Root}) // no netlink
		if _, err := c.Chain("ovsbr0"); err == nil {
			t.Error("a link with no sysfs marker and no dump gave a chain")
		}
	})
}

// A symlink that leaves /sys is not followed.
func TestBoundedReadsRefuseASymlinkOutOfSys(t *testing.T) {
	t.Parallel()
	b := linkclasstest.New().NIC("eno1", lanAddr).Build(t)
	outside := t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "type"), []byte("1\n"), 0o644))
	must(t, os.Symlink(outside, filepath.Join(b.Root, "sys/class/net/evil0")))
	res, err := b.Classifier().Classify(b.In)
	if err != nil {
		t.Fatal(err)
	}
	if res.Links["evil0"].Kind != linkclass.None {
		t.Errorf("evil0 = %q", res.Links["evil0"].Kind)
	}
	if _, err := b.Classifier().Chain("evil0"); err == nil {
		t.Error("Chain followed a link out of /sys")
	}
}

func TestBoundedReadsOfALongDirectory(t *testing.T) {
	t.Parallel()
	b := linkclasstest.New().Bridge("br0", lanAddr).Build(t)
	dir := filepath.Join(b.Root, "sys/devices/virtual/net/br0")
	for i := 0; i < 10000; i++ {
		must(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("junk%d", i)), nil, 0o644))
	}
	if _, err := b.Classifier().Chain("br0"); !errors.Is(err, linkclass.ErrBound) {
		t.Errorf("err = %v, want linkclass.ErrBound", err)
	}
	// a file that is far too long is an error, not a truncated number
	must(t, os.WriteFile(filepath.Join(dir, "type"), []byte(strings.Repeat("1", 1000)), 0o644))
	res, err := b.Classifier().Classify(b.In)
	if err != nil {
		t.Fatal(err)
	}
	if res.Links["br0"].Kind != linkclass.None {
		t.Errorf("br0 = %q after unreadable reads", res.Links["br0"].Kind)
	}
}

// A node with thousands of veths: the one dump settles them, so the reads follow the few real links.
func TestKindFirstSkipsSysfsReadsForVeths(t *testing.T) {
	t.Parallel()
	p := linkclasstest.New().NIC("eno1", lanAddr).Route("eno1").Bridge("cni0", "10.88.0.1/16")
	const veths = 5000
	for i := 0; i < veths; i++ {
		n := fmt.Sprintf("v%d", i)
		p.Add(linkclasstest.Link{Name: n, Kind: "veth", Master: "cni0"})
	}
	b := p.Build(t)
	var reads atomic.Int64
	c := b.Classifier()
	linkclass.CountReads(c, &reads)
	res, err := c.Classify(b.In)
	if err != nil {
		t.Fatal(err)
	}
	if res.Truncated {
		t.Error("truncated")
	}
	if got := reads.Load(); got > 60 {
		t.Errorf("%d sysfs reads for %d veths and 3 real links, want a handful", got, veths)
	}
	if res.Links["eno1"].Kind != linkclass.Ethernet || res.Links["v7"].Kind != linkclass.None || !res.Links["v7"].Upper {
		t.Errorf("verdicts: eno1 %v, v7 %v", res.Links["eno1"], res.Links["v7"])
	}
}

// A link that needs sysfs reads beyond the cap is not a card, and Truncated says so.
func TestAtMostMaxClassifiedLinksAreRead(t *testing.T) {
	t.Parallel()
	p := linkclasstest.New()
	for i := 0; i < linkclass.MaxClassified+20; i++ {
		p.NIC(fmt.Sprintf("e%04d", i))
	}
	b := p.Build(t)
	res, err := b.Classifier().Classify(b.In)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range res.Links {
		if c.Kind == linkclass.Ethernet {
			n++
		}
	}
	if !res.Truncated || n != linkclass.MaxClassified {
		t.Errorf("truncated %v, %d cards, want %d", res.Truncated, n, linkclass.MaxClassified)
	}
}

// A read that fails for a moment keeps the last verdict; a link that is gone loses it.
func TestClassificationIsStickyOnTransientErrors(t *testing.T) {
	t.Parallel()
	b := linkclasstest.New().NIC("eno1").Bridge("br0", lanAddr).Enslave("br0", "eno1").Build(t)
	var fail atomic.Bool
	var cause error = errors.New("input/output error")
	c := b.Classifier()
	linkclass.FailTypeOf(c, "br0", &fail, &cause)
	res, err := c.Classify(b.In)
	if err != nil || res.Links["br0"].Kind != linkclass.Bridge {
		t.Fatalf("first: %v %v", res, err)
	}
	fail.Store(true)
	res, _ = c.Classify(b.In)
	if res.Links["br0"].Kind != linkclass.Bridge {
		t.Errorf("after an EIO br0 = %q, want the last verdict", res.Links["br0"].Kind)
	}
	cause = fs.ErrNotExist
	res, _ = c.Classify(b.In)
	if _, ok := res.Links["br0"]; ok {
		t.Errorf("a link that is gone kept its verdict: %v", res.Links["br0"])
	}
	// a link never seen and unreadable is not a card
	c2 := b.Classifier()
	linkclass.FailTypeOf(c2, "br0", &fail, &cause)
	cause = errors.New("input/output error")
	if res, _ := c2.Classify(b.In); res.Links["br0"].Kind != linkclass.None {
		t.Errorf("unreadable and never seen: %q", res.Links["br0"].Kind)
	}
}

func TestNetlinkFailureKeepsSysfsVerdicts(t *testing.T) {
	t.Parallel()
	b := linkclasstest.New().NIC("eno1", lanAddr).Bridge("br0").NIC("eno2").Enslave("br0", "eno2").Kind("eth1", "veth", lanAddr2).Build(t)
	c := linkclass.New(linkclass.Config{Root: b.Root, Netlink: func() ([]linkclass.NetlinkLink, error) { return nil, errors.New("no netlink") }})
	res, err := c.Classify(b.In)
	if err != nil || res.NetlinkErr == nil {
		t.Fatalf("res %v err %v", res, err)
	}
	// without the dump the physical links and plain bridges still classify; an endpoint needs the positive kind
	if res.Links["eno1"].Kind != linkclass.Ethernet || res.Links["eth1"].Kind != linkclass.None {
		t.Errorf("eno1 %q eth1 %q", res.Links["eno1"].Kind, res.Links["eth1"].Kind)
	}
}

// Nothing makes a link a card but a fact that says so.
func TestOnlyPositiveFactsMakeACard(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"eth0", "enp3s0", "ens18", "br0", "bond0", "wlan0", "veth12", "docker0", "x"} {
		// the name alone, with facts that say "virtual and bare", is nothing
		got := cards(t, linkclasstest.New().Bare(name, lanAddr).Route(name))
		if len(got) != 0 {
			t.Errorf("%s with no facts: %v", name, got)
		}
	}
}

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
