package linkclass_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/linkclass/linkclasstest"
)

// FuzzClassify feeds hostile file contents and entry names through Classify, Chain and HasUpper: no panic, no card without a
// verdict that a fact supports.
func FuzzClassify(f *testing.F) {
	f.Add("1\n", "DEVTYPE=bridge\nINTERFACE=br0\n", "lower_eno1", "eno1")
	f.Add("1", "DEVTYPE=vlan", "lower_../x", "..")
	f.Add("\x00\xff", "DEVTYPE=", "upper_", "")
	f.Add("1", "", "lower_a/b", "a")
	f.Fuzz(func(t *testing.T, typ, uevent, entry, port string) {
		if len(typ) > 4096 || len(uevent) > 4096 || len(entry) > 200 || len(port) > 200 {
			return
		}
		root := t.TempDir()
		dev := filepath.Join(root, "sys/devices/virtual/net/x0")
		if os.MkdirAll(filepath.Join(root, "sys/class/net"), 0o750) != nil || os.MkdirAll(dev, 0o750) != nil {
			t.Skip()
		}
		_ = os.Symlink("../../devices/virtual/net/x0", filepath.Join(root, "sys/class/net/x0"))
		_ = os.WriteFile(filepath.Join(dev, "type"), []byte(typ), 0o600)
		_ = os.WriteFile(filepath.Join(dev, "uevent"), []byte(uevent), 0o600)
		_ = os.MkdirAll(filepath.Join(dev, "brif"), 0o750)
		_ = os.Symlink("../x", filepath.Join(dev, "brif", port))
		_ = os.Symlink("../x", filepath.Join(dev, entry))
		c := linkclass.New(linkclass.Config{Root: root, Netlink: func() ([]linkclass.NetlinkLink, error) {
			return []linkclass.NetlinkLink{{Index: 1, Name: "x0", Type: 1}}, nil
		}})
		res, err := c.Classify(map[string]linkclass.AddrInfo{"x0": {InternalIPv4: true, AnyIPv4: true}})
		if err == nil && res.Links["x0"].Kind != linkclass.None && typ != "1" && typ != "1\n" {
			// a type that does not read as 1 can only be a card if it parses as 1 after trimming
			if n := trimInt(typ); n != 1 {
				t.Errorf("type %q gave card %q", typ, res.Links["x0"].Kind)
			}
		}
		_, _ = c.Chain("x0")
		_, _ = c.HasUpper("x0")
	})
}

func trimInt(s string) int {
	n := 0
	started := false
	for _, ch := range s {
		switch {
		case ch >= '0' && ch <= '9':
			n = n*10 + int(ch-'0')
			started = true
		case ch == ' ' || ch == '\n' || ch == '\t' || ch == '\r' || ch == '\v' || ch == '\f':
			if started {
				return n
			}
		default:
			return -1
		}
		if n > 1<<20 {
			return -1
		}
	}
	return n
}

func TestSysUplinkBridge(t *testing.T) {
	t.Parallel()
	p := linkclasstest.New().NIC("eno1").Bridge("br0").Enslave("br0", "eno1").Bridge("docker0").Kind("veth1", "veth").Enslave("docker0", "veth1").
		Bridge("br5").Kind("vx", "vxlan").LowerOf("vx", "eno1").Enslave("br5", "vx")
	b := p.Build(t)
	s := linkclass.OpenSys(b.Root)
	defer s.Close()
	for br, want := range map[string]bool{"br0": true, "docker0": false, "br5": true, "nope": false, "../x": false} {
		if got := s.UplinkBridge(br, nil); got != want {
			t.Errorf("UplinkBridge(%s) = %v, want %v", br, got, want)
		}
	}
	if s.UplinkBridge("br5", func(string) string { return "vxlan" }) {
		t.Error("a vxlan port counted as an uplink")
	}
	if linkclass.OpenSys(b.Root+"/missing").UplinkBridge("br0", nil) {
		t.Error("a missing sysfs answered yes")
	}
}
