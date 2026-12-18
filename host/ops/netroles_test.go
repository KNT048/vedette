package ops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
)

const libvirtVM = `<domain type='kvm'><name>vm1</name><devices>
<interface type='direct'><source dev='eth1' mode='bridge'/></interface>
<interface type='bridge'><source bridge='br0'/></interface>
<hostdev mode='subsystem' type='pci'><source><address domain='0x0000' bus='0x03' slot='0x00' function='0x1'/></source></hostdev>
</devices></domain>`

const libvirtNet = `<network><name>lab</name><forward dev='eth2' mode='passthrough'><interface dev='eth2'/></forward></network>`

const netavarkMacvlan = `{"name":"lan","driver":"macvlan","network_interface":"eth3","subnets":[]}`

const cniList = `{"cniVersion":"1.0.0","name":"lan","plugins":[{"type":"ipvlan","master":"eth4"},{"type":"portmap"}]}`

func rolesBox(t *testing.T) (*Ops, string) {
	t.Helper()
	o, root := newNetOps(t)
	put(t, root, "etc/libvirt/qemu/vm1.xml", libvirtVM)
	put(t, root, "etc/libvirt/qemu/networks/lab.xml", libvirtNet)
	put(t, root, "etc/containers/networks/lan.json", netavarkMacvlan)
	put(t, root, "var/lib/containers/storage/networks/cni.json", cniList)
	return o, root
}

func TestRolesNameTheCardsAVirtualMachineOrAContainerNetworkUses(t *testing.T) {
	t.Parallel()
	o, root := rolesBox(t)
	// the card with the passed-through PCI address
	put(t, root, "sys/class/net/eth5/x", "")
	if err := os.Symlink("../../../0000:03:00.1", filepath.Join(root, "sys/class/net/eth5/device")); err != nil {
		t.Fatal(err)
	}
	sys := openSysfs(o.d.Root)
	defer sys.close()
	r := o.roles()
	for card, want := range map[string]string{
		"eth1": api.SpanBlockRoleVM, "eth2": api.SpanBlockRoleVM, "eth5": api.SpanBlockRoleVM,
		"eth3": api.SpanBlockRoleContainer, "eth4": api.SpanBlockRoleContainer, "eth6": "", "br0": "",
	} {
		if got := r.block(sys, card); got != want {
			t.Errorf("%s: %q, want %q", card, got, want)
		}
	}
}

func TestRolesIgnoreWhatIsNotAPlainSmallFileOrNotInTheFormat(t *testing.T) {
	t.Parallel()
	o, root := newNetOps(t)
	put(t, root, "etc/libvirt/qemu/big.xml", "<domain><devices><interface><source dev='eth1'/></interface>"+strings.Repeat(" ", roleMaxFile)+"</devices></domain>")
	put(t, root, "etc/libvirt/qemu/bad.xml", "<domain><devices><interface><source dev='eth2'")
	put(t, root, "etc/libvirt/qemu/odd.xml", "<domain><devices><interface><source dev='eth*'/></interface></devices></domain>")
	put(t, root, "etc/containers/networks/bridge.json", `{"driver":"bridge","network_interface":"eth3"}`)
	put(t, root, "etc/containers/networks/bad.json", `{`)
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "etc/libvirt/qemu/link.xml")); err != nil {
		t.Fatal(err)
	}
	sys := openSysfs(o.d.Root)
	defer sys.close()
	r := o.roles()
	for _, c := range []string{"eth1", "eth2", "eth3", "eth*"} {
		if got := r.block(sys, c); got != "" {
			t.Errorf("%s: %q", c, got)
		}
	}
}

func TestRolesAreReadAgainOnlyAfterTheCacheAge(t *testing.T) {
	t.Parallel()
	o, root := rolesBox(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	o.d.Now = func() time.Time { return now }
	sys := openSysfs(o.d.Root)
	defer sys.close()
	if o.roles().block(sys, "eth1") != api.SpanBlockRoleVM {
		t.Fatal("not read")
	}
	if err := os.Remove(filepath.Join(root, "etc/libvirt/qemu/vm1.xml")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(roleCacheAge - time.Second)
	if o.roles().block(sys, "eth1") != api.SpanBlockRoleVM {
		t.Fatal("read again inside the cache age")
	}
	now = now.Add(2 * time.Second)
	if o.roles().block(sys, "eth1") != "" {
		t.Fatal("not read again after the cache age")
	}
}

func TestSpanBlockOnAnUnmanagedBoxIncludesTheRoleAndAManagedBoxDoesNotAskForIt(t *testing.T) {
	t.Parallel()
	o, root := rolesBox(t)
	put(t, root, "sys/class/net/eth1/device", "")
	h := HostIface{Name: "eth1", Index: 3}
	sys := openSysfs(o.d.Root)
	defer sys.close()
	if got := o.spanBlock(sys, h, nil, true); got != api.SpanBlockRoleVM {
		t.Fatalf("unmanaged: %q", got)
	}
	if got := o.spanBlock(sys, h, nil, false); got != "" {
		t.Fatalf("managed: %q", got)
	}
	if !api.SpanBlockAnywayAllowed(api.SpanBlockRoleVM) || api.SpanBlockAnywayAllowed(api.SpanBlockDefaultRoute) {
		t.Fatal("anyway scope")
	}
}
