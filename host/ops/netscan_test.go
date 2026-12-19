package ops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanIfupdown(t *testing.T) {
	t.Parallel()
	const dhcp = "auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n"
	cases := []struct {
		name         string
		files        map[string]string
		links        map[string]string // name -> target, under etc/network
		ifupdown2    bool
		listed, hard bool
	}{
		{name: "no etc/network", files: nil},
		{name: "unlisted card", files: map[string]string{"interfaces": dhcp}},
		{name: "own stanza", files: map[string]string{"interfaces": dhcp + "iface eth1 inet dhcp\n"}, listed: true},
		{name: "auto line", files: map[string]string{"interfaces": "auto eth0 eth1\n"}, listed: true},
		{name: "bridge port", files: map[string]string{"interfaces": "iface br0 inet static\n  bridge_ports eth0 eth1\n"}, listed: true},
		{name: "alias", files: map[string]string{"interfaces": "iface eth1:1 inet static\n"}, listed: true},
		{name: "vlan", files: map[string]string{"interfaces": "iface eth1.100 inet manual\n  vlan-raw-device eth1\n"}, listed: true},
		{name: "hook", files: map[string]string{"interfaces": "iface eth0 inet dhcp\n  post-up ip link set eth1 up\n"}, listed: true},
		{name: "longer name is not it", files: map[string]string{"interfaces": "iface eth10 inet dhcp\niface xeth1y inet dhcp\n"}},
		{name: "comment only", files: map[string]string{"interfaces": "# iface eth1 inet dhcp\n   # eth1\n" + dhcp}},
		{name: "source dir glob", files: map[string]string{"interfaces": "source /etc/network/interfaces.d/*\n", "interfaces.d/a": "iface eth1 inet dhcp\n"}, listed: true},
		{name: "source dir glob clean", files: map[string]string{"interfaces": "source /etc/network/interfaces.d/*\n", "interfaces.d/a": dhcp}},
		{name: "source relative file", files: map[string]string{"interfaces": "source extra.cfg\n", "extra.cfg": "auto eth1\n"}, listed: true},
		{name: "source any name", files: map[string]string{"interfaces": "source /etc/network/interfaces.d/50-cloud-init.cfg\n", "interfaces.d/50-cloud-init.cfg": "auto eth1\n"}, listed: true},
		{name: "source missing target", files: map[string]string{"interfaces": "source /etc/network/interfaces.d/*\nsource /etc/network/none.cfg\n"}},
		{name: "source-directory", files: map[string]string{"interfaces": "source-directory interfaces.d\n", "interfaces.d/lan": "auto eth1\n", "interfaces.d/skip.cfg": "auto eth1\n"}, listed: true},
		{name: "source-directory ignores run-parts rejects", files: map[string]string{"interfaces": "source-directory interfaces.d\n", "interfaces.d/skip.cfg": "auto eth1\n", "interfaces.d/.hid": "auto eth1\n"}},
		{name: "include outside", files: map[string]string{"interfaces": "source /etc/other/x\n"}, listed: true, hard: true},
		{name: "include dotdot", files: map[string]string{"interfaces": "source /etc/network/../x\n"}, listed: true, hard: true},
		{name: "relative dotdot", files: map[string]string{"interfaces": "source ../x\n"}, listed: true, hard: true},
		{name: "glob in directory", files: map[string]string{"interfaces": "source /etc/network/*/x\n"}, listed: true, hard: true},
		{name: "variable", files: map[string]string{"interfaces": "source $HOME/x\n"}, listed: true, hard: true},
		{name: "relative in subdir", files: map[string]string{"interfaces": "source interfaces.d/a\n", "interfaces.d/a": "source b\n"}, listed: true, hard: true},
		{name: "CRLF", files: map[string]string{"interfaces": "auto eth0\r\niface eth0 inet dhcp\r\n"}, listed: true, hard: true},
		{name: "continued line names card", files: map[string]string{"interfaces": "iface eth0 inet dhcp\n  up ip link set \\\n  eth1 up\n"}, listed: true, hard: true},
		{name: "continuation splits the name", files: map[string]string{"interfaces": "auto eth\\\n1\n"}, listed: true, hard: true},
		{name: "continuation elsewhere", files: map[string]string{"interfaces": "iface eth0 inet static\n  address 10.0.0.2\\\n/24\n"}},
		{name: "trailing backslash at the end", files: map[string]string{"interfaces": "iface eth0 inet dhcp\n  up x \\"}, listed: true, hard: true},
		{name: "mapping", files: map[string]string{"interfaces": "mapping eth*\n  script /bin/x\n"}, listed: true, hard: true},
		{name: "too big", files: map[string]string{"interfaces": strings.Repeat("# x\n", 70000)}, listed: true, hard: true},
		{name: "ifupdown2", files: map[string]string{"interfaces": dhcp}, ifupdown2: true, listed: true, hard: true},
		{name: "symlinked interfaces", files: map[string]string{"real": dhcp}, links: map[string]string{"interfaces": "real"}, listed: true, hard: true},
		{name: "symlinked include", files: map[string]string{"interfaces": "source inc\n", "real": dhcp}, links: map[string]string{"inc": "real"}, listed: true, hard: true},
		{name: "include is a directory", files: map[string]string{"interfaces": "source inc\n", "inc/x": dhcp}, listed: true, hard: true},
		{name: "loop of includes", files: map[string]string{"interfaces": "source a\n", "a": "source interfaces\nsource a\n" + dhcp}},
	}
	for _, c := range cases {
		k := newCmdKit(t)
		for n, content := range c.files {
			put(t, k.root, "etc/network/"+n, content)
		}
		for n, target := range c.links {
			if err := os.Symlink(target, filepath.Join(k.root, "etc/network", n)); err != nil {
				t.Fatal(err)
			}
		}
		if c.ifupdown2 {
			put(t, k.root, ifupdown2Marker+"/x", "")
		}
		got, err := k.o.scanIfupdown("eth1")
		if err != nil || got.Listed != c.listed || got.Unscannable != c.hard || (got.Listed && got.Reason == "") {
			t.Errorf("%s: %+v %v, want listed=%v unscannable=%v", c.name, got, err, c.listed, c.hard)
		}
	}
	k := newCmdKit(t)
	if _, err := k.o.scanIfupdown("eth1 x"); err == nil {
		t.Error("a bad card name was scanned")
	}
}

func TestScanIfupdownFileCap(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	put(t, k.root, "etc/network/interfaces", "source /etc/network/d/*\n")
	for i := 0; i < 40; i++ {
		put(t, k.root, "etc/network/d/f"+string(rune('a'+i%26))+string(rune('a'+i/26)), "# x\n")
	}
	got, _ := k.o.scanIfupdown("eth1")
	if !got.Unscannable {
		t.Fatalf("40 files: %+v", got)
	}
}

func TestScanIfupdownWritesNothing(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	put(t, k.root, "etc/network/interfaces", "auto eth1\n")
	before := treeOf(t, k.root)
	_, _ = k.o.scanIfupdown("eth1")
	if after := treeOf(t, k.root); strings.Join(before, "\n") != strings.Join(after, "\n") {
		t.Fatalf("the scan changed the tree:\n%v\n%v", before, after)
	}
}

// treeOf lists every path under root.
func treeOf(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, _ os.DirEntry, err error) error {
		if err == nil {
			out = append(out, strings.TrimPrefix(p, root))
		}
		return nil
	})
	return out
}

// Every function of this part writes only the four files of the SPAN card's three owners, never a path beside them but the
// temporary file that is renamed away at once; refused input writes nothing.
func TestAppliersWriteOnlyTheAllowedPaths(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{
		"/etc/systemd/network/05-vedette-span.network":                     true,
		"/etc/systemd/network/04-vedette-span-unmanaged.network":           true,
		"/etc/NetworkManager/system-connections/vedette-span.nmconnection": true,
		"/etc/udev/rules.d/60-vedette-span.rules":                          true,
		"/etc/NetworkManager/conf.d/91-vedette-span.conf":                  true,
	}
	allowedDir := map[string]bool{"": true, "/etc": true, "/etc/systemd": true, "/etc/systemd/network": true, "/etc/NetworkManager": true, "/etc/NetworkManager/conf.d": true,
		"/etc/NetworkManager/system-connections": true, "/etc/udev": true, "/etc/udev/rules.d": true,
		"/proc": true, "/sys": true}
	k := newCmdKit(t)
	ctx := tctx(t)
	stageNMOK(t, k)
	k.networkdRuns(t)
	seed := map[string]bool{}
	for _, p := range treeOf(t, k.root) {
		seed[p] = true
	}
	ops := []func(){
		func() { _ = k.o.applyNM(ctx, "eth1", testMAC) },
		func() { _ = k.o.applyNM(ctx, "../../etc/passwd", testMAC) },
		func() { _ = k.o.applyNM(ctx, "eth1", "../../x") },
		func() { _ = k.o.applyCompanion(ctx, testMAC) },
		func() { _ = k.o.applyCompanion(ctx, "../../x") },
		func() { _ = k.o.applyUdev(ctx, []string{testMAC, testMAC2}) },
		func() { _ = k.o.applyUdev(ctx, []string{"../../x"}) },
		func() { _, _ = k.o.scanIfupdown("eth1") },
	}
	for _, f := range ops {
		f()
	}
	check := func(stage string) {
		for _, p := range treeOf(t, k.root) {
			if seed[p] {
				continue
			}
			fi, err := os.Lstat(filepath.Join(k.root, p))
			if err != nil {
				continue
			}
			if fi.IsDir() && allowedDir[p] || fi.IsDir() && !allowed[p] && strings.HasPrefix(p, "/proc") {
				continue
			}
			if !allowed[p] {
				t.Errorf("%s: wrote %s", stage, p)
			}
		}
	}
	check("apply")
	_ = k.o.removeNM(ctx, testMAC)
	_ = k.o.removeUdev(ctx)
	_ = k.o.removeCompanion(ctx)
	check("remove")
	for _, p := range treeOf(t, k.root) {
		if strings.Contains(p, ".tmp-") {
			t.Errorf("a temporary file is left: %s", p)
		}
	}
}

// The SPAN card under NetworkManager gets the host's setting keep-configuration=no by its permanent address with its profile (so an
// initrd's DHCP lease is never kept on it at NetworkManager's start), and loses it with the profile; a person's file of that name
// is never written or removed.
func TestApplyNMWritesTheSPANCardsKeepSettingAndRemoveNMTakesItAway(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	ctx := tctx(t)
	stageNMOK(t, k)
	keep := filepath.Join(k.root, nmConfDir, nmSpanKeepName)
	_ = k.o.applyNM(ctx, "eth1", testMAC)
	if b, err := os.ReadFile(keep); err != nil || string(b) != string(renderNMSpanKeep(testMAC)) || !strings.Contains(string(b), "match-device=mac:"+testMAC+"\nkeep-configuration=no\n") { //nolint:gosec // a test path
		t.Fatalf("keep %q %v", b, err)
	}
	if err := k.o.removeNM(ctx, testMAC); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(keep); !os.IsNotExist(err) {
		t.Fatalf("the setting stayed: %v", err)
	}
	if err := os.WriteFile(keep, []byte("[device]\nkeep-configuration=no\n"), 0o644); err != nil { //nolint:gosec // a test file
		t.Fatal(err)
	}
	_ = k.o.applyNM(ctx, "eth1", testMAC)
	_ = k.o.removeNM(ctx, testMAC)
	if b, _ := os.ReadFile(keep); string(b) != "[device]\nkeep-configuration=no\n" { //nolint:gosec // a test path
		t.Fatalf("a person's file changed: %q", b)
	}
}
