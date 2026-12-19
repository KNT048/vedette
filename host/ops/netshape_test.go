package ops

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
)

const (
	shapeDHCP   = "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n"
	shapeStatic = "# This is the network config written by 'subiquity'\nnetwork:\n  version: 2\n  ethernets:\n    eth0:\n      addresses:\n      - 192.168.10.250/24\n" +
		"      nameservers:\n        addresses:\n        - 192.168.10.53\n        search:\n        - corp.lan\n      routes:\n      - to: default\n        via: 192.168.10.1\n"
	linkNetplan = "ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth0.network\n"
)

// shapeBox is a box whose one netplan file of the person's the host could carry: eth0, a physical wired card with a DHCP lease and
// the only IPv4 default route, set by networkd from netplan's generated file. Each case breaks one rule.
func shapeBox(t *testing.T, static bool) (*Ops, string) {
	t.Helper()
	eth0 := HostIface{Name: "eth0", Index: 2, MAC: "02:00:00:00:00:01", Addrs: pfx("192.168.10.250/24")}
	if !static {
		eth0.Dynamic = pfx("192.168.10.250/24")
	}
	o, root := netOps(t, withIfaces(HostIface{Name: "lo", Index: 1, Loopback: true, Addrs: pfx("127.0.0.1/8")}, eth0,
		HostIface{Name: "eth1", Index: 3, MAC: "02:00:00:00:00:02"}))
	card(t, root, "eth0", stats("1", "1"), true)
	card(t, root, "eth1", stats("1", "1"), true)
	put(t, root, "usr/sbin/netplan", "#!/bin/sh\n")
	put(t, root, "proc/net/route", routeText)
	put(t, root, "run/systemd/netif/links/2", linkNetplan)
	text := shapeDHCP
	if static {
		text = shapeStatic
	}
	put(t, root, "etc/netplan/50-cloud-init.yaml", text)
	return o, root
}

func TestNetShapeEveryReason(t *testing.T) {
	t.Parallel()
	link := func(t *testing.T, root, rel, target string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, rel)); err != nil {
			t.Fatal(err)
		}
	}
	rm := func(t *testing.T, root, rel string) {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(root, rel)); err != nil {
			t.Fatal(err)
		}
	}
	file := func(text string) func(*testing.T, string) {
		return func(t *testing.T, root string) { put(t, root, "etc/netplan/50-cloud-init.yaml", text) }
	}
	cases := []struct {
		name   string
		static bool
		box    func(t *testing.T, root string)
		reason string
		detail string
	}{
		{"one DHCP file", false, nil, api.NetShapeNetplanFile, "50-cloud-init.yaml"},
		{"one static file with DNS and search (subiquity)", true, nil, api.NetShapeNetplanFile, "50-cloud-init.yaml"},
		{"string booleans", false, file("network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: yes\n"), api.NetShapeNetplanFile, "50-cloud-init.yaml"},
		{"gateway4 and an empty search", true, file("network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: false\n      addresses: [192.168.10.250/24]\n      gateway4: 192.168.10.1\n      nameservers: {addresses: [], search: []}\n"), api.NetShapeNetplanFile, "50-cloud-init.yaml"},
		{"cloud-init off by its own file", false, func(t *testing.T, root string) {
			put(t, root, "etc/cloud/cloud.cfg", "")
			put(t, root, "etc/cloud/cloud.cfg.d/99-disable-network-config.cfg", "network: {config: disabled}\n") // sorts before the host's
		}, api.NetShapeNetplanFile, "50-cloud-init.yaml"},
		{"netplan is not installed", false, func(t *testing.T, root string) { rm(t, root, "usr/sbin/netplan") }, api.NetShapeNoNetplan, ""},
		{"/etc/netplan is a link", false, func(t *testing.T, root string) {
			rm(t, root, "etc/netplan")
			link(t, root, "etc/netplan", filepath.Join(root, "elsewhere"))
		}, api.NetShapeNotPlain, ""},
		{"the file is a link", false, func(t *testing.T, root string) {
			put(t, root, "elsewhere/x.yaml", shapeDHCP)
			rm(t, root, "etc/netplan/50-cloud-init.yaml")
			link(t, root, "etc/netplan/50-cloud-init.yaml", filepath.Join(root, "elsewhere/x.yaml"))
		}, api.NetShapeNotPlain, ""},
		{"a name the host does not take", false, func(t *testing.T, root string) {
			rm(t, root, "etc/netplan/50-cloud-init.yaml")
			put(t, root, "etc/netplan/-x.yaml", shapeDHCP)
		}, api.NetShapeNotPlain, ""},
		{"not YAML", false, file("network: [\n"), api.NetShapeUnreadable, ""},
		{"NetworkManager runs", false, func(t *testing.T, root string) { put(t, root, "proc/731/comm", "NetworkManager\n") }, api.NetShapeNetworkManager, ""},
		{"NetworkManager is enabled", false, func(t *testing.T, root string) { put(t, root, nmEnabledLink, "") }, api.NetShapeNetworkManager, ""},
		{"Ubuntu Desktop's file", false, func(t *testing.T, root string) {
			rm(t, root, "etc/netplan/50-cloud-init.yaml")
			put(t, root, "etc/netplan/01-network-manager-all.yaml", "network:\n  version: 2\n  renderer: NetworkManager\n")
		}, api.NetShapeNetworkManager, ""},
		{"a profile NetworkManager keeps in netplan", false, func(t *testing.T, root string) {
			put(t, root, "etc/netplan/90-NM-1b2c.yaml", "network: {version: 2}\n")
		}, api.NetShapeNetworkManager, ""},
		{"ifupdown sets the card", false, func(t *testing.T, root string) {
			put(t, root, "usr/sbin/ifup", "")
			put(t, root, "etc/network/interfaces", "auto lo\niface lo inet loopback\nallow-hotplug eth0\niface eth0 inet dhcp\n")
		}, api.NetShapeIfupdown, "eth0"},
		{"the box agreed; its ifupdown stanza sets an option the host does not carry", false, func(t *testing.T, root string) {
			rm(t, root, "etc/netplan/50-cloud-init.yaml")
			put(t, root, "usr/sbin/ifup", "")
			put(t, root, "etc/network/interfaces", "auto lo\niface lo inet loopback\nallow-hotplug eth0\niface eth0 inet dhcp\n  mtu 9000\n")
		}, api.NetShapeIfupdownOption, "mtu"},
		{"the box agreed; NetworkManager runs a profile nmcli does not answer for", false, func(t *testing.T, root string) {
			put(t, root, "proc/731/comm", "NetworkManager\n")
			put(t, root, "run/NetworkManager/devices/2", "[device]\nmanaged=true\nconnection-uuid=7c5b8f4e-1b2a-4c3d-9e8f-0a1b2c3d4e5f\n")
		}, api.NetShapeNMProfile, "nmcli"},
		{"cloud-init's file in /run", false, func(t *testing.T, root string) { put(t, root, "run/netplan/50-cloud-init.yaml", shapeDHCP) }, api.NetShapeLibOrRun, ""},
		{"a file in /usr/lib", false, func(t *testing.T, root string) { put(t, root, "usr/lib/netplan/00-network.yaml", shapeDHCP) }, api.NetShapeLibOrRun, ""},
		{"no netplan file and nothing the host sees", false, func(t *testing.T, root string) { rm(t, root, "etc/netplan/50-cloud-init.yaml") }, api.NetShapeNoConfig, ""},
		{"no netplan file, a networkd file of the person's", false, func(t *testing.T, root string) {
			rm(t, root, "etc/netplan/50-cloud-init.yaml")
			put(t, root, "etc/systemd/network/10-eth0.network", "[Match]\nName=eth0\n[Network]\nDHCP=yes\n")
		}, api.NetShapeNetworkdFiles, ""},
		{"a networkd file of the person's sorts first", false, func(t *testing.T, root string) {
			put(t, root, "etc/systemd/network/05-eth0.network", "[Match]\nName=eth0\n")
			put(t, root, "run/systemd/netif/links/2", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/systemd/network/05-eth0.network\n")
		}, api.NetShapeNetworkdFiles, "eth0"},
		{"networkd has not read the link yet", false, func(t *testing.T, root string) { rm(t, root, "run/systemd/netif/links/2") }, api.NetShapeNetworkdFiles, "eth0"},
		{"two files", false, func(t *testing.T, root string) { put(t, root, "etc/netplan/60-vlan.yaml", "network: {version: 2}\n") }, api.NetShapeSeveralFiles, ""},
		{"two cards (subiquity on a two-port box)", false, file("network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n    eth1:\n      dhcp4: true\n"), api.NetShapeSeveralCards, ""},
		{"matched by address (a cloud image)", false, file("network:\n  version: 2\n  ethernets:\n    eth0:\n      match:\n        macaddress: \"02:00:00:00:00:01\"\n      set-name: eth0\n      dhcp4: true\n"), api.NetShapeRenamed, ""},
		{"a renderer for NetworkManager", false, file("network:\n  version: 2\n  renderer: NetworkManager\n  ethernets:\n    eth0:\n      dhcp4: true\n"), api.NetShapeRenderer, ""},
		{"a renderer on the card", false, file("network:\n  version: 2\n  ethernets:\n    eth0:\n      renderer: NetworkManager\n      dhcp4: true\n"), api.NetShapeRenderer, ""},
		{"a bridge", false, file("network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n  bridges:\n    br0: {}\n"), api.NetShapeOtherKinds, "bridges"},
		{"optional on the card (the Pi image)", false, file("network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n      optional: true\n"), api.NetShapeHasOption, "optional"},
		{"no IPv4 default route yet", false, func(t *testing.T, root string) { rm(t, root, "proc/net/route") }, api.NetShapeWaiting, ""},
		{"an IPv6 default route only", false, func(t *testing.T, root string) {
			rm(t, root, "proc/net/route")
			put(t, root, "proc/net/ipv6_route", route6Text)
		}, api.NetShapeIPv6Only, ""},
		{"the default route on another card", false, func(t *testing.T, root string) {
			put(t, root, "proc/net/route", strings.ReplaceAll(routeText, "eth0", "eth1"))
		}, api.NetShapeCardMismatch, "eth0"},
		{"a static file the box does not run", true, func(t *testing.T, root string) {
			put(t, root, "etc/netplan/50-cloud-init.yaml", strings.Replace(shapeStatic, "192.168.10.250/24", "192.168.10.251/24", 1))
		}, api.NetShapeCardMismatch, "eth0"},
		{"not a physical card", false, func(t *testing.T, root string) {
			rm(t, root, "sys/devices/pci0000:00/0000:00:03.0/net/eth0/device")
		}, api.NetShapeNotWired, "eth0"},
		{"a bond holds the card", false, func(t *testing.T, root string) {
			put(t, root, "sys/devices/pci0000:00/0000:00:03.0/net/eth0/master", "")
		}, api.NetShapeCardRole, "eth0"},
		{"the boot command line gives the network", false, func(t *testing.T, root string) {
			put(t, root, "proc/cmdline", "BOOT_IMAGE=/vmlinuz ro ip=dhcp quiet\n")
		}, api.NetShapeCmdline, ""},
		{"cloud-init sets the network after the host's file", false, func(t *testing.T, root string) {
			put(t, root, "etc/cloud/cloud.cfg", "")
			put(t, root, "etc/cloud/cloud.cfg.d/99-zz-installer.cfg", "network:\n  version: 2\n")
		}, api.NetShapeCloudInit, ""},
		{"cloud-init's folder is open to others", false, func(t *testing.T, root string) {
			put(t, root, "etc/cloud/cloud.cfg", "")
			put(t, root, "etc/cloud/cloud.cfg.d/05-logging.cfg", "")
			if err := os.Chmod(filepath.Join(root, "etc/cloud/cloud.cfg.d"), 0o777); err != nil { //nolint:gosec // the case under test
				t.Fatal(err)
			}
		}, api.NetShapeCloudInit, ""},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.reason] = true
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o, root := shapeBox(t, c.static)
			if c.box != nil {
				c.box(t, root)
			}
			if strings.HasPrefix(c.name, "the box agreed") {
				if err := o.writeNetOwn(netOwn{V: 1, Consent: &ownConsent{V: 2, Via: "install"}}); err != nil {
					t.Fatal(err)
				}
			}
			st := readState(t, o)
			m := st.Management
			if m == nil || m.State != api.NetManagementRecorded || m.Reason != c.reason || m.Detail != c.detail || m.Files == nil {
				t.Fatalf("management = %+v, want recorded %s %q", m, c.reason, c.detail)
			}
			// The state and the Check never disagree: every recorded box refuses net.apply.
			if st.Unmanaged == nil || o.CheckBackend() == nil {
				t.Fatalf("a recorded box is writable: unmanaged %+v", st.Unmanaged)
			}
		})
	}
	// Every reason has a case of its own (a reason added later without one fails here).
	for _, r := range api.NetShapes {
		if !seen[r] {
			t.Errorf("no case gives %s", r)
		}
	}
}

// The person's settings the reader takes are exactly what the file says, search domains included, so a later change can carry them.
func TestNetShapeReadsThePersonsSettings(t *testing.T) {
	t.Parallel()
	o, _ := shapeBox(t, true)
	ifaces, err := o.d.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	s := o.netShape(ifaces)
	m := s.Mgmt
	if s.Reason != api.NetShapeNetplanFile || m.Iface != "eth0" || m.Mode != api.NetModeStatic || m.Address.String() != "192.168.10.250/24" ||
		m.Gateway.String() != "192.168.10.1" || len(m.DNS) != 1 || m.DNS[0].String() != "192.168.10.53" || !slices.Equal(m.Search, []string{"corp.lan"}) {
		t.Fatalf("shape %+v", s)
	}
	if !slices.Equal(s.Files, []string{"/etc/netplan/50-cloud-init.yaml"}) {
		t.Fatalf("files %v", s.Files)
	}
}

// One case per netplan top-level key and per key of the card: the reader takes only what the host's own file can carry.
func TestReadNetplanShapeKeyByKey(t *testing.T) {
	t.Parallel()
	card := func(lines string) string {
		return "network:\n  version: 2\n  ethernets:\n    eth0:\n" + lines
	}
	cases := []struct {
		name, text, reason, detail string
	}{
		{"DHCP", card("      dhcp4: true\n"), "", ""},
		{"dhcp4 yes", card("      dhcp4: yes\n"), "", ""},
		{"dhcp4 True", card("      dhcp4: True\n"), "", ""},
		{"dhcp4 on", card("      dhcp4: on\n"), api.NetShapeHasOption, "dhcp4"},
		{"dhcp4 false and no address", card("      dhcp4: false\n"), api.NetShapeHasOption, "dhcp4"},
		{"DHCP and an address", card("      dhcp4: true\n      addresses: [10.0.0.5/24]\n"), api.NetShapeHasOption, "addresses"},
		{"static", card("      addresses: [10.0.0.5/24]\n      routes: [{to: default, via: 10.0.0.1}]\n"), "", ""},
		{"static, route to 0.0.0.0/0", card("      addresses: [10.0.0.5/24]\n      routes: [{to: 0.0.0.0/0, via: 10.0.0.1}]\n"), "", ""},
		{"static, gateway4", card("      addresses: [10.0.0.5/24]\n      gateway4: 10.0.0.1\n"), "", ""},
		{"static, no gateway", card("      addresses: [10.0.0.5/24]\n"), "", ""},
		{"two addresses", card("      addresses: [10.0.0.5/24, 10.0.0.6/24]\n"), api.NetShapeHasOption, "addresses"},
		{"an IPv6 address", card("      addresses: ['2001:db8::5/64']\n"), api.NetShapeHasOption, "addresses"},
		{"a /31", card("      addresses: [10.0.0.5/31]\n"), api.NetShapeHasOption, "addresses"},
		{"a gateway outside the subnet", card("      addresses: [10.0.0.5/24]\n      gateway4: 10.9.0.1\n"), api.NetShapeHasOption, "routes"},
		{"gateway4 and routes", card("      addresses: [10.0.0.5/24]\n      gateway4: 10.0.0.1\n      routes: [{to: default, via: 10.0.0.1}]\n"), api.NetShapeHasOption, "routes"},
		{"a route that is not the default", card("      addresses: [10.0.0.5/24]\n      routes: [{to: 10.9.0.0/16, via: 10.0.0.1}]\n"), api.NetShapeHasOption, "routes"},
		{"a route with a metric", card("      addresses: [10.0.0.5/24]\n      routes: [{to: default, via: 10.0.0.1, metric: 100}]\n"), api.NetShapeHasOption, "routes"},
		{"two routes", card("      addresses: [10.0.0.5/24]\n      routes: [{to: default, via: 10.0.0.1}, {to: default, via: 10.0.0.2}]\n"), api.NetShapeHasOption, "routes"},
		{"nameservers", card("      dhcp4: true\n      nameservers: {addresses: [10.0.0.53, '2001:db8::53'], search: [corp.lan, lab.corp.lan]}\n"), "", ""},
		{"a name server that is no address", card("      dhcp4: true\n      nameservers: {addresses: [dns.corp.lan]}\n"), api.NetShapeHasOption, "nameservers"},
		{"a search domain with a space", card("      dhcp4: true\n      nameservers: {search: ['corp lan']}\n"), api.NetShapeHasOption, "nameservers"},
		{"four name servers", card("      dhcp4: true\n      nameservers: {addresses: [10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4]}\n"), api.NetShapeHasOption, "nameservers"},
		{"another nameservers key", card("      dhcp4: true\n      nameservers: {options: [edns0]}\n"), api.NetShapeHasOption, "nameservers"},
		{"renderer networkd on the card", card("      renderer: networkd\n      dhcp4: true\n"), "", ""},
		{"renderer NetworkManager on the card", card("      renderer: NetworkManager\n      dhcp4: true\n"), api.NetShapeRenderer, ""},
		{"match", card("      match: {name: eth0}\n      dhcp4: true\n"), api.NetShapeRenamed, ""},
		{"set-name", card("      set-name: lan0\n      dhcp4: true\n"), api.NetShapeRenamed, ""},
		{"a card key that is not a name", "network:\n  version: 2\n  ethernets:\n    'eth 0':\n      dhcp4: true\n", api.NetShapeRenamed, ""},
		{"dhcp6", card("      dhcp4: true\n      dhcp6: true\n"), api.NetShapeHasOption, "dhcp6"},
		{"mtu", card("      dhcp4: true\n      mtu: 9000\n"), api.NetShapeHasOption, "mtu"},
		{"dhcp4-overrides", card("      dhcp4: true\n      dhcp4-overrides: {use-dns: false}\n"), api.NetShapeHasOption, "dhcp4-overrides"},
		{"wakeonlan", card("      dhcp4: true\n      wakeonlan: true\n"), api.NetShapeHasOption, "wakeonlan"},
		{"a top-level key other than network", "network:\n  version: 2\n  ethernets:\n    eth0: {dhcp4: true}\nextra: 1\n", api.NetShapeHasOption, "extra"},
		{"version 1", "network:\n  version: 1\n  ethernets:\n    eth0: {dhcp4: true}\n", api.NetShapeUnreadable, ""},
		{"no version", "network:\n  ethernets:\n    eth0: {dhcp4: true}\n", "", ""},
		{"renderer networkd", "network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0: {dhcp4: true}\n", "", ""},
		{"no card", "network:\n  version: 2\n", api.NetShapeUnreadable, ""},
		{"empty ethernets", "network:\n  version: 2\n  ethernets: {}\n", api.NetShapeUnreadable, ""},
		{"a network key the reader does not know", "network:\n  version: 2\n  ethernets:\n    eth0: {dhcp4: true}\n  ipv6-privacy: true\n", api.NetShapeHasOption, "ipv6-privacy"},
		{"a duplicate key", card("      dhcp4: true\n      dhcp4: false\n"), api.NetShapeUnreadable, ""},
		{"an anchor and alias", "network:\n  version: 2\n  ethernets:\n    eth0: &a {dhcp4: true}\n    eth1: *a\n", api.NetShapeUnreadable, ""},
		{"two documents", card("      dhcp4: true\n") + "---\nnetwork: {}\n", api.NetShapeUnreadable, ""},
	}
	for _, k := range otherTopKinds {
		cases = append(cases, struct{ name, text, reason, detail string }{k, "network:\n  version: 2\n  ethernets:\n    eth0: {dhcp4: true}\n  " + k + ": {}\n", api.NetShapeOtherKinds, k})
	}
	for _, c := range cases {
		_, reason, detail := readNetplanShape([]byte(c.text))
		if reason != c.reason || detail != c.detail {
			t.Errorf("%s: %q %q, want %q %q", c.name, reason, detail, c.reason, c.detail)
		}
	}
}

// own_file: the host's own file (with or without the installer's marker) or the marker alone, and nothing else in the way. The leave
// marker turns any box into left, own_file included, and the Check refuses then.
func TestNetManagementStates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		files map[string]string
		state string
	}{
		{"the host's file and the marker", map[string]string{"etc/netplan/90-vedette.yaml": "x", netplanHandoverMarker: ""}, api.NetManagementOwnFile},
		{"the host's file of an earlier release, no marker", map[string]string{"etc/netplan/90-vedette.yaml": "x"}, api.NetManagementOwnFile},
		{"the marker alone (the file was removed)", map[string]string{netplanHandoverMarker: ""}, api.NetManagementOwnFile},
		{"the host's file next to another", map[string]string{"etc/netplan/90-vedette.yaml": "x", "etc/netplan/50-cloud-init.yaml": shapeDHCP}, api.NetManagementRecorded},
		{"left on the host's file", map[string]string{"etc/netplan/90-vedette.yaml": "x", netplanHandoverMarker: "", leaveMarker: ""}, api.NetManagementLeft},
		{"left on the person's file", map[string]string{"etc/netplan/50-cloud-init.yaml": shapeDHCP, leaveMarker: ""}, api.NetManagementLeft},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o, root := netOps(t, withIfaces(HostIface{Name: "eth0", Index: 2, MAC: "02:00:00:00:00:01"}))
			put(t, root, "usr/sbin/netplan", "#!/bin/sh\n")
			for rel, text := range c.files {
				put(t, root, rel, text)
			}
			st := readState(t, o)
			if st.Management == nil || st.Management.State != c.state || st.Management.Files == nil {
				t.Fatalf("management %+v, want %s", st.Management, c.state)
			}
			own := c.state == api.NetManagementOwnFile
			if (st.Unmanaged == nil) != own || (o.CheckBackend() == nil) != own {
				t.Fatalf("unmanaged %+v, check %v, want writable=%v", st.Unmanaged, o.CheckBackend(), own)
			}
			if c.state == api.NetManagementLeft && (st.Unmanaged.Reason != api.NetUnmanagedLeft || st.Management.Reason != "") {
				t.Fatalf("left: unmanaged %+v management %+v", st.Unmanaged, st.Management)
			}
		})
	}
}

// The overlay in /run/netplan has one name, given by one function: no reader or writer names it on its own.
func TestOverlayNameIsOneFunction(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`netplanRunDir\s*,\s*netplanName|"run/netplan/"\s*\+\s*netplanName|"run/netplan/90-vedette\.yaml"`)
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // a source file of this package
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, loc := range literal.FindAllIndex(b, -1) {
			t.Errorf("%s:%d names the overlay without overlayName", f, 1+strings.Count(string(b[:loc[0]]), "\n"))
		}
	}
	if checked < 50 {
		t.Fatalf("only %d files checked", checked)
	}
	if overlayName(netPending{}) != netplanName {
		t.Fatal("the overlay of a change of the host's own file is not its own name")
	}
}
