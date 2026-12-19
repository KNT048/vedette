package ops

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// Debian 13's own installer, as it writes /etc/network/interfaces for a wired card by DHCP and by a static address (resolvconf not
// installed: the static servers are in /etc/resolv.conf, not in the stanza).
const (
	debDHCP = "# This file describes the network interfaces available on your system\n# and how to activate them. For more information, see interfaces(5).\n\n" +
		"source /etc/network/interfaces.d/*\n\n# The loopback network interface\nauto lo\niface lo inet loopback\n\n" +
		"# The primary network interface\nallow-hotplug enp1s0\niface enp1s0 inet dhcp\n"
	debStatic = "source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n# The primary network interface\nallow-hotplug enp1s0\n" +
		"iface enp1s0 inet static\n\taddress 192.168.1.50/24\n\tgateway 192.168.1.1\n\t# dns-* options are implemented by the resolvconf package, if installed\n" +
		"\tdns-nameservers 192.168.1.1\n\tdns-search corp.lan\n"
	debStaticMask = "auto lo\niface lo inet loopback\n\nauto enp1s0\niface enp1s0 inet static\n    address 10.0.0.5\n    netmask 255.255.255.0\n    gateway 10.0.0.1\n"
	debInet6      = "auto lo\niface lo inet loopback\n\nallow-hotplug enp1s0\niface enp1s0 inet dhcp\n# This is an autoconfigured IPv6 interface\niface enp1s0 inet6 auto\n"
)

// The reader takes the card's stanza only in the shape it renders back (dhcp or static, address/netmask/gateway/dns-nameservers/
// dns-search), the card named nowhere else; everything else names the rule that does not hold.
func TestReadIfupMgmtTakesOnlyAStanzaItCarries(t *testing.T) {
	t.Parallel()
	lo := "auto lo\niface lo inet loopback\n"
	cases := []struct {
		name   string
		files  map[string]string
		reason string
		detail string
		want   NetplanMgmt
		file   string
	}{
		{"Debian's installer, DHCP", map[string]string{"interfaces": debDHCP}, "", "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP}, "interfaces"},
		{"Debian's installer, static", map[string]string{"interfaces": debStatic}, "", "",
			NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("192.168.1.50/24"), Gateway: netip.MustParseAddr("192.168.1.1"),
				DNS: []netip.Addr{netip.MustParseAddr("192.168.1.1")}, Search: []string{"corp.lan"}}, "interfaces"},
		{"a dotted netmask", map[string]string{"interfaces": debStaticMask}, "", "",
			NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("10.0.0.5/24"), Gateway: netip.MustParseAddr("10.0.0.1")}, "interfaces"},
		{"a prefix length as netmask", map[string]string{"interfaces": lo + "iface enp1s0 inet static\n address 10.0.0.5\n netmask 16\n"}, "", "",
			NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("10.0.0.5/16")}, "interfaces"},
		{"an inet6 stanza beside it", map[string]string{"interfaces": debInet6}, "", "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP}, "interfaces"},
		{"the stanza in a file the glob reads", map[string]string{"interfaces": "source /etc/network/interfaces.d/*\n" + lo, "interfaces.d/enp1s0": "allow-hotplug enp1s0\niface enp1s0 inet dhcp\n"},
			"", "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP}, "interfaces.d/enp1s0"},
		{"an include named after the card", map[string]string{"interfaces": "source interfaces.d/enp1s0\n" + lo, "interfaces.d/enp1s0": "iface enp1s0 inet dhcp\n"},
			"", "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP}, "interfaces.d/enp1s0"},
		{"a shared auto line", map[string]string{"interfaces": "auto lo enp1s0\niface lo inet loopback\niface enp1s0 inet dhcp\n"}, "", "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP}, "interfaces"},
		{"a hook in the stanza", map[string]string{"interfaces": lo + "iface enp1s0 inet dhcp\n post-up /bin/true\n"}, api.NetShapeIfupdownOption, "post-up", NetplanMgmt{}, ""},
		{"an mtu", map[string]string{"interfaces": lo + "iface enp1s0 inet static\n address 10.0.0.5/24\n mtu 9000\n"}, api.NetShapeIfupdownOption, "mtu", NetplanMgmt{}, ""},
		{"a hook of the inet6 stanza is the person's: copied as it is", map[string]string{"interfaces": lo + "iface enp1s0 inet dhcp\niface enp1s0 inet6 auto\n privext 2\n"}, "", "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP}, "interfaces"},
		{"a bridge port", map[string]string{"interfaces": lo + "iface enp1s0 inet manual\nauto br0\niface br0 inet dhcp\n bridge_ports enp1s0\n"}, api.NetShapeIfupdownOption, "inet manual", NetplanMgmt{}, ""},
		{"a bridge port of a dhcp card", map[string]string{"interfaces": lo + "iface enp1s0 inet dhcp\nauto br0\niface br0 inet dhcp\n bridge_ports enp1s0\n"}, api.NetShapeCardRole, "", NetplanMgmt{}, ""},
		{"an alias", map[string]string{"interfaces": lo + "iface enp1s0 inet dhcp\nauto enp1s0:1\niface enp1s0:1 inet static\n address 10.0.0.9/24\n"}, api.NetShapeCardRole, "", NetplanMgmt{}, ""},
		{"a VLAN", map[string]string{"interfaces": lo + "iface enp1s0 inet dhcp\niface enp1s0.10 inet manual\n"}, api.NetShapeCardRole, "", NetplanMgmt{}, ""},
		{"two inet stanzas", map[string]string{"interfaces": lo + "iface enp1s0 inet dhcp\niface enp1s0 inet static\n address 10.0.0.5/24\n"}, api.NetShapeIfupdownOption, "two inet stanzas", NetplanMgmt{}, ""},
		{"stanzas in two files", map[string]string{"interfaces": "source extra\n" + lo + "iface enp1s0 inet dhcp\n", "extra": "iface enp1s0 inet static\n address 10.0.0.5/24\n"}, api.NetShapeIfupdownOption, "two files", NetplanMgmt{}, ""},
		{"inet6 only", map[string]string{"interfaces": lo + "iface enp1s0 inet6 auto\n"}, api.NetShapeIfupdownOption, "inet6 only", NetplanMgmt{}, ""},
		{"no stanza of the card", map[string]string{"interfaces": lo}, api.NetShapeIfupdown, "enp1s0", NetplanMgmt{}, ""},
		{"a mapping", map[string]string{"interfaces": "mapping eth*\n script /bin/x\n" + lo + "iface enp1s0 inet dhcp\n"}, api.NetShapeIfupdownOption, "a mapping stanza", NetplanMgmt{}, ""},
		{"a continued option line", map[string]string{"interfaces": lo + "iface enp1s0 inet static\n address \\\n 10.0.0.5/24\n"}, api.NetShapeIfupdownOption, "a continued line", NetplanMgmt{}, ""},
		{"CR characters", map[string]string{"interfaces": "iface enp1s0 inet dhcp\r\n"}, api.NetShapeIfupdownOption, "CR characters", NetplanMgmt{}, ""},
		{"an address with dhcp", map[string]string{"interfaces": lo + "iface enp1s0 inet dhcp\n address 10.0.0.5/24\n"}, api.NetShapeIfupdownOption, "address", NetplanMgmt{}, ""},
		{"a gateway outside the subnet", map[string]string{"interfaces": lo + "iface enp1s0 inet static\n address 10.0.0.5/24\n gateway 10.1.0.1\n"}, api.NetShapeIfupdownOption, "gateway", NetplanMgmt{}, ""},
		{"static without an address", map[string]string{"interfaces": lo + "iface enp1s0 inet static\n gateway 10.0.0.1\n"}, api.NetShapeIfupdownOption, "address", NetplanMgmt{}, ""},
		{"an include that leaves /etc/network", map[string]string{"interfaces": "source /etc/other/x\n" + lo + "iface enp1s0 inet dhcp\n"}, api.NetShapeIfupdownOption, "an include that leaves /etc/network", NetplanMgmt{}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o, root := newNetOps(t)
			for n, text := range c.files {
				put(t, root, "etc/network/"+n, text)
			}
			got, why := o.readIfupMgmt("enp1s0")
			if why.Reason != c.reason || why.Detail != c.detail {
				t.Fatalf("reason %+v, want %s/%s", why, c.reason, c.detail)
			}
			if c.reason != "" {
				return
			}
			if got.File != c.file || !sameMgmt(got.Mgmt, c.want) || !slices.Equal(got.Mgmt.DNS, c.want.DNS) || !slices.Equal(got.Mgmt.Search, c.want.Search) {
				t.Fatalf("read %+v from %s, want %+v from %s", got.Mgmt, got.File, c.want, c.file)
			}
		})
	}
	// ifupdown2 rewrites the file itself: never taken
	o, root := newNetOps(t)
	put(t, root, "etc/network/interfaces", debDHCP)
	put(t, root, "usr/share/ifupdown2/x", "")
	if _, why := o.readIfupMgmt("enp1s0"); why.Reason != api.NetShapeIfupdownOption || why.Detail != "ifupdown2" {
		t.Fatalf("ifupdown2: %+v", why)
	}
}

// A change replaces only the inet stanza's own lines: comments, blank lines, the start-up line, the inet6 stanza and every other card
// stay byte for byte, and the reader takes the result back as the settings written. The trial carries the new stanza and the inet6
// stanza as they are.
func TestIfupMgmtRenderChangesOnlyTheStanzasOwnLines(t *testing.T) {
	t.Parallel()
	static := NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("192.168.1.60/24"), Gateway: netip.MustParseAddr("192.168.1.1"),
		DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9")}}
	cases := []struct {
		name, before string
		to           NetplanMgmt
		after, trial string
	}{
		{"DHCP to static", debDHCP, static,
			strings.Replace(debDHCP, "iface enp1s0 inet dhcp\n", "iface enp1s0 inet static\n\taddress 192.168.1.60/24\n\tgateway 192.168.1.1\n\tdns-nameservers 1.1.1.1 9.9.9.9\n", 1),
			"iface enp1s0 inet static\n\taddress 192.168.1.60/24\n\tgateway 192.168.1.1\n\tdns-nameservers 1.1.1.1 9.9.9.9\n"},
		{"static to DHCP keeps the search domains and the comment", debStatic, NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP, Search: []string{"corp.lan"}},
			"source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n# The primary network interface\nallow-hotplug enp1s0\n" +
				"iface enp1s0 inet dhcp\n\tdns-search corp.lan\n\t# dns-* options are implemented by the resolvconf package, if installed\n",
			"iface enp1s0 inet dhcp\n\tdns-search corp.lan\n"},
		{"the inet6 stanza stays and goes into the trial", debInet6, static,
			strings.Replace(debInet6, "iface enp1s0 inet dhcp\n", "iface enp1s0 inet static\n\taddress 192.168.1.60/24\n\tgateway 192.168.1.1\n\tdns-nameservers 1.1.1.1 9.9.9.9\n", 1),
			"iface enp1s0 inet static\n\taddress 192.168.1.60/24\n\tgateway 192.168.1.1\n\tdns-nameservers 1.1.1.1 9.9.9.9\niface enp1s0 inet6 auto\n"},
		{"the stanza's own indentation", debStaticMask, NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("10.0.0.6/24")},
			strings.Replace(debStaticMask, "    address 10.0.0.5\n    netmask 255.255.255.0\n    gateway 10.0.0.1\n", "    address 10.0.0.6/24\n", 1),
			"iface enp1s0 inet static\n    address 10.0.0.6/24\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o, root := newNetOps(t)
			put(t, root, "etc/network/interfaces", c.before)
			im, why := o.readIfupMgmt("enp1s0")
			if why.Reason != "" {
				t.Fatal(why)
			}
			lines := renderIfupInet(c.to, c.to.DNS, im.indent)
			if got := string(im.withInet(lines)); got != c.after {
				t.Fatalf("file:\n%s\nwant\n%s", got, c.after)
			}
			if got := string(im.trialText(lines)); got != "# Written by vedette-host: a network change that waits for confirmation.\n"+c.trial {
				t.Fatalf("trial:\n%s", got)
			}
			put(t, root, "etc/network/interfaces", c.after)
			back, why := o.readIfupMgmt("enp1s0")
			if why.Reason != "" || !sameMgmt(back.Mgmt, c.to) || !slices.Equal(back.DNS, c.to.DNS) || !slices.Equal(back.Mgmt.Search, c.to.Search) {
				t.Fatalf("read back %+v %+v", back.Mgmt, why)
			}
		})
	}
}

// NetworkManager's profile is carried only as a wired profile by DHCP or with one static IPv4 address, gateway, DNS and search, no
// routes; nmcli's answer must be the eight fields in order, ending with the profile's own uuid.
func TestParseNMProfile(t *testing.T) {
	t.Parallel()
	const uuid = "7c5b8f4e-1b2a-4c3d-9e8f-0a1b2c3d4e5f"
	row := func(typ, method, addrs, gw, dns, search, routes string) []string {
		return []string{typ, method, addrs, gw, dns, search, routes, "yes", uuid}
	}
	cases := []struct {
		name   string
		lines  []string
		detail string
		want   NetplanMgmt
		err    bool
	}{
		{"DHCP", row("802-3-ethernet", "auto", "", "", "", "", ""), "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP}, false},
		{"DHCP with extra servers: the lease's count", row("802-3-ethernet", "auto", "", "", "1.1.1.1", "corp.lan", ""), "", NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP, Search: []string{"corp.lan"}}, false},
		{"static", row("802-3-ethernet", "manual", "192.168.1.50/24", "192.168.1.1", "1.1.1.1,9.9.9.9", "corp.lan", ""), "",
			NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("192.168.1.50/24"), Gateway: netip.MustParseAddr("192.168.1.1"),
				DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9")}, Search: []string{"corp.lan"}}, false},
		{"two addresses", row("802-3-ethernet", "manual", "192.168.1.50/24,192.168.1.51/24", "", "", "", ""), "ipv4.addresses", NetplanMgmt{}, false},
		{"a route", row("802-3-ethernet", "manual", "192.168.1.50/24", "", "", "", "{ ip = 10.0.0.0/8, nh = 192.168.1.2 }"), "ipv4.routes", NetplanMgmt{}, false},
		{"Wi-Fi", row("802-11-wireless", "auto", "", "", "", "", ""), "connection.type", NetplanMgmt{}, false},
		{"shared", row("802-3-ethernet", "shared", "", "", "", "", ""), "ipv4.method", NetplanMgmt{}, false},
		{"DHCP with an address of its own", row("802-3-ethernet", "auto", "10.0.0.5/24", "", "", "", ""), "ipv4.addresses", NetplanMgmt{}, false},
		{"a gateway outside the subnet", row("802-3-ethernet", "manual", "192.168.1.50/24", "10.0.0.1", "", "", ""), "ipv4.gateway", NetplanMgmt{}, false},
		{"a cut answer", []string{"802-3-ethernet", "auto"}, "", NetplanMgmt{}, true},
		{"the answer of an older field list", []string{"802-3-ethernet", "auto", "", "", "", "", "", uuid}, "", NetplanMgmt{}, true},
		{"another profile's answer", []string{"802-3-ethernet", "auto", "", "", "", "", "", "yes", "00000000-0000-0000-0000-000000000000"}, "", NetplanMgmt{}, true},
	}
	for _, c := range cases {
		got, detail, err := parseNMProfile(c.lines, "enp1s0", uuid)
		if (err != nil) != c.err || detail != c.detail {
			t.Errorf("%s: detail %q err %v", c.name, detail, err)
			continue
		}
		if !c.err && c.detail == "" && (!sameSettings(got, c.want) || !slices.Equal(got.Search, c.want.Search)) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// The argv a management change may give nmcli and ifupdown: exactly what the host renders, each value read back as itself; an
// option, another verb, another setting, a value that is not canonical or another file does not fit.
func TestManagementArgvGrammar(t *testing.T) {
	t.Parallel()
	const uuid = "7c5b8f4e-1b2a-4c3d-9e8f-0a1b2c3d4e5f"
	static := NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("192.168.1.60/24"), Gateway: netip.MustParseAddr("192.168.1.1"),
		DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700::1111")}, Search: []string{"corp.lan", "lab.corp.lan"}}
	good := [][]string{
		nmProfileArgv(uuid),
		{"device", "reapply", "enp1s0"},
		append([]string{"device", "modify", "enp1s0"}, nmSettings(static)...),
		append([]string{"connection", "modify", uuid}, nmSettings(static)...),
		append([]string{"device", "modify", "enp1s0"}, nmSettings(NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP})...),
		append([]string{"connection", "modify", uuid}, nmSettings(NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeStatic, Address: netip.MustParsePrefix("10.0.0.5/8")})...),
	}
	for _, a := range good {
		if err := validateNmcli(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
		if err := ValidateHostArgv("/var/lib/vedette-host", "vedette-core.service", binNmcli, a); err != nil {
			t.Errorf("production runner %q: %v", a, err)
		}
	}
	tail := nmSettings(static)
	with := func(i int, v string) []string {
		x := slices.Clone(tail)
		x[i] = v
		return append([]string{"connection", "modify", uuid}, x...)
	}
	bad := [][]string{
		{"device", "reapply", "-a"}, {"device", "reapply", "enp1s0", "x"}, {"device", "reapply"},
		append([]string{"device", "modify", "--temporary"}, tail...), append([]string{"connection", "modify", "vedette-span"}, tail...),
		append([]string{"connection", "modify", "7C5B8F4E-1B2A-4C3D-9E8F-0A1B2C3D4E5F"}, tail...),
		{"-t", "-g", nmProfileFields, "connection", "show", "x"}, {"-t", "-g", "802-11-wireless-security.psk", "connection", "show", uuid},
		with(1, "shared"), with(3, "192.168.1.60/24,10.0.0.1/8"), with(3, "192.168.001.60/24"), with(3, "fd00::1/64"),
		with(5, "192.168.1.1 x"), with(7, "1.1.1.1 ipv4.never-default yes"), with(7, "1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4"),
		with(9, "corp lan"), with(9, "-x"), with(0, "ipv6.method"), with(8, "ipv4.dns-options"),
		append(with(1, "manual"), "ipv4.never-default", "yes"),
		append([]string{"connection", "modify", uuid}, nmSettings(NetplanMgmt{Iface: "enp1s0", Mode: api.NetModeDHCP})[:9]...),
		{"connection", "modify", uuid, "ipv4.method", "auto", "ipv4.addresses", "10.0.0.5/24", "ipv4.gateway", "", "ipv4.dns", "", "ipv4.dns-search", ""},
	}
	for _, a := range bad {
		if validateNmcli(a) == nil {
			t.Errorf("accepted %q", a)
		}
	}
	for _, a := range [][]string{{"-i", ifupTrialPath, "enp1s0"}, {"enp1s0"}} {
		if err := validateIfupdown(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
	}
	for _, a := range [][]string{{"-i", "/etc/network/interfaces", "enp1s0"}, {"-i", ifupTrialPath}, {"-i", ifupTrialPath, "-a"}, {"--interfaces=" + ifupTrialPath, "enp1s0"},
		{"-i", ifupTrialPath, "enp1s0", "--force"}, {"-f", ifupTrialPath, "enp1s0"}} {
		if validateIfupdown(a) == nil {
			t.Errorf("accepted %q", a)
		}
	}
	if err := validateIfdown([]string{"--force", "-i", ifupTrialPath, "enp1s0"}); err != nil {
		t.Errorf("ifdown --force: %v", err)
	}
	for _, a := range [][]string{{"--force", "enp1s0"}, {"--force", "-i", "/etc/network/interfaces", "enp1s0"}, {"--force", "-a"}, {"-i", ifupTrialPath, "enp1s0", "--force"}} {
		if validateIfdown(a) == nil {
			t.Errorf("ifdown accepted %q", a)
		}
	}
	if validateIfupdown([]string{"--force", "-i", ifupTrialPath, "enp1s0"}) == nil {
		t.Error("ifup accepted --force")
	}
}

func givenOps(t *testing.T) (*Ops, string) {
	t.Helper()
	o, root := newNetOps(t)
	if err := o.writeNetOwn(netOwn{V: 1, Consent: &ownConsent{V: 2, Via: "install"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(o.pendingDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	return o, root
}

func readRoot(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // a test path
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

// The confirm of an ifupdown change writes ahead: a failure before the file is written leaves no trace; a crash after it leaves a
// pending item the start settles from the file's bytes; a second change keeps the first copy; the uninstall gives the first bytes
// back, and leaves a file someone changed since as it is.
func TestGiveFileWritesAheadAndTheUninstallGivesTheFirstBytesBack(t *testing.T) {
	t.Parallel()
	const file = "/etc/network/interfaces"
	a, b, c := debDHCP, strings.Replace(debDHCP, "inet dhcp", "inet static\n\taddress 10.0.0.5/24", 1), strings.Replace(debDHCP, "inet dhcp", "inet static\n\taddress 10.0.0.6/24", 1)
	o, root := givenOps(t)
	put(t, root, "etc/network/interfaces", a)
	o.ifupFault = func(s string) error {
		if s == "given-write" {
			return errors.New("cut")
		}
		return nil
	}
	if err := o.giveFile("rn_0000000000000001", "enp1s0", file, []byte(a), []byte(b)); err == nil {
		t.Fatal("no error")
	}
	if own, _ := o.readNetOwn(); readRoot(t, root, "etc/network/interfaces") != a || len(own.givenItems()) != 0 {
		t.Fatalf("a failed write left a trace: %+v", own.givenItems())
	}
	o.ifupFault = func(s string) error {
		if s == "given-done" {
			return errors.New("crash")
		}
		return nil
	}
	if err := o.giveFile("rn_0000000000000002", "enp1s0", file, []byte(a), []byte(b)); err == nil {
		t.Fatal("no error")
	}
	own, _ := o.readNetOwn()
	if items := own.givenItems(); len(items) != 1 || items[0].State != takenPending || readRoot(t, root, "etc/network/interfaces") != b {
		t.Fatalf("after the crash: %+v", items)
	}
	o.ifupFault = nil
	o.recoverGiven()
	own, _ = o.readNetOwn()
	if items := own.givenItems(); len(items) != 1 || items[0].State != takenDone || items[0].ShaBefore != shaHex([]byte(a)) || items[0].ShaAfter != shaHex([]byte(b)) {
		t.Fatalf("settled: %+v", items)
	}
	if err := o.giveFile("rn_0000000000000003", "enp1s0", file, []byte(b), []byte(c)); err != nil {
		t.Fatal(err)
	}
	own, _ = o.readNetOwn()
	if items := own.givenItems(); len(items) != 1 || items[0].ShaBefore != shaHex([]byte(a)) || items[0].ShaAfter != shaHex([]byte(c)) {
		t.Fatalf("second change: %+v", items)
	}
	idx := readRoot(t, filepath.Join(o.pendingDir(), givenDir), givenIndex)
	if idx != shaHex([]byte(c))+" "+shaHex([]byte(a))+" 600 "+file+"\n" {
		t.Fatalf("index %q", idx)
	}
	if err := o.giveBackMgmt(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := readRoot(t, root, "etc/network/interfaces"); got != a {
		t.Fatalf("given back %q", got)
	}
	own, _ = o.readNetOwn()
	if len(own.givenItems()) != 0 || readRoot(t, filepath.Join(o.pendingDir(), givenDir), givenIndex) != "" {
		t.Fatal("the items stayed")
	}
	// a file someone changed after the host's write stays as it is
	if err := o.giveFile("rn_0000000000000004", "enp1s0", file, []byte(a), []byte(b)); err != nil {
		t.Fatal(err)
	}
	put(t, root, "etc/network/interfaces", c)
	if err := o.giveBackMgmt(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := readRoot(t, root, "etc/network/interfaces"); got != c {
		t.Fatalf("a changed file was overwritten: %q", got)
	}
}

// A NetworkManager profile change is recorded by what it did to the folders: an edited, a created and a removed file each get an
// item (the host's own SPAN profile is not one), and the uninstall puts every one back as it was.
func TestRecordNMChangeRecordsEveryFileTheProfileChangeTouched(t *testing.T) {
	t.Parallel()
	o, root := givenOps(t)
	put(t, root, "etc/NetworkManager/system-connections/Wired connection 1.nmconnection", nmKey("auto"))
	put(t, root, "etc/NetworkManager/system-connections/old.nmconnection", "[connection]\nid=old\n")
	put(t, root, "etc/NetworkManager/system-connections/"+nmFile, nmKeyHeader+"\n")
	put(t, root, "etc/netplan/01-network-manager-all.yaml", "network:\n  version: 2\n  renderer: NetworkManager\n")
	before, err := o.nmSnapshot(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := before["/etc/NetworkManager/system-connections/"+nmFile]; ok {
		t.Fatal("the host's own profile is in the snapshot")
	}
	// what NetworkManager does on Ubuntu: the profile moves into netplan, the keyfile goes
	put(t, root, "etc/NetworkManager/system-connections/Wired connection 1.nmconnection", nmKey("manual"))
	if err := os.Remove(filepath.Join(root, "etc/NetworkManager/system-connections/old.nmconnection")); err != nil {
		t.Fatal(err)
	}
	put(t, root, "etc/netplan/90-NM-x.yaml", "network:\n  version: 2\n")
	if err := o.recordNMChange("rn_0000000000000005", "enp1s0", before); err != nil {
		t.Fatal(err)
	}
	own, _ := o.readNetOwn()
	got := map[string]string{}
	for _, it := range own.givenItems() {
		got[it.File] = orDashSHA(it.ShaBefore) + ">" + orDashSHA(it.ShaAfter)
	}
	want := map[string]string{
		"/etc/NetworkManager/system-connections/Wired connection 1.nmconnection": shaHex([]byte(nmKey("auto"))) + ">" + shaHex([]byte(nmKey("manual"))),
		"/etc/NetworkManager/system-connections/old.nmconnection":                shaHex([]byte("[connection]\nid=old\n")) + ">-",
		"/etc/netplan/90-NM-x.yaml":                                              "->" + shaHex([]byte("network:\n  version: 2\n")),
	}
	if len(got) != len(want) {
		t.Fatalf("items %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: %s, want %s", k, got[k], v)
		}
	}
	if err := o.giveBackMgmt(t.Context()); err != nil {
		t.Fatal(err)
	}
	if readRoot(t, root, "etc/NetworkManager/system-connections/Wired connection 1.nmconnection") != nmKey("auto") ||
		readRoot(t, root, "etc/NetworkManager/system-connections/old.nmconnection") != "[connection]\nid=old\n" {
		t.Fatal("not given back")
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/netplan/90-NM-x.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the created file stayed: %v", err)
	}
}

func nmKey(method string) string {
	return "[connection]\nid=Wired connection 1\n\n[ipv4]\nmethod=" + method + "\n"
}

// The uninstall gives the stanza back whatever order the SPAN take-over of another card in the same file came in: before the
// management change (the copy holds its marker; the release then strips it) or after it (the release strips the marker first, then
// the file is the host's last write again).
func TestReleaseGivesTheStanzaBackAroundTheSPANTakeOverOfTheSameFile(t *testing.T) {
	t.Parallel()
	orig := "auto lo\niface lo inet loopback\n\nallow-hotplug enp1s0\niface enp1s0 inet dhcp\n\nallow-hotplug enp2s0\niface enp2s0 inet dhcp\n"
	take := func(b string) string {
		out, _, ok := ifupTakeText([]byte(b), "enp2s0")
		if !ok {
			t.Fatal("take")
		}
		return string(out)
	}
	change := func(b string) string {
		return strings.Replace(b, "iface enp1s0 inet dhcp\n", "iface enp1s0 inet static\n\taddress 10.0.0.5/24\n", 1)
	}
	for _, takenFirst := range []bool{true, false} {
		o, root := givenOps(t)
		before := orig
		if takenFirst {
			before = take(orig)
		}
		put(t, root, "etc/network/interfaces", before)
		if err := o.giveFile("rn_0000000000000006", "enp1s0", "/etc/network/interfaces", []byte(before), []byte(change(before))); err != nil {
			t.Fatal(err)
		}
		if !takenFirst {
			put(t, root, "etc/network/interfaces", take(change(orig)))
		}
		_ = o.ReleaseNetwork(t.Context()) // ifup and udevadm are not on this machine: only the files count here
		if got := readRoot(t, root, "etc/network/interfaces"); got != orig {
			t.Fatalf("taken first %v: %q", takenFirst, got)
		}
		if own, _ := o.readNetOwn(); len(own.givenItems()) != 0 {
			t.Fatalf("taken first %v: items stayed", takenFirst)
		}
	}
}

// A person's edit between two changes of the host is kept by the give-back: the copy is re-based on their bytes with the card's
// stanza as it was before the host's first change (ifupdown), or on their version of the profile (NetworkManager).
func TestGiveBackKeepsAPersonsEditBetweenTwoChanges(t *testing.T) {
	t.Parallel()
	const file = "/etc/network/interfaces"
	orig := debDHCP
	first := strings.Replace(orig, "iface enp1s0 inet dhcp\n", "iface enp1s0 inet static\n\taddress 10.0.0.5/24\n", 1)
	edited := first + "\nauto enp7s0\niface enp7s0 inet static\n\taddress 10.9.0.1/24\n"
	second := strings.Replace(edited, "address 10.0.0.5/24", "address 10.0.0.6/24", 1)
	o, root := givenOps(t)
	put(t, root, "etc/network/interfaces", orig)
	if err := o.giveFile("rn_0000000000000007", "enp1s0", file, []byte(orig), []byte(first)); err != nil {
		t.Fatal(err)
	}
	put(t, root, "etc/network/interfaces", edited) // the person adds a card by hand
	if err := o.giveFile("rn_0000000000000008", "enp1s0", file, []byte(edited), []byte(second)); err != nil {
		t.Fatal(err)
	}
	if err := o.giveBackMgmt(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, want := readRoot(t, root, "etc/network/interfaces"), orig+"\nauto enp7s0\niface enp7s0 inet static\n\taddress 10.9.0.1/24\n"; got != want {
		t.Fatalf("given back:\n%s\nwant\n%s", got, want)
	}

	// NetworkManager: the person changed the profile between two changes; the give-back puts their version back.
	o, root = givenOps(t)
	key := "etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
	put(t, root, key, nmKey("auto"))
	before, err := o.nmSnapshot(true)
	if err != nil {
		t.Fatal(err)
	}
	put(t, root, key, nmKey("manual"))
	if err := o.recordNMChange("rn_0000000000000009", "enp1s0", before); err != nil {
		t.Fatal(err)
	}
	theirs := nmKey("manual") + "[ipv6]\nmethod=disabled\n"
	put(t, root, key, theirs)
	if before, err = o.nmSnapshot(true); err != nil {
		t.Fatal(err)
	}
	put(t, root, key, nmKey("manual")+"address1=10.0.0.6/24\n")
	if err := o.recordNMChange("rn_0000000000000010", "enp1s0", before); err != nil {
		t.Fatal(err)
	}
	if err := o.giveBackMgmt(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := readRoot(t, root, key); got != theirs {
		t.Fatalf("profile given back %q, want the person's version", got)
	}
}

// An installer update (--keep-data) puts the SPAN stanza back without the host's management change; a later full uninstall still
// recognises the host's write (the comparison ignores the SPAN marker) and gives the file back without the marker.
func TestGiveBackAfterTheSPANStanzaWasPutBackByAnUpdate(t *testing.T) {
	t.Parallel()
	orig := "auto lo\niface lo inet loopback\n\nallow-hotplug enp1s0\niface enp1s0 inet dhcp\n\nallow-hotplug enp2s0\niface enp2s0 inet dhcp\n"
	taken, _, ok := ifupTakeText([]byte(orig), "enp2s0")
	if !ok {
		t.Fatal("take")
	}
	change := func(b string) string {
		return strings.Replace(b, "iface enp1s0 inet dhcp\n", "iface enp1s0 inet static\n\taddress 10.0.0.5/24\n", 1)
	}
	o, root := givenOps(t)
	put(t, root, "etc/network/interfaces", string(taken))
	if err := o.giveFile("rn_0000000000000011", "enp1s0", "/etc/network/interfaces", taken, []byte(change(string(taken)))); err != nil {
		t.Fatal(err)
	}
	put(t, root, "etc/network/interfaces", change(orig)) // the keep-data release stripped the marker
	if err := o.giveBackMgmt(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := readRoot(t, root, "etc/network/interfaces"); got != orig {
		t.Fatalf("given back %q", got)
	}
}

// The mode goes into the definition of the profile's uuid as one line (the rest of the file stays as NetworkManager wrote it), a
// wrong value is replaced in place, a file that already says so or holds another profile is left alone, a flow mapping is re-encoded.
func TestNetplanWithModeStatesDHCP4InTheProfilesDefinition(t *testing.T) {
	t.Parallel()
	const uuid = "7c5b8f4e-1b2a-4c3d-9e8f-0a1b2c3d4e5f"
	nm := "network:\n  version: 2\n  ethernets:\n    eth0:\n      renderer: NetworkManager\n      match: {}\n      addresses:\n      - \"192.168.1.60/24\"\n" +
		"      networkmanager:\n        uuid: \"" + uuid + "\"\n        name: \"netplan-eth0\"\n"
	out, ok := netplanWithMode([]byte(nm), uuid, false)
	if want := strings.Replace(nm, "    eth0:\n", "    eth0:\n      dhcp4: false\n", 1); !ok || string(out) != want {
		t.Fatalf("%v %q", ok, out)
	}
	if _, ok := netplanWithMode(out, uuid, false); ok {
		t.Fatal("a file that says so already was changed")
	}
	out, ok = netplanWithMode(out, uuid, true)
	if want := strings.Replace(nm, "    eth0:\n", "    eth0:\n      dhcp4: true\n", 1); !ok || string(out) != want {
		t.Fatalf("%v %q", ok, out)
	}
	if _, ok := netplanWithMode([]byte(nm), "00000000-1b2a-4c3d-9e8f-0a1b2c3d4e5f", false); ok {
		t.Fatal("another profile's file was changed")
	}
	flow := "network: {version: 2, ethernets: {eth0: {networkmanager: {uuid: \"" + uuid + "\"}}}}\n"
	if out, ok := netplanWithMode([]byte(flow), uuid, false); !ok || !strings.Contains(string(out), "dhcp4: false") {
		t.Fatalf("%v %q", ok, out)
	}
}

// The host's NetworkManager setting for the management card, rewritten for another card with a write that never lands (a crash, a
// full disk): the item keeps the host's earlier write as its last one, so the start settles it back and the uninstall still removes
// the file, which never becomes the person's.
func TestNMKeepARewriteThatNeverLandsIsStillGivenBack(t *testing.T) {
	t.Parallel()
	o, root := givenOps(t)
	if err := o.writeNMKeep("rn_0000000000000001", "eth0"); err != nil {
		t.Fatal(err)
	}
	if got := readRoot(t, root, nmConfDir+"/"+nmKeepName); got != string(nmKeepText("eth0")) {
		t.Fatalf("file %q", got)
	}
	o.ifupFault = func(s string) error {
		if s == "keep-write" {
			return errors.New("cut")
		}
		return nil
	}
	if err := o.writeNMKeep("rn_0000000000000002", "eth1"); err == nil {
		t.Fatal("no error")
	}
	o.ifupFault = nil
	o.recoverGiven()
	own, _ := o.readNetOwn()
	if items := own.givenItems(); len(items) != 1 || items[0].State != takenDone || items[0].ShaAfter != shaHex(nmKeepText("eth0")) || items[0].ShaBefore != "" {
		t.Fatalf("settled: %+v", items)
	}
	if err := o.giveBackMgmt(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, nmConfDir, nmKeepName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the host's setting stayed: %v", err)
	}
}
