package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/host/api"
)

func TestQuietNetwork(t *testing.T) {
	t.Parallel()
	quiet := map[string]string{
		"netplan spare card":     "[Match]\nName=enp2s0\n\n[Network]\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\n",
		"DHCP off":               "[Network]\nDHCP=no\n",
		"empty":                  "",
		"comments":               "# Address=10.0.0.1/24\n; Gateway=10.0.0.1\n[Network]\n",
		"the host's own file":    string(renderSpanNetwork("eth1")),
		"Address in another one": "[Match]\nName=eth1\n[Link]\nMTUBytes=9000\n",
	}
	for name, text := range quiet {
		if !quietNetwork([]byte(text)) {
			t.Errorf("%s: called loud", name)
		}
	}
	loud := map[string]string{
		"address":       "[Network]\nAddress=10.0.0.5/24\n",
		"gateway":       "[Network]\nGateway=10.0.0.1\n",
		"DHCP":          "[Network]\nDHCP=yes\n",
		"DHCP v4":       "[Network]\nDHCP = ipv4\n",
		"address block": "[Address]\nAddress=10.0.0.5/24\n",
		"route":         "[Route]\nGateway=10.0.0.1\n",
		"vlan":          "[Network]\nVLAN=vlan10\n",
		"bond member":   "[Network]\nBond=bond0\n",
		"bridge member": "[Network]\nBridge=br0\n",
		"sends RAs":     "[Network]\nIPv6SendRA=yes\n",
		"DHCP server":   "[Network]\nDHCPServer=true\n",
	}
	for name, text := range loud {
		if quietNetwork([]byte(text)) {
			t.Errorf("%s: called quiet", name)
		}
	}
}

func TestNetworkFileQuietReadsOnlyNetworkdDirectories(t *testing.T) {
	t.Parallel()
	o, root := newNetOps(t)
	put(t, root, "run/systemd/network/10-netplan-eth1.network", "[Network]\nIPv6AcceptRA=yes\n")
	put(t, root, "etc/systemd/network/10-netplan-eth1.network.d/override.conf", "[Network]\nAddress=10.0.0.5/24\n")
	put(t, root, "tmp/quiet.network", "[Network]\n")
	for path, want := range map[string]bool{
		"/run/systemd/network/10-netplan-eth1.network":                 true,
		"/etc/systemd/network/10-netplan-eth1.network.d/override.conf": false, // a drop-in that adds an address
		"/tmp/quiet.network":                          false, // not a directory networkd reads
		"/run/systemd/network/../../tmp/x":            false,
		"run/systemd/network/10-netplan-eth1.network": false, // not absolute
		"/run/systemd/network/missing.network":        false,
	} {
		if got := o.networkFileQuiet(path); got != want {
			t.Errorf("%s: quiet = %v, want %v", path, got, want)
		}
	}
}

func TestReadSpanNetworkTakesOnlyTheHostsOwnBytes(t *testing.T) {
	t.Parallel()
	o, root := newNetOps(t)
	if sf, st := o.readSpanNetwork(); sf.Card != "" || sf.Raw != nil || st != fileAbsent {
		t.Fatalf("no file: %+v %v", sf, st)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetwork("enp1s0")))
	if sf, st := o.readSpanNetwork(); sf.Card != "enp1s0" || sf.Format != 0 || st != fileOK {
		t.Fatalf("the host's file: %+v %v", sf, st)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetwork("enp1s0"))+"Address=10.0.0.5/24\n")
	if sf, st := o.readSpanNetwork(); sf.Card != "" || st != fileBroken || sf.Newer != 0 {
		t.Fatalf("an edited file: %+v %v", sf, st)
	}
}

// The text of format 0 is the one the host has written since it first set a SPAN card: a host of this release must read the files
// earlier releases left on boxes, byte for byte, and its own text must not drift.
func TestRenderSpanNetworkFormatZeroIsUnchanged(t *testing.T) {
	t.Parallel()
	want := "# Written by vedette-host. Do not edit: the host rewrites this file.\n" +
		"# The SPAN port: up, listening only, with no address (Settings > Box network > Interfaces).\n" +
		"[Match]\nName=eth1\n\n" +
		"[Link]\nRequiredForOnline=no\nActivationPolicy=always-up\n\n" +
		"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n"
	if got := string(renderSpanNetwork("eth1")); got != want {
		t.Fatalf("format 0 changed:\n%s", got)
	}
}

func TestParseSpanNetworkReadsEveryFormatItKnowsAndNamesANewerOne(t *testing.T) {
	t.Parallel()
	perm := string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0"))
	cur := string(renderSpanNetworkMAC(spanKeyMAC, "02:42:ac:11:00:02", "enx0242ac110002"))
	if !strings.HasPrefix(perm, "# vedette-span format=1\n") || !strings.Contains(perm, "\n[Match]\nPermanentMACAddress=60:be:b4:23:70:c7\n\n[Link]\n") ||
		strings.Contains(perm, "Name=") {
		t.Fatalf("format 1 text:\n%s", perm)
	}
	for name, c := range map[string]struct {
		text   string
		ok     bool
		card   string
		mac    string
		format int
		newer  int
	}{
		"format 0":                      {string(renderSpanNetwork("eth1")), true, "eth1", "", 0, 0},
		"format 1, burned-in address":   {perm, true, "", "60:be:b4:23:70:c7", 1, 0},
		"format 1, current address":     {cur, true, "", "02:42:ac:11:00:02", 1, 0},
		"format 1 edited":               {strings.Replace(perm, "DHCP=no", "DHCP=yes", 1), false, "", "", 1, 0},
		"format 1, upper-case address":  {strings.ReplaceAll(perm, "60:be:b4", "60:BE:B4"), false, "", "", 1, 0},
		"format 1, a multicast address": {string(renderSpanNetworkMAC(spanKeyPerm, "01:00:5e:00:00:01", "enp1s0")), false, "", "", 1, 0},
		"format 1, all zeros":           {string(renderSpanNetworkMAC(spanKeyPerm, "00:00:00:00:00:00", "enp1s0")), false, "", "", 1, 0},
		"format 1, another key":         {strings.Replace(perm, "PermanentMACAddress=", "OriginalName=", 1), false, "", "", 1, 0},
		"format 1, a name with a space": {string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "en p1")), false, "", "", 1, 0},
		"format 1 header on format 0":   {"# vedette-span format=1\n" + string(renderSpanNetwork("eth1")), false, "", "", 1, 0},
		"format 0 header":               {"# vedette-span format=0\n" + string(renderSpanNetwork("eth1")), false, "", "", 0, 0},
		"format not a number":           {"# vedette-span format=x\n", false, "", "", 0, 0},
		"a later format":                {"# vedette-span format=2\n[Match]\nPath=pci-0000:01:00.0\n", false, "", "", 0, 2},
		"format 0 with a second Name":   {string(renderSpanNetwork("eth1")) + "Name=eth0\n", false, "", "", 0, 0},
	} {
		sf, ok := parseSpanNetwork([]byte(c.text))
		if ok != c.ok || sf.Card != c.card || sf.MAC != (map[bool]string{true: c.mac}[ok]) || (ok && sf.Format != c.format) || sf.Newer != c.newer {
			t.Errorf("%s: %+v ok=%v", name, sf, ok)
		}
		if string(sf.Raw) != c.text {
			t.Errorf("%s: the bytes are not kept as read", name)
		}
	}
}

// A format-1 file names its card by address: the card that holds the address now gets it, whatever its name, and a card that took
// the old name does not.
func TestReadSpanNetworkResolvesAFormatOneFileByAddress(t *testing.T) {
	t.Parallel()
	o, root := newNetOps(t)
	o.d.LinkKinds = func() ([]linkclass.NetlinkLink, error) {
		return []linkclass.NetlinkLink{{Index: 2, Name: "enp1s0", Type: 1, PermMAC: "60:be:b4:23:70:c8"}, {Index: 3, Name: "enp7s0", Type: 1, PermMAC: "60:be:b4:23:70:c7"}}, nil
	}
	o.d.Interfaces = func() ([]HostIface, error) {
		return []HostIface{{Name: "lo", Loopback: true}, {Name: "enp1s0", Index: 2, MAC: "60:be:b4:23:70:c7"}, {Name: "usb0", Index: 4, MAC: "02:42:ac:11:00:02"}}, nil
	}
	for _, c := range []string{"enp1s0", "enp7s0", "usb0"} {
		put(t, root, "sys/class/net/"+c+"/device", "")
		put(t, root, "sys/class/net/"+c+"/type", "1\n")
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0")))
	// enp1s0 carries the address now as its current one (spoofed or copied), but the burned-in address is enp7s0's.
	if sf, st := o.readSpanNetwork(); sf.Card != "enp7s0" || st != fileOK {
		t.Fatalf("by the burned-in address: %+v %v", sf, st)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetworkMAC(spanKeyMAC, "02:42:ac:11:00:02", "usb0")))
	if sf, st := o.readSpanNetwork(); sf.Card != "usb0" || st != fileOK {
		t.Fatalf("by the current address: %+v %v", sf, st)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:99", "enp1s0")))
	if sf, st := o.readSpanNetwork(); sf.Card != "" || sf.MAC != "60:be:b4:23:70:99" || st != fileOK {
		t.Fatalf("the card is gone: %+v %v", sf, st)
	}
	// A VLAN and a bridge on the card share its address: they are not the card. Two physical cards with one address: none is guessed.
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0")))
	o.d.LinkKinds = func() ([]linkclass.NetlinkLink, error) {
		return []linkclass.NetlinkLink{{Index: 5, Name: "enp7s0.100", Type: 1, Kind: "vlan", PermMAC: "60:be:b4:23:70:c7"},
			{Index: 3, Name: "enp7s0", Type: 1, PermMAC: "60:be:b4:23:70:c7"}}, nil
	}
	if sf, _ := o.readSpanNetwork(); sf.Card != "enp7s0" {
		t.Fatalf("a VLAN beside its card: %+v", sf)
	}
	o.d.LinkKinds = func() ([]linkclass.NetlinkLink, error) {
		return []linkclass.NetlinkLink{{Index: 2, Name: "enp1s0", Type: 1, PermMAC: "60:be:b4:23:70:c7"}, {Index: 3, Name: "enp7s0", Type: 1, PermMAC: "60:be:b4:23:70:c7"}}, nil
	}
	if sf, _ := o.readSpanNetwork(); sf.Card != "" {
		t.Fatalf("two cards with one address: %+v", sf)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetworkMAC(spanKeyMAC, "02:42:ac:11:00:02", "usb0")))
	o.d.Interfaces = func() ([]HostIface, error) {
		return []HostIface{{Name: "usb0", Index: 4, MAC: "02:42:ac:11:00:02"}, {Name: "br0", Index: 6, MAC: "02:42:ac:11:00:02"}}, nil
	}
	if sf, _ := o.readSpanNetwork(); sf.Card != "usb0" {
		t.Fatalf("a bridge on the card shares its current address: %+v", sf)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0")))
	o.d.LinkKinds = nil // the burned-in addresses cannot be read: no card is guessed
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0")))
	if sf, st := o.readSpanNetwork(); sf.Card != "" || st != fileOK {
		t.Fatalf("no link list: %+v %v", sf, st)
	}
}

func facts(cards map[string]cardFacts) netFacts { return netFacts(cards) }

func TestMgmtReferenceAndLossesCountOnlyWhatWasTaken(t *testing.T) {
	t.Parallel()
	before := facts(map[string]cardFacts{
		"enp0s2": {V4Default: true, V6Default: true, V4: pfx("10.0.2.15/24")},
		"enp0s3": {},
		"wg0":    {V4: pfx("10.99.0.1/24")},
	})
	ref := before.mgmtReference("enp0s3")
	if len(ref) != 1 || !ref["enp0s2"].V4Default {
		t.Fatalf("reference %+v", ref)
	}
	for name, c := range map[string]struct {
		now  netFacts
		lost string
	}{
		"nothing changed":                 {before, ""},
		"an address and a route gained":   {facts(map[string]cardFacts{"enp0s2": {V4Default: true, V6Default: true, V4: pfx("10.0.2.15/24", "10.0.2.16/24")}, "enp0s3": {V4Default: true}}), ""},
		"the IPv6 route gone":             {facts(map[string]cardFacts{"enp0s2": {V4Default: true, V4: pfx("10.0.2.15/24")}}), "enp0s2: its IPv6 default route"},
		"all routes gone":                 {facts(map[string]cardFacts{"enp0s2": {V4: pfx("10.0.2.15/24")}}), "enp0s2: its IPv4 default route; enp0s2: its IPv6 default route"},
		"the address gone":                {facts(map[string]cardFacts{"enp0s2": {V4Default: true, V6Default: true}}), "enp0s2: 10.0.2.15/24"},
		"the management card disappeared": {netFacts{}, "enp0s2: 10.0.2.15/24; enp0s2: its IPv4 default route; enp0s2: its IPv6 default route"},
	} {
		if got := strings.Join(ref.lostFrom(c.now), "; "); got != c.lost {
			t.Errorf("%s: lost %q, want %q", name, got, c.lost)
		}
	}
	// No default route anywhere: the addresses of every card but the ones the change is about.
	noRoute := facts(map[string]cardFacts{"enp0s2": {V4: pfx("192.168.5.2/24")}, "enp0s3": {V4: pfx("169.254.0.0/16")}, "enp0s4": {}})
	ref = noRoute.mgmtReference("enp0s3", "")
	if len(ref) != 1 || len(ref["enp0s2"].V4) != 1 {
		t.Fatalf("reference without a default route %+v", ref)
	}
	if got := ref.lostFrom(facts(map[string]cardFacts{"enp0s2": {}})); len(got) != 1 {
		t.Fatalf("an address lost without a default route: %v", got)
	}
}

// The lab's measured gaps (Ubuntu 24.04: the router-advertised route gone 1.0 s; all default routes gone 0.26 s, while networkd
// reconfigured the management card after a daemon-reload) replayed one look per poll: neither is undone. A loss still there at
// the last look is.
func TestSettleLossJudgesTheEndNotAMoment(t *testing.T) {
	t.Parallel()
	o, _ := newNetOps(t)
	o.d.Sleep = func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }
	ok := facts(map[string]cardFacts{"enp0s2": {V4Default: true, V6Default: true, V4: pfx("10.0.2.15/24")}})
	v6gone := facts(map[string]cardFacts{"enp0s2": {V4Default: true, V4: pfx("10.0.2.15/24")}})
	allGone := facts(map[string]cardFacts{"enp0s2": {V4: pfx("10.0.2.15/24")}})
	noAddr := facts(map[string]cardFacts{"enp0s2": {V4Default: true, V6Default: true}})
	ref := ok.mgmtReference()
	run := func(seq ...netFacts) ([]string, int) {
		n := 0
		lost, done := o.settleLoss(context.Background(), ref, func() netFacts {
			f := seq[min(n, len(seq)-1)]
			n++
			return f
		})
		if !done {
			t.Fatal("not done")
		}
		return lost, n
	}
	for name, c := range map[string]struct {
		seq   []netFacts
		lost  bool
		looks int
	}{
		"quiet":                      {[]netFacts{ok}, false, spanSettlePolls},
		"the IPv6 route gone 1 s":    {[]netFacts{v6gone, ok}, false, spanSettlePolls},
		"a late gap of 1 s":          {[]netFacts{ok, ok, v6gone, ok}, false, 5},
		"all routes gone 0.26 s":     {[]netFacts{allGone, ok}, false, spanSettlePolls},
		"gaps that keep coming back": {[]netFacts{v6gone, ok, v6gone, ok, v6gone, ok, ok}, false, 7},
		"the address really lost":    {[]netFacts{ok, noAddr}, true, spanSettleLooks},
		"lost until the last look":   {[]netFacts{noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, ok}, true, spanSettleLooks},
		"back at the last look":      {[]netFacts{noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, noAddr, ok}, false, spanSettleLooks},
	} {
		lost, looks := run(c.seq...)
		if (len(lost) > 0) != c.lost || looks != c.looks {
			t.Errorf("%s: lost %v after %d looks, want lost=%v after %d", name, lost, looks, c.lost, c.looks)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, done := o.settleLoss(ctx, ref, func() netFacts { return ok }); done {
		t.Fatal("an ended context was not reported")
	}
}

func TestValidMAC(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"60:be:b4:23:70:c7": true, "02:42:ac:11:00:02": true,
		"60:BE:B4:23:70:C7": false, "60-be-b4-23-70-c7": false, "00:00:00:00:00:00": false, "01:00:5e:00:00:01": false,
		"60:be:b4:23:70": false, "00:00:00:00:fe:80:00:00:00:00:00:00:00:00:00:00:00:00:00:01": false, "": false, "60:be:b4:23:70:c7\n": false,
	} {
		if got := validMAC(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

func TestNetworkdBlockReadsTheLinkStateOfSystemd(t *testing.T) {
	t.Parallel()
	o, root := newNetOps(t)
	// The shape systemd 257 writes (Ubuntu 26.04, read on a lab VM): a drop-in that adds an address makes the card configured.
	put(t, root, "run/systemd/network/10-netplan-spare1.network", "[Match]\nName=span0\n\n[Network]\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\n")
	put(t, root, "etc/systemd/network/10-netplan-spare1.network.d/addr.conf", "[Network]\nAddress=10.0.0.5/24\n")
	state := "# This is private data. Do not parse.\nADMIN_STATE=configuring\nNETWORK_FILE=/run/systemd/network/10-netplan-spare1.network\nNETWORK_FILE_DROPINS=\"\"\n"
	put(t, root, "run/systemd/netif/links/3", state)
	h := HostIface{Name: "span0", Index: 3}
	if b := o.networkdBlock(h); b != "" {
		t.Fatalf("a quiet netplan card: %q", b)
	}
	put(t, root, "run/systemd/netif/links/3", strings.Replace(state, `NETWORK_FILE_DROPINS=""`, `NETWORK_FILE_DROPINS="/etc/systemd/network/10-netplan-spare1.network.d/addr.conf"`, 1))
	if b := o.networkdBlock(h); b != api.SpanBlockConfigured {
		t.Fatalf("a drop-in with an address: %q", b)
	}
	// networkd configures the link but its record names no file (a format this host does not know): configured, not guessed.
	put(t, root, "run/systemd/netif/links/3", "ADMIN_STATE=configured\n")
	if b := o.networkdBlock(h); b != api.SpanBlockConfigured {
		t.Fatalf("no file named: %q", b)
	}
	put(t, root, "run/systemd/netif/links/3", "ADMIN_STATE=unmanaged\n")
	if b := o.networkdBlock(h); b != "" {
		t.Fatalf("a link networkd leaves alone: %q", b)
	}
	// networkd has not decided yet (the card is still being set up): configured until it says otherwise.
	for _, st := range []string{"ADMIN_STATE=pending\n", "ADMIN_STATE=initialized\n", ""} {
		put(t, root, "run/systemd/netif/links/3", st)
		if b := o.networkdBlock(h); b != api.SpanBlockConfigured {
			t.Fatalf("an unsettled link %q: %q", st, b)
		}
	}
	// networkd runs but keeps no record of the card (just plugged in, the box still starting), or no index: configured.
	if b := o.networkdBlock(HostIface{Name: "span1", Index: 9}); b != api.SpanBlockConfigured {
		t.Fatalf("no record for the link: %q", b)
	}
	if b := o.networkdBlock(HostIface{Name: "span0"}); b != api.SpanBlockConfigured {
		t.Fatalf("no index: %q", b)
	}
	o2, _ := newNetOps(t)
	if b := o2.networkdBlock(h); b != api.SpanBlockConfigured {
		t.Fatalf("no links directory at all: %q", b)
	}
}

// The writer matches the card by its burned-in address (format 1) once no release the host may roll back to reads only format 0:
// a card without a burned-in address is matched by its current one, a card whose address another card shares, or a host whose
// rollback target is the last format-0 release (or unreadable), gets format 0.
func TestSpanTextForWritesFormatOneOnlyWhereTheWayBackReadsIt(t *testing.T) {
	t.Parallel()
	links := []linkclass.NetlinkLink{
		{Index: 2, Name: "enp1s0", Type: 1, PermMAC: "60:be:b4:23:70:c7"},
		{Index: 3, Name: "enp2s0", Type: 1},
		{Index: 4, Name: "enp3s0", Type: 1, PermMAC: "60:be:b4:23:70:c9"},
		{Index: 5, Name: "enp4s0", Type: 1, PermMAC: "60:be:b4:23:70:c9"},
	}
	ifaces := []HostIface{
		{Name: "enp1s0", MAC: "60:be:b4:23:70:c7"}, {Name: "enp2s0", MAC: "02:00:00:00:00:02"},
		{Name: "enp3s0", MAC: "02:00:00:00:00:05"}, {Name: "enp4s0", MAC: "02:00:00:00:00:05"},
	}
	versions := func(prev string) string {
		p := "null"
		if prev != "" {
			p = `{"version":"` + prev + `","sha256":"` + strings.Repeat("b", 64) + `","size":10}`
		}
		return `{"current":{"version":"1.3.0","sha256":"` + strings.Repeat("a", 64) + `","size":10},"previous":` + p + `}`
	}
	cases := []struct {
		name, versions, card, want string
	}{
		{"no versions.json: a fresh install", "", "enp1s0", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0"))},
		{"no earlier release kept", versions(""), "enp1s0", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0"))},
		{"the way back reads format 1", versions("1.2.3"), "enp1s0", string(renderSpanNetworkMAC(spanKeyPerm, "60:be:b4:23:70:c7", "enp1s0"))},
		{"no burned-in address: the current one", versions("1.2.3"), "enp2s0", string(renderSpanNetworkMAC(spanKeyMAC, "02:00:00:00:00:02", "enp2s0"))},
		{"an address two cards share: by name", versions("1.2.3"), "enp3s0", string(renderSpanNetwork("enp3s0"))},
		{"the way back is the last format-0 release", versions(spanFormat0Last), "enp1s0", string(renderSpanNetwork("enp1s0"))},
		{"the way back is older still", versions("1.1.0"), "enp1s0", string(renderSpanNetwork("enp1s0"))},
		{"versions.json unreadable", "{", "enp1s0", string(renderSpanNetwork("enp1s0"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o, root := newNetOps(t)
			o.d.LinkKinds = func() ([]linkclass.NetlinkLink, error) { return links, nil }
			o.d.Interfaces = func() ([]HostIface, error) { return ifaces, nil }
			for _, l := range links {
				put(t, root, "sys/class/net/"+l.Name+"/device/x", "")
			}
			if c.versions != "" {
				if err := os.MkdirAll(suDir(o.cfg.StateDir), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(suDir(o.cfg.StateDir), suVersionsName), []byte(c.versions), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := string(o.spanTextFor(c.card))
			if got != c.want {
				t.Fatalf("got\n%s\nwant\n%s", got, c.want)
			}
			// What the host writes it reads back as its own, for the same card.
			sf, ok := parseSpanNetwork([]byte(got))
			if !ok {
				t.Fatalf("the host does not read its own text: %+v", sf)
			}
			if sf.MAC != "" {
				if card := o.cardByMAC(sf.MAC, strings.Contains(got, "\n"+spanKeyPerm+"=")); card != c.card {
					t.Fatalf("the text resolves to %q, want %q", card, c.card)
				}
			}
		})
	}
}
