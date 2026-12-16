package ops

import (
	"strings"
	"testing"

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
	if c, st := o.readSpanNetwork(); c != "" || st != fileAbsent {
		t.Fatalf("no file: %q %v", c, st)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetwork("enp1s0")))
	if c, st := o.readSpanNetwork(); c != "enp1s0" || st != fileOK {
		t.Fatalf("the host's file: %q %v", c, st)
	}
	put(t, root, "etc/systemd/network/05-vedette-span.network", string(renderSpanNetwork("enp1s0"))+"Address=10.0.0.5/24\n")
	if c, st := o.readSpanNetwork(); c != "" || st != fileBroken {
		t.Fatalf("an edited file: %q %v", c, st)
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
