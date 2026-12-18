package ops

import (
	"context"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// The owner of a card when NetworkManager does not run (the NetworkManager and ifupdown cases are in modules/host, where the
// fake nmcli and the real scanner are).
func ownerBox(t *testing.T, networkdRuns bool, record string) (*Ops, HostIface) {
	t.Helper()
	o, root := newNetOps(t)
	if networkdRuns {
		put(t, root, "proc/412/comm", "systemd-network\n")
	}
	if record != "" {
		put(t, root, "run/systemd/netif/links/3", record)
	}
	put(t, root, "run/systemd/network/10-netplan-eth1.network", "[Match]\nName=eth1\n\n[Network]\nLinkLocalAddressing=ipv6\n")
	return o, HostIface{Name: "eth1", Index: 3}
}

func TestOwnerDetectionByWhatNetworkdSaysAboutTheLink(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		name         string
		running      bool
		record       string
		kind, block  string
		wantFilesLen int
	}{
		{"a file of networkd's", true, "ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n", api.NetSpanOwnerNetworkd, "", 1},
		{"networkd stopped: its old record is not an owner", false, "NETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n", api.NetSpanOwnerNone, "", 1},
		{"unmanaged and no file: the host's own file sets it", true, "ADMIN_STATE=unmanaged\n", api.NetSpanOwnerNetworkd, "", 0},
		{"the host's companion file is no owner of its own", true, "ADMIN_STATE=unmanaged\nNETWORK_FILE=/etc/systemd/network/04-vedette-span-unmanaged.network\n", api.NetSpanOwnerNetworkd, "", 0},
		{"no record yet: networkd has not settled", true, "", "", api.SpanBlockConfigured, 0},
		{"a record that names nothing", true, "ADMIN_STATE=pending\n", "", api.SpanBlockConfigured, 0},
		{"nothing runs and nothing lists the card", false, "", api.NetSpanOwnerNone, "", 0},
	}
	for _, c := range cases {
		o, h := ownerBox(t, c.running, c.record)
		v := o.newOwnerLook(ctx).detect(h)
		if v.Kind != c.kind || v.Block != c.block {
			t.Errorf("%s: %+v, want %s/%s", c.name, v, c.kind, c.block)
		}
		if got := len(o.networkdLink(h).Files); got != c.wantFilesLen {
			t.Errorf("%s: %d files", c.name, got)
		}
	}
}

func TestNetworkdBlockReadsOnlyTheFilesOfTheLink(t *testing.T) {
	t.Parallel()
	o, h := ownerBox(t, true, "ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n")
	if got := o.networkdBlock(h); got != "" {
		t.Fatalf("a quiet file: %q", got)
	}
	o2, h2 := ownerBox(t, true, "ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n")
	put(t, o2.d.Root, "run/systemd/network/10-netplan-eth1.network", "[Match]\nName=eth1\n\n[Network]\nDHCP=yes\n")
	if got := o2.networkdBlock(h2); got != api.SpanBlockConfigured {
		t.Fatalf("a DHCP file: %q", got)
	}
	o3, h3 := ownerBox(t, true, "")
	if got := o3.networkdBlock(h3); got != api.SpanBlockConfigured {
		t.Fatalf("no record: %q", got)
	}
}
