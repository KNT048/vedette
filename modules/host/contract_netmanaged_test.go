package host_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
)

// The box's own connection is decided by the host's management state: install, update and the host's start change no network file and
// run no network write; GET state/net says which setup holds the card; every change of the management card is refused unless the
// state is own_file, and on a machine with the leave marker always.

const leaveMarker = "etc/vedette-leave-network"

// networkTrees are the folders of every tool that configures a card: a start must leave each byte and each time stamp as it is.
var networkTrees = []string{"etc/netplan", "etc/NetworkManager", "etc/network", "etc/systemd/network", "etc/cloud", "run/netplan"}

// treeState is every regular file under the trees with its sha256 and modification time.
func treeState(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tree := range networkTrees {
		_ = filepath.WalkDir(filepath.Join(root, tree), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil //nolint:nilerr // an absent tree has no files
			}
			b, rerr := os.ReadFile(p) //nolint:gosec // a path under the test's root
			info, ierr := d.Info()
			if rerr != nil || ierr != nil {
				t.Fatalf("%s: %v %v", p, rerr, ierr)
			}
			sum := sha256.Sum256(b)
			out[strings.TrimPrefix(p, root)] = hex.EncodeToString(sum[:]) + " " + info.ModTime().UTC().Format(time.RFC3339Nano)
			return nil
		})
	}
	return out
}

// writeArgv says whether a call of a network tool changes something. The read-only calls a start may make are the owner look of the
// SPAN upkeep (nmcli listing devices and connections); every other call of these tools is a write.
func writeArgv(call string) bool {
	f := strings.Fields(call)
	if len(f) == 0 {
		return false
	}
	switch f[0] {
	case "nmcli":
		for _, w := range f[1:] {
			if slices.Contains([]string{"modify", "up", "down", "add", "delete", "reload", "set", "connect", "disconnect", "load", "import", "clone", "reapply", "on", "off"}, w) {
				return true
			}
		}
		return false
	case "netplan", "ifup", "ifdown", "networkctl", "udevadm":
		return true
	}
	return false
}

// TestContract_NetManaged_StartChangesNoNetworkFileAndRunsNoNetworkWrite starts the host on every setup the management state knows
// (a fresh install, a restart, the leave marker) and lets the SPAN upkeep look once: no write of netplan, nmcli, ifup, ifdown,
// networkctl or udevadm, and every network file is byte for byte and time for time what it was. GET state/net runs no program.
func TestContract_NetManaged_StartChangesNoNetworkFileAndRunsNoNetworkWrite(t *testing.T) {
	t.Parallel()
	const (
		dhcp   = "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n"
		static = "network:\n  version: 2\n  ethernets:\n    eth0:\n      addresses: [192.168.1.50/24]\n      routes: [{to: default, via: 192.168.1.1}]\n      nameservers: {addresses: [192.168.1.1], search: [corp.lan]}\n"
		byMAC  = "network:\n  version: 2\n  ethernets:\n    id0:\n      match: {macaddress: \"02:00:00:00:00:01\"}\n      set-name: eth0\n      dhcp4: true\n"
		own    = "# Written by vedette-host. Do not edit: the host rewrites this file.\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: true\n"
	)
	netplan := func(text string) func(h *healEnv) {
		return func(h *healEnv) {
			h.m.RemoveRoot("etc/netplan/00-installer-config.yaml")
			h.m.WriteRoot("etc/netplan/50-cloud-init.yaml", text)
			h.m.WriteRoot("etc/cloud/cloud.cfg.d/90-installer-network.cfg", "network: {config: disabled}\n")
		}
	}
	cases := []struct {
		name  string
		pre   func(h *healEnv)
		state string
	}{
		{"one DHCP netplan file", netplan(dhcp), api.NetManagementRecorded},
		{"one static netplan file", netplan(static), api.NetManagementRecorded},
		{"a netplan file matching by address", netplan(byMAC), api.NetManagementRecorded},
		{"NetworkManager", func(h *healEnv) {
			h.m.RemoveRoot("etc/netplan/00-installer-config.yaml")
			h.m.WriteRoot("etc/netplan/01-network-manager-all.yaml", "network:\n  version: 2\n  renderer: NetworkManager\n")
			h.m.WriteRoot("etc/NetworkManager/system-connections/Wired connection 1.nmconnection", "[connection]\nid=Wired connection 1\n")
			h.m.WriteRoot("proc/731/comm", "NetworkManager\n")
		}, api.NetManagementRecorded},
		{"ifupdown", func(h *healEnv) {
			h.m.RemoveRoot("etc/netplan/00-installer-config.yaml")
			h.m.WriteRoot("usr/sbin/ifup", "")
			h.m.WriteRoot("etc/network/interfaces", "auto lo\niface lo inet loopback\n\nallow-hotplug eth0\niface eth0 inet dhcp\n")
		}, api.NetManagementRecorded}, // this box's lease is not one (the address is permanent): the card does not run the stanza
		{"networkd files by hand", func(h *healEnv) {
			h.m.RemoveRoot("etc/netplan/00-installer-config.yaml")
			h.m.WriteRoot("etc/systemd/network/10-eth0.network", "[Match]\nName=eth0\n\n[Network]\nDHCP=yes\n")
		}, api.NetManagementRecorded},
		{"the host's own file", func(h *healEnv) {
			h.m.RemoveRoot("etc/netplan/00-installer-config.yaml")
			h.m.WriteRoot("etc/netplan/90-vedette.yaml", own)
			h.m.WriteRoot(handoverMarker, "")
		}, api.NetManagementOwnFile},
		{"the leave marker on the host's own file", func(h *healEnv) {
			h.m.RemoveRoot("etc/netplan/00-installer-config.yaml")
			h.m.WriteRoot("etc/netplan/90-vedette.yaml", own)
			h.m.WriteRoot(handoverMarker, "")
			h.m.WriteRoot(leaveMarker, "")
		}, api.NetManagementLeft},
		{"the leave marker on a netplan file", func(h *healEnv) { netplan(dhcp)(h); h.m.WriteRoot(leaveMarker, "") }, api.NetManagementLeft},
		{"a SPAN card chosen, its file in place", func(h *healEnv) {
			h.putIntent(t, intentText(eth1Intent))
			h.m.WriteRoot(spanFile, spanFileEth1)
		}, api.NetManagementRecorded},
	}
	for _, c := range cases {
		for _, consent := range []string{"fresh install", "restart", "consent version 2"} {
			t.Run(c.name+", "+consent, func(t *testing.T) {
				t.Parallel()
				var before map[string]string
				h := startHeal(t, func(h *healEnv) {
					switch consent {
					case "fresh install":
						h.m.WriteRoot("var/lib/vedette-install/network-consent", "")
					case "restart":
						h.putNetOwn(t)
					case "consent version 2": // the first start that records the network files
						if err := os.WriteFile(filepath.Join(h.m.State, "net-own.json"), []byte(consentV2Text), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					c.pre(h)
					before = treeState(t, h.m.Root)
				})
				h.again(t) // a second look of the upkeep
				var writes []string
				for _, call := range h.m.AllCalls() {
					if writeArgv(call) {
						writes = append(writes, call)
					}
				}
				if len(writes) > 0 {
					t.Fatalf("the start ran network writes: %v", writes)
				}
				if after := treeState(t, h.m.Root); !maps2Equal(before, after) {
					t.Fatalf("network files changed:\nbefore %v\nafter  %v", before, after)
				}
				calls := len(h.m.AllCalls())
				st := spanState(t, h.sysEnv)
				if st.Management == nil || st.Management.State != c.state {
					t.Fatalf("management %+v, want %s", st.Management, c.state)
				}
				// Every start raises the consent to version 2 (by install with the current installer's marker, else by update) and
				// records the network files: reads only.
				if st.Management.Record == nil || st.Consent == nil || st.Consent.V != 2 {
					t.Fatalf("record %+v consent %+v with %s", st.Management.Record, st.Consent, consent)
				}
				// The management state is read from files and the kernel's lists only. The SPAN part of the same answer may list
				// NetworkManager's devices (read-only, cached) where NetworkManager runs; nothing else runs.
				for _, call := range h.m.AllCalls()[calls:] {
					if writeArgv(call) || !strings.HasPrefix(call, "nmcli ") || !strings.Contains(c.name, "NetworkManager") {
						t.Fatalf("GET state/net ran %q", call)
					}
				}
			})
		}
	}
}

func maps2Equal(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// putNetOwn is the consent an earlier start of this release recorded.
func (h *healEnv) putNetOwn(t *testing.T) {
	t.Helper()
	text := `{"v":1,"first_start":"2026-11-09T11:00:00Z","consent":{"v":1,"at":"2026-11-09T11:00:00Z","via":"install"}}`
	if err := os.WriteFile(filepath.Join(h.m.State, "net-own.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Every change of the management card is refused at the host where the state is not own_file, before anything is written or run:
// the setups the host leaves as they are, and any setup carrying the leave marker. A DNS-only change and a change of the SPAN card in
// the host's own netplan file run netplan apply too, so the leave marker refuses them as well; Restore of the host's own file too.
// The time servers (net.ntp) still change.
func TestContract_NetManaged_TheHostRefusesEveryManagementWriteTheStateDoesNotAllow(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		box  func(n *netEnv)
		why  string
	}{
		{"ifupdown", func(n *netEnv) {
			n.m.RemoveRoot(handoverMarker)
			n.m.WriteRoot("usr/sbin/ifup", "")
			n.m.WriteRoot("etc/network/interfaces", "auto lo\niface lo inet loopback\n\nallow-hotplug eth0\niface eth0 inet dhcp\n")
		}, api.NetUnmanagedIfupdown},
		{"empty netplan folders, never handed over", func(n *netEnv) { n.m.RemoveRoot(handoverMarker) }, api.NetUnmanagedNoNetplan},
		{"a networkd file by hand", func(n *netEnv) {
			n.m.RemoveRoot(handoverMarker)
			n.m.WriteRoot("etc/systemd/network/10-eth0.network", "[Match]\nName=eth0\n\n[Network]\nDHCP=yes\n")
		}, api.NetUnmanagedNoNetplan},
		{"NetworkManager", func(n *netEnv) {
			n.m.RemoveRoot(handoverMarker)
			n.m.WriteRoot("proc/731/comm", "NetworkManager\n")
		}, api.NetUnmanagedNetworkManager},
		{"the person's netplan file", func(n *netEnv) {
			n.m.RemoveRoot(handoverMarker)
			n.m.WriteRoot("etc/netplan/50-cloud-init.yaml", "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n")
		}, api.NetUnmanagedForeignNetplan},
		{"the leave marker on the host's own file", func(n *netEnv) { n.m.WriteRoot(leaveMarker, "") }, api.NetUnmanagedLeft},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			n := startNet(t)
			if c.why == api.NetUnmanagedLeft {
				n.establish(t) // the host's own file, confirmed through the window
				n.m.ClearRules("netplan")
			}
			c.box(n)
			before := treeState(t, n.m.Root)
			calls := len(n.m.AllCalls())
			st := n.state(t)
			if st.Unmanaged == nil || st.Unmanaged.Reason != c.why || st.Management == nil || st.Management.State == api.NetManagementOwnFile {
				t.Fatalf("unmanaged %+v management %+v", st.Unmanaged, st.Management)
			}
			for _, args := range []api.NetApplyArgs{
				staticArgs("10.0.0.7/24", "10.0.0.1"),                                                                 // the address
				{Mgmt: api.NetApplyMgmt{Iface: "eth0", Mode: api.NetModeDHCP}},                                        // the mode
				staticArgs("10.0.0.5/24", "10.0.0.1", func(a *api.NetApplyArgs) { a.Mgmt.DNS = []string{"9.9.9.9"} }), // DNS alone
				staticArgs("10.0.0.5/24", "10.0.0.1", span("eth1")),                                                   // the SPAN card in the host's file
			} {
				n.refused(t, "net.apply", args, http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
			}
			if c.why == api.NetUnmanagedLeft {
				if d := n.state(t).NetDrift; d != nil {
					t.Fatalf("drift %+v", d)
				}
				n.removeEtc(t)
				d := n.state(t).NetDrift
				if d == nil || d.Restorable {
					t.Fatalf("a drift on a test machine is offered for Restore: %+v", d)
				}
				n.refused(t, "net.restore", api.NetRestoreArgs{ExpectedSHA: d.ExpectedSHA, FoundSHA: d.FoundSHA}, http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
				before = treeState(t, n.m.Root)
			}
			for _, call := range n.m.AllCalls()[calls:] {
				if writeArgv(call) || !strings.HasPrefix(call, "nmcli ") { // the SPAN owner look of GET state/net, read-only
					t.Fatalf("a refused change ran %q", call)
				}
			}
			if after := treeState(t, n.m.Root); !maps2Equal(before, after) {
				t.Fatalf("a refused change wrote network files:\nbefore %v\nafter  %v", before, after)
			}
			// The time servers are chrony's: they still change.
			n.final(t, "net.ntp", api.NetNTPArgs{NTP: []string{"ntp1.example.com"}}, api.StatusSucceeded, "")
		})
	}
}

// The search domains are not part of a request (the screen does not edit them): a change of the host's own file keeps the ones the
// file has, in the overlay of the window and in /etc after the confirm.
func TestContract_NetManaged_AChangeKeepsTheSearchDomains(t *testing.T) {
	t.Parallel()
	n := startNet(t)
	n.m.RemoveRoot(handoverMarker) // the host's own file without a record: an edit by hand is not a drift
	handOver(n.sysEnv)
	n.establish(t) // 10.0.0.5/24, DNS 1.1.1.1
	text, ok := n.file(etcNetplan)
	if !ok || !strings.Contains(text, "1.1.1.1\n") {
		t.Fatalf("the file %q", text)
	}
	// The renderer's own layout: search follows addresses under nameservers, at the same depth.
	lines := strings.Split(text, "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.TrimSpace(l) == "addresses:" && strings.HasPrefix(l, "        ") })
	if i < 0 {
		t.Fatalf("no nameservers addresses in %q", text)
	}
	keyIndent := lines[i][:len(lines[i])-len(strings.TrimLeft(lines[i], " "))]
	item := lines[i+1]
	itemIndent := item[:len(item)-len(strings.TrimLeft(item, " "))]
	withSearch := slices.Concat(lines[:i+2], []string{keyIndent + "search:", itemIndent + "- corp.lan"}, lines[i+2:])
	n.m.WriteRoot(etcNetplan, strings.Join(withSearch, "\n"))
	if st := n.state(t); st.Config.Mgmt == nil || st.Management.State != api.NetManagementOwnFile {
		t.Fatalf("the host does not read its file with search domains: %+v %+v", st.Config.Mgmt, st.Management)
	}
	run := n.apply(t, staticArgs("10.0.0.6/24", "10.0.0.1"))
	if ov, _ := n.file(runNetplan); !strings.Contains(ov, "corp.lan") || !strings.Contains(ov, "10.0.0.6/24") {
		t.Fatalf("the overlay lost the search domain: %q", ov)
	}
	n.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, n.h, run.RunID, api.StatusSucceeded)
	if etc, _ := n.file(etcNetplan); !strings.Contains(etc, "corp.lan") {
		t.Fatalf("the confirmed file lost the search domain: %q", etc)
	}
}
