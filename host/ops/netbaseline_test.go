package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// fakeWifiKey stands for the Wi-Fi key a NetworkManager profile holds; the test proves it never leaves the host's state.
const fakeWifiKey = "correct-horse-battery-staple"

const (
	wifiKeyLine = "psk=" + fakeWifiKey
	consentV2   = `{"v":1,"first_start":"2026-11-09T11:00:00Z","consent":{"v":2,"at":"2026-11-09T11:00:00Z","via":"install"}}`
	consentV1   = `{"v":1,"first_start":"2026-11-09T11:00:00Z","consent":{"v":1,"at":"2026-11-09T11:00:00Z","via":"install"}}`
	hostHeader  = "# Written by vedette-host. Do not edit: the host rewrites this file.\n"
	movedSpanNM = "network:\n  version: 2\n  ethernets:\n    NM-1b2c:\n      renderer: NetworkManager\n      match:\n        macaddress: \"02:00:00:00:00:02\"\n" +
		"      networkmanager:\n        uuid: \"1b2c\"\n        name: \"vedette-span\"\n"
)

// baselineBox is a box with a file of every tool the record reads, the host's own files and a file of an ifupdown take-over; eth0
// holds a lease and the IPv4 default route.
func baselineBox(t *testing.T, consent string) (*Ops, string, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	o, root := netOps(t, withIfaces(HostIface{Name: "lo", Index: 1, Loopback: true, Addrs: pfx("127.0.0.1/8")},
		HostIface{Name: "eth0", Index: 2, MAC: "02:00:00:00:00:01", Addrs: pfx("192.168.10.250/24"), Dynamic: pfx("192.168.10.250/24")},
		HostIface{Name: "eth1", Index: 3, MAC: "02:00:00:00:00:02"}))
	o.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	put(t, root, "usr/sbin/netplan", "#!/bin/sh\n")
	put(t, root, "proc/net/route", routeText)
	files := map[string]string{
		"etc/netplan/50-cloud-init.yaml":                                        shapeDHCP,
		"etc/netplan/90-NM-1b2c.yaml":                                           movedSpanNM,
		"run/netplan/50-cloud-init.yaml":                                        shapeDHCP,
		"etc/NetworkManager/NetworkManager.conf":                                "[main]\nplugins=keyfile\n",
		"etc/NetworkManager/conf.d/10-globally-managed-devices.conf":            "[keyfile]\nunmanaged-devices=none\n",
		"etc/NetworkManager/system-connections/Office.nmconnection":             "[connection]\nid=Office\n[wifi-security]\n" + wifiKeyLine + "\n",
		"run/NetworkManager/system-connections/Wired connection 1.nmconnection": "[connection]\nid=Wired connection 1\n",
		"etc/network/interfaces":                                                "auto lo\niface lo inet loopback\nsource /etc/network/interfaces.d/*\n",
		"etc/network/interfaces.d/eth2":                                         "#vedette-taken# allow-hotplug eth2\n",
		"etc/network/interfaces.d/vlan10":                                       "auto eth0.10\niface eth0.10 inet manual\n",
		"etc/network/if-up.d/hook":                                              "#!/bin/sh\n",
		"etc/systemd/network/10-eth0.link":                                      "[Match]\nMACAddress=02:00:00:00:00:01\n",
		"etc/cloud/cloud.cfg.d/90-installer-network.cfg":                        "network: {config: disabled}\n",
		"etc/cloud/cloud.cfg.d/05-logging.cfg":                                  "output: {all: '| tee -a /var/log/cloud-init-output.log'}\n",
		// the host's own files
		"etc/netplan/90-vedette.yaml":                                     hostHeader + "network: {}\n",
		"etc/systemd/network/05-vedette-span.network":                     hostHeader + "[Match]\nName=eth1\n",
		"etc/systemd/network/04-vedette-span-unmanaged.network":           "[Match]\nName=eth1\n",
		"etc/NetworkManager/system-connections/vedette-span.nmconnection": "[connection]\nid=vedette-span\n",
	}
	for rel, text := range files {
		put(t, root, rel, text)
	}
	own := consent
	if own != "" {
		var n map[string]any
		if err := json.Unmarshal([]byte(own), &n); err != nil {
			t.Fatal(err)
		}
		n["taken"] = []any{map[string]any{"id": "t1", "tool": "ifupdown", "file": "/etc/network/interfaces.d/eth2", "card": "eth2", "mac": "02:00:00:00:00:03",
			"sha_before": strings.Repeat("a", 64), "sha_after": strings.Repeat("b", 64), "mode": 420, "uid": 0, "gid": 0, "state": "done"}}
		b, _ := json.Marshal(n)
		if err := os.WriteFile(o.stateFile(netOwnName), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(o.stateFile("net-intent.json"), []byte(`{"v":1,"spans":[{"mac":"02:00:00:00:00:02","perm":true,"name_hint":"eth1","set_at":"2026-11-09T12:00:00Z","by":"net.span"}],"writes":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return o, root, &logs
}

func recordedPaths(bl netBaseline) []string {
	var out []string
	for _, f := range bl.Files {
		out = append(out, f.Path)
	}
	return out
}

// The first start with the consent of version 2 records every network file of every tool, without the host's own files and its SPAN
// profile that NetworkManager moved into netplan (a file of an ifupdown take-over is recorded as the host gives it back); a later start
// keeps that record.
func TestBaselineRecordsTheNetworkFilesOnceTheBoxAgreed(t *testing.T) {
	t.Parallel()
	t.Run("consent version 1: nothing", func(t *testing.T) {
		t.Parallel()
		o, _, _ := baselineBox(t, consentV1)
		o.recordBaselineAtStart(context.Background())
		if _, ok := o.loadBaseline(); ok {
			t.Fatal("a record without the consent of version 2")
		}
	})
	o, root, _ := baselineBox(t, consentV2)
	o.recordBaselineAtStart(context.Background())
	bl, ok := o.loadBaseline()
	if !ok {
		t.Fatal("no record")
	}
	want := []string{
		"/etc/NetworkManager/NetworkManager.conf",
		"/etc/NetworkManager/conf.d/10-globally-managed-devices.conf",
		"/etc/NetworkManager/system-connections/Office.nmconnection",
		"/etc/cloud/cloud.cfg.d/90-installer-network.cfg",
		"/etc/netplan/50-cloud-init.yaml",
		"/etc/network/interfaces",
		"/etc/network/interfaces.d/eth2", // taken over by the host: recorded as its release gives it back
		"/etc/network/interfaces.d/vlan10",
		"/etc/systemd/network/10-eth0.link",
		"/run/NetworkManager/system-connections/Wired connection 1.nmconnection",
		"/run/netplan/50-cloud-init.yaml",
	}
	if got := recordedPaths(bl); !slices.Equal(got, want) {
		t.Fatalf("recorded\n%v\nwant\n%v", got, want)
	}
	for _, f := range bl.Files {
		if f.RuntimeOnly != strings.HasPrefix(f.Path, "/run/") || f.Cloud != strings.HasPrefix(f.Path, "/etc/cloud/") || !f.Copied || f.SHA == "" {
			t.Errorf("%+v", f)
		}
		st, err := os.Stat(filepath.Join(o.baselineDir(), f.SHA))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("copy of %s: %v %v", f.Path, st, err)
		}
	}
	if i := slices.IndexFunc(bl.Files, func(f baselineFile) bool { return f.Path == "/etc/network/interfaces.d/eth2" }); i < 0 || bl.Files[i].SHA != shaHex([]byte("allow-hotplug eth2\n")) {
		t.Fatal("the taken file is not recorded as the host gives it back")
	}
	if bl.Truncated || bl.Mgmt == nil || bl.Mgmt.Iface != "eth0" || bl.Mgmt.Addr != "192.168.10.250/24" || !bl.Mgmt.Dynamic || bl.Mgmt.Gateway != "192.168.10.1" || bl.ConsentV != 2 {
		t.Fatalf("record %+v mgmt %+v", bl, bl.Mgmt)
	}
	// A later start, after a change, keeps the record: the change shows as changed.
	put(t, root, "etc/netplan/50-cloud-init.yaml", strings.Replace(shapeDHCP, "true", "false", 1))
	o.recordBaselineAtStart(context.Background())
	if again, _ := o.loadBaseline(); again.At != bl.At || setDigest(again.Files) != setDigest(bl.Files) {
		t.Fatal("a later start recorded again")
	}
}

// Caps: at most 64 files; a file over 64 KiB, or past 1 MiB of copies, is recorded by its hash only and makes the record truncated
// (Restore is not offered).
func TestBaselineCaps(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2)
	for i := range 70 {
		put(t, root, fmt.Sprintf("etc/systemd/network/%02d-x.network", 20+i), "[Match]\n")
	}
	o.recordBaselineAtStart(context.Background())
	bl, _ := o.loadBaseline()
	if len(bl.Files) != baselineMaxFiles || !bl.Truncated {
		t.Fatalf("%d files, truncated %v", len(bl.Files), bl.Truncated)
	}
	o2, root2, _ := baselineBox(t, consentV2)
	put(t, root2, "etc/NetworkManager/system-connections/big.nmconnection", strings.Repeat("x", baselineMaxFile+1))
	o2.recordBaselineAtStart(context.Background())
	bl2, _ := o2.loadBaseline()
	i := slices.IndexFunc(bl2.Files, func(f baselineFile) bool { return strings.HasSuffix(f.Path, "big.nmconnection") })
	if i < 0 || bl2.Files[i].Copied || bl2.Files[i].SHA == "" || !bl2.Truncated {
		t.Fatalf("big file %+v truncated %v", bl2.Files, bl2.Truncated)
	}
}

// What changed, and what Restore would do with each file: write back an edited or missing file, remove a new one, never touch a
// cloud-init file or a file in /run.
func TestNetChangedSaysWhatChangedAndWhatRestoreDoes(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2)
	o.recordBaselineAtStart(context.Background())
	if c := o.netChanged(api.NetManagementRecorded); c != nil {
		t.Fatalf("changed right after the record: %+v", c)
	}
	put(t, root, "etc/netplan/50-cloud-init.yaml", strings.Replace(shapeDHCP, "true", "false", 1))
	if err := os.Remove(filepath.Join(root, "etc/network/interfaces.d/vlan10")); err != nil {
		t.Fatal(err)
	}
	put(t, root, "etc/netplan/60-new.yaml", "network: {version: 2}\n")
	put(t, root, "etc/cloud/cloud.cfg.d/90-installer-network.cfg", "network: {version: 2}\n")
	put(t, root, "run/netplan/50-cloud-init.yaml", "network: {version: 2}\n")
	c := o.netChanged(api.NetManagementRecorded)
	if c == nil {
		t.Fatal("no change seen")
	}
	got := map[string]string{}
	for _, f := range c.Files {
		got[f.Path] = f.Change + " " + f.Restore
	}
	want := map[string]string{
		"/etc/netplan/50-cloud-init.yaml":                 "edited write_back",
		"/etc/network/interfaces.d/vlan10":                "missing write_back",
		"/etc/netplan/60-new.yaml":                        "new remove",
		"/etc/cloud/cloud.cfg.d/90-installer-network.cfg": "edited keep",
		"/run/netplan/50-cloud-init.yaml":                 "edited keep",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("changed %v\nwant %v", got, want)
	}
	if !c.Restorable || c.Why != "" || c.Expected == c.Found {
		t.Fatalf("%+v", c)
	}
	for _, s := range []struct{ state, why string }{{api.NetManagementLeft, "left"}, {api.NetManagementOwnFile, "state"}} {
		if c := o.netChanged(s.state); c.Restorable || c.Why != s.why {
			t.Errorf("%s: %+v", s.state, c)
		}
	}
	// The box runs another address now: Restore is not offered.
	o.d.Interfaces = func() ([]HostIface, error) {
		return []HostIface{{Name: "eth0", Index: 2, MAC: "02:00:00:00:00:01", Addrs: pfx("192.168.10.77/24"), Dynamic: pfx("192.168.10.77/24")}}, nil
	}
	if c := o.netChanged(api.NetManagementRecorded); c.Restorable || c.Why != "runtime_differs" {
		t.Fatalf("%+v", c)
	}
}

// Only files Restore never writes changed: Keep only.
func TestNetChangedKeepOnly(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2)
	o.recordBaselineAtStart(context.Background())
	put(t, root, "run/NetworkManager/system-connections/Wired connection 1.nmconnection", "[connection]\nid=Wired connection 1\n[ipv4]\nmethod=manual\n")
	if c := o.netChanged(api.NetManagementRecorded); c == nil || c.Restorable || c.Why != "keep_only" {
		t.Fatalf("%+v", c)
	}
}

// A record made before the box had its connection learns it at the first look that sees one, once.
func TestBaselineLearnsTheConnectionLater(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2)
	if err := os.Remove(filepath.Join(root, "proc/net/route")); err != nil {
		t.Fatal(err)
	}
	o.recordBaselineAtStart(context.Background())
	if bl, _ := o.loadBaseline(); bl.Mgmt != nil {
		t.Fatalf("mgmt without a route: %+v", bl.Mgmt)
	}
	o.fillBaselineMgmt()
	put(t, root, "proc/net/route", routeText)
	o.fillBaselineMgmt()
	bl, _ := o.loadBaseline()
	if bl.Mgmt == nil || bl.Mgmt.Iface != "eth0" {
		t.Fatalf("mgmt %+v", bl.Mgmt)
	}
	put(t, root, "proc/net/route", strings.ReplaceAll(routeText, "eth0", "eth1"))
	o.fillBaselineMgmt()
	if again, _ := o.loadBaseline(); again.Mgmt.Iface != "eth0" {
		t.Fatal("the connection was recorded twice")
	}
}

// A record that fails (here: the card list panics) never stops the start.
func TestBaselineAFailureNeverStopsTheStart(t *testing.T) {
	t.Parallel()
	o, _, logs := baselineBox(t, consentV2)
	o.d.Interfaces = func() ([]HostIface, error) { panic("netlink") }
	o.recordBaselineAtStart(context.Background())
	if !strings.Contains(logs.String(), "the record of the network files failed") {
		t.Fatalf("logs %q", logs.String())
	}
}

// No byte of a recorded file leaves the host's state: GET state/net and the log carry paths, change kinds and digests only.
func TestBaselineSecretsStayInTheHostsState(t *testing.T) {
	t.Parallel()
	o, root, logs := baselineBox(t, consentV2)
	o.recordBaselineAtStart(context.Background())
	put(t, root, "etc/NetworkManager/system-connections/Office.nmconnection", "[connection]\nid=Office\n[wifi-security]\npsk=another-secret\n")
	st := readState(t, o)
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if st.Management == nil || st.Management.Changed == nil || st.Management.Record == nil {
		t.Fatalf("management %+v", st.Management)
	}
	for _, secret := range []string{"correct-horse-battery-staple", "another-secret", "plugins=keyfile"} {
		if strings.Contains(string(b), secret) || strings.Contains(logs.String(), secret) {
			t.Fatalf("%q left the host's state", secret)
		}
	}
}

// A file the host takes over after the record (the ifupdown stanza of the SPAN card) is the host's own edit, not the person's: it is
// left out of both sides of the compare, so it never shows as changed and Restore never writes the old stanza over the take-over.
// Once the host gives the stanza back the file is compared with the record again.
func TestNetChangedLeavesOutAFileTheHostTookOverAfterTheRecord(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2)
	o.recordBaselineAtStart(context.Background())
	before, err := os.ReadFile(filepath.Join(root, "etc/network/interfaces")) //nolint:gosec // a path under the test's root
	if err != nil {
		t.Fatal(err)
	}
	// The take-over: the stanza commented out with the host's marker, and a taken item for the file.
	put(t, root, "etc/network/interfaces", string(before)+"#vedette-taken# allow-hotplug eth1\n#vedette-taken# iface eth1 inet dhcp\n")
	n, _ := o.readNetOwn()
	n.Taken = append(n.Taken, json.RawMessage(`{"id":"t2","tool":"ifupdown","file":"/etc/network/interfaces","card":"eth1","mac":"02:00:00:00:00:02","sha_before":"`+strings.Repeat("a", 64)+`","sha_after":"`+strings.Repeat("b", 64)+`","mode":420,"uid":0,"gid":0,"state":"done"}`))
	if err := o.writeNetOwn(n); err != nil {
		t.Fatal(err)
	}
	if c := o.netChanged(api.NetManagementRecorded); c != nil {
		t.Fatalf("the host's take-over shows as changed: %+v", c)
	}
	// The host gives the stanza back (net.release): the file is the recorded one again.
	put(t, root, "etc/network/interfaces", string(before))
	n.Taken = n.Taken[:len(n.Taken)-1]
	if err := o.writeNetOwn(n); err != nil {
		t.Fatal(err)
	}
	if c := o.netChanged(api.NetManagementRecorded); c != nil {
		t.Fatalf("after the release: %+v", c)
	}
	// A person's edit of that file is a change again.
	put(t, root, "etc/network/interfaces", string(before)+"# mine\n")
	if c := o.netChanged(api.NetManagementRecorded); c == nil || len(c.Files) != 1 || c.Files[0].Path != "/etc/network/interfaces" {
		t.Fatalf("a person's edit: %+v", c)
	}
}

// A file the host had taken over when it made the record is recorded as the host gives it back (its marker stripped), so after
// the release it matches the record instead of showing as new, which Restore would remove.
func TestBaselineRecordsATakenFileAsTheHostGivesItBack(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2) // interfaces.d/eth2 is taken: "#vedette-taken# allow-hotplug eth2"
	o.recordBaselineAtStart(context.Background())
	if c := o.netChanged(api.NetManagementRecorded); c != nil {
		t.Fatalf("changed right after the record: %+v", c)
	}
	put(t, root, "etc/network/interfaces.d/eth2", "allow-hotplug eth2\n") // the release strips the marker
	n, _ := o.readNetOwn()
	n.Taken = nil
	if err := o.writeNetOwn(n); err != nil {
		t.Fatal(err)
	}
	if c := o.netChanged(api.NetManagementRecorded); c != nil {
		t.Fatalf("after the release: %+v", c)
	}
}

// The copies of the newest Restore runs stay (the running one always), the older run folders go.
func TestBaselineKeepsTheCopiesOfTheNewestRestoreRuns(t *testing.T) {
	t.Parallel()
	o, _, _ := baselineBox(t, consentV2)
	parent := filepath.Join(o.pendingDir(), baselineReplaced)
	for i := range 14 {
		if err := os.MkdirAll(filepath.Join(parent, fmt.Sprintf("2026121%dT000000.000000000Z-%02d", i%10, i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	current := "20200101T000000.000000000Z-ff" // sorts first: kept because it is the running one
	if err := os.MkdirAll(filepath.Join(parent, current), 0o700); err != nil {
		t.Fatal(err)
	}
	o.pruneReplacedRuns(current)
	ents, _ := os.ReadDir(parent)
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if len(names) != baselineKeepRepl || !slices.Contains(names, current) {
		t.Fatalf("kept %v", names)
	}
}

// NetworkManager keeps runtime profiles of Vedette's own objects: the podman bridge vedette0 (seconds after the first start) and
// netplan's generated twin of the SPAN profile NetworkManager moved into netplan. Neither is ever the person's change, whenever it
// appears; a profile of the person's in the same folder still is.
func TestNetChangedNeverCountsTheRuntimeProfilesOfVedettesOwnObjects(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2)
	o.recordBaselineAtStart(context.Background())
	if c := o.netChanged(api.NetManagementRecorded); c != nil {
		t.Fatalf("changed right after the record: %+v", c.Files)
	}
	put(t, root, "run/NetworkManager/system-connections/vedette0.nmconnection",
		"[connection]\nid=vedette0\nuuid=0a5e7a1c-2f3b-4c5d-8e9f-0a1b2c3d4e5f\ntype=bridge\ninterface-name=vedette0\n\n[ipv4]\naddress1=10.89.0.1/24\nmethod=manual\n")
	put(t, root, "run/NetworkManager/system-connections/netplan-NM-1b2c.nmconnection",
		"[connection]\nid=vedette-span\nuuid=1b2c\ntype=ethernet\n\n[ethernet]\nmac-address=02:00:00:00:00:02\n\n[ipv4]\nmethod=disabled\n")
	put(t, root, "run/NetworkManager/system-connections/vdh0a1b2c3d.nmconnection", "[connection]\nid=vdh0a1b2c3d\ninterface-name=vdh0a1b2c3d\n")
	if c := o.netChanged(api.NetManagementRecorded); c != nil {
		t.Fatalf("Vedette's own objects count as the person's change: %+v", c.Files)
	}
	// a profile called vedette-span for another card, and a bridge of the person's, are the person's
	put(t, root, "run/NetworkManager/system-connections/netplan-NM-9f9f.nmconnection",
		"[connection]\nid=vedette-span\nuuid=9f9f\ntype=ethernet\n\n[ethernet]\nmac-address=02:00:00:00:00:09\n")
	put(t, root, "run/NetworkManager/system-connections/br0.nmconnection", "[connection]\nid=br0\ninterface-name=br0\n")
	c := o.netChanged(api.NetManagementRecorded)
	if c == nil || len(c.Files) != 2 {
		t.Fatalf("changed %+v", c)
	}
}

// What NetworkManager and netplan generate in /run is never the person's change: the loopback profile NetworkManager makes again at
// every start (a new uuid each time), a profile it marks as its own (nm-generated: the "Wired connection 1" of a card no profile
// covers, its timestamp new at every start), and the profile netplan generates from a
// definition of a netplan file (netplan-<id>.nmconnection: the twin of the file the host's confirm wrote changes with it), in a new
// record and in one an earlier release made with them in it. A person's runtime profile, and a twin of no definition, still count.
func TestNetChangedNeverCountsTheProfilesNetworkManagerAndNetplanGenerate(t *testing.T) {
	t.Parallel()
	o, root, _ := baselineBox(t, consentV2)
	const rt = "run/NetworkManager/system-connections/"
	lo := func(uuid string) string {
		return "[connection]\nid=lo\nuuid=" + uuid + "\ntype=loopback\ninterface-name=lo\n\n[ipv4]\naddress1=127.0.0.1/8\nmethod=manual\n"
	}
	put(t, root, rt+"lo.nmconnection", lo("5a1f0c2e-0000-4000-8000-000000000001"))
	put(t, root, rt+"netplan-eth0.nmconnection", "[connection]\nid=netplan-eth0\ntype=ethernet\ninterface-name=eth0\n\n[ipv4]\nmethod=auto\n")
	wired := func(ts string) string {
		return "[connection]\nid=Wired connection 1\nuuid=1bdc6966-6c28-327f-bdea-cf0d13a137f9\ntype=ethernet\ninterface-name=eth1\ntimestamp=" + ts +
			"\n\n[ipv4]\nmethod=auto\n\n[.nmmeta]\nnm-generated=true\n"
	}
	put(t, root, rt+"Wired connection 1.nmconnection", wired("1797697020"))
	o.recordBaselineAtStart(context.Background())
	// a record an earlier release made holds both
	bl, ok := o.loadBaseline()
	if !ok {
		t.Fatal("no record")
	}
	var files []scannedFile
	for _, n := range []string{"lo.nmconnection", "netplan-eth0.nmconnection", "Wired connection 1.nmconnection"} {
		b, err := os.ReadFile(filepath.Join(root, rt+n)) //nolint:gosec // a file of the test's own temp root
		if err != nil {
			t.Fatal(err)
		}
		f := scannedFile{baselineFile: baselineFile{Path: "/" + rt + n, SHA: shaHex(b), Size: int64(len(b)), Mode: 0o600, RuntimeOnly: true, Copied: true}, data: b}
		bl.Files, files = append(bl.Files, f.baselineFile), append(files, f)
	}
	slices.SortFunc(bl.Files, func(a, b baselineFile) int { return strings.Compare(a.Path, b.Path) })
	if err := o.saveBaseline(bl, files); err != nil {
		t.Fatal(err)
	}
	if c := o.netChanged(api.NetManagementTool); c != nil {
		t.Fatalf("changed right after the record: %+v", c.Files)
	}
	// NetworkManager starts again, the host's confirm changes eth0's settings in netplan, NetworkManager makes a profile up
	put(t, root, rt+"lo.nmconnection", lo("5a1f0c2e-0000-4000-8000-000000000002"))
	put(t, root, rt+"netplan-eth0.nmconnection", "[connection]\nid=netplan-eth0\ntype=ethernet\ninterface-name=eth0\n\n[ipv4]\naddress1=192.168.10.60/24\nmethod=manual\n")
	put(t, root, rt+"Wired connection 1.nmconnection", wired("1797698111"))
	put(t, root, rt+"Wired connection 2.nmconnection", "[connection]\nid=Wired connection 2\ntype=ethernet\n\n[.nmmeta]\nnm-generated=true\n")
	if c := o.netChanged(api.NetManagementTool); c != nil {
		t.Fatalf("what NetworkManager or netplan generated counts as the person's change: %+v", c.Files)
	}
	put(t, root, rt+"br0.nmconnection", "[connection]\nid=br0\ntype=bridge\ninterface-name=br0\n")
	put(t, root, rt+"netplan-ghost.nmconnection", "[connection]\nid=netplan-ghost\ntype=ethernet\n")
	c := o.netChanged(api.NetManagementTool)
	if c == nil || len(c.Files) != 2 || c.Files[0].Path != "/"+rt+"br0.nmconnection" || c.Files[1].Path != "/"+rt+"netplan-ghost.nmconnection" {
		t.Fatalf("changed %+v", c)
	}
}
