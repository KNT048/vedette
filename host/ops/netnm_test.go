package ops

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/exec/exectest"
)

// cmdKit is an Ops over a temporary root whose nmcli, udevadm and networkctl are small scripts that record their argv and print
// what the test staged. The validators are the production ones.
type cmdKit struct {
	o     *Ops
	root  string
	rec   string
	addrs []netip.Prefix
}

// tctx is a context with a deadline, which the program runner demands.
func tctx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx
}

const fakeCmd = `#!/bin/sh
name=$(basename "$0")
echo "$name $*" >> "$REC/calls"
k=$(printf %s "$*" | tr -c 'A-Za-z0-9' '_')
[ -f "$REC/$name.$k.out" ] && cat "$REC/$name.$k.out"
[ -f "$REC/$name.$k.rc" ] && exit "$(cat "$REC/$name.$k.rc")"
exit 0
`

func newCmdKit(t *testing.T) *cmdKit {
	t.Helper()
	base, err := os.MkdirTemp("", "ck")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	k := &cmdKit{root: filepath.Join(base, "root"), rec: filepath.Join(base, "rec")}
	bin := filepath.Join(base, "bin")
	state := filepath.Join(base, "state")
	for _, d := range []string{k.root, k.rec, bin, state} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	paths := map[string]string{}
	for _, n := range []string{binNmcli, binUdevadm, binNetworkctl, binIfup, binIfdown} {
		p := filepath.Join(bin, n)
		script := strings.ReplaceAll(fakeCmd, `$REC`, k.rec)
		exectest.WriteScript(t, p, script) // under syscall.ForkLock: no ETXTBSY when parallel tests fork
		paths[n] = p
	}
	o, err := NewWithDeps(Config{StateDir: state, OwnerUID: os.Getuid()}, Deps{
		Root: k.root, BinPaths: paths,
		NeighDump:  func() ([]byte, error) { return nil, nil },
		Interfaces: func() ([]HostIface, error) { return []HostIface{{Name: "eth1", Addrs: k.addrs}}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k.o = o
	return k
}

func cmdKey(args ...string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.Join(args, " "))
}

// stage makes bin print out and exit rc for exactly that command line.
func (k *cmdKit) stage(t *testing.T, bin, out string, rc int, args ...string) {
	t.Helper()
	k.write(t, bin+"."+cmdKey(args...)+".out", out)
	k.write(t, bin+"."+cmdKey(args...)+".rc", strconv.Itoa(rc))
}

func (k *cmdKit) write(t *testing.T, rel, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(k.rec, rel), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (k *cmdKit) calls(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(k.rec, "calls"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (k *cmdKit) clearCalls(t *testing.T) {
	t.Helper()
	_ = os.Remove(filepath.Join(k.rec, "calls"))
}

func (k *cmdKit) card(t *testing.T, name, flags, v6off string) { //nolint:unparam // tests of one card
	t.Helper()
	put(t, k.root, "sys/class/net/"+name+"/flags", flags+"\n")
	put(t, k.root, "proc/sys/net/ipv6/conf/"+name+"/disable_ipv6", v6off+"\n")
}

func (k *cmdKit) networkdRuns(t *testing.T) { put(t, k.root, "proc/7/comm", "systemd-network\n") }

const (
	testMAC  = "52:54:00:aa:bb:cc"
	testMAC2 = "52:54:00:aa:bb:dd"
)

var (
	nmOwnOK       = "disabled\ndisabled\n52\\:54\\:00\\:AA\\:BB\\:CC\n"
	nmDevicesOnUs = "eth0:ethernet:connected:netplan-eth0\neth1:ethernet:connected:vedette-span\nlo:loopback:unmanaged:--\n"
)

func TestNMKeyfileIsTheSpecText(t *testing.T) {
	t.Parallel()
	want := "# vedette-span format=1 owner=nm\n[connection]\nid=vedette-span\ntype=ethernet\nautoconnect=true\nautoconnect-priority=999\n\n" +
		"[ethernet]\nmac-address=52:54:00:AA:BB:CC\n\n[ipv4]\nmethod=disabled\n\n[ipv6]\nmethod=disabled\n"
	if got := string(renderNMKeyfile(testMAC)); got != want {
		t.Fatalf("keyfile:\n%s\nwant:\n%s", got, want)
	}
	if got := string(renderCompanion(testMAC)); got != "# vedette-span-companion format=1\n[Match]\nPermanentMACAddress="+testMAC+"\n\n[Link]\nUnmanaged=yes\n" {
		t.Fatalf("companion:\n%s", got)
	}
}

func TestSplitTerse(t *testing.T) {
	t.Parallel()
	got, err := splitTerse(`eth1:ethernet:connected:Wired\: one\\two`)
	if err != nil || len(got) != 4 || got[3] != `Wired: one\two` {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{`a\`, `a\nb`, `a\x`} {
		if _, err := splitTerse(bad); err == nil {
			t.Errorf("%q read", bad)
		}
	}
}

func TestReadNMFailsClosed(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	ctx := tctx(t)
	k.stage(t, binNmcli, "eth0:ethernet:connected:Wired\\: 1\neth1:ethernet:unmanaged:--\n", 0, nmArgvDevices...)
	st, err := k.o.readNM(ctx)
	if err != nil || len(st.Devices) != 2 || st.Devices[0].Connection != "Wired: 1" || st.Devices[1].Connection != "" {
		t.Fatalf("%+v %v", st, err)
	}
	if !st.managed("eth0") || st.managed("eth1") || st.managed("eth9") {
		t.Fatal("managed")
	}
	for name, c := range map[string]struct {
		out string
		rc  int
	}{
		"exit 1":        {"eth0:ethernet:connected:x\n", 1},
		"short line":    {"eth0:ethernet:connected\n", 0},
		"unknown esc":   {"eth0:ethernet:connected:a\\b\n", 0},
		"extra field":   {"eth0:ethernet:connected:a:b\n", 0},
		"cut at limit":  {strings.Repeat("eth0:ethernet:connected:x\n", 4000), 0}, // > 64 KiB
		"too many rows": {strings.Repeat("e:e:e:e\n", maxNMLines+1), 0},
	} {
		k.stage(t, binNmcli, c.out, c.rc, nmArgvDevices...)
		if st, err := k.o.readNM(ctx); err == nil {
			t.Errorf("%s: read %+v", name, st)
		}
	}
	dead, cancel := context.WithCancel(ctx)
	cancel()
	k.stage(t, binNmcli, nmDevicesOnUs, 0, nmArgvDevices...)
	if _, err := k.o.readNM(dead); err == nil {
		t.Error("a deadline was read as an empty list")
	}
}

func TestNMOwnershipOfTheProfileName(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	ctx := tctx(t)
	check := func(names, own string, want nmOwnership) {
		t.Helper()
		k.stage(t, binNmcli, names, 0, nmArgvProfiles...)
		k.stage(t, binNmcli, own, 0, nmArgvOwn...)
		got, err := k.o.nmOwnership(ctx, testMAC)
		if err != nil || got != want {
			t.Fatalf("names %q own %q: %v %v, want %v", names, own, got, err, want)
		}
	}
	check("netplan-eth0\n", "", nmProfileAbsent)
	check("netplan-eth0\nvedette-span\n", nmOwnOK, nmProfileOurs)
	check("vedette-span\n", "auto\ndisabled\n52\\:54\\:00\\:AA\\:BB\\:CC\n", nmProfileForeign)
	check("vedette-span\n", "disabled\nauto\n52\\:54\\:00\\:AA\\:BB\\:CC\n", nmProfileForeign)
	check("vedette-span\n", "disabled\ndisabled\n52\\:54\\:00\\:AA\\:BB\\:DD\n", nmProfileForeign)
	check("vedette-span\n", "disabled\ndisabled\n", nmProfileForeign)
	k.stage(t, binNmcli, "vedette-span\n", 0, nmArgvProfiles...)
	k.stage(t, binNmcli, "", 1, nmArgvOwn...)
	if _, err := k.o.nmOwnership(ctx, testMAC); err == nil {
		t.Fatal("a failed read of the profile was taken as an answer")
	}
	if owns, err := k.o.ownsNMProfile(ctx, "not a mac"); owns || err == nil {
		t.Fatal("a bad address was accepted")
	}
}

func stageNMOK(t *testing.T, k *cmdKit) {
	t.Helper()
	k.stage(t, binNmcli, "netplan-eth0\n", 0, nmArgvProfiles...)
	k.stage(t, binNmcli, nmDevicesOnUs, 0, nmArgvDevices...)
	k.card(t, "eth1", "0x1003", "1")
}

func TestApplyNMOrderAndEffect(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	stageNMOK(t, k)
	k.networkdRuns(t)
	if err := k.o.applyNM(tctx(t), "eth1", testMAC); err != nil {
		t.Fatal(err)
	}
	got := k.calls(t)
	// ownership (names), then companion + networkctl reload, keyfile, reload, up, verify.
	order := []string{
		"nmcli -t -f NAME connection show",
		"networkctl reload",
		"nmcli connection reload",
		"nmcli connection up vedette-span",
		"nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device",
	}
	if strings.Join(got, "\n") != strings.Join(order, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(order, "\n"))
	}
	kf := filepath.Join(k.root, nmDir, nmFile)
	b, _ := os.ReadFile(kf) //nolint:gosec // a test path
	if string(b) != string(renderNMKeyfile(testMAC)) {
		t.Fatalf("keyfile %q", b)
	}
	if fi, _ := os.Stat(kf); fi.Mode().Perm() != 0o600 {
		t.Fatalf("keyfile mode %v", fi.Mode())
	}
	cf := filepath.Join(k.root, spanNetDir, companionName)
	b, _ = os.ReadFile(cf) //nolint:gosec // a test path
	if string(b) != string(renderCompanion(testMAC)) {
		t.Fatalf("companion %q", b)
	}
	if fi, _ := os.Stat(cf); fi.Mode().Perm() != 0o644 {
		t.Fatalf("companion mode %v", fi.Mode())
	}
}

func TestApplyNMWithoutNetworkdWritesNoCompanion(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	stageNMOK(t, k)
	if err := k.o.applyNM(tctx(t), "eth1", testMAC); err != nil {
		t.Fatal(err)
	}
	for _, c := range k.calls(t) {
		if strings.HasPrefix(c, "networkctl") {
			t.Fatalf("networkctl ran with networkd stopped: %s", c)
		}
	}
	if _, err := os.Stat(filepath.Join(k.root, spanNetDir, companionName)); err == nil {
		t.Fatal("companion written with networkd stopped")
	}
}

func TestCompanionReloadFailureIsIgnored(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	stageNMOK(t, k)
	k.networkdRuns(t)
	k.stage(t, binNetworkctl, "", 1, "reload")
	if err := k.o.applyNM(tctx(t), "eth1", testMAC); err != nil {
		t.Fatalf("a failed companion reload failed the change: %v", err)
	}
}

func TestApplyNMNeverTouchesAForeignProfileOrFile(t *testing.T) {
	t.Parallel()
	ctx := tctx(t)
	k := newCmdKit(t)
	stageNMOK(t, k)
	k.stage(t, binNmcli, "vedette-span\n", 0, nmArgvProfiles...)
	k.stage(t, binNmcli, "auto\nauto\n52\\:54\\:00\\:AA\\:BB\\:CC\n", 0, nmArgvOwn...)
	if err := k.o.applyNM(ctx, "eth1", testMAC); !errors.Is(err, errNMForeignProfile) {
		t.Fatalf("err = %v", err)
	}
	for _, c := range k.calls(t) {
		if strings.Contains(c, " up ") || strings.Contains(c, "reload") || strings.Contains(c, "delete") {
			t.Fatalf("a foreign profile was acted on: %s", c)
		}
	}
	if err := k.o.removeNM(ctx, testMAC); err != nil {
		t.Fatal(err)
	}
	for _, c := range k.calls(t) {
		if strings.Contains(c, "delete") || strings.Contains(c, "modify") {
			t.Fatalf("removal touched a foreign profile: %s", c)
		}
	}
	if err := k.o.removeNM(ctx, testMAC2); err != nil {
		t.Fatal(err)
	}
	if _, err := k.o.tickNM(ctx, nmState{}, "eth2", testMAC2); err != nil {
		t.Fatal(err)
	}
	// a person's file at our name, with no profile loaded from it
	k2 := newCmdKit(t)
	stageNMOK(t, k2)
	put(t, k2.root, nmDir+"/"+nmFile, "[connection]\nid=mine\n")
	if err := k2.o.applyNM(ctx, "eth1", testMAC); !errors.Is(err, errNMForeignProfile) {
		t.Fatalf("a person's file: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(k2.root, nmDir, nmFile)); string(b) != "[connection]\nid=mine\n" {
		t.Fatal("a person's file was overwritten")
	}
	if err := k2.o.removeNM(ctx, testMAC); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(k2.root, nmDir, nmFile)); err != nil {
		t.Fatal("a person's file was removed")
	}
}

func TestApplyNMEffectChecks(t *testing.T) {
	t.Parallel()
	ctx := tctx(t)
	cases := map[string]func(*testing.T, *cmdKit){
		"still on the old profile": func(t *testing.T, k *cmdKit) {
			k.stage(t, binNmcli, "eth1:ethernet:connected:netplan-eth1\n", 0, nmArgvDevices...)
		},
		"connecting": func(t *testing.T, k *cmdKit) {
			k.stage(t, binNmcli, "eth1:ethernet:connecting (prepare):vedette-span\n", 0, nmArgvDevices...)
		},
		"ipv6 on":      func(t *testing.T, k *cmdKit) { k.card(t, "eth1", "0x1003", "0") },
		"has address":  func(_ *testing.T, k *cmdKit) { k.addrs = []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")} },
		"global ipv6":  func(_ *testing.T, k *cmdKit) { k.addrs = []netip.Prefix{netip.MustParsePrefix("2001:db8::5/64")} },
		"up failed":    func(t *testing.T, k *cmdKit) { k.stage(t, binNmcli, "", 4, "connection", "up", nmProfile) },
		"reload fails": func(t *testing.T, k *cmdKit) { k.stage(t, binNmcli, "", 1, "connection", "reload") },
		"list fails":   func(t *testing.T, k *cmdKit) { k.stage(t, binNmcli, "", 8, nmArgvDevices...) },
	}
	for name, mut := range cases {
		k := newCmdKit(t)
		stageNMOK(t, k)
		mut(t, k)
		if err := k.o.applyNM(ctx, "eth1", testMAC); err == nil {
			t.Errorf("%s: applied", name)
		}
	}
	// a link-local IPv6 address alone is not an address
	k := newCmdKit(t)
	stageNMOK(t, k)
	k.addrs = []netip.Prefix{netip.MustParsePrefix("fe80::1/64")}
	if err := k.o.applyNM(ctx, "eth1", testMAC); err != nil {
		t.Fatalf("link-local: %v", err)
	}
	for _, bad := range []struct{ card, mac string }{{"eth1; x", testMAC}, {"eth1", "52:54:00:AA:BB:CC"}, {"eth1", ""}, {"../x", testMAC}} {
		if err := k.o.applyNM(ctx, bad.card, bad.mac); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestRemoveNMOwned(t *testing.T) {
	t.Parallel()
	ctx := tctx(t)
	k := newCmdKit(t)
	k.networkdRuns(t)
	put(t, k.root, "proc/8/comm", "NetworkManager\n")
	k.stage(t, binNmcli, "netplan-eth0\nvedette-span\n", 0, nmArgvProfiles...)
	k.stage(t, binNmcli, nmOwnOK, 0, nmArgvOwn...)
	put(t, k.root, nmDir+"/"+nmFile, string(renderNMKeyfile(testMAC)))
	put(t, k.root, spanNetDir+"/"+companionName, string(renderCompanion(testMAC)))
	if err := k.o.removeNM(ctx, testMAC); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(k.calls(t), "\n")
	if !strings.Contains(got, "nmcli connection delete vedette-span") || !strings.Contains(got, "networkctl reload") || strings.Contains(got, "modify") {
		t.Fatalf("calls:\n%s", got)
	}
	for _, f := range []string{nmDir + "/" + nmFile, spanNetDir + "/" + companionName} {
		if _, err := os.Stat(filepath.Join(k.root, f)); err == nil {
			t.Errorf("%s left", f)
		}
	}
	// a companion a person wrote is left
	put(t, k.root, spanNetDir+"/"+companionName, "[Match]\nName=x\n")
	if err := k.o.removeCompanion(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(k.root, spanNetDir, companionName)); err != nil {
		t.Fatal("a person's companion was removed")
	}
}

// With NetworkManager stopped nothing is loaded: the host's files go and no nmcli runs, so the removal can finish.
func TestRemoveNMWithNetworkManagerStopped(t *testing.T) {
	t.Parallel()
	ctx := tctx(t)
	k := newCmdKit(t)
	put(t, k.root, nmDir+"/"+nmFile, string(renderNMKeyfile(testMAC)))
	put(t, k.root, spanNetDir+"/"+companionName, string(renderCompanion(testMAC)))
	if err := k.o.removeNM(ctx, testMAC); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{nmDir + "/" + nmFile, spanNetDir + "/" + companionName} {
		if _, err := os.Stat(filepath.Join(k.root, f)); err == nil {
			t.Errorf("%s left", f)
		}
	}
	if c := k.calls(t); len(c) != 0 {
		t.Fatalf("calls %v", c)
	}
}

func TestTickNM(t *testing.T) {
	t.Parallel()
	ctx := tctx(t)
	k := newCmdKit(t)
	on := nmState{Devices: []nmDevice{{Name: "eth1", State: "connected", Connection: nmProfile}}}
	if a, err := k.o.tickNM(ctx, on, "eth1", testMAC); err != nil || a != nmTickNothing || len(k.calls(t)) != 0 {
		t.Fatalf("on our profile: %v %v calls %v", a, err, k.calls(t))
	}
	k.networkdRuns(t)
	if a, _ := k.o.tickNM(ctx, on, "eth1", testMAC); a != nmTickCompanion {
		t.Fatalf("companion missing: %v", a)
	}
	put(t, k.root, spanNetDir+"/"+companionName, string(renderCompanion(testMAC)))
	if a, _ := k.o.tickNM(ctx, on, "eth1", testMAC); a != nmTickNothing {
		t.Fatalf("companion there: %v", a)
	}
	other := nmState{Devices: []nmDevice{{Name: "eth1", State: "connected", Connection: "netplan-span"}}}
	k.stage(t, binNmcli, "netplan-span\n", 0, nmArgvProfiles...)
	if a, _ := k.o.tickNM(ctx, other, "eth1", testMAC); a != nmTickReapply {
		t.Fatalf("profile missing: %v", a)
	}
	k.stage(t, binNmcli, "netplan-span\nvedette-span\n", 0, nmArgvProfiles...)
	if a, _ := k.o.tickNM(ctx, other, "eth1", testMAC); a != nmTickUp {
		t.Fatalf("another profile holds the card: %v", a)
	}
	k.stage(t, binNmcli, "", 1, nmArgvProfiles...)
	if _, err := k.o.tickNM(ctx, other, "eth1", testMAC); err == nil {
		t.Fatal("a failed profile read was taken as 'missing'")
	}
}

// A card with no carrier, or one NetworkManager is activating, is left to autoconnect: no "up", nothing for the flap guard.
func TestTickNMLeavesACardThatCannotActivate(t *testing.T) {
	t.Parallel()
	ctx := tctx(t)
	k := newCmdKit(t)
	k.stage(t, binNmcli, "netplan-span\nvedette-span\n", 0, nmArgvProfiles...)
	for _, state := range []string{"unavailable", "connecting (getting IP configuration)", "disconnected"} {
		st := nmState{Devices: []nmDevice{{Name: "eth1", State: state}}}
		if a, err := k.o.tickNM(ctx, st, "eth1", testMAC); err != nil || a != nmTickNothing {
			t.Errorf("%s, no carrier: %v %v", state, a, err)
		}
	}
	put(t, k.root, "sys/class/net/eth1/carrier", "1\n")
	for _, state := range []string{"unavailable", "connecting (getting IP configuration)"} {
		st := nmState{Devices: []nmDevice{{Name: "eth1", State: state}}}
		if a, _ := k.o.tickNM(ctx, st, "eth1", testMAC); a != nmTickNothing {
			t.Errorf("%s with carrier: %v", state, a)
		}
	}
	st := nmState{Devices: []nmDevice{{Name: "eth1", State: "disconnected"}}}
	if a, _ := k.o.tickNM(ctx, st, "eth1", testMAC); a != nmTickUp {
		t.Errorf("disconnected with carrier: %v", a)
	}
}

func TestNmcliAndUdevadmGrammar(t *testing.T) {
	t.Parallel()
	for _, a := range nmcliArgv {
		if err := validateNmcli(a); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	if len(nmcliArgv) != 7 {
		t.Fatalf("%d nmcli lines", len(nmcliArgv))
	}
	for _, a := range [][]string{
		nil, {"connection", "modify", nmProfile, "ipv4.method", "auto"}, {"connection", "up", "netplan-eth0"}, {"connection", "delete", "netplan-eth0"},
		{"connection", "up", nmProfile, "ifname", "eth0"}, {"connection", "up", "Vedette-Span"}, {"-t", "-f", "NAME", "connection", "show", "x"},
		{"-x", "connection", "reload"}, {"connection", "reload", "extra"}, {"connection", "up"}, {"device", "disconnect", "eth0"},
		{"-t", "-g", "ipv4.method", "connection", "show", nmProfile}, {"general", "reload"}, {"connection", "add"},
	} {
		if validateNmcli(a) == nil {
			t.Errorf("accepted %v", a)
		}
	}
	trig := func(mac string) []string {
		return []string{"trigger", "--action=add", "--subsystem-match=net", "--attr-match=address=" + mac}
	}
	for _, a := range [][]string{{"control", "--reload"}, trig(testMAC)} {
		if err := validateUdevadm(a); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	for _, a := range [][]string{
		nil, {"-x", "control", "--reload"}, {"control", "--reload", "-x"}, {"control", "--reload-rules"}, {"control", "--exit"},
		trig("52:54:00:AA:BB:CC"), trig("*"), trig("52:54:00:*"), trig(""), trig("52:54:00:aa:bb"), trig("01:00:5e:00:00:01"), trig("00:00:00:00:00:00"),
		append(trig(testMAC), "-x"), {"trigger", "--action=add", "--subsystem-match=net"}, {"trigger", "--action=remove", "--subsystem-match=net", "--attr-match=address=" + testMAC},
		{"trigger", "--action=add", "--subsystem-match=block", "--attr-match=address=" + testMAC}, {"trigger", "--attr-match=address=" + testMAC, "--action=add", "--subsystem-match=net"},
		{"trigger", "--action=add", "--subsystem-match=net", "--attr-match=name=" + testMAC}, {"test", "/sys/x"}, {"settle"},
	} {
		if validateUdevadm(a) == nil {
			t.Errorf("accepted %v", a)
		}
	}
	// the production runner knows both binaries by the same validators
	for _, c := range []struct {
		bin  string
		args []string
	}{{binNmcli, nmArgvDevices}, {binUdevadm, trig(testMAC)}} {
		if err := ValidateHostArgv("/var/lib/vedette-host", "vedette-core.service", c.bin, c.args); err != nil {
			t.Errorf("%s %v: %v", c.bin, c.args, err)
		}
	}
	if ValidateHostArgv("/var/lib/vedette-host", "vedette-core.service", binNmcli, []string{"connection", "modify"}) == nil {
		t.Error("the production runner accepts nmcli modify")
	}
}

// While the host's profile holds the SPAN card, the tick keeps the card's NetworkManager setting: it creates a missing file (a box
// that set its SPAN card before the setting existed), rewrites a stale one of the host's, leaves an identical one unwritten, runs
// no nmcli, and touches nothing when the keyfile is not the host's or the file of that name is a person's.
func TestTickNMKeepsTheSPANCardsSetting(t *testing.T) {
	t.Parallel()
	ctx := tctx(t)
	k := newCmdKit(t)
	on := nmState{Devices: []nmDevice{{Name: "eth1", State: "connected", Connection: nmProfile}}}
	keep := filepath.Join(k.root, nmConfDir, nmSpanKeepName)
	tick := func() {
		t.Helper()
		if a, err := k.o.tickNM(ctx, on, "eth1", testMAC); err != nil || a != nmTickNothing {
			t.Fatalf("tick %v %v", a, err)
		}
	}
	// no keyfile of the host's (an administrator's own vedette-span, or one NetworkManager migrated): nothing
	tick()
	if _, err := os.Lstat(keep); !os.IsNotExist(err) {
		t.Fatalf("written without the host's keyfile: %v", err)
	}
	put(t, k.root, nmDir+"/"+nmFile, string(renderNMKeyfile(testMAC)))
	tick()
	if b, err := os.ReadFile(keep); err != nil || string(b) != string(renderNMSpanKeep(testMAC)) { //nolint:gosec // a test path
		t.Fatalf("missing file not created: %q %v", b, err)
	}
	put(t, k.root, nmConfDir+"/"+nmSpanKeepName, nmSpanKeepHeader+"\n[device-vedette-span]\nmatch-device=mac:52:54:00:00:00:01\nkeep-configuration=no\n")
	tick()
	if b, _ := os.ReadFile(keep); string(b) != string(renderNMSpanKeep(testMAC)) { //nolint:gosec // a test path
		t.Fatalf("stale file not rewritten: %q", b)
	}
	st0, err := os.Stat(keep)
	if err != nil {
		t.Fatal(err)
	}
	tick()
	if st1, err := os.Stat(keep); err != nil || !os.SameFile(st0, st1) || !st1.ModTime().Equal(st0.ModTime()) {
		t.Fatalf("an identical file was written again: %v", err)
	}
	if c := k.calls(t); len(c) != 0 {
		t.Fatalf("the tick ran %v", c)
	}
	mine := "[device]\nkeep-configuration=no\n"
	put(t, k.root, nmConfDir+"/"+nmSpanKeepName, mine)
	tick()
	if b, _ := os.ReadFile(keep); string(b) != mine { //nolint:gosec // a test path
		t.Fatalf("a person's file changed: %q", b)
	}
}
