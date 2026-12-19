package host_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
	"github.com/knt048/vedette/host/server"
	"github.com/knt048/vedette/host/server/servertest"
)

// The management card on a box whose card ifupdown or NetworkManager holds (management state "tool"): net.apply changes the card in
// that tool through the same confirm window (the trial runs live, no file of /etc changes until net.confirm), the revert brings the
// card back from /etc, the confirm writes the tool's own file with a copy of what it was, and the uninstall gives that file back.

const (
	ifupTrial  = "run/vedette-net/interfaces.trial"
	nmTrial    = "run/vedette-net/nm.trial"
	ifupFile   = "etc/network/interfaces"
	nmKeyfile  = "etc/NetworkManager/system-connections/Wired connection 1.nmconnection"
	nmMemory   = "run/NetworkManager/system-connections/Wired connection 1.nmconnection" // a profile NetworkManager keeps in memory
	nmUUID     = "7c5b8f4e-1b2a-4c3d-9e8f-0a1b2c3d4e5f"
	routeEth0  = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	ifupDHCP   = "source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n# The primary network interface\nallow-hotplug eth0\niface eth0 inet dhcp\n"
	ifupStatic = "source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n# The primary network interface\nallow-hotplug eth0\n" +
		"iface eth0 inet static\n\taddress 192.168.1.60/24\n\tgateway 192.168.1.1\n"
	nmKeepRel      = "etc/NetworkManager/conf.d/90-vedette-mgmt.conf"
	nmKeep         = "/" + nmKeepRel
	netplanCloudNM = "network:\n  version: 2\n  ethernets:\n    eth0:\n      renderer: NetworkManager\n      dhcp4: true\n"
	nmProfileDHCP  = "[connection]\nid=Wired connection 1\nuuid=" + nmUUID + "\ntype=ethernet\n\n[ipv4]\nmethod=auto\n"
)

// toolBox is the fake network of a box a tool sets: eth0 holds what the running settings give it (the trial in /run while a change
// waits, else the tool's file: a static address, or 192.168.1.77/24 by DHCP).
type toolBox struct {
	m interface{ ReadRoot(string) (string, error) }
}

func (b *toolBox) interfaces() ([]ops.HostIface, error) {
	text := ""
	for _, rel := range []string{ifupTrial, nmTrial} {
		if s, err := b.m.ReadRoot(rel); err == nil {
			text = s
		}
	}
	if text == "" {
		ifs, _ := b.m.ReadRoot(ifupFile)
		nm, err := b.m.ReadRoot(nmKeyfile)
		if err != nil {
			nm, _ = b.m.ReadRoot(nmMemory)
		}
		cloud, _ := b.m.ReadRoot("etc/netplan/50-cloud-init.yaml")
		nmPlan, _ := b.m.ReadRoot("etc/netplan/90-NM-" + nmUUID + ".yaml")
		text = ifs + nm + cloud + nmPlan
	}
	var addrs, dyn []netip.Prefix
	for _, a := range addrRE.FindAllString(text, -1) {
		addrs = append(addrs, netip.MustParsePrefix(a))
	}
	if strings.Contains(text, "inet dhcp") || strings.Contains(text, "method=auto") || strings.Contains(text, "ipv4.method\nauto") || strings.Contains(text, "dhcp4: true") {
		lease := netip.MustParsePrefix("192.168.1.77/24")
		addrs, dyn = append(addrs, lease), append(dyn, lease)
	}
	return []ops.HostIface{
		{Name: "lo", Index: 1, Loopback: true, Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		{Name: "eth0", Index: 2, MAC: "02:00:00:00:00:01", Addrs: addrs, Dynamic: dyn},
		{Name: "eth1", Index: 3, MAC: "02:00:00:00:00:02"},
	}, nil
}

type toolEnv struct {
	*sysEnv
	box   *toolBox
	probe *fakeProber
}

// restart stops the host without settling anything and starts a new one on the same state, audit file and fake network.
func (e *toolEnv) restart(t *testing.T) *servertest.Harness {
	t.Helper()
	e.o.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.h.Server.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	timers := &fakeTimers{}
	o2 := e.m.Ops(e.clock.Now, func(_ *ops.Config, d *ops.Deps) {
		d.Interfaces, d.Probe = e.box.interfaces, e.probe
		d.NetPoll, d.NetWait, d.NetRetryGap = time.Millisecond, 30*time.Millisecond, time.Millisecond
		d.AfterFunc = timers.after
		d.FreeBytes = func(string) (uint64, error) { return 100 << 30, nil }
	})
	h2 := servertest.Start(t, o2.Commands(), func(so *server.Options) {
		so.StateDir, so.AuditPath, so.Readers, so.Now, so.WriteGate, so.Resume = e.m.State, e.h.AuditPath, o2.Readers(), e.clock.Now, o2.WriteGate, o2.Resume
	})
	o2.Start(context.Background(), h2.Server)
	t.Cleanup(o2.Close)
	return h2
}

func startTool(t *testing.T, kind string, pre ...func(*toolEnv)) *toolEnv {
	t.Helper()
	box, probe := &toolBox{}, &fakeProber{}
	e := startSys(t, func(_ *ops.Config, d *ops.Deps) {
		d.Interfaces, d.Probe = box.interfaces, probe
		d.NetPoll, d.NetWait, d.NetRetryGap = time.Millisecond, 30*time.Millisecond, time.Millisecond
	})
	box.m = e.m
	physicalCards(e.m)
	e.m.WriteRoot("proc/net/route", routeEth0)
	e.m.WriteRoot("etc/resolv.conf", "nameserver 192.168.1.1\n")
	e.m.RuleText("chronyc", "-N", "^,*,203.0.113.7,2,6,377,12,0.0,0.0,0.0\n", 0, "", "")
	if err := os.WriteFile(filepath.Join(e.m.State, "net-own.json"), []byte(consentV2Text), 0o600); err != nil {
		t.Fatal(err)
	}
	switch kind {
	case "ifupdown":
		e.m.WriteRoot("usr/sbin/ifup", "")
		e.m.WriteRoot(ifupFile, ifupDHCP)
	case "nm", "nm-memory":
		e.m.WriteRoot("proc/731/comm", "NetworkManager\n")
		e.m.WriteRoot("run/NetworkManager/devices/2", "[device]\nmanaged=true\nperm-hw-addr-fake=02:00:00:00:00:01\nconnection-uuid="+nmUUID+"\n")
		if kind == "nm" {
			e.m.WriteRoot(nmKeyfile, nmProfileDHCP)
		} else {
			e.m.WriteRoot(nmMemory, nmProfileDHCP) // Debian's desktop: "Wired connection 1" lives in memory until it is changed
			e.m.WriteRoot("etc/NetworkManager/system-connections/.placeholder", "")
		}
		// nmcli: "connection modify" writes the keyfile as NetworkManager would (and, with the mark modfail, then fails as an nmcli
		// cut off by its deadline would); "connection show" answers from the keyfile, else from the profile in memory.
		key, mem := filepath.Join(e.m.Root, nmKeyfile), filepath.Join(e.m.Root, nmMemory)
		e.m.FakeWithTail("nmcli", `
k='`+key+`'; [ -f "$k" ] || k='`+mem+`'
case "$*" in
"connection modify "*)
  printf '[connection]\nid=Wired connection 1\nuuid=%s\ntype=ethernet\n\n[ipv4]\nmethod=%s\naddress1=%s\ngateway=%s\ndns=%s\n' "$3" "$5" "$7" "$9" "${11}" > '`+key+`'
  [ ! -e '`+e.m.Rec+`/mark.modfail' ] || exit 1 ;;
"-t -g "*" connection show "*)
  m=$(sed -n 's/^method=//p' "$k"); a=$(sed -n 's/^address1=//p' "$k"); g=$(sed -n 's/^gateway=//p' "$k"); d=$(sed -n 's/^dns=//p' "$k")
  ac=yes; [ ! -e '`+e.m.Rec+`/mark.noauto' ] || ac=no
  printf '802-3-ethernet\n%s\n%s\n%s\n%s\n\n\n%s\n%s\n' "$m" "$a" "$g" "$d" "$ac" "$6" ;;
esac`)
	}
	if kind == "nm-netplan" {
		// Ubuntu 26.04: NetworkManager keeps its profiles in netplan. The person's 50-cloud-init.yaml sets eth0 by DHCP; "connection
		// modify" makes NetworkManager write /etc/netplan/90-NM-<uuid>.yaml with only what differs from netplan's defaults (no dhcp4:
		// false); "connection show" answers as netplan merges both files (dhcp4 true from the person's file wins unless the 90-NM
		// file says false).
		e.m.WriteRoot("proc/731/comm", "NetworkManager\n")
		e.m.WriteRoot("usr/sbin/netplan", "#!/bin/sh\n")
		e.m.WriteRoot("run/NetworkManager/devices/2", "[device]\nmanaged=true\nperm-hw-addr-fake=02:00:00:00:00:01\nconnection-uuid="+nmUUID+"\n")
		e.m.WriteRoot("etc/netplan/50-cloud-init.yaml", netplanCloudNM)
		nm, cloud := filepath.Join(e.m.Root, "etc/netplan/90-NM-"+nmUUID+".yaml"), filepath.Join(e.m.Root, "etc/netplan/50-cloud-init.yaml")
		e.m.FakeWithTail("nmcli", `
case "$*" in
"connection modify "*)
  printf 'network:\n  version: 2\n  ethernets:\n    eth0:\n      renderer: NetworkManager\n      match: {}\n      addresses:\n      - "%s"\n      nameservers:\n        addresses:\n        - %s\n      gateway4: %s\n      networkmanager:\n        uuid: "%s"\n        name: "netplan-eth0"\n' "$7" "${11}" "$9" "$3" > '`+nm+`'
  chmod 600 '`+nm+`' ;;
"-t -g "*" connection show "*)
  f='`+nm+`'; m=auto; a=; g=; d=
  if [ -f "$f" ]; then
    a=$(sed -n 's/^      - "\(.*\)"$/\1/p' "$f"); g=$(sed -n 's/^      gateway4: //p' "$f"); d=$(sed -n 's/^        - //p' "$f")
    if grep -q 'dhcp4: false' "$f" || ! grep -q 'dhcp4: true' '`+cloud+`'; then m=manual; fi
  fi
  [ ! -e '`+e.m.Rec+`/mark.stuck' ] || m=auto
  ac=yes; [ ! -e '`+e.m.Rec+`/mark.noauto' ] || ac=no
  printf '802-3-ethernet\n%s\n%s\n%s\n%s\n\n\n%s\n%s\n' "$m" "$a" "$g" "$d" "$ac" "$6" ;;
esac`)
	}
	te := &toolEnv{sysEnv: e, box: box, probe: probe}
	for _, f := range pre {
		f(te)
	}
	e.o.Start(context.Background(), e.h.Server)
	t.Cleanup(e.o.Close)
	return te
}

// toolArgs is a static address change of the card, behind the test network's router 192.168.1.1.
func toolArgs(addr string, dns ...string) api.NetApplyArgs {
	return api.NetApplyArgs{Mgmt: api.NetApplyMgmt{Iface: "eth0", Mode: api.NetModeStatic, Address: addr, Gateway: "192.168.1.1", DNS: dns}, ConfirmTimeoutS: 60}
}

func (e *toolEnv) apply(t *testing.T, args api.NetApplyArgs) api.Run {
	t.Helper()
	run, err := e.h.Client.Run(context.Background(), "net.apply", args, e.id(), "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	return waitStatus(t, e.h, run.RunID, api.StatusAwaitingConfirm)
}

func (e *toolEnv) read(rel string) string {
	s, _ := e.m.ReadRoot(rel)
	return s
}

func (e *toolEnv) noFile(t *testing.T, rel string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(e.m.Root, rel)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("/%s is there: %v", rel, err)
	}
}

func (e *toolEnv) state(t *testing.T) api.NetState {
	t.Helper()
	// GET net runs no program: the first answers are the upkeep's first tick, which runs after the start.
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		st, err := e.h.Client.StateNet(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if m := st.Management; m == nil || m.Reason != api.NetShapeNMProfile || m.Detail != "nmcli" {
			return st
		}
		select {
		case <-deadline.C:
			return st
		case <-tick.C:
		}
	}
}

func (e *toolEnv) given() string {
	b, _ := os.ReadFile(filepath.Join(e.m.State, "net", "given", "index"))
	return string(b)
}

func (e *toolEnv) timer(t *testing.T) *fakeTimer {
	t.Helper()
	eventually(t, "the revert timer", func() bool { return len(e.timers.active()) == 1 })
	return e.timers.active()[0]
}

func callsOf(e *toolEnv, bin string) []string {
	var out []string
	for _, c := range e.m.Calls(bin) {
		out = append(out, strings.Join(c, " "))
	}
	return out
}

// Debian's own installer (ifupdown, DHCP): GET says "tool" with the stanza's settings; a change runs only in /run until confirmed (ifdown
// from /etc, ifup from the trial), the confirm writes the stanza in place with a copy of the file, and the uninstall gives the file
// back byte for byte.
func TestContract_NetTool_IfupdownChangeWaitsThenConfirmWritesTheStanzaAndTheUninstallGivesItBack(t *testing.T) {
	t.Parallel()
	e := startTool(t, "ifupdown")
	st := e.state(t)
	if m := st.Management; m == nil || m.State != api.NetManagementTool || m.Reason != api.NetShapeIfupdown || m.Detail != "eth0" || len(m.Files) != 1 || m.Files[0] != "/etc/network/interfaces" {
		t.Fatalf("management %+v", st.Management)
	}
	if st.Config.Mgmt == nil || st.Config.Mgmt.Iface != "eth0" || st.Config.Mgmt.Mode != api.NetModeDHCP || st.Unmanaged == nil || st.SpanVia != api.NetSpanViaSpan {
		t.Fatalf("config %+v unmanaged %+v span_via %s", st.Config.Mgmt, st.Unmanaged, st.SpanVia)
	}
	if n := len(e.m.Calls("ifup")) + len(e.m.Calls("ifdown")); n != 0 {
		t.Fatalf("the start ran ifupdown %d times", n)
	}
	// /etc/resolv.conf sets the DNS servers (no resolvconf): the address changes, the servers stay as they are.
	run := e.apply(t, toolArgs("192.168.1.60/24", "192.168.1.1"))
	if got := e.read(ifupFile); got != ifupDHCP {
		t.Fatalf("/etc changed before the confirm: %q", got)
	}
	if got := e.read(ifupTrial); !strings.Contains(got, "iface eth0 inet static\n\taddress 192.168.1.60/24\n\tgateway 192.168.1.1\n") {
		t.Fatalf("trial %q", got)
	}
	if got := callsOf(e, "ifdown"); len(got) != 1 || got[0] != "eth0" {
		t.Fatalf("ifdown %v", got)
	}
	if got := callsOf(e, "ifup"); len(got) != 1 || got[0] != "-i /run/vedette-net/interfaces.trial eth0" {
		t.Fatalf("ifup %v", got)
	}
	if got := e.probe.probes(); len(got) != 1 || got[0] != "eth0 192.168.1.60" {
		t.Fatalf("ARP probes %v", got)
	}
	if st := e.state(t); st.Pending == nil || st.Pending.RunID != run.RunID || st.Config.Mgmt == nil || st.Config.Mgmt.Address != "192.168.1.60/24" {
		t.Fatalf("state while waiting: %+v %+v", st.Pending, st.Config.Mgmt)
	}
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	want := strings.Replace(ifupDHCP, "iface eth0 inet dhcp\n", "iface eth0 inet static\n\taddress 192.168.1.60/24\n\tgateway 192.168.1.1\n", 1)
	if got := e.read(ifupFile); got != want {
		t.Fatalf("the stanza after the confirm:\n%s", got)
	}
	e.noFile(t, ifupTrial)
	if len(e.m.Calls("ifup")) != 1 || len(e.m.Calls("ifdown")) != 1 {
		t.Fatal("the confirm ran ifupdown: the running settings do not change")
	}
	if got := e.given(); !strings.HasSuffix(got, " 644 /etc/network/interfaces\n") && !strings.HasSuffix(got, " 600 /etc/network/interfaces\n") {
		t.Fatalf("the given list %q", got)
	}
	if st := e.state(t); st.Pending != nil || st.Config.Mgmt.Address != "192.168.1.60/24" || st.Management.State != api.NetManagementTool || st.Management.Changed != nil {
		t.Fatalf("state after the confirm: %+v %+v %+v", st.Pending, st.Config.Mgmt, st.Management)
	}
	// A second change keeps the copy of the first bytes: the uninstall still gives back the installer's file.
	run = e.apply(t, toolArgs("192.168.1.61/24", "192.168.1.1"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := e.read(ifupFile); !strings.Contains(got, "address 192.168.1.61/24") {
		t.Fatalf("second change %q", got)
	}
	if got := callsOf(e, "ifdown"); len(got) != 2 || got[1] != "eth0" {
		t.Fatalf("the second change did not take the card down from the confirmed stanza: %v", got)
	}
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read(ifupFile); got != ifupDHCP {
		t.Fatalf("the uninstall did not give the file back:\n%s", got)
	}
	if e.given() != "" {
		t.Fatalf("the given list stayed: %q", e.given())
	}
	if len(e.m.Calls("ifup")) != 2 {
		t.Fatal("the uninstall ran ifup: nothing is applied, the box takes the file at its next restart")
	}
}

// The timer and net.revert bring the card back from /etc: ifdown with the trial (as it came up), ifup from /etc; nothing of /etc
// changes, nothing is recorded, and the lock is free again.
func TestContract_NetTool_IfupdownTimerAndRevertBringTheCardBackFromEtc(t *testing.T) {
	t.Parallel()
	e := startTool(t, "ifupdown")
	run := e.apply(t, toolArgs("192.168.1.60/24", "192.168.1.1"))
	tm := e.timer(t)
	if tm.d != 60*time.Second {
		t.Fatalf("timer %s", tm.d)
	}
	tm.fire()
	done := waitStatus(t, e.h, run.RunID, api.StatusReverted)
	if done.Error == nil || done.Error.Code != api.CodeNotConfirmed {
		t.Fatalf("run %+v", done)
	}
	if got := callsOf(e, "ifdown"); len(got) != 2 || got[1] != "--force -i /run/vedette-net/interfaces.trial eth0" {
		t.Fatalf("ifdown %v", got)
	}
	if got := callsOf(e, "ifup"); len(got) != 2 || got[1] != "eth0" {
		t.Fatalf("ifup %v", got)
	}
	e.noFile(t, ifupTrial)
	if e.read(ifupFile) != ifupDHCP || e.given() != "" {
		t.Fatalf("/etc or the record changed: %q %q", e.read(ifupFile), e.given())
	}
	if _, err := os.Lstat(filepath.Join(e.m.State, "net", "pending.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending.json: %v", err)
	}
	run = e.apply(t, toolArgs("192.168.1.60/24", "192.168.1.1"))
	e.ok(t, "net.revert", api.NetRunArgs{RunID: run.RunID})
	if done := waitStatus(t, e.h, run.RunID, api.StatusReverted); done.Error == nil || done.Error.Code != api.CodeCancelled {
		t.Fatalf("run %+v", done)
	}
	if e.read(ifupFile) != ifupDHCP {
		t.Fatal("the revert changed /etc")
	}
}

// A check that fails reverts at once; a DNS change that no hook would apply is refused before anything runs; so is a change of
// another card.
func TestContract_NetTool_IfupdownRefusalsAndAFailedCheck(t *testing.T) {
	t.Parallel()
	e := startTool(t, "ifupdown")
	e.refused(t, "net.apply", toolArgs("192.168.1.60/24", "9.9.9.9"), http.StatusPreconditionFailed, api.CodeDNSNotSettable)
	e.refused(t, "net.apply", api.NetApplyArgs{Mgmt: api.NetApplyMgmt{Iface: "eth1", Mode: api.NetModeDHCP}}, http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
	if len(e.m.Calls("ifup"))+len(e.m.Calls("ifdown")) != 0 {
		t.Fatal("a refused change ran ifupdown")
	}
	e.probe.set(func(p *fakeProber) { p.gwErrFor = map[string]error{"192.168.1.60": errors.New("no answer")} })
	e.final(t, "net.apply", toolArgs("192.168.1.60/24", "192.168.1.1"), api.StatusReverted, api.CodeConnectivityCheckFail)
	if got := callsOf(e, "ifup"); len(got) != 2 || got[1] != "eth0" {
		t.Fatalf("ifup %v", got)
	}
	e.noFile(t, ifupTrial)
	if e.read(ifupFile) != ifupDHCP {
		t.Fatal("/etc changed")
	}
	// A hook that applies dns-nameservers (resolvconf, with its program) makes the DNS servers part of the change.
	e.probe.set(func(p *fakeProber) { p.gwErrFor = nil })
	e.m.WriteRoot("etc/network/if-up.d/000resolvconf", "#!/bin/sh\n")
	e.m.WriteRoot("usr/sbin/resolvconf", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(e.m.Root, "usr/sbin/resolvconf"), 0o755); err != nil { //nolint:gosec // a fake program
		t.Fatal(err)
	}
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := e.read(ifupFile); !strings.Contains(got, "\tdns-nameservers 9.9.9.9\n") {
		t.Fatalf("stanza %q", got)
	}
}

// The box restarts inside the window: /run is empty and the boot id new, so the old stanza is what runs; the run ends reverted by the
// reboot with no ifupdown call. A host that crashes inside the window and starts after revert_at brings the card back at start.
func TestContract_NetTool_IfupdownARebootOrACrashInsideTheWindow(t *testing.T) {
	t.Parallel()
	for _, reboot := range []bool{true, false} {
		e := startTool(t, "ifupdown")
		run := e.apply(t, toolArgs("192.168.1.60/24", "192.168.1.1"))
		if reboot {
			e.m.RemoveRoot(ifupTrial)
			e.m.SetBootID(boot2)
		} else {
			e.clock.Advance(2 * time.Minute)
		}
		calls := len(e.m.Calls("ifup"))
		h2 := e.restart(t)
		want := api.CodeRevertedByReboot
		if !reboot {
			want = api.CodeNotConfirmed
		}
		done := waitStatus(t, h2, run.RunID, api.StatusReverted)
		if done.Error == nil || done.Error.Code != want {
			t.Fatalf("reboot %v: run %+v", reboot, done)
		}
		up := e.m.Calls("ifup")[calls:]
		if reboot && len(up) != 0 {
			t.Fatalf("ifup ran after a reboot: %v", up)
		}
		if !reboot && (len(up) != 1 || strings.Join(up[0], " ") != "eth0") {
			t.Fatalf("the start did not bring the card back: %v", up)
		}
		if e.read(ifupFile) != ifupDHCP {
			t.Fatal("/etc changed")
		}
	}
}

// NetworkManager (a desktop): the trial applies the settings to the device only, the revert applies the profile on disk again, the
// confirm writes the profile through nmcli with a copy of every file that changed, and the uninstall gives them back.
func TestContract_NetTool_NetworkManagerChangeRevertConfirmAndGiveBack(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm")
	st := e.state(t)
	if m := st.Management; m == nil || m.State != api.NetManagementTool || m.Reason != api.NetShapeNetworkManager || m.Detail != "eth0" {
		t.Fatalf("management %+v", st.Management)
	}
	if st.Config.Mgmt == nil || st.Config.Mgmt.Mode != api.NetModeDHCP {
		t.Fatalf("config %+v", st.Config.Mgmt)
	}
	for _, c := range e.m.AllCalls() {
		if writeArgv(c) {
			t.Fatalf("the start ran %s", c)
		}
	}
	modify := "device modify eth0 ipv4.method manual ipv4.addresses 192.168.1.60/24 ipv4.gateway 192.168.1.1 ipv4.dns 9.9.9.9 ipv4.dns-search "
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	if !strings.Contains(strings.Join(callsOf(e, "nmcli"), "\n"), modify) {
		t.Fatalf("nmcli %v", callsOf(e, "nmcli"))
	}
	if e.read(nmKeyfile) != nmProfileDHCP {
		t.Fatal("the profile changed before the confirm")
	}
	e.ok(t, "net.revert", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusReverted)
	if got := callsOf(e, "nmcli"); got[len(got)-1] != "device reapply eth0" {
		t.Fatalf("the revert did not apply the profile again: %v", got)
	}
	e.noFile(t, nmTrial)
	run = e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := strings.Join(callsOf(e, "nmcli"), "\n"); !strings.Contains(got, "connection modify "+nmUUID+" ipv4.method manual ipv4.addresses 192.168.1.60/24") {
		t.Fatalf("nmcli %s", got)
	}
	if got := e.read(nmKeyfile); !strings.Contains(got, "address1=192.168.1.60/24") {
		t.Fatalf("profile %q", got)
	}
	// the profile, and the host's setting that NetworkManager sets the card up from it at every start (that card only)
	if got := e.given(); !strings.Contains(got, " /etc/NetworkManager/system-connections/Wired connection 1.nmconnection\n") ||
		!strings.Contains(got, " - 644 "+nmKeep+"\n") || strings.Count(got, "\n") != 2 {
		t.Fatalf("the given list %q", got)
	}
	if got := e.read(nmKeepRel); !strings.Contains(got, "[device-vedette-mgmt]\nmatch-device=interface-name:eth0\nkeep-configuration=no\n") ||
		!strings.HasPrefix(got, "# Written by vedette-host.") {
		t.Fatalf("keep file %q", got)
	}
	if st := e.state(t); st.Config.Mgmt == nil || st.Config.Mgmt.Address != "192.168.1.60/24" || st.Management.Changed != nil {
		t.Fatalf("state after the confirm %+v %+v", st.Config.Mgmt, st.Management)
	}
	// a second confirm keeps one item for the file
	run = e.apply(t, toolArgs("192.168.1.61/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := e.given(); strings.Count(got, nmKeep) != 1 || strings.Count(got, "\n") != 2 {
		t.Fatalf("the given list after a second confirm %q", got)
	}
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read(nmKeyfile); got != nmProfileDHCP {
		t.Fatalf("the uninstall did not give the profile back: %q", got)
	}
	e.noFile(t, nmKeepRel)
	// NetworkManager is not told: it does not watch its files, the running connection stays until the next restart
	for _, c := range callsOf(e, "nmcli") {
		if strings.Contains(c, "reload") {
			t.Fatalf("the uninstall reloaded NetworkManager: %q", c)
		}
	}
}

// The leave marker wins over every tool: state left, every change refused, nothing runs.
func TestContract_NetTool_TheLeaveMarkerWins(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"ifupdown", "nm"} {
		e := startTool(t, kind, func(e *toolEnv) { e.m.WriteRoot(leaveMarker, "") })
		if st := e.state(t); st.Management == nil || st.Management.State != api.NetManagementLeft {
			t.Fatalf("%s: %+v", kind, st.Management)
		}
		e.refused(t, "net.apply", toolArgs("192.168.1.60/24", "192.168.1.1"), http.StatusPreconditionFailed, api.CodeNetBackendUnsupported)
		for _, c := range e.m.AllCalls() {
			if writeArgv(c) {
				t.Fatalf("%s: %s ran", kind, c)
			}
		}
	}
}

// Debian's desktop keeps "Wired connection 1" in memory: the confirm makes NetworkManager write a keyfile; the uninstall removes it
// (the box takes its auto-default profile again at its next restart) and does not reload NetworkManager, which would drop the
// running connection whose file went and cut the session that runs the uninstall.
func TestContract_NetTool_NetworkManagerGiveBackOfACreatedProfileLeavesTheRunningConnection(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm-memory")
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := e.given(); !strings.HasPrefix(strings.SplitN(got, " ", 3)[1], "-") {
		t.Fatalf("the created keyfile is not recorded as created: %q", got)
	}
	calls := len(e.m.Calls("nmcli"))
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.noFile(t, nmKeyfile)
	if got := e.m.Calls("nmcli")[calls:]; len(got) != 0 {
		t.Fatalf("the uninstall ran nmcli: %v", got)
	}
}

// nmcli connection modify that fails after NetworkManager wrote the profile (cut off by its deadline): the files decide; the change
// is confirmed and recorded for the give-back, never reverted to a profile that already holds it and lost from the record.
func TestContract_NetTool_NetworkManagerModifyThatFailsAfterTheWriteIsRecorded(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm")
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.m.Mark("modfail", true)
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := e.given(); !strings.Contains(got, " /etc/NetworkManager/system-connections/Wired connection 1.nmconnection\n") {
		t.Fatalf("the written profile is not recorded: %q", got)
	}
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read(nmKeyfile); got != nmProfileDHCP {
		t.Fatalf("not given back: %q", got)
	}
}

// A trial ifup that fails half way: the revert takes the card down with --force (what the trial left goes) and up from /etc.
func TestContract_NetTool_IfupdownAFailedTrialIsTakenDownForced(t *testing.T) {
	t.Parallel()
	e := startTool(t, "ifupdown", func(e *toolEnv) {
		e.m.RuleText("ifup", "-i /run/vedette-net/interfaces.trial", "ifup: hook failed\n", 1, "", "")
	})
	e.final(t, "net.apply", toolArgs("192.168.1.60/24", "192.168.1.1"), api.StatusReverted, api.CodeNetplanApplyFailed)
	if got := callsOf(e, "ifdown"); len(got) != 2 || got[1] != "--force -i /run/vedette-net/interfaces.trial eth0" {
		t.Fatalf("ifdown %v", got)
	}
	if got := callsOf(e, "ifup"); len(got) != 2 || got[1] != "eth0" {
		t.Fatalf("ifup %v", got)
	}
	e.noFile(t, ifupTrial)
}

// The uninstall inside the confirm window reverts the change first (the host that would have reverted it is gone for good): the card
// back from /etc, the trial and the note gone, nothing given back that was never written.
func TestContract_NetTool_AnUninstallInsideTheWindowRevertsTheChange(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"ifupdown", "nm"} {
		e := startTool(t, kind)
		e.apply(t, toolArgs("192.168.1.60/24", "192.168.1.1"))
		if err := e.o.ReleaseNetwork(context.Background()); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if kind == "ifupdown" {
			if got := callsOf(e, "ifdown"); len(got) != 2 || got[1] != "--force -i /run/vedette-net/interfaces.trial eth0" {
				t.Fatalf("ifdown %v", got)
			}
			if got := callsOf(e, "ifup"); len(got) != 2 || got[1] != "eth0" {
				t.Fatalf("ifup %v", got)
			}
			e.noFile(t, ifupTrial)
			if e.read(ifupFile) != ifupDHCP {
				t.Fatal("/etc changed")
			}
		} else {
			if got := callsOf(e, "nmcli"); !strings.Contains(strings.Join(got, "\n"), "device reapply eth0") {
				t.Fatalf("nmcli %v", got)
			}
			e.noFile(t, nmTrial)
			if e.read(nmKeyfile) != nmProfileDHCP {
				t.Fatal("the profile changed")
			}
		}
		if _, err := os.Lstat(filepath.Join(e.m.State, "net", "pending.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: pending.json stayed: %v", kind, err)
		}
	}
}

// The uninstall's revert when /etc's settings do not come up (ifup of the stanza fails: no DHCP answer in time): the card takes the
// trial's settings back, so it keeps an address until the next restart runs /etc. It is never left with none.
func TestContract_NetTool_AnUninstallWhoseRevertCannotBringEtcUpKeepsTheTrial(t *testing.T) {
	t.Parallel()
	e := startTool(t, "ifupdown", func(e *toolEnv) {
		e.m.RuleText("ifup", "-i /run/vedette-net/interfaces.trial eth0", "", 0, "", "")
		e.m.RuleText("ifup", "eth0", "ifup: no lease\n", 1, "", "")
	})
	e.apply(t, toolArgs("192.168.1.60/24", "192.168.1.1"))
	if err := e.o.ReleaseNetwork(context.Background()); err == nil {
		t.Fatal("no error for a revert that did not bring /etc up")
	}
	up := callsOf(e, "ifup")
	if len(up) != 3 || up[1] != "eth0" || up[2] != "-i /run/vedette-net/interfaces.trial eth0" {
		t.Fatalf("ifup %v", up)
	}
	if got := callsOf(e, "ifdown"); got[len(got)-1] != "--force -i /run/vedette-net/interfaces.trial eth0" {
		t.Fatalf("ifdown %v", got)
	}
	if e.read(ifupTrial) == "" || e.read(ifupFile) != ifupDHCP {
		t.Fatal("the trial must stay for the restart, /etc as it was")
	}
}

// A cut-off nmcli connection modify whose write NetworkManager lands only after the confirm gave up: the snapshot stays, so the
// uninstall still records the late write and gives the profile back as it was.
func TestContract_NetTool_NetworkManagerALateWriteIsStillGivenBack(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm")
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.m.RuleText("nmcli", "connection modify", "", 1, "", "") // nmcli cut off, nothing written yet
	e.final(t, "net.confirm", api.NetRunArgs{RunID: run.RunID}, api.StatusFailed, api.CodeConfirmFailed)
	if _, err := os.Stat(filepath.Join(e.m.State, "net", "nm-before.json")); err != nil {
		t.Fatalf("the snapshot went: %v", err)
	}
	// NetworkManager's write lands now
	e.m.WriteRoot(nmKeyfile, "[connection]\nid=Wired connection 1\nuuid="+nmUUID+"\ntype=ethernet\n\n[ipv4]\nmethod=manual\naddress1=192.168.1.60/24\n")
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read(nmKeyfile); got != nmProfileDHCP {
		t.Fatalf("the late write was not given back: %q", got)
	}
}

// A hook only counts when it acts: Debian 13's ifupdown ships if-up.d/resolved, which does nothing unless systemd-resolved runs, and
// a resolvconf hook does nothing without the resolvconf program. Without one that acts /etc/resolv.conf sets the DNS servers: the
// state shows its servers for a static stanza that names none, says so (dns_fixed), and a change of the servers is refused.
func TestContract_NetTool_IfupdownDNSIsFixedUnlessAResolverHookActs(t *testing.T) {
	t.Parallel()
	e := startTool(t, "ifupdown", func(e *toolEnv) {
		e.m.WriteRoot(ifupFile, ifupStatic)
		e.m.WriteRoot("etc/network/if-up.d/resolved", "#!/bin/sh\n")
		e.m.WriteRoot("etc/network/if-up.d/000resolvconf", "#!/bin/sh\n")
	})
	fixed := func(want bool) {
		t.Helper()
		st := e.state(t)
		if st.Management == nil || st.Management.State != api.NetManagementTool || st.Management.DNSFixed != want {
			t.Fatalf("management %+v, want dns_fixed %v", st.Management, want)
		}
		if want && (st.Config.Mgmt == nil || len(st.Config.Mgmt.DNS) != 1 || st.Config.Mgmt.DNS[0] != "192.168.1.1") {
			t.Fatalf("config %+v: the servers of /etc/resolv.conf", st.Config.Mgmt)
		}
	}
	fixed(true)
	e.refused(t, "net.apply", toolArgs("192.168.1.61/24", "9.9.9.9"), http.StatusPreconditionFailed, api.CodeDNSNotSettable)
	e.m.WriteRoot("proc/812/comm", "systemd-resolve\n")
	fixed(false)
	e.m.RemoveRoot("proc/812/comm")
	fixed(true)
	e.m.WriteRoot("usr/sbin/resolvconf", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(e.m.Root, "usr/sbin/resolvconf"), 0o755); err != nil { //nolint:gosec // a fake program
		t.Fatal(err)
	}
	fixed(false)
}

// Debian's dhcpcd empties /etc/resolv.conf when ifdown stops it, and on a box where that file sets the DNS servers nothing writes it
// again: the trial, the revert and the uninstall's revert put back the copy from before the trial whenever they leave it without a
// server, so the box keeps resolving names after a confirm and after a restart. A file a DHCP lease wrote is left as it is.
func TestContract_NetTool_IfupdownADHCPClientThatEmptiesResolvConfKeepsTheBoxResolving(t *testing.T) {
	t.Parallel()
	e := startTool(t, "ifupdown", func(e *toolEnv) {
		rc, etc := filepath.Join(e.m.Root, "etc/resolv.conf"), filepath.Join(e.m.Root, ifupFile)
		// ifdown of a DHCP stanza runs dhcpcd -k; ifup of one writes the lease's server
		pick := `f='` + etc + `'; for a in "$@"; do case "$a" in /run/*) f='` + e.m.Root + `'"$a" ;; esac; done; grep -q 'inet dhcp' "$f" || exit 0`
		e.m.FakeWithTail("ifdown", pick+"\nprintf '# Generated by dhcpcd\\n' >'"+rc+"'")
		e.m.FakeWithTail("ifup", pick+"\nprintf '# Generated by dhcpcd from eth0.dhcp\\nnameserver 192.168.1.1\\n' >'"+rc+"'")
	})
	const before, lease = "nameserver 192.168.1.1\n", "# Generated by dhcpcd from eth0.dhcp\nnameserver 192.168.1.1\n"
	keep := "run/vedette-net/resolv.conf.before"
	// DHCP -> static, the DNS servers kept (none named): the trial's ifdown emptied the file, the copy went back
	run := e.apply(t, toolArgs("192.168.1.60/24"))
	if got := e.read("etc/resolv.conf"); got != before {
		t.Fatalf("resolv.conf in the window %q", got)
	}
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := e.read("etc/resolv.conf"); got != before {
		t.Fatalf("resolv.conf after the confirm %q", got)
	}
	e.noFile(t, keep)
	// static -> DHCP: the lease's file stays; the revert's ifdown empties it and the copy from before the trial goes back
	run = e.apply(t, api.NetApplyArgs{Mgmt: api.NetApplyMgmt{Iface: "eth0", Mode: api.NetModeDHCP}, ConfirmTimeoutS: 60})
	if got := e.read("etc/resolv.conf"); got != lease {
		t.Fatalf("resolv.conf with the DHCP trial %q", got)
	}
	e.ok(t, "net.revert", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusReverted)
	if got := e.read("etc/resolv.conf"); got != before {
		t.Fatalf("resolv.conf after the revert %q", got)
	}
	e.noFile(t, keep)
	// the same at the uninstall's revert
	e.apply(t, api.NetApplyArgs{Mgmt: api.NetApplyMgmt{Iface: "eth0", Mode: api.NetModeDHCP}, ConfirmTimeoutS: 60})
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read("etc/resolv.conf"); got != before {
		t.Fatalf("resolv.conf after the uninstall %q", got)
	}
	e.noFile(t, keep)
}

// Ubuntu 26.04 (NetworkManager 1.54, netplan 1.2): the confirm's netplan file names the static address but not dhcp4: false, and the
// person's file keeps dhcp4: true, so NetworkManager reads the profile back as DHCP with an address and the box would come up by DHCP
// at its next start. The host reads the profile back, makes its netplan file state dhcp4: false, renders netplan again and reloads
// NetworkManager: the profile holds the static address, the box stays changeable, and the uninstall still removes the file it made.
func TestContract_NetTool_NetworkManagerInNetplanKeepsTheConfirmedStaticAddress(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm-netplan")
	if st := e.state(t); st.Management == nil || st.Management.State != api.NetManagementTool || st.Management.Reason != api.NetShapeNetworkManager {
		t.Fatalf("management %+v", st.Management)
	}
	nmYAML := "etc/netplan/90-NM-" + nmUUID + ".yaml"
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if got := e.read(nmYAML); !strings.Contains(got, "dhcp4: false") || !strings.Contains(got, "192.168.1.60/24") || !strings.Contains(got, nmUUID) {
		t.Fatalf("the netplan file the confirm wrote %q", got)
	}
	nmcli := strings.Join(callsOf(e, "nmcli"), "\n")
	if !strings.Contains(nmcli, "connection reload") || len(e.m.Calls("netplan")) == 0 || strings.Join(e.m.Calls("netplan")[0], " ") != "generate" {
		t.Fatalf("netplan %v nmcli %s", e.m.Calls("netplan"), nmcli)
	}
	st := e.state(t)
	if st.Management == nil || st.Management.State != api.NetManagementTool || st.Config.Mgmt == nil || st.Config.Mgmt.Mode != api.NetModeStatic || st.Config.Mgmt.Address != "192.168.1.60/24" {
		t.Fatalf("after the confirm: %+v %+v", st.Management, st.Config.Mgmt)
	}
	if got := e.given(); !strings.Contains(got, " /"+nmYAML+"\n") || !strings.Contains(got, nmKeep) || !strings.Contains(e.read(nmKeepRel), "interface-name:eth0") {
		t.Fatalf("the given list %q", got)
	}
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.noFile(t, nmYAML)
	e.noFile(t, nmKeepRel)
	if e.read("etc/netplan/50-cloud-init.yaml") != netplanCloudNM {
		t.Fatal("the person's netplan file changed")
	}
}

// A profile that still does not hold the settings after the host stated the mode: the confirm puts the file it wrote back (the
// person's own file is untouched), NetworkManager reads its files again, and the change is reverted to the profile on disk, never
// kept as a confirmed change the box would lose at its next start.
func TestContract_NetTool_NetworkManagerAProfileThatDoesNotHoldTheSettingsIsReverted(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm-netplan")
	e.m.Mark("stuck", true)
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	if _, err := e.h.Client.Run(context.Background(), "net.confirm", api.NetRunArgs{RunID: run.RunID}, e.id(), "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	if done := waitStatus(t, e.h, run.RunID, api.StatusReverted); done.Error == nil || done.Error.Code != api.CodeConfirmFailed {
		t.Fatalf("run %+v %+v", done, done.Error)
	}
	e.noFile(t, "etc/netplan/90-NM-"+nmUUID+".yaml")
	e.noFile(t, nmKeepRel) // a failed confirm writes no setting for the card
	if e.given() != "" || e.read("etc/netplan/50-cloud-init.yaml") != netplanCloudNM {
		t.Fatalf("given %q", e.given())
	}
	if got := callsOf(e, "nmcli"); got[len(got)-1] != "device reapply eth0" {
		t.Fatalf("nmcli %v", got)
	}
}

// A second change whose profile does not hold the settings goes back to the first change, not to the box's own settings: the
// netplan file keeps the bytes the first confirm left, its record for the uninstall stays, the card is back on the first change's
// address (the run ends confirm_failed, not revert_failed), and the uninstall still gives the file back.
func TestContract_NetTool_NetworkManagerASecondChangeThatDoesNotHoldGoesBackToTheFirst(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm-netplan")
	nmYAML := "etc/netplan/90-NM-" + nmUUID + ".yaml"
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	first, given := e.read(nmYAML), e.given()
	if !strings.Contains(first, "dhcp4: false") || !strings.Contains(given, " /"+nmYAML+"\n") {
		t.Fatalf("after the first confirm: %q %q", first, given)
	}
	run = e.apply(t, toolArgs("192.168.1.61/24", "9.9.9.9"))
	e.m.Mark("stuck", true) // from the second confirm's write on, the profile reads back as DHCP with an address
	if _, err := e.h.Client.Run(context.Background(), "net.confirm", api.NetRunArgs{RunID: run.RunID}, e.id(), "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	if done := waitStatus(t, e.h, run.RunID, api.StatusReverted); done.Error == nil || done.Error.Code != api.CodeConfirmFailed {
		t.Fatalf("run %+v %+v", done, done.Error)
	}
	if got := e.read(nmYAML); got != first {
		t.Fatalf("the netplan file is not the first change's: %q", got)
	}
	if got := e.given(); got != given {
		t.Fatalf("the record of the first change changed: %q, was %q", got, given)
	}
	// the revert applied the profile on disk again: the first change's static address
	if got := callsOf(e, "nmcli"); got[len(got)-1] != "device reapply eth0" {
		t.Fatalf("nmcli %v", got)
	}
	ifs, _ := e.box.interfaces()
	if a := fmt.Sprint(ifs[1].Addrs); !strings.Contains(a, "192.168.1.60/24") || strings.Contains(a, "192.168.1.61") {
		t.Fatalf("eth0 %s", a)
	}
	if err := e.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.noFile(t, nmYAML)
}

// A profile that does not connect by itself (connection.autoconnect no): NetworkManager would leave the card down at its start once
// told not to keep what the start-up set, so the confirm writes no setting for the card (audited nm_keep_skipped) and the box keeps
// the behaviour it had; the change itself is confirmed.
func TestContract_NetTool_NetworkManagerAProfileThatDoesNotAutoconnectGetsNoSetting(t *testing.T) {
	t.Parallel()
	e := startTool(t, "nm-netplan")
	e.m.Mark("noauto", true)
	run := e.apply(t, toolArgs("192.168.1.60/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	e.noFile(t, nmKeepRel)
	if got := e.given(); strings.Contains(got, nmKeep) || !strings.Contains(got, "/etc/netplan/90-NM-"+nmUUID+".yaml") {
		t.Fatalf("the given list %q", got)
	}
	// it connects by itself again: the next confirm writes the setting
	e.m.Mark("noauto", false)
	run = e.apply(t, toolArgs("192.168.1.61/24", "9.9.9.9"))
	e.ok(t, "net.confirm", api.NetRunArgs{RunID: run.RunID})
	waitStatus(t, e.h, run.RunID, api.StatusSucceeded)
	if !strings.Contains(e.read(nmKeepRel), "interface-name:eth0") {
		t.Fatal("no setting after a confirm of a profile that connects by itself")
	}
}
