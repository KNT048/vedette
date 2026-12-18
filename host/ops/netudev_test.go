package ops

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUdevRuleIsTheSpecText(t *testing.T) {
	t.Parallel()
	want := udevHeader + "\n" +
		`SUBSYSTEM=="net", ACTION=="add", DRIVERS=="?*", ATTR{type}=="1", ATTR{address}=="52:54:00:aa:bb:cc", SYSCTL{net.ipv6.conf.%k.disable_ipv6}="1", RUN+="/usr/sbin/ip link set dev %k up"` + "\n"
	if got := string(renderUdevRules([]string{testMAC})); got != want {
		t.Fatalf("rule:\n%s\nwant:\n%s", got, want)
	}
}

func TestApplyUdevWritesReloadsTriggersAndIsIdempotent(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	ctx := tctx(t)
	if err := k.o.applyUdev(ctx, []string{testMAC2, testMAC, testMAC}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(k.root, udevDir, udevName))
	if err != nil || string(b) != string(renderUdevRules([]string{testMAC, testMAC2})) {
		t.Fatalf("file %q %v", b, err)
	}
	want := "udevadm control --reload\n" +
		"udevadm trigger --action=add --subsystem-match=net --attr-match=address=" + testMAC + "\n" +
		"udevadm trigger --action=add --subsystem-match=net --attr-match=address=" + testMAC2
	if got := strings.Join(k.calls(t), "\n"); got != want {
		t.Fatalf("calls:\n%s", got)
	}
	k.clearCalls(t)
	if err := k.o.applyUdev(ctx, []string{testMAC, testMAC2}); err != nil || len(k.calls(t)) != 0 {
		t.Fatalf("a rule already right ran %v (%v)", k.calls(t), err)
	}
}

func TestApplyUdevRefusesWhatItCannotMatch(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	ctx := tctx(t)
	for name, macs := range map[string][]string{
		"upper case":  {"52:54:00:AA:BB:CC"},
		"glob":        {"52:54:00:*"},
		"multicast":   {"01:00:5e:00:00:01"},
		"five cards":  {"52:54:00:00:00:01", "52:54:00:00:00:02", "52:54:00:00:00:03", "52:54:00:00:00:04", "52:54:00:00:00:06"},
		"a newline":   {testMAC + "\nRUN+=\"x\""},
		"a quote":     {testMAC + `"`},
		"empty entry": {""},
	} {
		if err := k.o.applyUdev(ctx, macs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(filepath.Join(k.root, udevDir, udevName)); err == nil {
		t.Fatal("a refused list wrote the file")
	}
}

func TestApplyUdevFailureIsAnError(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	k.stage(t, binUdevadm, "", 1, "control", "--reload")
	if err := k.o.applyUdev(tctx(t), []string{testMAC}); err == nil {
		t.Fatal("a failed reload was ignored")
	}
}

func TestRemoveUdevOnlyTheHostsFile(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	ctx := tctx(t)
	if err := k.o.removeUdev(ctx); err != nil || len(k.calls(t)) != 0 {
		t.Fatalf("absent: %v %v", err, k.calls(t))
	}
	put(t, k.root, udevDir+"/"+udevName, "# a person's rule\n")
	if err := k.o.removeUdev(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(k.root, udevDir, udevName)); err != nil {
		t.Fatal("a person's file was removed")
	}
	if err := k.o.applyUdev(ctx, []string{testMAC}); err == nil {
		t.Log("an edited rule file is rewritten by the owner of the file; the caller decides on consent")
	}
	k.clearCalls(t)
	if err := k.o.removeUdev(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(k.root, udevDir, udevName)); err == nil {
		t.Fatal("the host's file stayed")
	}
	if got := strings.Join(k.calls(t), "\n"); got != "udevadm control --reload" {
		t.Fatalf("calls %q", got)
	}
	if err := k.o.applyUdev(ctx, nil); err != nil { // an empty list is a removal
		t.Fatal(err)
	}
}

func TestUdevEffectCheck(t *testing.T) {
	t.Parallel()
	k := newCmdKit(t)
	k.card(t, "eth1", "0x1003", "1")
	if err := k.o.checkUdevEffect("eth1"); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(){
		"down":    func() { k.card(t, "eth1", "0x1002", "1") },
		"ipv6 on": func() { k.card(t, "eth1", "0x1003", "0") },
		"has v4": func() {
			k.card(t, "eth1", "0x1003", "1")
			k.addrs = []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}
		},
		"has linklocal": func() { k.addrs = []netip.Prefix{netip.MustParsePrefix("fe80::1/64")} },
		"unknown card":  func() { k.addrs = nil },
	} {
		mut()
		card := "eth1"
		if name == "unknown card" {
			card = "eth9"
		}
		if err := k.o.checkUdevEffect(card); !errors.Is(err, errRuleIneffective) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
