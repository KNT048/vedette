package ops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The six cells of the lab on Debian 13 (ifupdown 0.8.44), texts as measured; the card is enp0s3, the management card enp0s2.
const (
	labCell1 = "# lab cell 1: card stanza (3 options) BEFORE management\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n" +
		"auto enp0s3\niface enp0s3 inet dhcp\n    pre-up /bin/true\n    post-up /bin/true\n    metric 100\n\nallow-hotplug enp0s2\niface enp0s2 inet dhcp\n"
	labCell1Taken = "# lab cell 1: card stanza (3 options) BEFORE management\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n" +
		"#vedette-taken# auto enp0s3\n#vedette-taken# iface enp0s3 inet dhcp\n#vedette-taken#     pre-up /bin/true\n#vedette-taken#     post-up /bin/true\n" +
		"#vedette-taken#     metric 100\n\nallow-hotplug enp0s2\niface enp0s2 inet dhcp\n"
	labCell2 = "# lab cell 2: card stanza (3 options) AFTER management\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n" +
		"allow-hotplug enp0s2\niface enp0s2 inet dhcp\n\nauto enp0s3\niface enp0s3 inet dhcp\n    pre-up /bin/true\n    post-up /bin/true\n    metric 100\n"
	labCell3 = "# lab cell 3: option lines with backslash continuation, card BEFORE management\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n" +
		"auto enp0s3\niface enp0s3 inet dhcp\n    pre-up /bin/true \\\n        && /bin/true\n    post-up /bin/true \\\n\nallow-hotplug enp0s2\niface enp0s2 inet dhcp\n"
	labCell4 = "# lab cell 4: CRLF line endings in the whole file, card BEFORE management\r\nsource /etc/network/interfaces.d/*\r\nauto lo\r\niface lo inet loopback\r\n\r\n" +
		"auto enp0s3\r\niface enp0s3 inet dhcp\r\n    pre-up /bin/true\r\n    post-up /bin/true\r\n    metric 100\r\n\r\nallow-hotplug enp0s2\r\niface enp0s2 inet dhcp\r\n"
	labCell5Main = "# lab cell 5: card stanza lives in interfaces.d/eth1.cfg\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n" +
		"allow-hotplug enp0s2\niface enp0s2 inet dhcp\n"
	labCell5Inc = "auto enp0s3\niface enp0s3 inet dhcp\n    pre-up /bin/true\n    post-up /bin/true\n    metric 100\n"
	labCell6    = "# lab cell 6: inet and inet6 stanzas of the card, BEFORE management\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n\n" +
		"auto enp0s3\niface enp0s3 inet dhcp\n    pre-up /bin/true\n    metric 100\niface enp0s3 inet6 auto\n    post-up /bin/true\n\nallow-hotplug enp0s2\niface enp0s2 inet dhcp\n"
)

func scanFiles(t *testing.T, card string, files map[string]string) ifupListing {
	t.Helper()
	k := newCmdKit(t)
	for n, c := range files {
		put(t, k.root, "etc/network/"+n, c)
	}
	got, err := k.o.scanIfupdown(card)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The scan's verdict for the lab cells and the other shapes of spec 10.3: plain (the host may take it over), blocked (listed, left
// alone), blocked hard (the scan cannot read it with certainty), unlisted, or taken (the host's marker is on it).
func TestIfupdownScanVerdicts(t *testing.T) {
	t.Parallel()
	const mgmt = "allow-hotplug eth0\niface eth0 inet dhcp\n"
	const (
		plain = iota
		blocked
		hard
		unlisted
		taken
	)
	cases := []struct {
		name  string
		card  string
		files map[string]string
		want  int
		edits int
	}{
		{"lab cell 1, three options before management", "enp0s3", map[string]string{"interfaces": labCell1}, plain, 1},
		{"lab cell 2, card after management", "enp0s3", map[string]string{"interfaces": labCell2}, plain, 1},
		{"lab cell 3, backslash continuation", "enp0s3", map[string]string{"interfaces": labCell3}, hard, 0},
		{"lab cell 4, CRLF", "enp0s3", map[string]string{"interfaces": labCell4}, hard, 0},
		{"lab cell 5, stanza in a file the source glob reads", "enp0s3", map[string]string{"interfaces": labCell5Main, "interfaces.d/eth1.cfg": labCell5Inc}, plain, 1},
		{"lab cell 6, inet and inet6", "enp0s3", map[string]string{"interfaces": labCell6}, plain, 1},
		{"auto and inet dhcp", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet dhcp\n"}, plain, 1},
		{"inet manual", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet manual\n"}, plain, 1},
		{"allow-hotplug", "eth1", map[string]string{"interfaces": mgmt + "allow-hotplug eth1\niface eth1 inet dhcp\n"}, plain, 1},
		{"inet6 auto only", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet6 auto\n"}, plain, 1},
		{"inet6 dhcp and manual", "eth1", map[string]string{"interfaces": mgmt + "iface eth1 inet6 dhcp\n"}, plain, 1},
		{"the card named by its own option", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet manual\n  up ip link set eth1 up\n"}, plain, 1},
		{"one stanza in two files is two edits", "eth1", map[string]string{"interfaces": "source extra\n" + mgmt + "auto eth1\niface eth1 inet dhcp\n", "extra": "iface eth1 inet6 auto\n"}, plain, 2},
		{"a dotted name the glob reads", "eth1", map[string]string{"interfaces": "source /etc/network/interfaces.d/*\n" + mgmt, "interfaces.d/50-cloud-init.cfg": "auto eth1\niface eth1 inet dhcp\n"}, plain, 1},
		{"source-directory skips a dotted name", "eth1", map[string]string{"interfaces": "source-directory interfaces.d\n" + mgmt, "interfaces.d/eth1.cfg": "auto eth1\niface eth1 inet dhcp\n"}, unlisted, 0},
		{"already taken", "eth1", map[string]string{"interfaces": mgmt + "#vedette-taken# auto eth1\n#vedette-taken# iface eth1 inet dhcp\n"}, taken, 0},
		{"static", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet static\n  address 10.0.0.2/24\n"}, blocked, 0},
		{"inet dhcp then inet6 static", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet dhcp\niface eth1 inet6 static\n  address fd00::2/64\n"}, blocked, 0},
		{"a dhcp stanza with an address option", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet dhcp\n  address 10.0.0.2\n"}, blocked, 0},
		{"a hook that adds an address", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet manual\n  up ip addr add 10.0.0.2/24 dev eth1\n"}, blocked, 0},
		{"a shared auto line", "eth1", map[string]string{"interfaces": "auto eth0 eth1\niface eth0 inet dhcp\niface eth1 inet dhcp\n"}, blocked, 0},
		{"an alias", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet dhcp\niface eth1:1 inet dhcp\n"}, blocked, 0},
		{"a bridge port", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet manual\nauto br0\niface br0 inet dhcp\n  bridge_ports eth1\n"}, blocked, 0},
		{"a pre-up of another stanza names the card", "eth1", map[string]string{"interfaces": "auto eth0\niface eth0 inet dhcp\n  pre-up ip link set eth1 up\nauto eth1\niface eth1 inet dhcp\n"}, blocked, 0},
		{"a vlan on the card", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet manual\niface eth1.5 inet manual\n  vlan-raw-device eth1\n"}, blocked, 0},
		{"no-auto-down names the card", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\niface eth1 inet dhcp\nno-auto-down eth1\n"}, blocked, 0},
		{"only an auto line", "eth1", map[string]string{"interfaces": mgmt + "auto eth1\n"}, blocked, 0},
		{"a mapping stanza", "eth1", map[string]string{"interfaces": mgmt + "mapping eth*\n  script /bin/x\nauto eth1\niface eth1 inet dhcp\n"}, hard, 0},
		{"an include that leaves /etc/network", "eth1", map[string]string{"interfaces": "source /etc/other/x\n" + mgmt}, hard, 0},
		{"a trailing backslash on the last option line before the management stanza", "eth1", map[string]string{"interfaces": "auto eth1\niface eth1 inet dhcp\n  post-up /bin/echo x \\\nauto eth0\niface eth0 inet dhcp\n"}, hard, 0},
		{"a trailing backslash in another stanza that swallows the card's auto line", "eth1", map[string]string{"interfaces": "iface eth0 inet dhcp\n  post-up /bin/echo x \\\nauto eth1\niface eth1 inet dhcp\n"}, hard, 0},
		{"a card that is not listed", "eth1", map[string]string{"interfaces": mgmt}, unlisted, 0},
	}
	for _, c := range cases {
		got := scanFiles(t, c.card, c.files)
		ok := false
		switch c.want {
		case plain:
			ok = got.Listed && got.Plain && !got.Unscannable && len(got.Edits) == c.edits
		case blocked:
			ok = got.Listed && !got.Plain && !got.Unscannable
		case hard:
			ok = got.Listed && !got.Plain && got.Unscannable
		case unlisted:
			ok = !got.Listed && !got.Marked
		case taken:
			ok = !got.Listed && got.Marked
		}
		if !ok {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// ifupdown2 rewrites the file itself: never touched
	k := newCmdKit(t)
	put(t, k.root, "etc/network/interfaces", mgmt+"auto eth1\niface eth1 inet dhcp\n")
	put(t, k.root, ifupdown2Marker+"/x", "")
	if got, _ := k.o.scanIfupdown("eth1"); !got.Listed || got.Plain || !got.Unscannable {
		t.Errorf("ifupdown2: %+v", got)
	}
}

// The lab's taken text of cell 1, and the other plain cells, byte for byte; restoring gives the original back byte for byte.
func TestIfupdownTakeAndRestoreAreByteIdentical(t *testing.T) {
	t.Parallel()
	got, n, ok := ifupTakeText([]byte(labCell1), "enp0s3")
	if !ok || n != 5 || string(got) != labCell1Taken {
		t.Fatalf("cell 1 taken text (%d lines, %v):\n%s", n, ok, got)
	}
	cells := map[string]string{"cell 1": labCell1, "cell 2": labCell2, "cell 5": labCell5Inc, "cell 6": labCell6,
		"no final newline":  "auto enp0s3\niface enp0s3 inet dhcp",
		"tabs and comments": "auto enp0s3\n# keep me\niface enp0s3 inet dhcp\n\t# and me\n\tpre-up /bin/true\n\n\n"}
	for name, text := range cells {
		taken, n, ok := ifupTakeText([]byte(text), "enp0s3")
		if !ok || n == 0 || string(taken) == text {
			t.Errorf("%s: nothing taken (%d, %v)", name, n, ok)
			continue
		}
		back, m := ifupRestoreText(taken)
		if m != n || string(back) != text {
			t.Errorf("%s: restored (%d lines) as\n%q\nwant\n%q", name, m, back, text)
		}
		// the scan of the taken text finds the card unlisted with the marker on it
		if l := scanFiles(t, "enp0s3", map[string]string{"interfaces": string(taken)}); l.Listed || !l.Marked {
			t.Errorf("%s: the taken text scans as %+v", name, l)
		}
	}
	// cell 6: both iface lines and their options are commented, the other cards' stanzas are not
	taken6, _, _ := ifupTakeText([]byte(labCell6), "enp0s3")
	for _, line := range []string{"#vedette-taken# iface enp0s3 inet6 auto", "#vedette-taken#     post-up /bin/true", "allow-hotplug enp0s2", "iface enp0s2 inet dhcp"} {
		if !strings.Contains(string(taken6), line+"\n") {
			t.Errorf("cell 6 taken text lacks %q:\n%s", line, taken6)
		}
	}
	// a text the scan would not call plain is not rewritten
	for _, bad := range []string{"iface enp0s3 inet static\n", "auto enp0s3 enp0s4\n", "iface enp0s3 inet dhcp\n  post-up x \\\n  y\n", "iface enp0s3 inet dhcp\n  post-up x \\"} {
		if _, _, ok := ifupTakeText([]byte(bad), "enp0s3"); ok {
			t.Errorf("%q was rewritten", bad)
		}
	}
}

const ifupBase = "auto lo\niface lo inet loopback\n\nauto eth1\niface eth1 inet dhcp\n    pre-up /bin/true\n    metric 100\n\nallow-hotplug eth0\niface eth0 inet dhcp\n"

type ifupBox struct {
	*cmdKit
	scan ifupListing
	own  netOwn
}

// newIfupBox is a box with /etc/network/interfaces (mode 0600, as one holding a wpa-psk is) and a SPAN card that is up.
func newIfupBox(t *testing.T, files map[string]string) *ifupBox {
	t.Helper()
	k := newCmdKit(t)
	for n, c := range files {
		put(t, k.root, "etc/network/"+n, c)
	}
	k.card(t, "eth1", "0x1003", "1")
	k.o.d.NetPoll = time.Millisecond
	k.o.d.Sleep = func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }
	scan, err := k.o.scanIfupdown("eth1")
	if err != nil || !scan.Plain {
		t.Fatalf("scan %+v %v", scan, err)
	}
	b := &ifupBox{cmdKit: k, scan: scan, own: netOwn{V: 1, FirstStart: "2026-12-18T10:00:00Z"}}
	if err := k.o.writeNetOwn(b.own); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *ifupBox) file(t *testing.T, name string) string {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(b.root, "etc/network", name)) //nolint:gosec // a test path under its temp dir
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

func (b *ifupBox) items(t *testing.T) []takenItem {
	t.Helper()
	n, st := b.o.readNetOwn()
	if st != intentOK {
		t.Fatalf("net-own.json: %v", st)
	}
	return n.ifupItems()
}

func (b *ifupBox) take(t *testing.T) *spanFailure {
	t.Helper()
	return b.o.takeOver(tctx(t), "eth1", testMAC, b.scan.Edits, &b.own)
}

func (b *ifupBox) ruleExists() bool {
	_, err := os.Stat(filepath.Join(b.root, udevDir, udevName))
	return err == nil
}

func TestIfupdownTakeOverRunsTheStepsInOrderAndKeepsTheFileMode(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	if f := b.take(t); f != nil {
		t.Fatalf("take-over failed: %+v", f)
	}
	taken, _, _ := ifupTakeText([]byte(ifupBase), "eth1")
	if got := b.file(t, "interfaces"); got != string(taken) {
		t.Fatalf("file:\n%s", got)
	}
	if st, err := os.Stat(filepath.Join(b.root, "etc/network/interfaces")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	want := []string{"ifdown eth1", "udevadm control --reload", "udevadm trigger --action=add --subsystem-match=net --attr-match=address=" + testMAC}
	if got := b.calls(t); !slices.Equal(got, want) {
		t.Fatalf("calls %v, want %v", got, want)
	}
	items := b.items(t)
	if len(items) != 1 || items[0].State != takenDone || items[0].File != "/etc/network/interfaces" || items[0].Card != "eth1" || items[0].MAC != testMAC ||
		items[0].Mode != 0o600 || items[0].ShaBefore == items[0].ShaAfter || items[0].ShaBefore != shaHex([]byte(ifupBase)) {
		t.Fatalf("items %+v", items)
	}
	if !b.ruleExists() {
		t.Fatal("no udev rule")
	}
	// the owner now: the marker shows the card taken, and nothing is left to take
	if l, _ := b.o.scanIfupdown("eth1"); l.Listed || !l.Marked {
		t.Fatalf("scan after: %+v", l)
	}
}

func TestIfupdownTakeOverTwoFilesTwoItemsAndBothRestored(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{
		"interfaces": "source extra\nallow-hotplug eth0\niface eth0 inet dhcp\nauto eth1\niface eth1 inet dhcp\n",
		"extra":      "iface eth1 inet6 auto\n  post-up /bin/true\n",
	})
	if f := b.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	if n := len(b.items(t)); n != 2 {
		t.Fatalf("%d items", n)
	}
	if err := b.o.restoreTaken(tctx(t), &b.own, func(takenItem) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if b.file(t, "extra") != "iface eth1 inet6 auto\n  post-up /bin/true\n" || strings.Contains(b.file(t, "interfaces"), ifupTakenPrefix) || len(b.items(t)) != 0 {
		t.Fatalf("not restored: %q %q", b.file(t, "interfaces"), b.file(t, "extra"))
	}
}

// A fault at every step of the take-over (before it runs, so after the step before): the files are the original, no item is left,
// the rule is gone, and from the first ifdown on ifup ran on the card.
func TestIfupdownEveryFailureRestoresAndRunsIfup(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"preflight", "writeahead", "ifdown", "rewrite", "udev", "verify", "done"} {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		b.o.ifupFault = func(s string) error {
			if s == step {
				return errors.New("injected")
			}
			return nil
		}
		f := b.take(t)
		if f == nil {
			t.Errorf("%s: no failure", step)
			continue
		}
		if got := b.file(t, "interfaces"); got != ifupBase {
			t.Errorf("%s: file not restored:\n%s", step, got)
		}
		if n := len(b.items(t)); n != 0 {
			t.Errorf("%s: %d items left", step, n)
		}
		if b.ruleExists() {
			t.Errorf("%s: the rule is left", step)
		}
		calls := b.calls(t)
		ifdown := slices.Contains(calls, "ifdown eth1")
		ifup := slices.Contains(calls, "ifup eth1")
		switch step {
		case "preflight", "writeahead":
			if len(calls) != 0 || !f.WriteFailed {
				t.Errorf("%s: calls %v failure %+v", step, calls, f)
			}
		case "ifdown":
			if ifdown || !ifup || !f.Undone {
				t.Errorf("%s: calls %v failure %+v", step, calls, f)
			}
		default:
			if !ifdown || !ifup || !f.Undone || calls[len(calls)-1] != "ifup eth1" {
				t.Errorf("%s: calls %v failure %+v", step, calls, f)
			}
		}
	}
}

func TestIfupdownProgramFailuresRestoreAndRunIfup(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		stage func(t *testing.T, k *cmdKit)
		ok    bool
	}{
		{"ifdown fails", func(t *testing.T, k *cmdKit) { k.stage(t, binIfdown, "ifdown: some failure\n", 1, "eth1") }, false},
		{"ifdown says not configured", func(t *testing.T, k *cmdKit) {
			k.stage(t, binIfdown, "ifdown: interface eth1 not configured\n", 1, "eth1")
		}, true},
		{"udev reload fails", func(t *testing.T, k *cmdKit) { k.stage(t, binUdevadm, "", 1, "control", "--reload") }, false},
		{"the card does not show the rule's effect", func(t *testing.T, k *cmdKit) { k.card(t, "eth1", "0x1002", "1") }, false},
		{"IPv6 still on", func(t *testing.T, k *cmdKit) { k.card(t, "eth1", "0x1003", "0") }, false},
	}
	for _, c := range cases {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		c.stage(t, b.cmdKit)
		f := b.take(t)
		switch {
		case c.ok && f != nil, !c.ok && f == nil:
			t.Errorf("%s: failure %+v", c.name, f)
			continue
		case c.ok:
			continue
		}
		if got := b.file(t, "interfaces"); got != ifupBase || len(b.items(t)) != 0 || b.ruleExists() {
			t.Errorf("%s: file %q items %v rule %v", c.name, got, b.items(t), b.ruleExists())
		}
		if calls := b.calls(t); calls[len(calls)-1] != "ifup eth1" {
			t.Errorf("%s: calls %v", c.name, calls)
		}
	}
}

func TestIfupdownPreflightRefusesBeforeAnythingRuns(t *testing.T) {
	t.Parallel()
	t.Run("the file changed since the scan", func(t *testing.T) {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		put(t, b.root, "etc/network/interfaces", ifupBase+"# edited\n")
		if f := b.take(t); f == nil || !f.WriteFailed || len(b.calls(t)) != 0 || len(b.items(t)) != 0 {
			t.Fatalf("failure %+v calls %v", f, b.calls(t))
		}
	})
	t.Run("the file is a link", func(t *testing.T) {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		if err := os.Rename(filepath.Join(b.root, "etc/network/interfaces"), filepath.Join(b.root, "etc/network/real")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real", filepath.Join(b.root, "etc/network/interfaces")); err != nil {
			t.Fatal(err)
		}
		if f := b.take(t); f == nil || !f.WriteFailed || len(b.calls(t)) != 0 {
			t.Fatalf("failure %+v calls %v", f, b.calls(t))
		}
		if got, _ := os.ReadFile(filepath.Join(b.root, "etc/network/real")); string(got) != ifupBase {
			t.Fatalf("the target was rewritten: %q", got)
		}
	})
	t.Run("the directory is writable by others", func(t *testing.T) {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		if err := os.Chmod(filepath.Join(b.root, "etc/network"), 0o777); err != nil { //nolint:gosec // a test of the refusal
			t.Fatal(err)
		}
		if f := b.take(t); f == nil || !f.WriteFailed || len(b.calls(t)) != 0 {
			t.Fatalf("failure %+v calls %v", f, b.calls(t))
		}
	})
	t.Run("nothing is left behind by the probe", func(t *testing.T) {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		before := treeOf(t, b.root)
		if _, err := b.o.takePrepare("eth1", testMAC, b.scan.Edits); err != nil {
			t.Fatal(err)
		}
		if after := treeOf(t, b.root); !slices.Equal(before, after) {
			t.Fatalf("the preflight changed the tree:\n%v\n%v", before, after)
		}
	})
}

func TestIfupdownTakeOverWritesOnlyTheStanzaFilesAndTheRule(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	seed := treeOf(t, b.root)
	if f := b.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	for _, p := range treeOf(t, b.root) {
		if !slices.Contains(seed, p) && p != "/etc/udev" && p != "/etc/udev/rules.d" && p != "/etc/udev/rules.d/60-vedette-span.rules" {
			t.Errorf("wrote %s", p)
		}
		if strings.Contains(p, ".tmp-") {
			t.Errorf("a temporary file is left: %s", p)
		}
	}
}

func TestIfupdownRestoreKeepsAChangedFileAndSkipsAGoneOne(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	if f := b.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	// an administrator added a line since: the marker still comes off, the added line stays
	put(t, b.root, "etc/network/interfaces", b.file(t, "interfaces")+"# added later\n")
	if err := b.o.restoreTaken(tctx(t), &b.own, func(takenItem) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if got := b.file(t, "interfaces"); got != ifupBase+"# added later\n" {
		t.Fatalf("restored as %q", got)
	}
	if calls := b.calls(t); calls[len(calls)-1] != "ifup eth1" || len(b.items(t)) != 0 {
		t.Fatalf("calls %v items %v", calls, b.items(t))
	}
	// the file is gone: skipped, the item still leaves
	b2 := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	if f := b2.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	if err := os.Remove(filepath.Join(b2.root, "etc/network/interfaces")); err != nil {
		t.Fatal(err)
	}
	if err := b2.o.restoreTaken(tctx(t), &b2.own, func(takenItem) bool { return true }); err != nil || len(b2.items(t)) != 0 {
		t.Fatalf("gone file: %v %v", err, b2.items(t))
	}
}

func TestIfupdownCrashRecoveryRestoresAPendingItemAndLeavesADoneOne(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"ifdown", "rewrite", "udev", "verify"} {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		// the host dies after the step before: the fault stops the run without any undo
		b.o.ifupFault = func(s string) error {
			if s == step {
				panic("killed")
			}
			return nil
		}
		func() {
			defer func() { _ = recover() }()
			b.take(t)
		}()
		b.o.ifupFault = nil
		items := b.items(t)
		if len(items) != 1 || items[0].State != takenPending {
			t.Fatalf("%s: items after the crash %+v", step, items)
		}
		b.clearCalls(t)
		b.o.recoverTaken(tctx(t))
		if got := b.file(t, "interfaces"); got != ifupBase || len(b.items(t)) != 0 || b.ruleExists() {
			t.Errorf("%s: file %q items %v rule %v", step, got, b.items(t), b.ruleExists())
		}
		if calls := b.calls(t); !slices.Contains(calls, "ifup eth1") {
			t.Errorf("%s: calls %v", step, calls)
		}
	}
	// a finished take-over is not touched at start
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	if f := b.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	taken := b.file(t, "interfaces")
	b.clearCalls(t)
	b.o.recoverTaken(tctx(t))
	if b.file(t, "interfaces") != taken || len(b.items(t)) != 1 || !b.ruleExists() || len(b.calls(t)) != 0 {
		t.Fatalf("a done item was touched at start: calls %v", b.calls(t))
	}
}

func TestIfupdownReleaseNetworkPutsTheStanzaBack(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	if f := b.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	if err := b.o.writeSpanIntent(spanIntent{Spans: []intentSpan{{MAC: testMAC, Perm: true, NameHint: "eth1"}}}); err != nil {
		t.Fatal(err)
	}
	b.clearCalls(t)
	if err := b.o.ReleaseNetwork(tctx(t)); err != nil {
		t.Fatal(err)
	}
	if b.file(t, "interfaces") != ifupBase || len(b.items(t)) != 0 || b.ruleExists() {
		t.Fatalf("file %q items %v rule %v", b.file(t, "interfaces"), b.items(t), b.ruleExists())
	}
	if calls := b.calls(t); calls[len(calls)-1] != "ifup eth1" {
		t.Fatalf("calls %v", calls)
	}
	if in, st := b.o.readSpanIntent(); st != intentOK || len(in.Spans) != 1 {
		t.Fatalf("the intent was not kept: %v %+v", st, in)
	}
}

func TestIfupdownArgvIsExactlyOneCardName(t *testing.T) {
	t.Parallel()
	for _, ok := range [][]string{{"eth1"}, {"enp0s3"}, {"eth1.100"}, {"ens18"}} {
		if err := validateIfupdown(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{nil, {}, {"-a"}, {"--all"}, {"-f", "eth1"}, {"eth1", "eth2"}, {"eth1 x"}, {"eth=1"}, {"../x"}, {"eth1;x"}, {""}, {"-"}} {
		if err := validateIfupdown(bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	for _, name := range []string{binIfup, binIfdown} {
		if prodPaths[name] != "/usr/sbin/"+name {
			t.Errorf("%s is at %q", name, prodPaths[name])
		}
	}
}

func TestIfupdownTakenItemsKeepWhatTheHostDoesNotKnow(t *testing.T) {
	t.Parallel()
	n := netOwn{V: 1, Taken: nil}
	n.Taken = append(n.Taken, []byte(`{"id":"x","tool":"other","file":"/etc/foo","state":"done","extra":1}`))
	n.putItem(takenItem{ID: "a", Tool: ifupdownTool, File: "/etc/network/interfaces", Card: "eth1", MAC: testMAC, State: takenPending})
	n.putItem(takenItem{ID: "a", Tool: ifupdownTool, File: "/etc/network/interfaces", Card: "eth1", MAC: testMAC, State: takenDone})
	if got := n.ifupItems(); len(got) != 1 || got[0].State != takenDone || len(n.Taken) != 2 {
		t.Fatalf("items %+v taken %s", got, n.Taken)
	}
	n.dropItems("a")
	if len(n.Taken) != 1 || !strings.Contains(string(n.Taken[0]), `"extra":1`) {
		t.Fatalf("taken %s", n.Taken)
	}
	for _, bad := range []takenItem{
		{ID: "b", Tool: ifupdownTool, File: "/etc/passwd", Card: "eth1", MAC: testMAC, State: takenDone},
		{ID: "b", Tool: ifupdownTool, File: "/etc/network/../passwd", Card: "eth1", MAC: testMAC, State: takenDone},
		{ID: "b", Tool: ifupdownTool, File: "/etc/network/interfaces", Card: "-a", MAC: testMAC, State: takenDone},
		{ID: "b", Tool: ifupdownTool, File: "/etc/network/interfaces", Card: "eth1", MAC: "x", State: takenDone},
		{ID: "b", Tool: ifupdownTool, File: "/etc/network/interfaces", Card: "eth1", MAC: testMAC, State: "weird"},
	} {
		if bad.valid() {
			t.Errorf("%+v is valid", bad)
		}
	}
}

const ifupTwoMain = "source extra\nallow-hotplug eth0\niface eth0 inet dhcp\nauto eth1\niface eth1 inet dhcp\n"
const ifupTwoExtra = "iface eth1 inet6 auto\n  post-up /bin/true\n"

func newIfupTwoFiles(t *testing.T) *ifupBox {
	t.Helper()
	return newIfupBox(t, map[string]string{"interfaces": ifupTwoMain, "extra": ifupTwoExtra})
}

// A take-over that fails on the second of two files, or is killed after the first: both files are the original, no item is left.
func TestIfupdownTwoFilesFailOrDieHalfWay(t *testing.T) {
	t.Parallel()
	nth := func(n int, act func() error) func(string) error {
		calls := 0
		return func(s string) error {
			if s != "rewrite" {
				return nil
			}
			if calls++; calls == n {
				return act()
			}
			return nil
		}
	}
	t.Run("the second file fails", func(t *testing.T) {
		b := newIfupTwoFiles(t)
		b.o.ifupFault = nth(2, func() error { return errors.New("injected") })
		f := b.take(t)
		if f == nil || !f.Undone {
			t.Fatalf("failure %+v", f)
		}
		if b.file(t, "interfaces") != ifupTwoMain || b.file(t, "extra") != ifupTwoExtra || len(b.items(t)) != 0 || b.ruleExists() {
			t.Fatalf("not restored: %q %q items %v", b.file(t, "interfaces"), b.file(t, "extra"), b.items(t))
		}
		if n := countOf(b.calls(t), "ifup eth1"); n != 1 {
			t.Fatalf("ifup ran %d times: %v", n, b.calls(t))
		}
	})
	t.Run("killed after the first file", func(t *testing.T) {
		b := newIfupTwoFiles(t)
		b.o.ifupFault = nth(2, func() error { panic("killed") })
		func() {
			defer func() { _ = recover() }()
			b.take(t)
		}()
		b.o.ifupFault = nil
		if b.file(t, "interfaces") == ifupTwoMain || b.file(t, "extra") != ifupTwoExtra || len(b.items(t)) != 2 {
			t.Fatalf("the crash did not leave one file taken and two pending items: %q items %v", b.file(t, "interfaces"), b.items(t))
		}
		b.clearCalls(t)
		b.o.recoverTaken(tctx(t))
		if b.file(t, "interfaces") != ifupTwoMain || b.file(t, "extra") != ifupTwoExtra || len(b.items(t)) != 0 || b.ruleExists() {
			t.Fatalf("not recovered: %q %q items %v", b.file(t, "interfaces"), b.file(t, "extra"), b.items(t))
		}
		if n := countOf(b.calls(t), "ifup eth1"); n != 1 {
			t.Fatalf("ifup ran %d times: %v", n, b.calls(t))
		}
	})
}

func countOf(calls []string, want string) int {
	n := 0
	for _, c := range calls {
		if c == want {
			n++
		}
	}
	return n
}

// The marker in the files is enough: with net-own.json wiped, or unreadable, the release puts every stanza back byte for byte.
func TestIfupdownReleaseWithoutRecordsUsesTheMarker(t *testing.T) {
	t.Parallel()
	for _, wipe := range []string{"empty record", "unreadable record"} {
		b := newIfupTwoFiles(t)
		if f := b.take(t); f != nil {
			t.Fatalf("%+v", f)
		}
		if b.file(t, "interfaces") == ifupTwoMain || b.file(t, "extra") == ifupTwoExtra {
			t.Fatal("nothing was taken")
		}
		if wipe == "empty record" {
			if err := b.o.writeNetOwn(netOwn{V: 1}); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(b.o.stateFile(netOwnName), []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		b.clearCalls(t)
		if err := b.o.ReleaseNetwork(tctx(t)); err != nil {
			t.Fatalf("%s: %v", wipe, err)
		}
		if b.file(t, "interfaces") != ifupTwoMain || b.file(t, "extra") != ifupTwoExtra {
			t.Errorf("%s: not restored: %q %q", wipe, b.file(t, "interfaces"), b.file(t, "extra"))
		}
		if calls := b.calls(t); !slices.Contains(calls, "ifup eth1") {
			t.Errorf("%s: calls %v", wipe, calls)
		}
	}
}

// Stop managing with no intent (it was lost) still puts a marked file back.
func TestIfupdownNetReleaseWithoutIntentUsesTheMarker(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	if f := b.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	if err := b.o.writeNetOwn(netOwn{V: 1}); err != nil {
		t.Fatal(err)
	}
	own, _ := b.o.readNetOwn()
	if err := b.o.releaseNoCard(tctx(t), &own); err != nil {
		t.Fatal(err)
	}
	if b.file(t, "interfaces") != ifupBase || b.ruleExists() {
		t.Fatalf("file %q rule %v", b.file(t, "interfaces"), b.ruleExists())
	}
}

// The udev rule switched IPv6 off on the card; every restore of the card's stanza switches it back on before ifup.
func TestIfupdownRestoreSwitchesIPv6BackOn(t *testing.T) {
	t.Parallel()
	v6 := func(b *ifupBox) string {
		got, err := os.ReadFile(filepath.Join(b.root, "proc/sys/net/ipv6/conf/eth1/disable_ipv6"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(got))
	}
	t.Run("a failed change", func(t *testing.T) {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		b.o.ifupFault = func(s string) error {
			if s == "verify" {
				return errors.New("injected")
			}
			return nil
		}
		if f := b.take(t); f == nil || v6(b) != "0" {
			t.Fatalf("failure %+v, disable_ipv6 %s", f, v6(b))
		}
	})
	t.Run("stop managing", func(t *testing.T) {
		b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
		if f := b.take(t); f != nil {
			t.Fatalf("%+v", f)
		}
		put(t, b.root, "proc/sys/net/ipv6/conf/eth1/disable_ipv6", "1\n") // what the rule leaves
		if err := b.o.restoreTaken(tctx(t), &b.own, func(takenItem) bool { return true }); err != nil || v6(b) != "0" {
			t.Fatalf("%v, disable_ipv6 %s", err, v6(b))
		}
	})
}

// A temp file a cut-short write left in /etc/network or a directory under it is removed at start; other files stay.
func TestIfupdownSweepRemovesOnlyTheHostsLeftoverTemps(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase, "interfaces.d/eth0.cfg": "auto eth0\n"})
	leftover := []string{"etc/network/interfaces.d/.tmp-0123456789abcdef", "etc/network/.tmp-fedcba9876543210"}
	keep := []string{"etc/network/interfaces.d/.tmp-short", "etc/network/interfaces.d/.tmp-0123456789abcdeg", "etc/network/interfaces.d/mine.cfg"}
	for _, p := range append(slices.Clone(leftover), keep...) {
		put(t, b.root, p, "auto eth0\n")
	}
	b.o.recoverTaken(tctx(t))
	for _, p := range leftover {
		if _, err := os.Stat(filepath.Join(b.root, p)); err == nil {
			t.Errorf("%s was not removed", p)
		}
	}
	for _, p := range keep {
		if _, err := os.Stat(filepath.Join(b.root, p)); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
}

// A file in a subdirectory is rewritten through a temp file in /etc/network, never in its own directory.
func TestIfupdownWriteOfAnIncludeFileLeavesNoTempAnywhere(t *testing.T) {
	t.Parallel()
	b := newIfupBox(t, map[string]string{"interfaces": "source /etc/network/interfaces.d/*\n" + ifupBase, "interfaces.d/x.cfg": "auto eth1\n"})
	if err := b.o.writeIfupFile("/etc/network/interfaces.d/x.cfg", []byte("changed\n"), 0o640, -1, -1); err != nil {
		t.Fatal(err)
	}
	if b.file(t, "interfaces.d/x.cfg") != "changed\n" {
		t.Fatal("not written")
	}
	for _, p := range treeOf(t, b.root) {
		if strings.Contains(p, ".tmp-") {
			t.Errorf("a temporary file is left: %s", p)
		}
	}
}
