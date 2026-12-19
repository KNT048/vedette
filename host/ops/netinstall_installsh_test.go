package ops_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// install.sh's network steps: the five-point text before anything is changed, the consent marker just before the host package, the
// keep-network marker of an update, what --keep-data keeps, and the shell release when the package is already gone.

var consentLines = []string{
	"network: what Vedette does with this machine's network (press Ctrl-C now to stop; nothing has been changed yet)",
	"  1. From this install until you uninstall it, Vedette manages this machine's network. Installing and updating change nothing in it.",
	"  2. On setups Vedette can change (Box network says which), change it in Settings > Box network: an address change goes back by itself unless you confirm it.",
	"  3. Vedette keeps the SPAN card you choose set up and puts its settings back if something removes them.",
	"  4. sh install.sh --uninstall --yes puts back the network files Vedette changed on its own; files you restore in Box network stay as restored, and the copies of what they replaced are saved in /var/backups. --keep-data keeps Vedette in charge.",
	"  5. Use a dedicated machine: Vedette never touches a card with a bridge, VM, container network, VPN or bond, or your SSH settings.",
}

func TestInstallSh_NetworkConsentTextComesBeforeAnyChangeAndTheMarkerAfterIt(t *testing.T) {
	state := t.TempDir()
	out, err := runInstallShFns(t, t.TempDir(), []string{"STATE=" + state}, []string{"network_consent"}, "network_consent")
	if err != nil {
		t.Fatalf("network_consent: %v\n%s", err, out)
	}
	var want strings.Builder
	for _, l := range consentLines {
		want.WriteString("vedette-install: " + l + "\n")
	}
	if out != want.String() {
		t.Fatalf("the text:\n%s\nwant:\n%s", out, want.String())
	}
	if left, _ := os.ReadDir(state); len(left) != 0 {
		t.Fatalf("the text wrote into the state folder: %v", left)
	}
	fn := installShFunc(t, "network_consent")
	for l := range strings.Lines(fn) {
		if f := strings.Fields(l); len(f) > 0 && (f[0] == "read" || f[0] == "sleep") {
			t.Fatalf("network_consent waits: %s", l)
		}
	}
	// the order of a run: the text after the preflight and before the first package or file is touched, the marker only in
	// install_deb, after every check of the package and right before apt installs it
	run := installShFunc(t, "do_install")
	order := []string{"\tpreflight\n", "\tnetwork_consent\n", "\tinstall_packages\n", "\tsave_runtime_state\n", "\tinstall_deb\n", "\tnetwork_note\n"}
	last := -1
	for _, s := range order {
		i := strings.Index(run, s)
		if i < 0 || i < last {
			t.Fatalf("do_install: %q is missing or out of order:\n%s", s, run)
		}
		last = i
	}
	deb := installShFunc(t, "install_deb")
	mark, install, check := strings.Index(deb, "\trecord_network_consent\n"), strings.Index(deb, "if ! apt_run install"), strings.Index(deb, "keep_package\n")
	if mark < 0 || check < 0 || mark < check || install < mark {
		t.Fatalf("install_deb does not write the marker after its checks and right before the install:\n%s", deb)
	}
	if strings.Count(deb, "record_network_consent") != 1 || strings.Contains(strings.ReplaceAll(run, "\tnetwork_consent\n", ""), "record_network_consent") {
		t.Fatal("the marker is written in more than one place")
	}
}

func TestInstallSh_NetworkConsentMarkerHoldsTheConsentVersionAndRepeats(t *testing.T) {
	state := t.TempDir()
	for range 2 {
		if out, err := runInstallShFns(t, t.TempDir(), []string{"STATE=" + state}, []string{"record_network_consent"}, "record_network_consent"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	st, err := os.Lstat(filepath.Join(state, "network-consent"))
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("marker: %v %v", st, err)
	}
	if b, _ := os.ReadFile(filepath.Join(state, "network-consent")); string(b) != "2\n" { //nolint:gosec // a test path
		t.Fatalf("marker %q, want the consent version", b)
	}
	if left, _ := os.ReadDir(state); len(left) != 1 {
		t.Fatalf("a temp file stayed: %v", left)
	}
}

// The install leaves the box's network exactly as it is: no function of the install path runs a network tool or writes a network
// file, and the old flag only gets a line.
func TestInstallSh_TheInstallLeavesTheNetworkAsItIs(t *testing.T) {
	run := installShFunc(t, "do_install")
	if strings.Contains(run, "handover") || strings.Contains(run, "restore_netplan") {
		t.Fatalf("the install still hands over or restores:\n%s", run)
	}
	for _, fn := range []string{"network_consent", "record_network_consent", "network_note"} {
		body := installShFunc(t, fn)
		for _, tok := range []string{"netplan ", "/etc/netplan", "nmcli", "ifup", "ifdown", "networkctl", "udevadm", "ip link", "ip addr", "cloud.cfg"} {
			if strings.Contains(body, tok) {
				t.Errorf("%s touches the network (%q)", fn, tok)
			}
		}
	}
	for flag, want := range map[string]string{"1": "vedette-install: --network-handover is no longer needed: Vedette manages the network from the install.\n", "": ""} {
		out, err := runInstallShFns(t, t.TempDir(), []string{"HANDOVER=" + flag}, []string{"network_note"}, "network_note")
		if err != nil || out != want {
			t.Fatalf("HANDOVER=%q: %q %v", flag, out, err)
		}
	}
}

// The keep-network marker is written only by --uninstall --keep-data, after the dry-run refusal and right before the package goes;
// a full uninstall removes a leftover one before the purge; every mode removes it after; the preflight removes a stale one.
func TestInstallSh_KeepNetworkMarkerIsWrittenOnlyByAKeepDataUninstallRightBeforeThePurge(t *testing.T) {
	body := installShFunc(t, "do_uninstall")
	refuse := strings.Index(body, `die "run again with --yes to do it"`)
	gate := strings.Index(body, "\tif [ -n \"$KEEP_DATA\" ]; then\n\t\tif [ -d \"$STATE\" ]; then : >\"$STATE/keep-network\"; fi\n\telse\n\t\trm -f \"$STATE/keep-network\"\n\tfi\n\tpurge_added_packages\n\trm -f \"$STATE/keep-network\"\n")
	if refuse < 0 || gate < refuse {
		t.Fatalf("the marker is not written after the refusal and right before the purge:\n%s", body)
	}
	if strings.Count(body, `: >"$STATE/keep-network"`) != 1 {
		t.Fatal("more than one writer of the marker")
	}
	pre := installShFunc(t, "preflight")
	if i, j := strings.Index(pre, "\tmkdir -p \"$STATE\"\n"), strings.Index(pre, "\trm -f \"$STATE/keep-network\"\n"); i < 0 || j < i {
		t.Fatal("the preflight does not remove a stale keep-network marker after it made the state folder")
	}
}

// With --keep-data the SPAN settings and the hand-over stay (the card is never without its settings between the removal and the
// reinstall); only a full uninstall drops the SPAN file, runs the shell release and restores netplan.
func TestInstallSh_KeepDataKeepsTheSpanSettingsAndTheHandOver(t *testing.T) {
	body := installShFunc(t, "do_uninstall")
	start := strings.Index(body, "\tif [ -z \"$KEEP_DATA\" ]; then\n\t\t# the SPAN card of a box whose network was not handed over")
	end := strings.Index(body, "\telse\n\t\t# kept on purpose")
	if start < 0 || end < start {
		t.Fatalf("no full-uninstall block:\n%s", body)
	}
	full, rest := body[start:end], body[:start]+body[end:]
	for _, c := range []string{"drop_span\n", "release_network_files\n", "restore_netplan\n", `rm -f "$CLOUD_FILE"`} {
		if !strings.Contains(full, c) {
			t.Errorf("the full uninstall does not run %q", c)
		}
		if strings.Contains(rest, c) {
			t.Errorf("%q runs outside the full-uninstall block", c)
		}
	}
	if !strings.Contains(body, "\"SPAN card: Vedette's settings for it stay in place while Vedette is away (the card keeps listening quietly). Install.sh again brings Vedette back with them; sh install.sh --uninstall --yes puts the card back on the box's own network settings.\"") {
		t.Error("the keep-data message for the card is not the specified one")
	}
	if !strings.Contains(body, "if own_span_files; then") {
		t.Error("the card message is not decided by effect")
	}
}

func TestInstallSh_OwnSpanFilesAreSeenByPathAndNotThroughALink(t *testing.T) {
	dir := t.TempDir()
	env := []string{
		"SPAN_FILE=" + filepath.Join(dir, "05"), "COMPANION_FILE=" + filepath.Join(dir, "04"),
		"NM_FILE=" + filepath.Join(dir, "nm"), "UDEV_FILE=" + filepath.Join(dir, "udev"), "NM_SPAN_KEEP=" + filepath.Join(dir, "keep"),
	}
	run := func() string {
		out, err := runInstallShFns(t, dir, env, []string{"own_span_files"}, `if own_span_files; then echo yes; else echo no; fi`)
		if err != nil {
			t.Fatal(err, out)
		}
		return strings.TrimSpace(out)
	}
	if got := run(); got != "no" {
		t.Fatalf("no files: %s", got)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "nm")); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != "no" {
		t.Fatalf("a link: %s", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "udev"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != "yes" {
		t.Fatalf("a rule: %s", got)
	}
}

const (
	ifupOriginal = "# the box\nauto lo\niface lo inet loopback\n\nauto eth1\niface eth1 inet dhcp\n\tmetric 10\n"
	ifupTaken    = "# the box\nauto lo\niface lo inet loopback\n\n#vedette-taken# auto eth1\n#vedette-taken# iface eth1 inet dhcp\n#vedette-taken# \tmetric 10\n"
)

// A full uninstall that finds the package already gone (an earlier --keep-data) puts the box back by shell: the stanzas the host
// commented out return byte for byte with their mode, and only files that carry the host's header are removed.
func TestInstallSh_TheShellReleaseStripsTheMarkerByteForByteAndRemovesOnlyTheHostsFiles(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	netw, ifd := filepath.Join(root, "interfaces.d"), filepath.Join(root, "interfaces.d")
	must(os.MkdirAll(netw, 0o750))
	write := func(p, c string, mode os.FileMode) {
		must(os.WriteFile(p, []byte(c), mode))
		must(os.Chmod(p, mode))
	}
	write(filepath.Join(root, "interfaces"), ifupTaken, 0o640)
	write(filepath.Join(ifd, "extra"), "#vedette-taken# auto eth2\n#vedette-taken#not ours\nauto eth3\n", 0o600)
	write(filepath.Join(ifd, "plain"), "auto eth4\n", 0o644)
	outside := filepath.Join(t.TempDir(), "outside")
	write(outside, "#vedette-taken# auto eth9\n", 0o644)
	must(os.Symlink(outside, filepath.Join(ifd, "link")))
	hostRule := "# Written by vedette-host. Do not edit: the host rewrites this file.\nACTION==\"add\"\n"
	write(filepath.Join(dir, "04-host"), "# vedette-span-companion format=1\n[Match]\n", 0o644)
	write(filepath.Join(dir, "nm-host"), "# vedette-span format=1 owner=nm\n[connection]\n", 0o600)
	write(filepath.Join(dir, "udev-host"), hostRule, 0o644)
	write(filepath.Join(dir, "keep-host"), "# vedette-span-keep format=1\n[device-vedette-span]\nkeep-configuration=no\n", 0o644)
	// the same names holding a person's files stay
	other := t.TempDir()
	write(filepath.Join(other, "04"), "[Match]\nName=eth1\n", 0o644)
	write(filepath.Join(other, "nm"), "[connection]\nid=mine\n", 0o600)
	write(filepath.Join(other, "udev"), "# my rule\n", 0o644)
	write(filepath.Join(other, "keep"), "[device]\nkeep-configuration=no\n", 0o644)

	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	for _, p := range []string{"networkctl", "nmcli", "udevadm"} {
		fakeProgram(t, bin, p, `echo "`+p+` $*" >>"`+calls+`"`+"\n")
	}
	hostState := t.TempDir() // no list of a management change: nothing more goes back
	run := func(env ...string) {
		t.Helper()
		out, err := runInstallShFns(t, bin, append([]string{"IFUP_ROOT=" + root, "HOST_STATE=" + hostState, "NET_ROOT=" + t.TempDir()}, env...), []string{"release_network_files", "own_file_header", "give_back_mgmt", "revert_trial", "resolv_back"}, "release_network_files\nprintf 'released=%s\\n' \"$released\"")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	run("COMPANION_FILE="+filepath.Join(other, "04"), "NM_FILE="+filepath.Join(other, "nm"), "UDEV_FILE="+filepath.Join(other, "udev"), "NM_SPAN_KEEP="+filepath.Join(other, "keep"))
	for _, f := range []string{"04", "nm", "udev", "keep"} {
		if _, err := os.Stat(filepath.Join(other, f)); err != nil {
			t.Errorf("a person's file %s was removed", f)
		}
	}
	if got, _ := os.ReadFile(calls); len(got) != 0 { //nolint:gosec // a test path
		t.Errorf("a tool was reloaded with nothing removed: %s", got)
	}
	run("COMPANION_FILE="+filepath.Join(dir, "04-host"), "NM_FILE="+filepath.Join(dir, "nm-host"), "UDEV_FILE="+filepath.Join(dir, "udev-host"), "NM_SPAN_KEEP="+filepath.Join(dir, "keep-host"))
	for _, f := range []string{"04-host", "nm-host", "udev-host", "keep-host"} {
		if _, err := os.Lstat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s stayed: %v", f, err)
		}
	}
	read := func(p string) string {
		b, err := os.ReadFile(p) //nolint:gosec // a test path
		must(err)
		return string(b)
	}
	if got := read(filepath.Join(root, "interfaces")); got != ifupOriginal {
		t.Errorf("interfaces:\n%q\nwant\n%q", got, ifupOriginal)
	}
	if got := read(filepath.Join(ifd, "extra")); got != "auto eth2\n#vedette-taken#not ours\nauto eth3\n" {
		t.Errorf("extra: %q", got)
	}
	if got := read(outside); got != "#vedette-taken# auto eth9\n" {
		t.Errorf("a link was followed: %q", got)
	}
	for f, mode := range map[string]os.FileMode{"interfaces": 0o640, "interfaces.d/extra": 0o600, "interfaces.d/plain": 0o644} {
		if st, err := os.Stat(filepath.Join(root, f)); err != nil || st.Mode().Perm() != mode {
			t.Errorf("%s mode %v %v, want %v", f, st, err, mode)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(root, ".vedette-restore.*")); len(left) != 0 {
		t.Errorf("temp files stayed: %v", left)
	}
	got := read(calls)
	for _, c := range []string{"networkctl reload", "nmcli connection reload", "udevadm control --reload"} {
		if strings.Count(got, c+"\n") != 1 {
			t.Errorf("%q ran %d times: %s", c, strings.Count(got, c+"\n"), got)
		}
	}
	run("COMPANION_FILE="+filepath.Join(dir, "04-host"), "NM_FILE="+filepath.Join(dir, "nm-host"), "UDEV_FILE="+filepath.Join(dir, "udev-host"), "NM_SPAN_KEEP="+filepath.Join(dir, "keep-host")) // a second run changes nothing
	if got := read(filepath.Join(root, "interfaces")); got != ifupOriginal {
		t.Errorf("the second run changed interfaces: %q", got)
	}
}

// A box whose network netplan builds at every boot keeps netplan.io: a kept box with a hand-over, and a full uninstall that keeps
// Vedette's 90-vedette.yaml as its card's only setting (else that file would set nothing after the next restart: no address). When
// something else sets the card, or nothing of netplan stays, it goes as before.
func TestInstallSh_KeepDataKeepsNetplanOnAHandedOverBox(t *testing.T) {
	for name, tc := range map[string]struct {
		keepData, handover bool
		files              map[string]string // relative to a netplan/ifupdown root
		want               string
	}{
		"kept and handed over":                                      {true, true, nil, "netplan.io"},
		"kept, not handed over":                                     {true, false, nil, ""},
		"full uninstall, handover, nothing of netplan stays":        {false, true, nil, ""},
		"full uninstall, Vedette's file is the card's only setting": {false, true, map[string]string{"netplan/90-vedette.yaml": hostNetplanDHCP}, "netplan.io"},
		"full uninstall, an ifupdown stanza sets the card":          {false, true, map[string]string{"netplan/90-vedette.yaml": hostNetplanDHCP, "network/interfaces": "iface eth0 inet dhcp\n"}, ""},
		"full uninstall, the hand-over's copy goes back":            {false, true, map[string]string{"netplan/90-vedette.yaml": hostNetplanDHCP, "moved/50-cloud-init.yaml": "network: {version: 2}\n"}, "netplan.io"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, state, tmp := t.TempDir(), t.TempDir(), t.TempDir()
			nroot := t.TempDir()
			for rel, text := range tc.files {
				p := filepath.Join(nroot, rel)
				if strings.HasPrefix(rel, "moved/") {
					p = filepath.Join(state, "netplan-moved/etc", strings.TrimPrefix(rel, "moved/"))
				}
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for k, v := range map[string]string{"installed": "netplan.io\n", "auto": "", "asked-packages": "netplan.io\n", "installed-by-us": ""} {
				p := filepath.Join(dir, k)
				if k == "asked-packages" || k == "installed-by-us" {
					p = filepath.Join(state, k)
				}
				if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.handover {
				if err := os.WriteFile(filepath.Join(state, "netplan-handover"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fakeProgram(t, dir, "dpkg-query", fakeDpkgQuery)
			fakeProgram(t, dir, "apt-mark", `case $1 in
showmanual) grep -vxFf "$FAKE/auto" "$FAKE/installed" || true ;;
auto) shift; for p; do echo "$p" >>"$FAKE/auto"; done ;;
manual) shift; for p; do grep -vx "$p" "$FAKE/auto" >"$FAKE/a.new" || true; mv "$FAKE/a.new" "$FAKE/auto"; done ;;
esac
`)
			fakeProgram(t, dir, "apt-get", `sim=; words=
for a; do case $a in -s) sim=1 ;; -*|*::*) ;; *) words="$words $a" ;; esac; done
set -- $words
cmd=$1; shift
case $cmd in
autoremove) for p in $(cat "$FAKE/installed"); do if grep -qx "$p" "$FAKE/auto"; then echo "Purg $p"; fi; done ;;
purge)
	for p; do echo "Purg $p"; done
	[ -n "$sim" ] && exit 0
	for p; do grep -vx "$p" "$FAKE/installed" >"$FAKE/i.new" || true; mv "$FAKE/i.new" "$FAKE/installed"; done >/dev/null ;;
*) exit 1 ;;
esac
exit 0
`)
			env := []string{"FAKE=" + dir, "STATE=" + state, "HOST_STATE=" + t.TempDir(), "TMP=" + tmp, "KEEP_PODMAN=", "LC_ALL=C",
				"NETPLAN_DIR=" + filepath.Join(nroot, "netplan"), "NETPLAN_RUN=" + filepath.Join(nroot, "run"), "IFUP_ROOT=" + filepath.Join(nroot, "network"),
				"NM_FILE=" + filepath.Join(nroot, "nm/vedette-span.nmconnection"), "HOST_HEADER=# Written by vedette-host. Do not edit: the host rewrites this file."}
			if tc.keepData {
				env = append(env, "KEEP_DATA=1")
			}
			out, err := runInstallShFns(t, dir, env, []string{"purge_added_packages", "podman_pkgs", "by_us_packages", "apt_run", "netplan_needed", "netplan_changed", "vedette_card", "other_owner", "own_file_header"},
				installShLine(t, "installed_pkg")+installShLine(t, "apt_sim")+"purge_added_packages\n")
			if err != nil {
				t.Fatalf("purge_added_packages: %v\n%s", err, out)
			}
			installed, _ := os.ReadFile(filepath.Join(dir, "installed")) //nolint:gosec // a test path
			if got := strings.TrimSpace(string(installed)); got != tc.want {
				t.Fatalf("installed after the purge: %q, want %q\n%s", got, tc.want, out)
			}
		})
	}
}

const hostNetplanDHCP = "# Written by vedette-host. Do not edit: the host rewrites this file.\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: true\n"

const hostNetplanStatic = "# Written by vedette-host. Do not edit: the host rewrites this file.\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n" +
	"    eth1:\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n      optional: true\n" +
	"    eth0:\n      addresses:\n        - 10.0.0.5/24\n      routes:\n        - to: default\n          via: 10.0.0.1\n      nameservers:\n        addresses:\n          - 10.0.0.53\n"

// The full uninstall gives back what Vedette changed in netplan and nothing else: a file an earlier hand-over moved aside goes back,
// the host's files in /run/netplan go, and the host's 90-vedette.yaml goes only when a file went back or something else sets its
// card. It is never the last network setting of a card that is removed. Nothing is applied.
func TestInstallSh_UninstallGivesBackWhatVedetteChangedAndNeverTheLastSetting(t *testing.T) {
	const person = "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n"
	cases := []struct {
		name    string
		files   map[string]string // relative to a temp root: etc/netplan, run/netplan, state, host, etc/network, nm
		changed bool              // netplan_changed
		want    map[string]string // file -> content after ("" = gone)
		say     string
	}{
		{"an earlier hand-over", map[string]string{"state/netplan-handover": "", "state/netplan-moved/etc/50-cloud-init.yaml": person, "etc/netplan/90-vedette.yaml": hostNetplanStatic, "host/net/confirmed.json": "{}"}, true,
			map[string]string{"etc/netplan/50-cloud-init.yaml": person, "etc/netplan/90-vedette.yaml": "", "state/netplan-handover": "", "host/net/confirmed.json": ""},
			"vedette-install: network: 50-cloud-init.yaml back in ROOT/etc/netplan; the box uses it from the next restart (nothing was applied now). The address set in Vedette (10.0.0.5/24 on eth0) ends then.\n"},
		{"the host's file is the only setting of its card", map[string]string{"etc/netplan/90-vedette.yaml": hostNetplanDHCP, "state/netplan-handover": ""}, true,
			map[string]string{"etc/netplan/90-vedette.yaml": hostNetplanDHCP, "state/netplan-handover": ""},
			"vedette-install: network: ROOT/etc/netplan/90-vedette.yaml stays: it is the only network setting of eth0, and no earlier file of yours is on the box to put back, so removing it would leave the card without an address after the next restart. Remove it yourself once something else sets the card.\nvedette-install: network: netplan.io stays installed: it reads that file at every start.\n"},
		{"another netplan file sets the card", map[string]string{"etc/netplan/90-vedette.yaml": hostNetplanDHCP, "etc/netplan/01-mine.yaml": person, "state/netplan-handover": ""}, true,
			map[string]string{"etc/netplan/90-vedette.yaml": "", "etc/netplan/01-mine.yaml": person},
			"vedette-install: network: Vedette's network file is removed; from the next restart eth0 takes the settings the box's own files give it (nothing was applied now).\n"},
		{"an ifupdown stanza sets the card", map[string]string{"etc/netplan/90-vedette.yaml": hostNetplanDHCP, "etc/network/interfaces": "iface eth0 inet dhcp\n", "state/netplan-handover": ""}, true,
			map[string]string{"etc/netplan/90-vedette.yaml": ""}, "vedette-install: network: Vedette's network file is removed; from the next restart eth0 takes the settings the box's own files give it (nothing was applied now).\n"},
		{"a NetworkManager profile sets the card", map[string]string{"etc/netplan/90-vedette.yaml": hostNetplanStatic, "nm/Wired.nmconnection": "[connection]\ninterface-name=eth0\n", "state/netplan-handover": ""}, true,
			map[string]string{"etc/netplan/90-vedette.yaml": ""}, "vedette-install: network: Vedette's network file is removed; from the next restart eth0 takes the settings the box's own files give it, and the address set in Vedette (10.0.0.5/24) ends then (nothing was applied now).\n"},
		{"a file of the person's took the moved file's name", map[string]string{"state/netplan-handover": "", "state/netplan-moved/etc/50-cloud-init.yaml": person, "etc/netplan/50-cloud-init.yaml": "network: {version: 2}\n", "etc/netplan/90-vedette.yaml": hostNetplanDHCP}, true,
			map[string]string{"etc/netplan/50-cloud-init.yaml": "network: {version: 2}\n", "etc/netplan/90-vedette.yaml": ""}, ""},
		{"the host's file in /run/netplan", map[string]string{"run/netplan/50-cloud-init.yaml": hostNetplanDHCP, "run/netplan/60-other.yaml": person, "etc/netplan/50-cloud-init.yaml": person}, true,
			map[string]string{"run/netplan/50-cloud-init.yaml": "", "run/netplan/60-other.yaml": person, "etc/netplan/50-cloud-init.yaml": person}, ""},
		{"a change note that moves a file", map[string]string{"host/net/pending.json": `{"run_id":"rn_1","first":{"name":"50-cloud-init.yaml"}}`, "etc/netplan/50-cloud-init.yaml": person}, true,
			map[string]string{"etc/netplan/50-cloud-init.yaml": person}, ""},
		{"Vedette changed nothing", map[string]string{"etc/netplan/50-cloud-init.yaml": person}, false, map[string]string{"etc/netplan/50-cloud-init.yaml": person}, ""},
		{"a 90-vedette.yaml that is not the host's", map[string]string{"etc/netplan/90-vedette.yaml": person, "state/netplan-handover": ""}, true,
			map[string]string{"etc/netplan/90-vedette.yaml": person}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			dirs := map[string]string{"state": "STATE", "host": "HOST_STATE"}
			for rel, text := range c.files {
				p := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			env := []string{"NETPLAN_DIR=" + filepath.Join(root, "etc/netplan"), "NETPLAN_RUN=" + filepath.Join(root, "run/netplan"),
				"IFUP_ROOT=" + filepath.Join(root, "etc/network"), "NM_FILE=" + filepath.Join(root, "nm/vedette-span.nmconnection"),
				"HOST_HEADER=# Written by vedette-host. Do not edit: the host rewrites this file."}
			for d, v := range dirs {
				env = append(env, v+"="+filepath.Join(root, d))
			}
			fns := []string{"netplan_changed", "vedette_card", "other_owner", "restore_netplan", "netplan_message", "own_file_header"}
			bin := t.TempDir()
			fakeProgram(t, bin, "netplan", "exit 0\n")
			out, err := runInstallShFns(t, bin, env, fns, "if netplan_changed; then echo CHANGED; restore_netplan; netplan_message; fi\n")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if got := strings.HasPrefix(out, "CHANGED\n"); got != c.changed {
				t.Fatalf("netplan_changed = %v\n%s", got, out)
			}
			if got := strings.ReplaceAll(strings.TrimPrefix(out, "CHANGED\n"), root, "ROOT"); c.say != "" && got != c.say {
				t.Fatalf("said %q\nwant %q", got, c.say)
			}
			for rel, want := range c.want {
				b, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // a test path
				switch {
				case want == "" && err == nil:
					t.Errorf("%s stayed: %q", rel, b)
				case want != "" && string(b) != want:
					t.Errorf("%s = %q, want %q", rel, b, want)
				}
			}
		})
	}
}

// The full uninstall removes Vedette's data, where the in-app Restore kept the copies of the files it replaced: they are saved to
// /var/backups first (each run's folder with its index), and the path is printed. With no copies nothing is made.
func TestInstallSh_UninstallSavesTheCopiesOfRestoredFiles(t *testing.T) {
	host, backups := t.TempDir(), t.TempDir()
	run := filepath.Join(host, "net/baseline/replaced/20261219T100000.000000000Z-ab")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"index.json": `[{"path":"/etc/netplan/50-cloud-init.yaml","sha":"` + strings.Repeat("a", 64) + `"}]`, strings.Repeat("a", 64): "network: {}\n"} {
		if err := os.WriteFile(filepath.Join(run, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"HOST_STATE=" + host, "BACKUP_ROOT=" + backups}
	out, err := runInstallShFns(t, t.TempDir(), env, []string{"save_network_copies"}, "save_network_copies")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	saved, _ := filepath.Glob(filepath.Join(backups, "vedette-network-*", "20261219T100000.000000000Z-ab", "index.json"))
	if len(saved) != 1 {
		t.Fatalf("not saved:\n%s", out)
	}
	dest := filepath.Dir(filepath.Dir(saved[0]))
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(saved[0]), strings.Repeat("a", 64))); string(b) != "network: {}\n" {
		t.Fatalf("the copy %q", b)
	}
	if st, _ := os.Stat(dest); st.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", st.Mode())
	}
	if !strings.Contains(out, "the copies Vedette kept of what they replaced are saved in "+dest) {
		t.Fatalf("said %q", out)
	}
	// Nothing to save: no folder, no line.
	empty, backups2 := t.TempDir(), t.TempDir()
	out, err = runInstallShFns(t, t.TempDir(), []string{"HOST_STATE=" + empty, "BACKUP_ROOT=" + backups2}, []string{"save_network_copies"}, "save_network_copies")
	if left, _ := os.ReadDir(backups2); err != nil || out != "" || len(left) != 0 {
		t.Fatalf("%v %q %v", err, out, left)
	}
	// It runs before the full uninstall removes the host's data.
	body := installShFunc(t, "do_uninstall")
	if i, j := strings.Index(body, "\t\tsave_network_copies\n"), strings.Index(body, "rm -rf /var/lib/vedette /var/lib/vedette-host"); i < 0 || j < i {
		t.Fatal("the copies are not saved before Vedette's data is removed")
	}
}

// When Vedette's file stays as the card's only setting, the uninstall says netplan.io stays, or warns when netplan is not there.
func TestInstallSh_TheKeptNetworkFileSaysNetplanStays(t *testing.T) {
	for _, tc := range []struct {
		netplan bool
		want    string
	}{
		{true, "vedette-install: network: netplan.io stays installed: it reads that file at every start.\n"},
		{false, "netplan is not installed, so "},
	} {
		dir := t.TempDir()
		if tc.netplan {
			fakeProgram(t, dir, "netplan", "exit 0\n")
		}
		out, err := runInstallShFns(t, dir, []string{"restored=", "dropped90=", "kept90=network: kept", "v_addr=", "v_card=eth0", "NETPLAN_DIR=/etc/netplan", "PATH=" + dir + ":/usr/bin:/bin"},
			[]string{"netplan_message"}, "netplan_message 2>&1")
		if err != nil || !strings.Contains(out, tc.want) {
			t.Fatalf("netplan=%v: %q %v", tc.netplan, out, err)
		}
	}
}

// The files a change of the management card wrote go back by shell when the package is already gone: each file whose bytes are still
// the host's last write gets the copy of its first bytes (a file the change created goes), a file someone changed since stays, a path
// outside the network folders or a missing copy is left alone, and the list is emptied so a second run changes nothing.
func TestInstallSh_GiveBackMgmtPutsBackTheFilesAManagementChangeWrote(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	sha := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	write := func(p, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	const (
		orig     = "auto lo\niface lo inet loopback\n\nallow-hotplug enp1s0\niface enp1s0 inet dhcp\n"
		ours     = "auto lo\niface lo inet loopback\n\nallow-hotplug enp1s0\niface enp1s0 inet static\n\taddress 192.168.1.50/24\n"
		profile  = "[connection]\nid=Wired connection 1\n[ipv4]\nmethod=auto\n"
		profile2 = "[connection]\nid=Wired connection 1\n[ipv4]\nmethod=manual\naddress1=192.168.1.50/24\n"
		created  = "network:\n  version: 2\n"
		edited   = "# the person's own edit\n"
	)
	// The SPAN card's stanza was commented before the change (the copy and the host's write carry the marker) and put back since (an
	// --uninstall --keep-data release): the comparison and the copy go without the marker.
	const span = "allow-hotplug enp2s0\niface enp2s0 inet dhcp\n"
	marked := "#vedette-taken# allow-hotplug enp2s0\n#vedette-taken# iface enp2s0 inet dhcp\n"
	write(filepath.Join(root, "etc/network/interfaces"), ours+span, 0o644)
	write(filepath.Join(root, "etc/NetworkManager/system-connections/Wired connection 1.nmconnection"), profile2, 0o600)
	write(filepath.Join(root, "etc/netplan/90-NM-x.yaml"), created, 0o600)
	write(filepath.Join(root, "etc/netplan/edited.yaml"), edited, 0o600)
	write(filepath.Join(root, "etc/hosts"), "127.0.0.1 localhost\n", 0o644)
	const keep = "# Written by vedette-host.\n[device-vedette-mgmt]\nmatch-device=interface-name:enp1s0\nkeep-configuration=no\n"
	write(filepath.Join(root, "etc/NetworkManager/conf.d/90-vedette-mgmt.conf"), keep, 0o644)
	write(filepath.Join(root, "etc/NetworkManager/conf.d/other.conf"), keep, 0o644)
	given := filepath.Join(state, "net", "given")
	write(filepath.Join(given, sha(orig+marked)), orig+marked, 0o600)
	write(filepath.Join(given, sha(orig)), orig, 0o600)
	write(filepath.Join(given, sha(profile)), profile, 0o600)
	index := sha(ours+span) + " " + sha(orig+marked) + " 644 /etc/network/interfaces\n" +
		sha(profile2) + " " + sha(profile) + " 600 /etc/NetworkManager/system-connections/Wired connection 1.nmconnection\n" +
		sha(created) + " - 600 /etc/netplan/90-NM-x.yaml\n" +
		sha(keep) + " - 644 /etc/NetworkManager/conf.d/90-vedette-mgmt.conf\n" +
		sha(keep) + " - 644 /etc/NetworkManager/conf.d/other.conf\n" +
		sha("not the edit") + " " + sha(orig) + " 600 /etc/netplan/edited.yaml\n" +
		sha("127.0.0.1 localhost\n") + " " + sha(orig) + " 644 /etc/hosts\n" +
		sha(created) + " " + sha("no copy") + " 600 /etc/network/interfaces.d/gone\n"
	write(filepath.Join(given, "index"), index, 0o600)
	call := "given_back=\nreload_nm=\ngive_back_mgmt\nprintf 'back=%s|nm=%s\\n' \"$given_back\" \"$reload_nm\""
	out, err := runInstallShFns(t, t.TempDir(), []string{"HOST_STATE=" + state, "NET_ROOT=" + root}, []string{"give_back_mgmt"}, call)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Count(out, "edited.yaml changed after Vedette wrote it") != 1 || strings.Count(out, "changed after Vedette wrote it") != 2 {
		t.Fatalf("warnings: %s", out)
	}
	// NetworkManager is not told: the running connection stays until the next restart, even where its profile's file went
	if !strings.Contains(out, "back= /etc/network/interfaces /etc/NetworkManager/system-connections/Wired connection 1.nmconnection /etc/netplan/90-NM-x.yaml /etc/NetworkManager/conf.d/90-vedette-mgmt.conf|nm=\n") {
		t.Fatalf("output: %s", out)
	}
	// the host's own setting for the card goes; another file of conf.d is never touched, whatever the list says
	if _, err := os.Stat(filepath.Join(root, "etc/NetworkManager/conf.d/90-vedette-mgmt.conf")); !os.IsNotExist(err) {
		t.Fatalf("the host's NetworkManager setting stayed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/NetworkManager/conf.d/other.conf")); err != nil {
		t.Fatalf("another conf.d file went: %v", err)
	}
	read := func(rel string) string {
		b, _ := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // a test path
		return string(b)
	}
	if read("etc/network/interfaces") != orig+span || read("etc/NetworkManager/system-connections/Wired connection 1.nmconnection") != profile {
		t.Fatalf("not given back: %q %q", read("etc/network/interfaces"), read("etc/NetworkManager/system-connections/Wired connection 1.nmconnection"))
	}
	if st, err := os.Stat(filepath.Join(root, "etc/network/interfaces")); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v %v", st, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/netplan/90-NM-x.yaml")); !os.IsNotExist(err) {
		t.Fatalf("the file the change created stayed: %v", err)
	}
	if read("etc/netplan/edited.yaml") != edited || read("etc/hosts") != "127.0.0.1 localhost\n" {
		t.Fatal("a changed file or a path outside the network folders was touched")
	}
	if !strings.Contains(out, "edited.yaml changed after Vedette wrote it") {
		t.Fatalf("no warning for the changed file: %s", out)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "etc/network/.vedette-restore.*")); len(left) != 0 {
		t.Fatalf("temp files stayed: %v", left)
	}
	if b, _ := os.ReadFile(filepath.Join(given, "index")); len(b) != 0 { //nolint:gosec // a test path
		t.Fatalf("the list stayed: %s", b)
	}
}

// A change of the management card still waiting for confirmation when the package went (its trial in /run/vedette-net) is undone by
// the shell uninstall too: ifupdown takes the card down as the trial had it (forced) and up from /etc, NetworkManager applies the
// profile on disk again; the trial goes.
func TestInstallSh_RevertTrialUndoesAChangeThatWaitsForConfirmation(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	calls := filepath.Join(bin, "calls")
	for _, p := range []string{"ifdown", "ifup", "nmcli"} {
		fakeProgram(t, bin, p, `echo "`+p+` $*" >>"`+calls+`"`+"\n")
	}
	run := filepath.Join(root, "run/vedette-net")
	if err := os.MkdirAll(run, 0o750); err != nil {
		t.Fatal(err)
	}
	for n, text := range map[string]string{"interfaces.trial": "# Written by vedette-host\niface enp1s0 inet static\n\taddress 10.0.0.5/24\n", "nm.trial": "card=enp2s0\nuuid=x\n"} {
		if err := os.WriteFile(filepath.Join(run, n), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runInstallShFns(t, bin, []string{"NET_ROOT=" + root}, []string{"revert_trial", "resolv_back"}, "revert_trial")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, _ := os.ReadFile(calls) //nolint:gosec // a test path
	if string(got) != "ifdown --force -i /run/vedette-net/interfaces.trial enp1s0\nifup enp1s0\nnmcli device reapply enp2s0\n" {
		t.Fatalf("calls %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(run, "*")); len(left) != 0 {
		t.Fatalf("trials stayed: %v", left)
	}
}

// Debian's dhcpcd empties /etc/resolv.conf when ifdown stops it: the uninstall's revert of a DHCP trial puts the copy from before the
// trial back, so the box still resolves names; a file that names a server again after ifup (a DHCP lease, isc-dhcp-client which
// never empties it) stays as it is, and the copy goes either way.
func TestInstallSh_RevertTrialPutsResolvConfBackWhenTheDHCPClientEmptiedIt(t *testing.T) {
	for name, tc := range map[string]struct{ ifdown, want string }{
		"dhcpcd empties it":      {ifdown: "# Generated by dhcpcd\n# /etc/resolv.conf.head can replace this line\n", want: "nameserver 10.0.2.3\n"},
		"a lease names a server": {ifdown: "nameserver 10.9.9.9\n", want: "nameserver 10.9.9.9\n"},
	} {
		t.Run(name, func(t *testing.T) {
			root, bin := t.TempDir(), t.TempDir()
			rc := filepath.Join(root, "etc/resolv.conf")
			fakeProgram(t, bin, "ifdown", "printf '"+tc.ifdown+"' >'"+rc+"'\n")
			fakeProgram(t, bin, "ifup", "exit 0\n")
			run := filepath.Join(root, "run/vedette-net")
			for _, d := range []string{run, filepath.Join(root, "etc")} {
				if err := os.MkdirAll(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			for p, text := range map[string]string{
				filepath.Join(run, "interfaces.trial"):   "# Written by vedette-host\niface enp1s0 inet dhcp\n",
				filepath.Join(run, "resolv.conf.before"): "nameserver 10.0.2.3\n",
				rc:                                       "nameserver 10.0.2.3\n",
			} {
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out, err := runInstallShFns(t, bin, []string{"NET_ROOT=" + root}, []string{"revert_trial", "resolv_back"}, "revert_trial")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if got, _ := os.ReadFile(rc); string(got) != tc.want { //nolint:gosec // a test path
				t.Fatalf("resolv.conf %q, want %q\n%s", got, tc.want, out)
			}
			if left, _ := filepath.Glob(filepath.Join(run, "*")); len(left) != 0 {
				t.Fatalf("left in /run: %v", left)
			}
		})
	}
}

// A 90-vedette.yaml of the host's that no hand-over recorded (an earlier release wrote it without the installer's marker): the full
// uninstall keeps it, and says so in one line with the card and why; a box without such a file hears nothing.
func TestInstallSh_AnUnrecordedVedetteNetplanFileIsKeptWithOneLine(t *testing.T) {
	dir, bin := t.TempDir(), t.TempDir()
	fakeProgram(t, bin, "netplan", "exit 0\n")
	run := func() string {
		t.Helper()
		out, err := runInstallShFns(t, bin, []string{"NETPLAN_DIR=" + dir, "HOST_HEADER=# Written by vedette-host. Do not edit: the host rewrites this file."},
			[]string{"unrecorded90_note", "own_file_header", "vedette_card"}, "unrecorded90_note")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	if out := run(); out != "" {
		t.Fatalf("no file, yet: %q", out)
	}
	if err := os.WriteFile(filepath.Join(dir, "90-vedette.yaml"), []byte(hostNetplanDHCP), 0o600); err != nil {
		t.Fatal(err)
	}
	out := run()
	if !strings.Contains(out, "network: "+dir+"/90-vedette.yaml stays: Vedette wrote it, but no record of a hand-over says what it replaced, so removing it could leave eth0 without an address") ||
		!strings.Contains(out, "netplan.io stays installed") || strings.Count(out, "\n") != 1 {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "90-vedette.yaml")); err != nil {
		t.Fatal("the file went")
	}
	if !strings.Contains(installShFunc(t, "do_uninstall"), "\t\telse\n\t\t\tunrecorded90_note\n") {
		t.Fatal("the full uninstall does not say it")
	}
}
