package ops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// install.sh's network steps: the five-point text before anything is changed, the consent marker just before the host package, the
// keep-network marker of an update, what --keep-data keeps, and the shell release when the package is already gone.

var consentLines = []string{
	"network: what Vedette does with this machine's network cards (read it before you go on; press Ctrl-C now to stop, nothing has been changed yet)",
	"  1. Vedette sets up the network cards it uses: the SPAN card you choose and, if you use Box network, the management card. It keeps them set that way and does not stop.",
	"  2. It may replace network files you edited for those cards. A copy is kept and the app shows where.",
	"  3. A hand edit of those files is put back within about a minute, so change the network in the app, not in the files.",
	"  4. To stop and undo: Box network > Stop managing undoes the SPAN card; sh install.sh --uninstall --yes undoes everything. Each puts back every file Vedette changed for what it stops.",
	"  5. Not for a shared machine (a hypervisor, a router, a container host): use a dedicated machine. A card that carries a bridge, a VM, a container network, a VPN or a bond is never touched.",
	"  Vedette never touches your SSH settings, adds firewall rules only for its own containers, and never changes the management card without a confirmation window.",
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
	order := []string{"\tpreflight\n", "\tnetwork_consent\n", "\tinstall_packages\n", "\tsave_runtime_state\n", "\tinstall_deb\n", "\thandover\n"}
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

func TestInstallSh_NetworkConsentMarkerIsAnEmptyRegularFileAndRepeats(t *testing.T) {
	state := t.TempDir()
	for range 2 {
		if out, err := runInstallShFns(t, t.TempDir(), []string{"STATE=" + state}, []string{"record_network_consent"}, "record_network_consent"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	st, err := os.Lstat(filepath.Join(state, "network-consent"))
	if err != nil || !st.Mode().IsRegular() || st.Size() != 0 {
		t.Fatalf("marker: %v %v", st, err)
	}
	if left, _ := os.ReadDir(state); len(left) != 1 {
		t.Fatalf("a temp file stayed: %v", left)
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
		"NM_FILE=" + filepath.Join(dir, "nm"), "UDEV_FILE=" + filepath.Join(dir, "udev"),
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
	// the same names holding a person's files stay
	other := t.TempDir()
	write(filepath.Join(other, "04"), "[Match]\nName=eth1\n", 0o644)
	write(filepath.Join(other, "nm"), "[connection]\nid=mine\n", 0o600)
	write(filepath.Join(other, "udev"), "# my rule\n", 0o644)

	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	for _, p := range []string{"networkctl", "nmcli", "udevadm"} {
		fakeProgram(t, bin, p, `echo "`+p+` $*" >>"`+calls+`"`+"\n")
	}
	run := func(env ...string) {
		t.Helper()
		out, err := runInstallShFns(t, bin, append([]string{"IFUP_ROOT=" + root}, env...), []string{"release_network_files", "own_file_header"}, "release_network_files\nprintf 'released=%s\\n' \"$released\"")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	run("COMPANION_FILE="+filepath.Join(other, "04"), "NM_FILE="+filepath.Join(other, "nm"), "UDEV_FILE="+filepath.Join(other, "udev"))
	for _, f := range []string{"04", "nm", "udev"} {
		if _, err := os.Stat(filepath.Join(other, f)); err != nil {
			t.Errorf("a person's file %s was removed", f)
		}
	}
	if got, _ := os.ReadFile(calls); len(got) != 0 { //nolint:gosec // a test path
		t.Errorf("a tool was reloaded with nothing removed: %s", got)
	}
	run("COMPANION_FILE="+filepath.Join(dir, "04-host"), "NM_FILE="+filepath.Join(dir, "nm-host"), "UDEV_FILE="+filepath.Join(dir, "udev-host"))
	for _, f := range []string{"04-host", "nm-host", "udev-host"} {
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
	run("COMPANION_FILE="+filepath.Join(dir, "04-host"), "NM_FILE="+filepath.Join(dir, "nm-host"), "UDEV_FILE="+filepath.Join(dir, "udev-host")) // a second run changes nothing
	if got := read(filepath.Join(root, "interfaces")); got != ifupOriginal {
		t.Errorf("the second run changed interfaces: %q", got)
	}
}

// A kept box with a hand-over builds its network from netplan at every boot: --keep-data does not purge netplan.io then; without
// the hand-over, or with a full uninstall, it goes as before.
func TestInstallSh_KeepDataKeepsNetplanOnAHandedOverBox(t *testing.T) {
	for name, tc := range map[string]struct {
		keepData, handover bool
		want               string
	}{
		"kept and handed over":     {true, true, "netplan.io"},
		"kept, not handed over":    {true, false, ""},
		"full uninstall, handover": {false, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir, state, tmp := t.TempDir(), t.TempDir(), t.TempDir()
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
			env := []string{"FAKE=" + dir, "STATE=" + state, "HOST_STATE=" + t.TempDir(), "TMP=" + tmp, "KEEP_PODMAN=", "LC_ALL=C"}
			if tc.keepData {
				env = append(env, "KEEP_DATA=1")
			}
			out, err := runInstallShFns(t, dir, env, []string{"purge_added_packages", "podman_pkgs", "by_us_packages", "apt_run"},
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

// A box handed over earlier says so and decides nothing again, before any look at the network (no false "left as it is").
func TestInstallSh_HandOverOfAHandedOverBoxChangesNothing(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, "netplan-handover"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runInstallShFns(t, t.TempDir(), []string{"STATE=" + state, "HANDOVER=1"}, []string{"handover"}, "handover")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := "vedette-install: network: handed over to Vedette (kept from an earlier install); nothing changed\n"; out != want {
		t.Fatalf("%q", out)
	}
}
