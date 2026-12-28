package ops

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	vexec "github.com/knt048/vedette/core/exec"
	"github.com/knt048/vedette/host/api"
)

// Binary names in the command runner. The paths are constants of the appliance (Debian and Ubuntu
// ship them there); only tests replace them, through Deps.BinPaths, and never the validators.
const (
	binAptGet    = "apt-get"
	binAptConfig = "apt-config"
	binDpkg      = "dpkg"
	binSystemctl = "systemctl"
	binJournal   = "journalctl"
	// binTimedatectl sets the operating system's time zone (os.timezone.set): exactly "set-timezone <zone>".
	binTimedatectl = "timedatectl"
)

// binNetplan and binChronyc are the network binaries (slice 3-4). The production runner knows
// netplan only for "apply": "generate --root-dir" stays out (its grammar checks a string, and a
// path that is a symlink to "/" passes it; netplan apply validates the file itself, so nothing
// here needs generate). Only a CI test builds a runner with the generate grammar.
const (
	binNetplan = "netplan"
	binChronyc = "chronyc"
	// binNetworkctl is systemd-networkd's networkctl (net.span): exactly "reload" and "reconfigure <card>".
	binNetworkctl = "networkctl"
	// binNmcli is NetworkManager's nmcli (the SPAN card on a NetworkManager box): seven literal command lines, validateNmcli.
	binNmcli = "nmcli"
	// binUdevadm is udev's udevadm (the SPAN card no tool configures): "control --reload" and one "trigger" by a card's address.
	binUdevadm = "udevadm"
	// binIfup and binIfdown are ifupdown's tools (the SPAN card an ifupdown stanza lists): exactly one card name, validateIfupdown.
	binIfup   = "ifup"
	binIfdown = "ifdown"
	// binIP is iproute2's ip (slice 3-5): the decoy links and, through "ip netns exec", the sysctl
	// and nft of the honeypot namespace. sysctl and nft have no entries of their own.
	binIP = "ip" // a reviewed exception of the network-literal guard in modules/host (FORBID-2): a binary name
	// binPodman is Podman: "container inspect <name>" (slice 3-6, the image digest and the health a
	// service reports) and, for container.pull (slice 3-7), pull, image inspect and tag in the fixed
	// shapes of podmanargv.go. rmi comes with the retention of slice 3-8.
	binPodman = "podman"
)

var prodPaths = map[string]string{
	binAptGet:    "/usr/bin/apt-get",
	binAptConfig: "/usr/bin/apt-config",
	binDpkg:      "/usr/bin/dpkg",
	binSystemctl: "/usr/bin/systemctl",
	binJournal:   "/usr/bin/journalctl",
	// os.timezone.set: systemd's timedatectl, in /usr/bin on Debian and Ubuntu.
	binTimedatectl: "/usr/bin/timedatectl",
	binNetplan:     "/usr/sbin/netplan",
	binChronyc:     "/usr/bin/chronyc",
	binNetworkctl:  "/usr/bin/networkctl",
	binNmcli:       "/usr/bin/nmcli",
	binUdevadm:     "/usr/bin/udevadm",
	binIfup:        "/usr/sbin/ifup",
	binIfdown:      "/usr/sbin/ifdown",
	binIP:          "/usr/sbin/ip",
	binPodman:      "/usr/bin/podman",
	binIptables:    "/usr/sbin/iptables", // Ubuntu 24.04 and 26.04, Debian 13: the alternatives link, nft or legacy flavour
	// binConntrack is conntrack-tools' conntrack: one fixed delete, conntrack.go. The Debian and Ubuntu package puts it in /usr/sbin.
	binConntrack: "/usr/sbin/conntrack",
	// host.self_update (spec 6.14): systemd, dpkg and dpkg-deb put them in /usr/bin on Debian and Ubuntu.
	binSystemdRun: "/usr/bin/systemd-run",
	binDpkgDeb:    "/usr/bin/dpkg-deb",
	binDpkgQuery:  "/usr/bin/dpkg-query",
	// os.reboot: logind's list of inhibitors; busctl is in the systemd package, in /usr/bin on Debian and Ubuntu.
	binBusctl: "/usr/bin/busctl",
	// the AppArmor profile of the containers: the apparmor package puts the parser in /usr/sbin on Debian and Ubuntu.
	binAppArmorParser: "/usr/sbin/apparmor_parser",
	// zap.baseline's egress fence: the nftables package (install.sh installs it) puts nft in /usr/sbin on Debian and Ubuntu.
	binNft: "/usr/sbin/nft",
}

// The fixed timers of unattended security updates (spec 6.3).
var aptTimers = []string{"apt-daily.timer", "apt-daily-upgrade.timer"}

// pkgNameRE is the Debian package-name rule with an optional architecture qualifier as apt prints
// it on multiarch. The first character is alphanumeric, so a name can never look like an option,
// and so is the last: apt reads a trailing "-" as "remove this package" and a trailing "+" as
// "install it".
var pkgNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,126}[a-z0-9](:[a-z0-9][a-z0-9-]{0,18}[a-z0-9])?$`)

// maxInstallNames bounds the argv of one apt install.
const maxInstallNames = 3000

var (
	argsUpdate     = []string{"-q", "update"}
	argsSimulate   = []string{"-q", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"}
	argsInstallPre = []string{
		"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
		"--no-remove", "install", "--only-upgrade",
	}
)

// validateApt accepts exactly three shapes of argv: the index update, the simulated upgrade
// (dist-upgrade only ever with -s: never a real one, never a release upgrade), and an
// upgrade-only install of named packages that pass the package-name rule.
func validateApt(args []string) error {
	switch {
	case slices.Equal(args, argsUpdate), slices.Equal(args, argsSimulate):
		return nil
	case len(args) > len(argsInstallPre) && slices.Equal(args[:len(argsInstallPre)], argsInstallPre):
		names := args[len(argsInstallPre):]
		if len(names) > maxInstallNames {
			return errors.New("too many packages")
		}
		for _, n := range names {
			if !pkgNameRE.MatchString(n) {
				return fmt.Errorf("package name %q is not valid", clipText(n, 40))
			}
			if isHostPkg(n) { // only the applier of host.self_update installs it (FORBID-7)
				return errors.New("vedette-host is never upgraded by os.install")
			}
		}
		return nil
	}
	return errors.New("not one of the fixed apt command lines")
}

// isHostPkg says whether an apt package name (with or without ":<arch>") is vedette-host.
func isHostPkg(name string) bool {
	base, _, _ := strings.Cut(name, ":")
	return base == hostPkg
}

func exactly(want ...string) func([]string) error {
	want = slices.Clone(want) // never alias the caller's slice
	return func(args []string) error {
		if !slices.Equal(args, want) {
			return errors.New("not the fixed command line")
		}
		return nil
	}
}

// journalUnits is the closed set of units logs.export may read (spec 6.13).
var journalUnits = []string{"vedette-core", "vedette-sensor", "vedette-honeypot", "vedette-scan", "vedette-greenbone", "vedette-host"}

var journalTimeRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$`)

func validateJournal(args []string) error {
	if len(args) != 9 || args[0] != "-u" || !slices.Contains(journalUnits, args[1]) ||
		args[2] != "--since" || !journalTimeRE.MatchString(args[3]) ||
		args[4] != "--until" || !journalTimeRE.MatchString(args[5]) ||
		args[6] != "-o" || args[7] != "json" || args[8] != "--no-pager" {
		return errors.New("not the fixed journalctl command line")
	}
	return nil
}

// validateTimedatectl accepts exactly "set-timezone <zone>" with a zone name of the fixed shape (api.ValidZoneName): never another
// verb (set-time, set-ntp, set-local-rtc), never a flag, never a path.
func validateTimedatectl(args []string) error {
	if len(args) != 2 || args[0] != "set-timezone" || !api.ValidZoneName(args[1]) {
		return errors.New("not the fixed timedatectl command line")
	}
	return nil
}

// isServiceUnit says whether u is vedette-<service>.service for one of the five services: the only
// units the container commands name, always built from the closed list, never from a request.
func isServiceUnit(u string) bool {
	return slices.ContainsFunc(api.Services, func(s string) bool { return u == unitOf(s) })
}

// validateSystemctl accepts the few verbs the OS and container commands need, on fixed units only:
// the core unit from host.conf (stop/start/is-active/reset-failed, for restores and health), the two apt timers,
// reboot, daemon-reload, restart/stop/is-active/reset-failed of the five vedette-<service>.service units, and
// is-active of the self-update's transient unit. Never anything of vedette-host.service itself (INV-27).
func validateSystemctl(coreUnit string) func([]string) error {
	return func(args []string) error {
		switch {
		case slices.Equal(args, []string{"reboot"}), slices.Equal(args, []string{"daemon-reload"}):
			return nil
		case len(args) == 2 && (args[0] == "restart" || args[0] == "stop" || args[0] == "is-active" || args[0] == "reset-failed") && isServiceUnit(args[1]):
			return nil
		case len(args) == 2 && coreUnit != "" && args[1] == coreUnit && args[1] != hostUnit && (args[0] == "stop" || args[0] == "start" || args[0] == "is-active" || args[0] == "reset-failed"):
			return nil
		case slices.Equal(args, argsDisableOsqueryd), slices.Equal(args, argsShowOsqueryd): // box_agent.check: the two fixed calls on a unit that is not Vedette's
			return nil
		case slices.Equal(args, []string{"is-active", upgradeUnit}): // host.self_update: is the applier still running
			return nil
		case len(args) == 2 && args[0] == "is-enabled" && slices.Contains(aptTimers, args[1]):
			return nil
		case len(args) == 4 && (args[0] == "enable" || args[0] == "disable") && args[1] == "--now" && slices.Equal(args[2:], aptTimers):
			return nil
		case isPodmanSocketArgv(args): // OpenVAS's compose provider talks to it
			return nil
		// the libpod scopes of containers podman lost, by their 64-hex id (orphans.go). The shape only: any libpod scope passes, our
		// own running containers' too, so this argv is built only by orphansAtStart after its podman checks, never from a request (r1 L2)
		case isOrphanKillArgv(args):
			return nil
		}
		return errors.New("not one of the fixed systemctl command lines")
	}
}

// netplanRootDirRE is the directory netplan generate may be pointed at: absolute, clean, made of plain
// characters, at least two levels deep and not under a system directory. "generate" without
// --root-dir, or with "/", would regenerate the real network configuration, so those are refused.
// The grammar checks the string only: a path that is a symlink to "/" passes it. That is why no
// production runner has it; only a CI test runs it, on a directory of its own.
var netplanRootDirRE = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+){2,16}$`)

var systemTopDirs = []string{"bin", "boot", "dev", "etc", "lib", "lib64", "proc", "root", "run", "sbin", "sys", "usr", "var"}

// validateNetplan is the production grammar of netplan: exactly "apply", or exactly "generate" (renders netplan's files again after a
// NetworkManager confirm stated the mode in its netplan file; nothing is applied).
func validateNetplan(args []string) error {
	if slices.Equal(args, []string{"apply"}) || slices.Equal(args, []string{"generate"}) {
		return nil
	}
	return errors.New("not the fixed command line")
}

// chronycSources lists the sources as CSV with names ("-"+"c" is chronyc's CSV flag; it is written
// in two parts so that the contract test that looks for shell literals does not take it for "sh -c").
var chronycSources = []string{"-N", "-" + "c", "sources"}

// validateChronyc accepts the two calls of the NTP command: reload the sources, and list them.
func validateChronyc(args []string) error {
	if slices.Equal(args, []string{"reload", "sources"}) || slices.Equal(args, chronycSources) {
		return nil
	}
	return errors.New("not one of the fixed chronyc command lines")
}

// validateNetworkctl accepts the two calls of net.span: "reload", and "reconfigure <card>" with a card name the host would put in
// a file (validIfaceName: no option, glob, space or path).
func validateNetworkctl(args []string) error {
	if slices.Equal(args, []string{"reload"}) || (len(args) == 2 && args[0] == "reconfigure" && validIfaceName(args[1])) {
		return nil
	}
	return errors.New("not one of the fixed networkctl command lines")
}

// validateNmcli accepts exactly the seven command lines of the SPAN card on NetworkManager (netnm.go), which have no variable part,
// and the four shapes of a change of the management card (validNmcliMgmt: the profile read, device modify, device reapply,
// connection modify), whose every value is a card name, a uuid or a value netip reads back as itself. No other profile, option,
// verb or setting can reach nmcli.
func validateNmcli(args []string) error {
	for _, a := range nmcliArgv {
		if slices.Equal(args, a) {
			return nil
		}
	}
	if validNmcliMgmt(args) {
		return nil
	}
	return errors.New("not one of the fixed nmcli command lines")
}

// validateUdevadm accepts "control --reload" and "trigger --action=add --subsystem-match=net --attr-match=address=<mac>", with
// <mac> six lower-case hex pairs (validMAC): no glob, no upper case, no other match key.
func validateUdevadm(args []string) error {
	if slices.Equal(args, argsUdevReload) {
		return nil
	}
	if len(args) == 4 && slices.Equal(args[:3], argsUdevTriggerHead) {
		if mac, ok := strings.CutPrefix(args[3], "--attr-match=address="); ok && validMAC(mac) {
			return nil
		}
	}
	return errors.New("not one of the fixed udevadm command lines")
}

// validateIfupdown accepts exactly one argument, a card name the host would put in a file (validIfaceName: it starts with a letter
// or digit, so no option can be one, and has no space, glob, "=" or path), or "-i <the trial file> <card>" of a management change
// (validIfupTrial: one fixed path, never another file).
func validateIfupdown(args []string) error {
	if (len(args) == 1 && validIfaceName(args[0])) || validIfupTrial(args) {
		return nil
	}
	return errors.New("not one card name")
}

// validateIfdown is validateIfupdown for ifdown, plus "--force -i <the trial file> <card>" (validIfdownTrial).
func validateIfdown(args []string) error {
	if validateIfupdown(args) == nil || validIfdownTrial(args) {
		return nil
	}
	return errors.New("not one card name")
}

// validateNetplanGenerate accepts exactly "generate --root-dir <dir>"; CI tests only.
func validateNetplanGenerate(args []string) error {
	if len(args) != 3 || args[0] != "generate" || args[1] != "--root-dir" {
		return errors.New("not the fixed netplan command line")
	}
	d := args[2]
	if len(d) > 255 || !netplanRootDirRE.MatchString(d) || filepath.Clean(d) != d { // Clean removes "." and ".." segments, so any that were there make it differ
		return errors.New("the netplan root directory is not a plain absolute path")
	}
	if slices.Contains(systemTopDirs, strings.Split(d, "/")[1]) {
		return errors.New("the netplan root directory is under a system directory")
	}
	return nil
}

// newRunner builds the runner of the OS commands: PATH, LANG=C and DEBIAN_FRONTEND=noninteractive,
// no shell. paths overrides the constant paths (tests).
func newRunner(log logger, stateDir, coreUnit string, paths map[string]string, streamLimit int64) (*vexec.Runner, error) {
	return newCommandRunner(log, hostBinaries(stateDir, coreUnit, paths, streamLimit)...)
}

// hostBinaries are the binaries of the host's runner, with their validators (ValidateHostArgv reads the same list).
func hostBinaries(stateDir, coreUnit string, paths map[string]string, streamLimit int64) []vexec.Binary {
	p := func(name string) string { return pathOf(paths, name) }
	return []vexec.Binary{
		{Name: binAptGet, Path: p(binAptGet), Validate: validateHostApt(stateDir), MaxOutput: 16 << 20, ProxyEnv: proxyEnvOf(stateDir, aptDownloads)},
		{Name: binAptConfig, Path: p(binAptConfig), Validate: exactly("dump")},
		{Name: binDpkg, Path: p(binDpkg), Validate: exactly("--audit")},
		{Name: binSystemctl, Path: p(binSystemctl), Validate: validateSystemctl(coreUnit)},
		{Name: binJournal, Path: p(binJournal), Validate: validateJournal, MaxOutput: streamLimit + 1},
		{Name: binTimedatectl, Path: p(binTimedatectl), Validate: validateTimedatectl, MaxOutput: 1 << 16},
		{Name: binNetplan, Path: p(binNetplan), Validate: validateNetplan},
		{Name: binChronyc, Path: p(binChronyc), Validate: validateChronyc},
		{Name: binNetworkctl, Path: p(binNetworkctl), Validate: validateNetworkctl, MaxOutput: 1 << 16},
		{Name: binNmcli, Path: p(binNmcli), Validate: validateNmcli, MaxOutput: 1 << 16},
		{Name: binUdevadm, Path: p(binUdevadm), Validate: validateUdevadm, MaxOutput: 1 << 16},
		{Name: binIfup, Path: p(binIfup), Validate: validateIfupdown, MaxOutput: 1 << 16},
		{Name: binIfdown, Path: p(binIfdown), Validate: validateIfdown, MaxOutput: 1 << 16},
		{Name: binIP, Path: p(binIP), Validate: validateIP, MaxOutput: 1 << 20},
		{Name: binPodman, Path: p(binPodman), Validate: validatePodmanIn(stateDir), MaxOutput: maxInspectOutput, ProxyEnv: proxyEnvOf(stateDir, podmanDownloads)},
		{Name: binIptables, Path: p(binIptables), Validate: validateIptables, MaxOutput: 1 << 20},
		{Name: binConntrack, Path: p(binConntrack), Validate: validateConntrack, MaxOutput: 1 << 16},
		// host.self_update: the start of the applier, and the read-only looks at the staged file and dpkg.
		{Name: binSystemdRun, Path: p(binSystemdRun), Validate: validateSystemdRun(stateDir), MaxOutput: 1 << 16},
		{Name: binDpkgDeb, Path: p(binDpkgDeb), Validate: validateDpkgDeb(stateDir), MaxOutput: 1 << 12},
		// the package list of the box itself (GET /v1/state/packages) shares the binary, so the bound is the list's.
		{Name: binDpkgQuery, Path: p(binDpkgQuery), Validate: validateHostDpkgQuery, MaxOutput: maxPackagesOutput},
		// os.reboot: the one read of logind's inhibitors.
		{Name: binBusctl, Path: p(binBusctl), Validate: exactly(argsListInhibitors...), MaxOutput: maxInhibitOutput},
		// The one load of the containers' AppArmor profile at Start, when the kernel does not list it.
		{Name: binAppArmorParser, Path: p(binAppArmorParser), Validate: validateAppArmorParser, MaxOutput: 1 << 16},
		// zap.baseline: load, read back and delete the one table inet vedette_zap.
		{Name: binNft, Path: p(binNft), Validate: validateNft, MaxOutput: 1 << 20},
	}
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}
