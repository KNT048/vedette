package findings

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/debver"
	"github.com/knt048/vedette/core/pkgrel"
	"github.com/knt048/vedette/core/productid"
)

// linuxDistro is the Linux distribution an OS name names, as a platform id ("alpine", "ubuntu", "debian", "rhel", "suse"), "" for
// none (Windows, a network OS, an unknown OS).
func linuxDistro(osName string) string { return pkgrel.Distro(osName) }

var (
	debPkgName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
)

// personDeb says a package release a person gave is a full Debian version with a revision ("1:10.2p1-2ubuntu3.8", "9.2p1-2+deb12u3").
func personDeb(p string) bool {
	p = strings.TrimSpace(p)
	if _, t := apkRelease(p); t != "" {
		return false
	}
	return debver.Valid(p) && debver.Revision(p) != ""
}

// debPkg is the full Debian version and source package of a row the Ubuntu or Debian data can decide: an agent's deb row
// (both read from the package database), or a Debian release a person gave (Needs your input, a correction), which the
// distribution's word decides like an agent's row: its source package is the row's when inventory kept one, else the product's own
// name as Debian and Ubuntu name many sources ("openssh"; guessed true). A guessed name is only a key to ask the feeds for: many
// sources are named otherwise (postgresql-16, bind9, exim4, php8.3), so the feeds are asked for such a row's data only by that
// name, and a name they hold no rows under leaves the row to NVD's ranges.
func debPkg(s Software) (version, source string, guessed, ok bool) {
	switch {
	case s.Packaged && s.builtBy() == "agent" && s.PkgVersion != "" && s.PkgSource != "":
		return s.PkgVersion, s.PkgSource, false, true
	case s.Source == "manual" && personDeb(s.PkgVersion):
		if src := strings.TrimSpace(s.PkgSource); src != "" {
			return strings.TrimSpace(s.PkgVersion), src, false, true
		}
		if src := debSourceName(s.Product); src != "" {
			return strings.TrimSpace(s.PkgVersion), src, true, true
		}
	}
	return "", "", false, false
}

// debSourceName is a product's name as Debian names its source package ("OpenSSH" -> "openssh"), "" when it is not one.
func debSourceName(product string) string {
	if n := strings.ToLower(strings.TrimSpace(product)); debPkgName.MatchString(n) {
		return n
	}
	return ""
}

// pkgReleaseText says a text is a distribution's package release: Alpine's apk ("10.2_p1-r1"), a release with a distribution's mark
// ("2ubuntu3.8", "+deb12u3", ".el9"), or a Debian version with an epoch ("1:9.2p1-2"). A plain "7.2.13" or "v7.2.13" is not.
func pkgReleaseText(p string) bool { return pkgrel.Release(p) }

// Distribution backports. Ubuntu and Debian fix a package without changing its upstream version, so NVD's
// upstream ranges cannot tell a patched OpenSSH 9.6p1 from a vulnerable one. For a row an agent read from the device's
// package database, with its full Debian version and source package, on a device whose OS names the release, the
// distribution's word decides:
//   - installed version at or above the version the distribution fixed it in, or the distribution says the package is
//     not affected: proved not affected (no new finding; an open suspected one closes as not_relevant);
//   - installed below the fixed version: affected, basis version, and "Fixed in <distro version> for <release>";
//   - affected with no fix yet (open, whatever the reason): affected; a finding only of a CVE some exploitation signal names, a
//     decided pair with no finding otherwise (DistroNoFixYet);
//   - no word that decides (no row for the release and package, being triaged): undecided with the cause named (distroSilence).
//
// A fixed version beats "not affected" (feeds keep both kinds for Ubuntu from two files): the comparison is the stronger
// evidence, and it keeps a finding open rather than closing one.

type distroKind int

const (
	distroFixedHere   distroKind = iota + 1 // installed >= fixed
	distroNotAffected                       // the distribution says its package is not affected
	distroNeeded                            // installed < fixed
	// distroReleasedAfter: the data does not list the device's release for the CVE, and that release was published after the
	// distribution had fixed the CVE in every release it lists for the package (releasedAfterFix)
	distroReleasedAfter
)

// distroAnswer is the distribution's word on one software row for one CVE.
type distroAnswer struct {
	kind    distroKind
	pkg     string // the source package the distribution's data names ("linux" for a linux-signed kernel)
	name    string // "Ubuntu", "Debian"
	release string // the device's release ("24.04", "12", "3.23"), else the release of the row that decided
	from    string // the release of the row that decided when it is another than the device's (an Alpine fix of a later branch), else ""
	fixed   string // the fixed version (fixed here, needed)
	pro     bool   // the fix is in Ubuntu Pro (ESM) only; affected with no fix: tracked in an Ubuntu Pro pocket only
	// stream is the Ubuntu Pro stream of other builds whose row decided ("fips-updates", streamJudge), "" for the release's own word
	stream string
	reason string // affected with no fix (open, fixed ""): why the distribution publishes no security update (feeds' reasons), "" otherwise
	// clash is, for distroNeeded with no fixed release, the status of the row that states the build affected ("open") or being triaged
	// beside a fixed release it is at or above (clashFix); "" otherwise.
	clash, clashFix string
	// latest is, for distroReleasedAfter, the newest release the data lists for the CVE (published before the device's), whose fixed
	// release or word it names; fixed is then the highest fixed release the data names in any release. "" otherwise.
	latest string
}

// noFix says the answer is the distribution's "affected, no fix yet" (status open): affected, with no fixed package to install.
func (d distroAnswer) noFix() bool { return d.kind == distroNeeded && d.fixed == "" }

// DistroSource names where a distribution's word comes from, for the evidence line and FixedIn.Source.
func DistroSource(name string) string {
	switch name {
	case "Debian":
		return "Debian Security Tracker"
	case "Alpine Linux":
		return "Alpine Linux security database"
	case "Red Hat Enterprise Linux": // Red Hat's VEX documents and its advisories through OSV.dev; AlmaLinux's errata through OSV.dev
		return "Red Hat security data (© Red Hat, Inc., CC BY 4.0) and AlmaLinux errata via OSV.dev" // the attribution CC BY asks for (THIRD_PARTY_NOTICES.md)
	}
	return "Ubuntu security data"
}

// distroOf is the distribution and release of the device's OS as the feeds name them ("ubuntu", "24.04"; "debian", "12").
func distroOf(in swInfo) (string, string) {
	switch in.os.vendor {
	case "canonical":
		return "ubuntu", in.osVer
	case "debian":
		major, _, _ := strings.Cut(in.osVer, ".")
		return "debian", major
	}
	return "", ""
}

// DevicePackages is the distribution whose own security data the feeds supply ("ubuntu", "debian", "alpine") when it can say something
// about this device: its OS is that distribution and it has at least one package row that data names (distroRows); "" otherwise (the
// feeds module pulls a distribution's files only while some device needs them). With it come the release as the distribution's data
// is asked for it ("24.04", "12"; "" for a distribution
// whose rows of every release are read, Alpine: the branch is chosen per row, distroData.anyRelease) and the source packages of the
// device's package rows as the security data names them (securitySource: "linux" for linux-signed), sorted, each once (the
// distribution feeds keep their rows for these packages only). A kernel counts by its Kernel row alone
// (distroRows). "" and nil when no distribution's data can say something about the device.
func DevicePackages(a Asset) (distro, release string, pkgs []string) {
	d, rel, pkgs := distroRows(a)
	if d == nil || len(pkgs) == 0 {
		return "", "", nil
	}
	slices.Sort(pkgs)
	if d.anyRelease {
		rel = ""
	}
	return d.id, rel, slices.Compact(pkgs)
}

// distroRows are the source packages, as the security data names them, of the device's package rows compared with their
// distribution's data (distroData.pkgOf: an agent's package row with its release and source package, or a package release a person
// gave), with that distribution and the device's release ("" when the OS names none: no row, unless the distribution's rows of every
// release are read, Alpine). A kernel's packages other than its Kernel row (kernelPart) are never compared: the Kernel row stands for the
// running kernel, which is the source package the data lists. One step per row: the match pass reads it several times per device.
func distroRows(a Asset) (d *distroData, release string, pkgs []string) {
	d = distroOfDevice(a)
	if d == nil {
		return nil, "", nil
	}
	osName := d.os(a)
	release = d.rel(osName)
	if release == "" && !d.anyRelease {
		return d, "", nil
	}
	for _, s := range a.Software {
		ver, src, ok := d.pkgOf(s, osName)
		if !ok || d.kernelPart(s) {
			continue
		}
		pkg := d.source(src)
		pkgs = append(pkgs, pkg)
		if d == ubuntuData && s.Packaged && s.builtBy() == "agent" {
			if fam := ubuntuFamilyOf(pkg, ver); fam != familyNone { // a build of Ubuntu Pro's streams: their rows are asked for by their keys
				for _, st := range familyStreams[fam] {
					pkgs = append(pkgs, streamPackage(pkg, st))
				}
			}
		}
	}
	return d, release, pkgs
}

// Distribution kernels. Ubuntu and Debian name a kernel's packages after its ABI (linux-image-7.0.0-43-generic,
// linux-modules-7.0.0-43-generic, linux-headers-6.12.48+deb13-amd64), so apt keeps the previous kernel's packages installed next to
// the new kernel's, under names of their own, and a kernel update installs a new image that runs only after a restart. Their security
// data lists every kernel CVE under the kernel's source package ("linux"), which builds the image, its modules, headers and tools,
// linux-libc-dev and the kernel's userspace tools. A flaw in the kernel is the running kernel's: the device has it once, on its Kernel
// row (intake makes it of the running kernel's image alone), whatever kernel packages are installed. So, on those distributions:
//   - a package of a kernel's source other than the Kernel row (kernelPart: the headers, modules and tools of any kernel, an image that
//     does not run, a metapackage) is never matched: it is a part of a kernel, not the exposure, and its fix can never be a newer
//     release of its own name (linux-headers-7.0.0-43-generic never gets a 7.0.0-44 release);
//   - an installed image the device does not run yet, of the same source, at or above the release the distribution fixed a CVE in
//     (installedKernel) makes the Kernel row's fix a restart into it (FixRestart), not an update to install.
//
// Ubuntu's own OVAL checks of kernel CVEs compare the running kernel (uname), not the installed packages; listing a CVE once per ABI
// package multiplies one flaw by every package of every installed kernel.
//
// The Red Hat family does the same under one name per package: dnf keeps three kernels installed (installonly_limit), each as
// kernel, kernel-core, kernel-modules, kernel-modules-core and kernel-modules-extra of its own build, and every kernel advisory lists
// 30 to 56 binary packages of the kernel's source (kernel-tools, kernel-headers, perf, bpftool, …) under the one fix. Intake makes the
// Kernel row the running kernel's kernel-core build; every other package of the kernel's source is a part (rpmKernelPart). No restart
// hint is given there: installedKernel reads Ubuntu's and Debian's image names only.

// isKernelRow says the row is the Linux kernel itself (the catalogue's Kernel product, NVD's linux_kernel).
func isKernelRow(s Software) bool {
	p := productid.Norm(s.Product)
	return productid.Norm(s.Vendor) == "linux" && (p == "kernel" || p == "linuxkernel")
}

// kernelPart says an agent's package row is, on distribution d, built from a Linux kernel's source package and is not the Kernel row: a
// part of a kernel (headers, modules, tools, an image that does not run, a metapackage, linux-libc-dev), never matched on its own. Only
// a distribution that keeps several kernels' packages installed has parts (distroData.kernelRule); each names them its own way: Ubuntu
// and Debian by the source package (debKernelPart), the Red Hat family by the binary rpm name (rpmKernelPart).
func (d *distroData) kernelPart(s Software) bool {
	if d == nil || !d.kernelRule || !s.Packaged || s.builtBy() != "agent" || isKernelRow(s) {
		return false
	}
	src := strings.ToLower(strings.TrimSpace(s.PkgSource))
	if d.id == DistroRHEL {
		return rpmKernelPart(src)
	}
	return kernelSource(src)
}

// debKernelPart is kernelPart on Ubuntu or Debian.
func debKernelPart(s Software) bool { return debianData.kernelPart(s) }

// withoutKernelParts is rows without the kernel parts (kernelPart) on a device whose distribution keeps several kernels' packages
// installed (distroData.kernelRule); rows itself when there is none to leave out.
func withoutKernelParts(a Asset, rows []Software) []Software {
	d := distroOfDevice(a)
	if d == nil || !d.kernelRule || !slices.ContainsFunc(rows, d.kernelPart) {
		return rows
	}
	out := make([]Software, 0, len(rows))
	for _, s := range rows {
		if !d.kernelPart(s) {
			out = append(out, s)
		}
	}
	return out
}

// kernelImageRE is the name of a kernel image package of Ubuntu or Debian (intake's own rule): linux-image-7.0.0-44-generic,
// linux-image-unsigned-…, linux-image-6.12.57+deb13-amd64; linux-image-generic and linux-image-amd64 are metapackages.
var kernelImageRE = regexp.MustCompile(`^linux-image-(unsigned-)?[0-9]`)

// installedKernel is the newest kernel image installed on the device that is not its Kernel row (an image intake lists under its own
// name: one the device does not run), of the same source package as the Kernel row k as the security data names it, built by the
// distribution itself, and newer than the running one. ok is false when there is none.
func installedKernel(a Asset, k Software) (string, bool) {
	if !isKernelRow(k) || k.PkgVersion == "" || k.PkgSource == "" {
		return "", false
	}
	in := swInfoOn(k, a)
	d, _ := distroOf(in)
	if d == "" {
		return "", false
	}
	src := securitySource(d, strings.ToLower(k.PkgSource))
	best := k.PkgVersion
	for _, s := range a.Software {
		name := strings.ToLower(strings.TrimSpace(s.Product))
		if !debKernelPart(s) || !kernelImageRE.MatchString(name) || securitySource(d, strings.ToLower(s.PkgSource)) != src || !ownBuild(d, src, s.PkgVersion, false) {
			continue
		}
		if c, err := debver.Compare(s.PkgVersion, best); err == nil && c > 0 {
			best = s.PkgVersion
		}
	}
	return best, best != k.PkgVersion
}

// restartInto is the kernel release the device runs after a restart when that alone fixes a CVE the distribution fixed in fixed on
// its Kernel row k: an installed kernel it does not run yet at or above fixed (installedKernel). ok is false otherwise (the fix is to
// install updates).
func restartInto(a Asset, k Software, fixed string) (string, bool) {
	kv, ok := installedKernel(a, k)
	if !ok || fixed == "" {
		return "", false
	}
	c, err := debver.Compare(kv, fixed)
	return kv, err == nil && c >= 0
}

// notKernel are the linux-* source packages that build no kernel, kernel modules, headers or tools.
var notKernel = map[string]bool{"linux-atm": true, "linux-base": true, "linux-sound-base": true, "linux-ftpd": true, "linux-ftpd-ssl": true,
	"linux-igd": true, "linux-minidisc": true, "linux-show-player": true, "linux-apfs-rw": true, "linux-gpib": true, "linux-wlan-ng": true,
	"linux-user-chroot": true}

// kernelSource says whether a source package (as the security data names it, or a signing source of one) builds a Linux kernel or its
// modules, headers and tools: "linux", "linux-signed", "linux-hwe-6.8", "linux-aws", "linux-meta", "linux-restricted-modules". The
// firmware sources (linux-firmware, linux-firmware-raspi) build none.
func kernelSource(pkg string) bool {
	return pkg == "linux" || strings.HasPrefix(pkg, "linux-") && !notKernel[pkg] && !strings.HasPrefix(pkg, "linux-firmware")
}

// securitySource is the source package under which the distribution's security data lists a device's source package.
// Kernel images are built by a signing source package whose binaries carry the kernel's own version, while Ubuntu's and
// Debian's data list the kernel's source: Ubuntu linux-signed → linux, linux-signed-hwe-7.0 → linux-hwe-7.0; Debian
// linux-signed-amd64 (and -arm64, -i386) → linux, and a long-term-support kernel series a Debian release ships as a source of its
// own (Debian 11's linux-6.1, signed by linux-signed-6.1-amd64) → that source. Every other package is listed under its own source name.
func securitySource(distro, src string) string {
	rest, ok := strings.CutPrefix(src, "linux-signed")
	switch {
	case !ok:
		return src
	case distro == "debian":
		series := strings.TrimPrefix(rest, "-")
		if i := strings.LastIndexByte(series, '-'); i >= 0 && debianArch[series[i+1:]] {
			series = series[:i]
		} else if debianArch[series] {
			series = ""
		}
		if series == "" {
			return "linux"
		}
		return "linux-" + series
	}
	return "linux" + rest
}

// debianArch are the architectures Debian names its signed kernel sources after (linux-signed-amd64, linux-signed-6.1-arm64).
var debianArch = map[string]bool{"amd64": true, "arm64": true, "i386": true, "armhf": true, "armel": true, "ppc64el": true, "s390x": true,
	"riscv64": true, "mips64el": true, "loong64": true}

// The distribution's word is about the distribution's own package (review H2 of #732). A package from a PPA or a vendor's
// repository can share the source name and compare higher ("2.4.62-1+ubuntu24.04.1+deb.sury.org+1" against Ubuntu's fix
// "2.4.58-1ubuntu8.8") while being another build, so the word applies only to a revision the distribution itself builds,
// and anything else is left to NVD:
//   - Ubuntu: a revision with Ubuntu's own mark ("3ubuntu13.14", "0ubuntu0.24.04.1", "1ubuntu0.1~22.04.1", "2build1",
//     "1~exp2ubuntu1.1" of an upload Ubuntu took from Debian experimental), followed by any of Ubuntu's later marks in any order: an
//     Ubuntu Pro (ESM) upload ("4ubuntu0.13+esm3" after the release's last update, "1ubuntu0.1~esm1" of a package with no update of
//     its own, written to sort below a public "1ubuntu0.1") and a release backport ("~22.04.1", "0~16.04.18+esm1"); or, for a fix,
//     Ubuntu's unchanged build for a release ("1~24.04.1": ubuntuBackport) or a plain Debian revision ("43.43" of a kernel, "2" of a
//     package Ubuntu took from Debian unchanged; a vendor's own .deb of that form is told apart by its maintainer: vendorPlainBuild);
//   - Debian: a plain revision, optionally a stable update ("+deb12u3", "~deb12u1") and a binNMU ("+b1").
//
// A PPA (~ppa, ondrej's +deb.sury.org), a backport (~bpo12+1), a vendor suffix (~noble, ~ubuntu.24.04, ~bookworm) or a
// native version with no revision does not match. "Not affected" has no version to compare, so on Ubuntu it needs
// Ubuntu's own mark (a plain revision may be a vendor's own .deb), or an unchanged build for a release with a maintainer of Ubuntu's
// builders (strictOwn).
var (
	ubuntuOwnRE = regexp.MustCompile(`^[0-9][0-9.]*(~exp[0-9]+)?((build|ubuntu)[0-9][0-9.]*)+([+~]esm[0-9]+|~[0-9][0-9.]*)*$`)
	debianOwnRE = regexp.MustCompile(`^[0-9][0-9.]*([+~]deb[0-9]+u[0-9]+)?(\+b[0-9]+)?$`)
	// ubuntuCountRE is the counter of Ubuntu's mark ("7.21" of "2ubuntu7.21", "5.24.04.1" of "3ubuntu5.24.04.1").
	ubuntuCountRE = regexp.MustCompile(`(?:build|ubuntu)([0-9][0-9.]*)`)
)

// ubuntuOwn says a revision has Ubuntu's own form (ubuntuOwnRE). Ubuntu counts its uploads after its mark with plain numbers and
// writes a release number only inside the counter, after an upload number and before a further one ("0ubuntu0.24.04.1",
// "3ubuntu5.24.04.1"), so its month, the only number with a leading zero, is never the counter's first or last number. A mark
// with such a number there ("1ubuntu24.04", "1ubuntu24.04.1": a vendor's package named after the release) is not Ubuntu's.
func ubuntuOwn(rev string) bool {
	if !ubuntuOwnRE.MatchString(rev) {
		return false
	}
	for _, m := range ubuntuCountRE.FindAllStringSubmatch(rev, -1) {
		parts := strings.Split(strings.TrimRight(m[1], "."), ".")
		for i, p := range parts {
			if len(p) > 1 && p[0] == '0' && (i < 2 || i == len(parts)-1) {
				return false
			}
		}
	}
	return true
}

// ubuntuKernelRE is the revision of an Ubuntu kernel built for an older release or a cloud: "45.45~22.04.1" (HWE),
// "1015.16~22.04.1" (a cloud kernel), the plain ABI.upload revision with the release it was backported to (review round 2 of
// #732). Digits only after "~", so "45.45~ppa1" and "~bpo" do not match.
var ubuntuKernelRE = regexp.MustCompile(`^[0-9][0-9.]*(~[0-9][0-9.]*)*$`)

// ownBuild says whether the installed revision is the distribution's own build of the source package pkg (as the security data
// names it); strict is the rule for "not affected".
func ownBuild(distro, pkg, version string, strict bool) bool {
	rev := debver.Revision(version)
	if distro == "debian" {
		return debianOwnRE.MatchString(rev)
	}
	if !strict && (pkg == "linux" || strings.HasPrefix(pkg, "linux-")) && ubuntuKernelRE.MatchString(rev) {
		return true
	}
	return ubuntuOwn(rev) || !strict && (ubuntuBackport(rev) || debianOwnRE.MatchString(rev) && !strings.Contains(rev, "deb"))
}

// debBuild is who built a dpkg package as far as the Debian version conventions tell (debBuildOf).
type debBuild int

const (
	buildUnknown  debBuild = iota // not a Debian version: nothing is known
	buildOwn                      // the distribution's own revision (ownBuild)
	buildMarked                   // the distribution's packaging mark outside its own revision form: the builder is not known
	buildUpstream                 // none of the distribution's marks: a release in its upstream's own numbering
)

// The distribution's packaging marks anywhere in a version: Ubuntu's upload mark ("2ubuntu7", "3build1"), its ESM mark ("+esm3",
// "~esm1") and the release suffix of its backports ("~24.04.1", "~ubuntu24.04.3", "~ubuntu0.22.04.2"); Debian's stable updates
// ("+deb13u1", "~deb12u1"), binary rebuilds ("+b1") and backports ("~bpo12+1").
var (
	ubuntuMarkRE = regexp.MustCompile(`[0-9](?:ubuntu|build)[0-9]|[+~]esm[0-9]|~(?:ubuntu)?(?:0\.)?[0-9]{2}\.[0-9]{2}`)
	debianMarkRE = regexp.MustCompile(`[+~]deb[0-9]+u[0-9]+|\+b[0-9]+$|~bpo[0-9]`)
)

// debBuildOf tells, from a dpkg version alone, whether the distribution built the package (Debian policy: the revision after the last
// hyphen is the packager's, and the distribution writes it in its own form, ownBuild), whether the version carries one of the
// distribution's packaging marks outside that form (an Ubuntu backport suffix, a vendor's "1ubuntu24.04": the builder is not known),
// or none of them at all: a vendor's or PPA's build ("1.28.0-1~noble", "17.6-1.pgdg24.04+1", "22.20.0-1nodesource1",
// "8.3.27-1+ubuntu24.04.1+deb.sury.org+1"), another distribution's build ("+deb13u1" on Ubuntu), or a native package ("12.2.1") whose
// version is its upstream release. Such a package's upstream version is the release the upstream's ranges speak of, and a distribution's
// fix for its own build of the same source says nothing about it. A plain revision reads as the distribution's own here; on Ubuntu its
// maintainer may still say a vendor built it (vendorPlainBuild, read beside this by distroData.upstream).
func debBuildOf(distro, pkg, version string) debBuild {
	if !debver.Valid(version) {
		return buildUnknown
	}
	switch {
	case ownBuild(distro, pkg, version, false):
		return buildOwn
	case distro == "ubuntu" && ubuntuMarkRE.MatchString(version), distro == "debian" && debianMarkRE.MatchString(version):
		return buildMarked
	}
	return buildUpstream
}

// distroDecides says only the distribution's own data judges row in for v: a package an agent read from an Ubuntu or Debian package
// database whose release is the distribution's own build (its revision carries the distribution's mark, "1ubuntu2", "+deb13u1", it is
// Ubuntu's unchanged build for a release, "1~24.04.1", or a kernel the distribution built), on a box where that distribution's
// security feeds are on (Vuln.DistroOn). NVD's upstream ranges do not see the fixes a distribution backports, so they never raise a
// finding on such a package (an exploited kernel CVE whose NVD range names the upstream 7.0.0 on Ubuntu's 7.0.0-44.44): its finding
// waits for the distribution's word, fixed or "affected, no fix yet" (status open). A plain revision ("131.0.6778.85-1") whose
// maintainer is unknown and a distribution whose feeds are off keep NVD; a vendor's own .deb known by its maintainer is no package of
// the distribution (packaged is false: vendorPlainBuild).
func distroDecides(in swInfo, v Vuln) bool {
	if !in.packaged || in.pkgVer == "" || in.pkgSrc == "" {
		return false
	}
	if in.pkgDistro == rhelData { // Red Hat's family: its own build (the el mark), its feeds on
		return in.pkgRel != "" && v.DistroOn[DistroRHEL] && rpmOwn(in.pkgVer)
	}
	d, rel := distroOf(in)
	if d == "" || rel == "" || !v.DistroOn[d] {
		return false
	}
	if streamSpeaks(in, v) { // a build of one of Ubuntu Pro's streams, which its streams' data speaks of (streamJudge)
		return true
	}
	pkg := securitySource(d, in.pkgSrc)
	if pkg == "linux" || strings.HasPrefix(pkg, "linux-") {
		return ownBuild(d, pkg, in.buildVer(), false)
	}
	rev := debver.Revision(in.buildVer())
	if d == "debian" {
		return strings.Contains(rev, "deb") && debianOwnRE.MatchString(rev)
	}
	return ubuntuOwn(rev) || ubuntuBackport(rev)
}

// distroVerdict reads v.Distro for the software row through its distribution's adapter (distroData), the same way for every
// distribution the feeds supply; ok is false when the distribution has no word on it (no row of the package for the release, a fixed
// release about another build, a build that is not the distribution's own).
func distroVerdict(in swInfo, v Vuln) (distroAnswer, bool) {
	if len(in.pkgAlso) > 0 { // a row that stands for the binaries of one source rpm (sourcenames.go)
		return groupVerdict(in, v)
	}
	d := in.pkgDistro
	if d == nil || in.pkgVer == "" || in.pkgSrc == "" || len(v.Distro) == 0 || in.pkgRel == "" && !d.anyRelease {
		return distroAnswer{}, false
	}
	ver := d.release(in.pkgVer)
	if ver == "" {
		return distroAnswer{}, false
	}
	pkg := d.source(in.pkgSrc)
	if r := streamJudge(in, v); r.has { // a build of one of Ubuntu Pro's streams its data speaks of: only those streams decide it
		return r.a, r.ok
	}
	var rows []DistroFix
	for _, f := range v.Distro {
		// Red Hat's statement of the release's package with no build is about the family's own plain build only (rpmStatementSpeaksFor):
		// no word from it, no disagreement with a fix, for any other
		if f.Distro == d.id && f.Package == pkg && rpmStatementSpeaksFor(f, ver, in.pkgOrigin) {
			rows = append(rows, f)
		}
	}
	f, ok := d.choose(rows, in.osName, in.pkgRel, ver)
	if !ok { // no word on the device's release: it may be one published after every fix the data lists
		return distroReleasedAfterFix(in, v, d, pkg, ver, rows)
	}
	return rowVerdict(in, d, pkg, ver, f, rows)
}

// rowVerdict is the word of row f, the row of rows (the data's rows of source package pkg) that decides the installed release ver on the
// device's release (distroData.choose), read through adapter d; ok is false when it decides nothing (a fixed release about another build,
// a build that is not the distribution's own, a triage).
func rowVerdict(in swInfo, d *distroData, pkg, ver string, f DistroFix, rows []DistroFix) (distroAnswer, bool) {
	build := d.release(in.buildVer()) // who built it and for which release; ver is what the data compares
	a := distroAnswer{pkg: pkg, name: d.name, release: cmp.Or(in.pkgRel, f.Release)}
	if f.Release != a.release {
		a.from = f.Release
	}
	switch f.Status {
	case "fixed":
		if !d.applies(pkg, in.pkgRel, build, ver, f.Fixed) {
			return distroAnswer{}, false
		}
		c, ok := d.compare(ver, f.Fixed)
		if !ok {
			return distroAnswer{}, false // a version Vedette cannot compare: NVD decides
		}
		if c >= 0 && !speaksFor(f, rows, d, in.pkgRel, build) {
			// a fix about other builds: of the release's Ubuntu Pro pocket only, while this is the main archive's build (a later public
			// upload need not carry the ESM patch), or of the device's release while this build was made for another (left from the
			// release the device was upgraded from): it never proves this build fixed
			return distroAnswer{}, false
		}
		a.fixed, a.pro, a.kind = f.Fixed, f.Pro, distroNeeded
		if c >= 0 {
			a.kind = distroFixedHere
			if g, ok := disagreeing(rows, d, in.pkgRel, build, f); ok {
				// the distribution's data also states this build affected with no fix yet, or still being triaged (Ubuntu's OSV and VEX
				// files disagree): the cautious word stands, the pair stays affected and a finding of an exploited CVE stays detected
				a.kind, a.fixed, a.reason, a.pro, a.clash, a.clashFix = distroNeeded, "", g.Reason, g.Pro, g.Status, f.Fixed
			}
		}
	case "not_affected": // no version to compare: the strict rule, or a kernel the distribution signed itself; never another build's word
		if !strictOwn(d, in, pkg, build) && (!d.kernelRule || !signedKernel(in.pkgSrc) || !d.own(pkg, build, false)) || !speaksFor(f, rows, d, in.pkgRel, build) {
			// a "not affected" this build does not carry the mark for (a plain revision the distribution took unchanged) never hides
			// the release's own "affected, no fix yet" that does apply to it (Ubuntu's OSV record beside its VEX statement): the
			// cautious word stands
			rest := slices.DeleteFunc(slices.Clone(rows), func(r DistroFix) bool { return r.Status == "not_affected" })
			if g, ok := d.choose(rest, in.osName, in.pkgRel, ver); ok && g.Status == "open" && d.own(pkg, build, false) {
				a.kind, a.reason, a.pro = distroNeeded, g.Reason, g.Pro
				return a, true
			}
			return distroAnswer{}, false
		}
		if g, ok := disagreeing(rows, d, in.pkgRel, build, f); ok && g.Status == distroTriage {
			// the distribution also states that it is still triaging this build: no word that decides, as for the triage alone (an
			// "affected, no fix yet" beside it is Ubuntu's OSV record without a fixed event, which the stated word outranks)
			return distroAnswer{}, false
		}
		a.kind, a.pro = distroNotAffected, f.Pro
	case "open": // affected, no fix yet: the device has the flaw until the distribution publishes a fixed package
		// A word on every CVE: the pair is decided affected. Only a CVE some exploitation signal names becomes a finding (judge); any
		// other would ask for an update that does not exist, so it is decided with no finding (DistroNoFixYet) until the fix comes.
		if !d.own(pkg, build, false) {
			return distroAnswer{}, false
		}
		a.kind, a.reason, a.pro = distroNeeded, f.Reason, f.Pro
	default: // being triaged (distroTriage) or a status this matcher does not know: no word that decides
		return distroAnswer{}, false
	}
	return a, true
}

// speaksFor says the distribution's row f (one of rows, the rows of its source package) is about the installed release ver on the
// device's release rel: the build the revision names (packageBuild: the release it was made for, the Ubuntu Pro pocket) is one the
// row speaks for (rowBuilds). A distribution whose rows of every release are read (Alpine) has one build per branch: always.
func speaksFor(f DistroFix, rows []DistroFix, d *distroData, rel, ver string) bool {
	if d.anyRelease {
		return true
	}
	t, _ := OriginSet{Builds: rowBuilds(f, rows)}.contains(packageBuild(Origin{Kind: OriginDistro, Distro: d.id, Release: rel}, ver))
	return t == Yes
}

// disagreeing is a row of rows (the rows of one source package) about the device's release rel that states the installed build ver
// affected with no fix yet or still being triaged (speaksFor), beside fix, the row that decided; ok is false when none does. Red Hat's
// "under investigation" is not one: the feed keeps it only where it is the VEX document's only word on the release's package, and a
// fixed release of it (an advisory's, or AlmaLinux's own build ahead of Red Hat) is the later word on the builds that carry the fix.
func disagreeing(rows []DistroFix, d *distroData, rel, ver string, fix DistroFix) (DistroFix, bool) {
	for _, f := range rows {
		if f.Release == rel && (f.Status == "open" || f.Status == distroTriage && d != rhelData) && speaksFor(f, rows, d, rel, ver) && !publicBelowProFix(fix, f) {
			return f, true
		}
	}
	return DistroFix{}, false
}

// publicBelowProFix says row g, an "affected, no fix yet" or a triage of the release itself, is about the public archive's builds below
// fix, a Pro fix that speaks for every build (proFixEveryBuild): past standard support the public archive takes no more uploads, so its
// word is about its last build, below the fix, and does not disagree with a build at or above it.
func publicBelowProFix(fix, g DistroFix) bool {
	return !g.Pro && proFixEveryBuild(fix)
}

// signedKernel says a source package is a signing source of a kernel ("linux-signed", "linux-signed-hwe-7.0", "linux-signed-amd64"): the
// distribution signs its own kernel images, so the image's plain ABI revision ("44.44") is the distribution's build, and the
// distribution's "not affected" for the kernel's source applies to it (a mainline or vendor kernel is not built by a signing source).
func signedKernel(src string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(src)), "linux-signed")
}

// upstreamJudges says NVD's upstream ranges judge a package the distribution built for v: the distribution's data lists fixed
// releases only (distroData.fixedOnly, Alpine's secdb) and has no word on the package, and its feed is not loading (with its first
// pull still to come, the matcher waits for it rather than read the upstream ranges). A package of such a distribution is its upstream
// release unless the data names a fix of its own (Grype's apk matcher: an NVD match stands unless secdb has a fix for it).
func upstreamJudges(in swInfo, v Vuln) bool {
	d := in.pkgDistro
	if d == nil || !d.fixedOnly || !in.packaged || v.DistroLoading[d.id] {
		return false
	}
	_, ok := distroVerdict(in, v)
	return !ok
}

// debianKernelMoves says the package is Debian's kernel (source linux, its signed images included: securitySource), whose stable
// updates bring newer upstream point releases, so an installed build of another upstream release than the fix still compares with it,
// as long as both are of one kernel series ("6.1" of 6.1.119-1 and 6.1.128-1): a stable release keeps its kernel series, so a kernel of
// another series (a later release's kernel installed by hand) is not the build the fix is about.
// A long-term-support series a release ships as a source of its own (linux-6.1 on Debian 11) moves the same way inside its series.
func debianKernelMoves(distro, pkg, installed, fixed string) bool {
	series, own := strings.CutPrefix(pkg, "linux-")
	if distro != "debian" || pkg != "linux" && !own {
		return false
	}
	si, ok1 := kernelSeries(installed)
	sf, ok2 := kernelSeries(fixed)
	return ok1 && ok2 && si == sf && (pkg == "linux" || series == si)
}

// kernelSeries is the kernel series of a Debian kernel package version, its first two upstream numbers ("6.1" of "6.1.119-1",
// "6.12" of "6.12.57-1"); ok is false for a version with an epoch or without two leading numbers.
func kernelSeries(v string) (string, bool) {
	if strings.Contains(v, ":") {
		return "", false
	}
	nums, ok := leadingRelease(v)
	if !ok || len(nums) < 2 {
		return "", false
	}
	return fmt.Sprintf("%d.%d", nums[0], nums[1]), true
}

// noUpdateWords says why the distribution named publishes no security update for an entry it lists as affected (DistroFix.Reason:
// Debian's reasons, Ubuntu's negligible, Red Hat's remediation), "" for none.
func noUpdateWords(name, reason string) string {
	if name == "Red Hat Enterprise Linux" { // Red Hat's words (feeds' vexReason): "Fix deferred", "Will not fix", "Out of support scope"
		switch reason {
		case "postponed":
			return "has deferred the fix (no update is planned yet; one may come later)"
		case "ignored":
			return "will not fix it"
		case "end_of_life":
			return "rates it outside the release's support scope, so no update is planned"
		}
		return ""
	}
	switch reason {
	case "postponed":
		return "will fix it in a later point release, not in a security update"
	case "ignored":
		return "has decided not to fix it in this release"
	case "minor":
		return "rates it a minor issue, fixed in a later point release rather than a security update"
	case "unimportant":
		return "rates it unimportant for its packages"
	case "end_of_life":
		return "no longer gives this release security support for the package"
	}
	return ""
}

// distroMatch is matchOne's result for a row the distribution has a word on.
func distroMatch(a Asset, s Software, in swInfo, v Vuln, d distroAnswer, now time.Time) (Match, outcome) {
	src := DistroSource(d.name)
	stream := streamLabel(d) // " (Ubuntu Pro FIPS-updates)": the word of one of Ubuntu Pro's streams, about its own builds
	if d.kind != distroNeeded {
		note := fmt.Sprintf("Not affected: %s %s fixed %s in %s %s%s, and this device has %s (%s). Vedette closed this by itself and reopens it if a later match says the device is affected.",
			d.name, d.release, v.CVE, clean(d.pkg), clean(d.fixed), stream, in.shownPkg(), src)
		provedOn := strings.TrimSpace(in.pkgVer)
		if d.kind == distroReleasedAfter {
			note = "Not affected: " + afterFixWords(in, v, d) + " Vedette closed this by itself and reopens it if a later match says the device is affected."
		}
		if d.kind == distroNotAffected { // the distribution's word on the package, no version compared
			provedOn = ""
			note = fmt.Sprintf("Not affected: %s says its %s package of %s %s%s is not affected by %s (%s). Vedette closed this by itself and reopens it if a later match says the device is affected.",
				d.name, clean(d.pkg), d.name, d.release, stream, v.CVE, src)
		}
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now}, provedOn: provedOn,
			gate: shadowDistro(in, v, d)}, outNotAffected
	}
	m := Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Basis: BasisVersion, Confidence: ConfVersion, Severity: SeverityHigh, bounded: true,
		byDistro: true}
	if v.Ransomware || v.EPSS >= 0.5 {
		m.Severity = SeverityCritical
	}
	pro := stream
	if pro == "" && d.pro {
		pro = " (Ubuntu Pro)"
	}
	if d.from != "" { // the fix of another branch decides (alpineFixBranch): say which
		pro += fmt.Sprintf(" for its %s branch", d.from)
	}
	said := fmt.Sprintf("%s fixed %s in %s %s%s (%s)", d.name, v.CVE, clean(d.pkg), clean(d.fixed), pro, src)
	until := fmt.Sprintf("so this device has the flaw until it installs %s's security updates.", d.name)
	if d.fixed == "" { // the distribution's word "affected, no fix yet"
		said = fmt.Sprintf("%s lists its %s package as affected by %s, with no fixed release yet (%s)", d.name, clean(d.pkg), v.CVE, src)
		until = fmt.Sprintf("so this device has the flaw until %s publishes a fixed package and the device installs it.", d.name)
		if w := noUpdateWords(d.name, d.reason); w != "" {
			said = fmt.Sprintf("%s lists its %s package as affected by %s and %s (%s)", d.name, clean(d.pkg), v.CVE, w, src)
			until = "so this device has the flaw until a fixed package comes; watch for it or accept the risk."
		}
		if d.clash != "" { // the distribution's files disagree about this build
			word := "affected, with no fixed release yet"
			if d.clash == distroTriage {
				word = "still being triaged"
			}
			said = fmt.Sprintf("%s fixed %s in %s %s%s, but its data also lists this build as %s (%s)", d.name, v.CVE, clean(d.pkg), clean(d.clashFix), stream, word, src)
			until = fmt.Sprintf("so it stays open until %s's data agrees.", d.name)
		} else if stream != "" { // a stream's build: its fix comes in that stream
			w := streamWords[d.stream]
			said = fmt.Sprintf("%s lists its %s package of %s %s as affected by %s in %s, with no fixed release yet (%s)",
				d.name, clean(d.pkg), d.name, d.release, v.CVE, w, src)
			if r := noUpdateWords(d.name, d.reason); r != "" { // until: a fixed package may not come (set above)
				said = fmt.Sprintf("%s lists its %s package of %s %s as affected by %s in %s and %s (%s)", d.name, clean(d.pkg), d.name, d.release, v.CVE, w, r, src)
			} else {
				until = fmt.Sprintf("so this device has the flaw until %s publishes a fixed package in %s and the device installs it.", d.name, w)
			}
		} else if d.pro { // the release's package is tracked in an Ubuntu Pro pocket only: no public fix is promised
			said = fmt.Sprintf("%s lists its %s package of %s %s as affected by %s in Ubuntu Pro (ESM), with no fixed release yet (%s)",
				d.name, clean(d.pkg), d.name, d.release, v.CVE, src)
			until = fmt.Sprintf("so this device has the flaw until %s publishes a fixed package, which for this package comes through Ubuntu Pro (ESM) only, and the device installs it.", d.name)
		}
	}
	m.Evidence = Evidence{CheckedAt: now, Summary: fmt.Sprintf("%s runs %s %s from %s %s's packages. %s"+suspectedClause,
		clean(a.Name), softwareName(s.Display, in.buildVer()), in.shownPkg(), d.name, d.release, said)}
	if k, ok := restartInto(a, s, d.fixed); ok { // the fixed kernel is installed and not running yet
		until = fmt.Sprintf("and the fixed kernel %s is already installed, so this device has the flaw until it restarts into it.", clean(k))
		m.Evidence.Summary += fmt.Sprintf(" The fixed kernel %s is already installed: a restart into it fixes this.", clean(k))
	}
	if s.Source == "agent" { // The agent read the installed package; a detection
		m.Evidence.Agent = true
		if deviceSays(a) { // a person's OS correction is not the device's word
			m.Evidence.Source = SourceAgent
		}
		m.Evidence.Summary = fmt.Sprintf("The agent on %s reports %s %s installed from %s %s's packages. %s, %s",
			clean(a.Name), softwareName(s.Display, in.buildVer()), in.shownPkg(), d.name, d.release, said, until)
	}
	return m, outMatch
}

// Why a distribution's package stays undecided for a CVE (distroSilence): the package is judged by its distribution's word alone and
// the distribution's data the box keeps has no word it may decide by. A closed list.
const (
	// DistroNoFixYet: the distribution lists its own build of the package as affected with no fixed release yet (affected_no_fix), and
	// no exploitation signal names the CVE: it becomes a finding when the distribution publishes the fix or a signal comes. Not a cause
	// of an undecided pair: the distribution decided it, and the coverage counts it decided affected (CoverageDistroNoFix).
	DistroNoFixYet = "distro_no_fix_yet"
	// DistroOtherPackages: the distribution lists the CVE for other packages only (another kernel flavour of the release, such as
	// linux-aws or linux-azure, or the package in no release the box keeps).
	DistroOtherPackages = "distro_other_packages"
	// DistroOtherReleases: the distribution lists the CVE for this package in other releases only (most often a CVE fixed before the
	// device's release came out, which the distribution never lists for it).
	DistroOtherReleases = "distro_other_releases"
	// DistroOtherBuild: the distribution's row for the package is about another build than the installed one (a build with the
	// distribution's mark outside its own revision form, whose builder is not known; a kernel of another series than its fix). A
	// build with none of the distribution's marks, or on Ubuntu a vendor's build with a plain revision, is its upstream product
	// (distroData.upstream) and never gets here; the distribution's own build below its fix is affected whatever its upstream release
	// (debApplies).
	DistroOtherBuild = "distro_other_build"
	// DistroNotListed: the distribution's data has no row of the CVE at all (not triaged yet, or its feed holds no row of it yet).
	DistroNotListed = "distro_not_listed"
	// DistroTriaging: the distribution states that it is still triaging the CVE for this package in this release (Ubuntu's needs-triage,
	// VEX under_investigation; Debian's undetermined), so it has no word that decides yet.
	DistroTriaging = "distro_triage"
	// DistroNoData: Vedette has no security data of the device's distribution (Red Hat, SUSE and the other RPM distributions).
	DistroNoData = "distro_no_data"
)

// DistroSilences lists every cause of distroSilence: the causes of a pair no question asks about, beside PossibleCauses (the causes of
// a question); an agent's package row without its release or source takes PossibleCause's CauseVersionNeeded.
var DistroSilences = []string{DistroOtherPackages, DistroOtherReleases, DistroOtherBuild, DistroNotListed, DistroTriaging,
	DistroNoData, CauseVersionNeeded}

// distroSpeaks says the distribution's data states something about the installation for v, whatever the status: a row of its source
// package (as the data names it) for the device's release, and the installed release is the distribution's own build. Such a pair is
// related to the line even when no CVE record or NVD row names the product (a CVE only the distribution lists for its package): its
// statement decides it, or names why it does not (distroSilence). A build the distribution did not make is never spoken for.
func distroSpeaks(in swInfo, v Vuln) bool {
	if len(in.pkgAlso) > 0 { // a row that stands for the binaries of one source rpm (sourcenames.go)
		return groupSpeaks(in, v)
	}
	if streamSpeaks(in, v) { // a build of one of Ubuntu Pro's streams, which its streams' data speaks of (streamJudge)
		return true
	}
	d, pkg, ok := ownPackage(in)
	if !ok || len(v.Distro) == 0 {
		return false
	}
	if d.fixedOnly { // data of fixed releases only (Alpine): a row that decides nothing leaves the package to the upstream ranges
		_, ok := distroVerdict(in, v)
		return ok
	}
	return slices.ContainsFunc(v.Distro, func(f DistroFix) bool {
		return f.Distro == d.id && f.Package == pkg && (d.anyRelease || f.Release == in.pkgRel)
	})
}

// ownPackage is the distribution whose data speaks for row in and the row's source package as that data names it: an agent's package
// row of the distribution's own build (a PPA, a backport or a vendor's build is not), with its package release, its source package
// and, unless the data reads every release, the device's release known. A distribution whose data lists fixed releases only (Alpine)
// built every release of its packages. ok is false for any other row.
func ownPackage(in swInfo) (d *distroData, pkg string, ok bool) {
	d = in.pkgDistro
	if d == nil || !in.packaged || in.pkgVer == "" || in.pkgSrc == "" || in.pkgRel == "" && !d.anyRelease {
		return nil, "", false
	}
	pkg = d.source(in.pkgSrc)
	if d.fixedOnly {
		return d, pkg, true
	}
	ver := d.release(in.buildVer())
	return d, pkg, ver != "" && d.own(pkg, ver, false)
}

// distroWaits says why a package the distribution built has no word of its security data on the box yet, ok false when it has
// (distroWaitsOn).
func distroWaits(in swInfo, v Vuln) (string, bool) {
	why, _, ok := distroWaitsOn(in, v)
	return why, ok
}

// distroFixedFeeds are, per distribution, the feeds of its fixed and affected rows; distroStatementsFeed is Ubuntu's feed of "not
// affected" statements. A wait names them (DeviceCheck.MissingData).
var distroFixedFeeds = map[string][]string{"ubuntu": {"ubuntu-osv"}, "debian": {"debian-tracker"}, "alpine": {"alpine-osv"}, "rhel": {"redhat-osv", "alma-osv"}}

const distroStatementsFeed = "ubuntu-vex"

// distroWaitsOn is distroWaits with the ids of the feeds waited for. The data is missing when the distribution's first download is
// still to come (Vuln.DistroFirstLoad: Ubuntu's fixed rows can be in while its "not affected" statements are not; bounded by feeds'
// DistroFirstLoadWindow), or, for a CVE that is not a CISA list entry, the rows the feeds keep were kept for other packages or
// releases than this one and the feed's next pull brings them (Vuln.DistroKept; feeds keep the CISA list's rows whatever the
// packages). Only the distribution's word decides its own packages: until it is in, no finding opens from NVD's upstream ranges or
// from part of its data, and none is proved gone.
func distroWaitsOn(in swInfo, v Vuln) (string, []string, bool) {
	if len(in.pkgAlso) > 0 { // a row that stands for the binaries of one source rpm (sourcenames.go)
		return groupWaits(in, v)
	}
	d := in.pkgDistro
	src := strings.TrimSpace(in.pkgSrc)
	if d == nil || !in.packaged || src == "" || d.release(in.pkgVer) == "" { // the rows the data names, as feeds keeps them (pkgOf)
		return "", nil, false
	}
	if !d.fixedOnly && !distroDecides(in, v) { // Ubuntu, Debian: a build of the distribution's own, its feeds on
		return "", nil, false
	}
	// a CISA list entry waits for the fixed rows only: a late "not affected" statement may close it, but it is never held back for one
	if l := v.DistroFirstLoad[d.id]; l.Fixed || l.Statements && !cisaListed(v) {
		var feeds []string
		if l.Fixed {
			feeds = append(feeds, distroFixedFeeds[d.id]...)
		}
		if l.Statements {
			feeds = append(feeds, distroStatementsFeed)
		}
		return fmt.Sprintf("%s's security data is still loading on this box (its first download)", d.name), feeds, true
	}
	kept, ok := v.DistroKept[d.id]
	if !ok || cisaListed(v) {
		return "", nil, false
	}
	feeds := distroFixedFeeds[d.id]
	if d.id == "ubuntu" {
		feeds = append(slices.Clip(feeds), distroStatementsFeed)
	}
	if _, has := slices.BinarySearch(kept, d.source(src)); !has {
		return fmt.Sprintf("%s's security data for this package comes with the next download (the stored rows were kept for the packages known before)", d.name), feeds, true
	}
	if rel := in.pkgRel; rel != "" && !d.anyRelease && hasReleaseMarks(kept) {
		if _, has := slices.BinarySearch(kept, "@"+rel); !has {
			return fmt.Sprintf("%s's security data for %s %s comes with the next download", d.name, d.name, rel), feeds, true
		}
	}
	return "", nil, false
}

// cisaListed says whether v is an entry of the CISA list, whose distribution rows feeds keep whatever the devices' packages.
func cisaListed(v Vuln) bool { return v.listed() && (v.Source == "" || v.Source == "cisa-kev") }

// hasReleaseMarks says whether a kept list names the releases it was kept for ("@26.04").
func hasReleaseMarks(kept []string) bool {
	return slices.ContainsFunc(kept, func(k string) bool { return strings.HasPrefix(k, "@") })
}

// distroLoaded says distribution d's data decides its own packages on the box, as the pass's entry v carries the feeds' state (every
// entry of a pass carries the same): its feed is on and not waiting for its first pull (Vuln.DistroOn, Vuln.DistroLoading). A
// distribution whose data lists fixed releases only (Alpine) has no DistroOn: its data is loaded unless its first pull is to come.
func distroLoaded(d *distroData, v Vuln) bool {
	return !v.DistroLoading[d.id] && (d.fixedOnly || v.DistroOn[d.id])
}

// distroSilence is why the distribution's data decides nothing (or DistroNoFixYet: it decided "affected, no fix yet" and no finding is
// raised) for a package it built (distroVerdict has no word and NVD's upstream
// ranges may not judge it: upstreamJudges), one of DistroSilences; "" when its data or the upstream ranges decide, or the row is not an
// agent's package row. A CVE the rows kept for the devices' packages do not list for the release, but the whole files do in another
// package (Vuln.DistroFresh), is DistroOtherPackages. A CVE outside the reporting window gets here only on a device a finding of it holds
// (window.go, M-15). A new way for an entry to reach a row here goes into speakRows too (match.go).
func distroSilence(in swInfo, v Vuln) string {
	if len(in.pkgAlso) > 0 { // a row that stands for the binaries of one source rpm (sourcenames.go)
		return groupSilence(in, v)
	}
	d := in.pkgDistro
	switch {
	case !in.packaged:
		return "" // a release a person gave: the matcher does not read it against the distribution's data
	case d == nil:
		return DistroNoData
	case in.pkgVer == "" || in.pkgSrc == "":
		return CauseVersionNeeded
	}
	if a, ok := distroVerdict(in, v); ok {
		if a.noFix() && !v.exploited() { // decided "affected, no fix yet", with no finding
			return DistroNoFixYet
		}
		return ""
	}
	if r := streamJudge(in, v); r.has { // its streams' rows speak of it and decide nothing: a triage, or members that disagree
		return r.cause
	}
	if d.silenceAsks && !distroLoaded(d, v) {
		return DistroNoData // no word, and its feeds are off or one of them holds nothing yet
	}
	if upstreamJudges(in, v) {
		return ""
	}
	// no word that decides: a statement about the package is about another build than the installed one (its "affected, no fix yet"
	// included: a build the distribution did not make is never decided by it)
	pkg := d.source(in.pkgSrc)
	release := func(f DistroFix) bool { return d.anyRelease || f.Release == in.pkgRel }
	var mine, sameRelease, samePkg, listed, decisive, triage bool
	for _, f := range v.Distro {
		if f.Distro != d.id {
			continue
		}
		listed = true
		switch {
		case f.Package == pkg && release(f):
			mine = true
			triage = triage || f.Status == distroTriage
			decisive = decisive || f.Status == "fixed" || f.Status == "not_affected"
		case release(f):
			sameRelease = true
		case f.Package == pkg:
			samePkg = true
		}
	}
	switch {
	case triage && !decisive: // the triage outranks "open" (chooseInRelease); a fixed or not-affected row about another build does not wait for it
		return DistroTriaging
	case mine:
		return DistroOtherBuild
	case sameRelease, !d.anyRelease && d != rhelData && v.listedHere(d.id, in.pkgRel):
		// the whole files list it for the release in another package; Red Hat's documents name a release in statements the feed does
		// not keep as rows (a module stream's package, one build), maybe of this very package, so theirs does not say "another package"
		return DistroOtherPackages
	case samePkg:
		return DistroOtherReleases
	case listed:
		return DistroOtherPackages
	}
	return DistroNotListed
}
