package findings

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/rpmver"
)

// DistroRHEL is the feeds' distro id of Red Hat Enterprise Linux and the rebuilds that ship its packages under the same names and
// releases (Rocky Linux, AlmaLinux): Red Hat's own data and AlmaLinux's errata (both through OSV.dev) give its rows. CentOS, Oracle
// Linux, Fedora and Amazon Linux build their own releases and are not read by it (distroUnread keeps asking for their packages).
const DistroRHEL = "rhel"

// rhelFamilyRE names the distributions the Red Hat data speaks for; rhelMajorRE is the major release that follows the name
// ("Rocky Linux release 9.2 (Blue Onyx)", "Red Hat Enterprise Linux 9.4", "AlmaLinux 8.10"). Only 8 and 9 are read: the feeds keep
// their mainline streams (RHEL 10's records are per minor release, and an EUS/AUS stream is another build line).
var (
	rhelFamilyRE = regexp.MustCompile(`(?i)\b(red ?hat enterprise linux|rhel|rocky ?linux|almalinux)\b`)
	rhelMajorRE  = regexp.MustCompile(`(?i)\b(?:red ?hat enterprise linux|rhel|rocky ?linux|almalinux)\b\D{0,40}?\b([0-9]{1,2})(?:\.[0-9]+)*\b`)
	rhelMinorRE  = regexp.MustCompile(`(?i)\b(?:red ?hat enterprise linux|rhel|rocky ?linux|almalinux)\b\D{0,40}?\b[0-9]{1,2}\.([0-9]{1,2})\b`)
	// rpmOwnRE is the mark the distribution's own builds carry in their release ("60.el9_2.7", "1.module+el9.2.0+1234+abcd", "3.el8");
	// a release without it is another builder's package, judged as its upstream product.
	rpmOwnRE = regexp.MustCompile(`(?i)(^|[._+])el[0-9]+([._+]|$)`)
	// rpmModuleRE marks a module stream's build: its fixes are about that stream's packages only.
	rpmModuleRE = regexp.MustCompile(`(?i)module[+_]el[0-9]`)
	// almaMarkRE is AlmaLinux's rebuild mark on a release Red Hat built first ("60.el9_2.7.alma.1"): it says who rebuilt it, not a later fix.
	almaMarkRE = regexp.MustCompile(`(?i)\.alma(\.[0-9]+)?$`)
)

// rhelRelease is the major release of a Red Hat family OS name as the feeds name it ("8", "9"); "" for another OS or release.
func rhelRelease(osName string) string {
	m := rhelMajorRE.FindStringSubmatch(osName)
	if m == nil || m[1] != "8" && m[1] != "9" {
		return ""
	}
	return m[1]
}

// rhelMinor is the minor release of a Red Hat family OS name ("2" of "Red Hat Enterprise Linux release 9.2 (Plow)"); ok is false when
// the name gives none.
func rhelMinor(osName string) (int, bool) {
	m := rhelMinorRE.FindStringSubmatch(osName)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

// rpmRelease is an rpm package's full version "epoch:version-release" as the data compares it; "" when it is none.
func rpmRelease(v string) string {
	if e, ok := rpmver.Parse(v); !ok || e.Release == "" {
		return ""
	}
	return v
}

// rpmPkgOf is the full version and binary package name of an agent's rpm row (agent-intake writes both); a person's rpm release
// with the distribution's mark and a package name counts too. ok is false for any other row.
func rpmPkgOf(s Software, _ string) (string, string, bool) {
	ver, src := strings.TrimSpace(s.PkgVersion), strings.TrimSpace(s.PkgSource)
	if rpmRelease(ver) == "" || src == "" {
		return "", "", false
	}
	if s.Packaged && s.builtBy() == "agent" || s.Source == "manual" && rpmOwnRE.MatchString(ver) {
		return ver, src, true
	}
	return "", "", false
}

// rpmOwn says the release is the distribution's own build (its el mark).
func rpmOwn(ver string) bool {
	e, ok := rpmver.Parse(ver)
	return ok && rpmOwnRE.MatchString(e.Release)
}

// rpmUpstream says the release is another builder's: it reads as rpm's and carries no el mark. A row with no full version, or one rpm's
// order cannot read, stays the distribution's (asked for it, version_needed), never an upstream build that NVD's ranges judge.
func rpmUpstream(_ string, s Software) bool {
	e, ok := rpmver.Parse(s.PkgVersion)
	return ok && e.Release != "" && !rpmOwnRE.MatchString(e.Release)
}

// rpmModule says the release is a module stream's build.
func rpmModule(ver string) bool { return rpmModuleRE.MatchString(ver) }

// rpmCompare orders an installed rpm release a against a fixed one b, as builds of one line: AlmaLinux's rebuild mark compared away when
// only a carries it (an AlmaLinux package "2.34-60.el9_2.7.alma.1" is Red Hat's fix "2.34-60.el9_2.7" rebuilt), and, for two module
// stream builds, without the build id and context hash each builder counts on its own ("…module+el9.8.0+40235+8be1317a.2" from Rocky,
// "…+24845+a897661e.4" from Red Hat: rpmModuleKey). A fix only b's mark names is AlmaLinux's own build on top of the plain one
// ("2.34-60.el9_2.7.alma.1" can patch what "2.34-60.el9_2.7" lacks), so the two compare in rpm's order: the plain build is below it.
func rpmCompare(a, b string) (int, bool) {
	if almaMarkRE.MatchString(a) && !almaMarkRE.MatchString(b) {
		a = almaMarkRE.ReplaceAllString(a, "")
	}
	if rpmModule(a) && rpmModule(b) {
		a, b = rpmModuleKey(a), rpmModuleKey(b)
	}
	return rpmver.CompareStrings(a, b)
}

// rpmModuleBuildRE is a module stream build's tag: its minor release, then the builder's own build id and context hash.
var rpmModuleBuildRE = regexp.MustCompile(`(?i)\.module[+_]el([0-9]+(?:\.[0-9]+)*)\+[0-9]+\+[0-9a-f]+`)

// rpmModuleKey is a module build's release without the builder's build id and context hash ("1.26.3-9.module_el9.8.0.2").
func rpmModuleKey(v string) string { return rpmModuleBuildRE.ReplaceAllString(v, ".module_el$1") }

// rpmElRE is the major release a build's el mark names ("el9" of "60.el9_2.7", of "module+el9.2.0").
var rpmElRE = regexp.MustCompile(`(?i)(?:^|[._+])el([0-9]+)`)

// rpmElMinorRE is the minor release a build's el mark names ("2" of "284.70.1.el9_2", of "1.module+el9.2.0+1234+abcd"; "10" of
// "553.el8_10"); a plain "3.el9" names none.
var rpmElMinorRE = regexp.MustCompile(`(?i)(?:^|[._+])el[0-9]+[._]([0-9]+)`)

// rpmLine is how close a fix's build line is to the installed one: the leading version components they share, twice, and one more
// when the whole version is the same and so is the release's first number (a minor release's z-stream: "60.el9_2.x" is not
// "83.el9_3.x").
func rpmLine(installed, fixed rpmver.EVR) int {
	a, b := strings.Split(installed.Version, "."), strings.Split(fixed.Version, ".")
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	score := 2 * n
	if n == len(a) && n == len(b) {
		ra, _, _ := strings.Cut(installed.Release, ".")
		rb, _, _ := strings.Cut(fixed.Release, ".")
		if ra == rb {
			score++
		}
	}
	return score
}

// rpmMajorStreams are the packages whose module streams are named by the major version alone (nodejs:18 ships 18.14 to 18.20,
// postgresql:13 13.x, redis:6 6.0 and 6.2), by the binary package name or its prefix before a hyphen (nodejs-devel, postgresql-server).
// Every other module's stream is the major.minor its builds carry (php:8.1, ruby:3.1, nginx:1.22, mariadb:10.5, mysql:8.0, perl:5.32;
// postgresql 9.6's stream is 9.6).
var rpmMajorStreams = map[string]bool{"nodejs": true, "postgresql": true, "redis": true}

// rpmStream is the module stream an installed module build of package pkg belongs to, as its version's leading components: the major
// for rpmMajorStreams (but postgresql below 10, whose streams were major.minor), else major.minor. A stream that rolls to newer
// versions (container-tools:rhel8) has no such number: its builds of another minor are another stream here, so a fix on them gives no
// word (a question), never a verdict.
func rpmStream(pkg string, v rpmver.EVR) []string {
	parts := strings.Split(v.Version, ".")
	n := 2
	base, _, _ := strings.Cut(strings.ToLower(pkg), "-")
	if rpmMajorStreams[base] {
		n = 1
		if base == "postgresql" && len(parts[0]) < 2 {
			n = 2
		}
	}
	return parts[:min(n, len(parts))]
}

// chooseRPM is the row that decides an installed rpm build on the device's major release (osName is the device's OS). Red Hat's and
// AlmaLinux's records each state the first fixed build of an advisory ("introduced 0, fixed F"), and one CVE can be fixed on several
// build lines of one package: a module stream's (nodejs 16, 18, 20), a rebase inside the release (openssh 8.7p1 and 9.9p1 in RHEL 9),
// a minor release's z-stream. Only the fixes of the installed build's own line decide it (the most leading version components
// shared, rpmLine): at or above any of them it is fixed, below every one of them it is affected with the lowest. A module stream's
// build and a plain one are other builds (rpmModule), and a module build is decided by the fixes of its own stream only (rpmStream):
// nodejs 20's build is never fixed by the 18 stream's fix, nor affected by the 22 stream's; no fix of the stream is no word.
// AlmaLinux's own builds (a row of AlmaLinux's own advisory, DistroFix.AlmaOwn, or a fix with the .alma mark) speak for AlmaLinux
// devices only, by the device's OS: AlmaLinux sometimes fixes before Red Hat in a build Red Hat never made, often with no .alma mark
// ("4.18.0-553.121.1.el8_10" before Red Hat's 553.123.1), which a Rocky Linux or Red Hat Enterprise Linux kernel at 553.121.1 does not
// carry. A build whose el mark names another major release (an el8 package left on RHEL 9) is not about the release's rows. On Red Hat
// Enterprise Linux a box pinned to an extended support minor release (EUS, AUS: "release 9.2", kernel "284.70.1.el9_2") is served by
// streams the feeds do not read, so when the OS's minor release and the installed build's both lie below every fix of its line (each
// of a later minor's mainline stream, "427.x.el9_4"), there is no word (a question), never a finding of the mainline fix: the cost is
// that a mainline box which stopped updating at that minor release is asked about too instead of given a finding. Rocky Linux and
// AlmaLinux have no such streams on their mainline repositories. With no fixed build of the installed build's kind at all (no plain
// fix for a plain build, none of its own stream for a module build), Red Hat's word on the release's package decides a plain build
// (rpmStatement: affected with no fix yet, or not affected); a module stream's build has none. ok is false when nothing applies.
func chooseRPM(rows []DistroFix, osName, release, installed string) (DistroFix, bool) {
	inst, ok := rpmver.Parse(rpmModuleKey(almaMarkRE.ReplaceAllString(installed, "")))
	if !ok {
		return DistroFix{}, false
	}
	if m := rpmElRE.FindStringSubmatch(inst.Release); m != nil && m[1] != release {
		return DistroFix{}, false
	}
	name := rhelName(osName)
	module := rpmModule(installed)
	var stream []string
	var cands []*DistroFix
	best := -1
	for i := range rows {
		f := &rows[i]
		if f.Release != release || f.Status != "fixed" || f.Fixed == "" || rpmModule(f.Fixed) != module ||
			name != "AlmaLinux" && (f.AlmaOwn || almaMarkRE.MatchString(f.Fixed)) {
			continue
		}
		fx, ok := rpmver.Parse(rpmModuleKey(almaMarkRE.ReplaceAllString(f.Fixed, "")))
		if !ok {
			continue
		}
		if module {
			if stream == nil {
				stream = rpmStream(f.Package, inst)
			}
			if fs := strings.Split(fx.Version, "."); len(fs) < len(stream) || !slices.Equal(fs[:len(stream)], stream) {
				continue // another stream's fix
			}
		}
		switch l := rpmLine(inst, fx); {
		case l > best:
			best, cands = l, []*DistroFix{f}
		case l == best:
			cands = append(cands, f)
		}
	}
	if len(cands) == 0 {
		return rpmStatement(rows, release, module)
	}
	var low *DistroFix
	for _, f := range cands {
		c, ok := rpmCompare(installed, f.Fixed)
		if !ok {
			continue
		}
		if c >= 0 {
			return *f, true
		}
		if low == nil {
			low = f
		} else if c2, ok := rpmCompare(f.Fixed, low.Fixed); ok && c2 < 0 {
			low = f
		}
	}
	if low == nil || name == "Red Hat Enterprise Linux" && extendedSupport(osName, inst, cands) {
		return DistroFix{}, false
	}
	return *low, true
}

// rpmStatement is Red Hat's word on the release's package that has no fixed build to compare (feeds' redhat-vex): "affected, no fix
// yet" (status open, with Red Hat's reason) before "not affected", the cautious word first. Those statements are about the release's own
// package, never a module stream's (the feed keeps none of a stream's), so a module build gets no word from them. A statement names no
// build: it holds for every plain build of the release the family made, an extended support box's too (no extendedSupport here: the
// feed reads no extended support stream); distroVerdict drops it before for a build of another or an unknown builder
// (rpmStatementSpeaksFor). ok is false when the release has no such statement.
func rpmStatement(rows []DistroFix, release string, module bool) (DistroFix, bool) {
	if module {
		return DistroFix{}, false
	}
	var got *DistroFix
	for i := range rows {
		f := &rows[i]
		if f.Release != release || f.Status != "open" && f.Status != "not_affected" {
			continue
		}
		if got == nil || f.Status == "open" && got.Status != "open" {
			got = f
		}
	}
	if got == nil {
		return DistroFix{}, false
	}
	return *got, true
}

// rpmStatementSpeaksFor says Red Hat's statement f of the release's package (not affected, affected with no fix yet) may speak for the
// installed build ver of origin (Software.PkgOrigin): the family's own plain build of the release, as its package manager says
// (PkgOriginDistribution), never a module stream's (rpmStatement), nor a build of another or an unknown builder, whose el mark proves
// nothing (a self-built "openssl-3.2.0-1.el9" with no vendor is not Red Hat's openssl). Fixed rows are read by chooseRPM.
func rpmStatementSpeaksFor(f DistroFix, ver, origin string) bool {
	return f.Distro != DistroRHEL || f.Status == "fixed" || !rpmModule(ver) && origin == PkgOriginDistribution
}

// extendedSupport says a Red Hat Enterprise Linux box below every fix of its line may be pinned to an extended support minor release
// (chooseRPM): the OS names its minor release, the installed build's el mark names one (a z-stream build of that minor), and every fix
// is of a later minor than both: its el mark names a later one, or it names none — a plain "elN" build above the installed z-stream build
// is a later minor release's own build (a minor's z-stream builds carry everything up to that minor's release), not a fix of its stream.
func extendedSupport(osName string, inst rpmver.EVR, fixes []*DistroFix) bool {
	osMinor, ok1 := rhelMinor(osName)
	m := rpmElMinorRE.FindStringSubmatch(inst.Release)
	if !ok1 || m == nil {
		return false
	}
	instMinor, _ := strconv.Atoi(m[1])
	for _, f := range fixes {
		fx, ok := rpmver.Parse(f.Fixed)
		if !ok {
			return false
		}
		fm := rpmElMinorRE.FindStringSubmatch(fx.Release)
		if fm == nil {
			continue // a later minor release's build
		}
		if n, _ := strconv.Atoi(fm[1]); n <= osMinor || n <= instMinor {
			return false
		}
	}
	return len(fixes) > 0
}

// rhelName is how a finding names the device's distribution ("Rocky Linux", "AlmaLinux", "Red Hat Enterprise Linux").
func rhelName(osName string) string {
	m := strings.ToLower(rhelFamilyRE.FindString(osName))
	switch {
	case strings.HasPrefix(m, "rocky"):
		return "Rocky Linux"
	case m == "almalinux":
		return "AlmaLinux"
	case m != "":
		return "Red Hat Enterprise Linux"
	}
	return ""
}

// rpmKernelTools are the binary packages of a Red Hat kernel's source that are not named kernel-*: its userspace tools and libraries,
// listed in every kernel advisory under the kernel's fix.
var rpmKernelTools = map[string]bool{"bpftool": true, "perf": true, "python3-perf": true, "libperf": true, "libperf-devel": true, "rtla": true,
	"rv": true}

// rpmKernelPart says a binary rpm package (as agent-intake writes PkgSource on rpm: the package's own name) is built from the kernel's
// source: kernel, kernel-* (core, modules, modules-core, modules-extra, tools, tools-libs, headers, devel, …) and rpmKernelTools. On a
// device of the Red Hat family every such row but the Kernel row is a part of a kernel (distroData.kernelPart). kernel-firmware is not
// built by Red Hat's kernel source (linux-firmware ships it).
func rpmKernelPart(pkg string) bool {
	return pkg == "kernel" || strings.HasPrefix(pkg, "kernel-") && pkg != "kernel-firmware" || rpmKernelTools[pkg]
}

var rhelData = &distroData{id: DistroRHEL, name: "Red Hat Enterprise Linux",
	is: func(o string) bool {
		return linuxDistro(o) == DistroRHEL && rhelFamilyRE.MatchString(o) && rhelRelease(o) != ""
	},
	os: func(a Asset) string { return a.OS }, rel: rhelRelease, silenceAsks: true, kernelRule: true,
	pkgOf: rpmPkgOf, release: rpmRelease, source: func(src string) string { return src },
	own:      func(_, ver string, _ bool) bool { return rpmOwn(ver) },
	upstream: rpmUpstream,
	applies: func(_, _, _, installed, fixed string) bool {
		return rpmOwn(installed) && rpmModule(installed) == rpmModule(fixed)
	},
	compare: rpmCompare, choose: chooseRPM}

// StatesRHEL says whether the device's own OS statement (a person's, else its agent's, else its SNMP answer; never the folded OS,
// which can be a guess) names Red Hat Enterprise Linux, Rocky Linux or AlmaLinux 8 or 9: the feeds fetch the Red Hat family's data only
// while some device does (DistroLister), as for Alpine (StatesAlpine).
func StatesRHEL(a Asset) bool {
	return rhelData.is(cmp.Or(a.ManualOS, a.AgentOS, a.SNMPOS))
}
