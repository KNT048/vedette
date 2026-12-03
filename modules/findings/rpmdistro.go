package findings

import (
	"cmp"
	"regexp"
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
func rpmUpstream(_, ver string) bool {
	e, ok := rpmver.Parse(ver)
	return ok && e.Release != "" && !rpmOwnRE.MatchString(e.Release)
}

// rpmModule says the release is a module stream's build.
func rpmModule(ver string) bool { return rpmModuleRE.MatchString(ver) }

// rpmCompare orders two rpm releases as builds of one line: without AlmaLinux's rebuild mark when only one of them carries it (an
// AlmaLinux package "2.34-60.el9_2.7.alma.1" is Red Hat's "2.34-60.el9_2.7" rebuilt), and, for two module stream builds, without the
// build id and context hash each builder counts on its own ("…module+el9.8.0+40235+8be1317a.2" from Rocky, "…+24845+a897661e.4" from
// Red Hat: rpmModuleKey).
func rpmCompare(a, b string) (int, bool) {
	ma, mb := almaMarkRE.MatchString(a), almaMarkRE.MatchString(b)
	if ma != mb {
		a, b = almaMarkRE.ReplaceAllString(a, ""), almaMarkRE.ReplaceAllString(b, "")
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

// chooseRPM is the row that decides an installed rpm build on the device's major release. Red Hat's and AlmaLinux's records each state
// the first fixed build of an advisory ("introduced 0, fixed F"), and one CVE can be fixed on several build lines of one package: a
// module stream's (nodejs 16, 18, 20), a rebase inside the release (openssh 8.7p1 and 9.9p1 in RHEL 9), a minor release's z-stream.
// Only the fixes of the installed build's own line decide it (the most leading version components shared, rpmLine): at or above any of
// them it is fixed, below every one of them it is affected with the lowest; a module stream's build and a plain one are other builds
// (rpmModule). An AlmaLinux build of its own (the .alma mark) speaks for AlmaLinux's packages only: AlmaLinux sometimes fixes before
// Red Hat in a build Red Hat never made. A build whose el mark names another major release (an el8 package left on RHEL 9) is not
// about the release's rows. ok is false when no fix applies.
func chooseRPM(rows []DistroFix, release, installed string) (DistroFix, bool) {
	inst, ok := rpmver.Parse(rpmModuleKey(almaMarkRE.ReplaceAllString(installed, "")))
	if !ok {
		return DistroFix{}, false
	}
	if m := rpmElRE.FindStringSubmatch(inst.Release); m != nil && m[1] != release {
		return DistroFix{}, false
	}
	alma := almaMarkRE.MatchString(installed)
	var cands []*DistroFix
	best := -1
	for i := range rows {
		f := &rows[i]
		if f.Release != release || f.Status != "fixed" || f.Fixed == "" || rpmModule(f.Fixed) != rpmModule(installed) ||
			!alma && almaMarkRE.MatchString(f.Fixed) {
			continue
		}
		fx, ok := rpmver.Parse(rpmModuleKey(almaMarkRE.ReplaceAllString(f.Fixed, "")))
		if !ok {
			continue
		}
		switch l := rpmLine(inst, fx); {
		case l > best:
			best, cands = l, []*DistroFix{f}
		case l == best:
			cands = append(cands, f)
		}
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
	if low == nil {
		return DistroFix{}, false
	}
	return *low, true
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

var rhelData = &distroData{id: DistroRHEL, name: "Red Hat Enterprise Linux",
	is: func(o string) bool {
		return linuxDistro(o) == DistroRHEL && rhelFamilyRE.MatchString(o) && rhelRelease(o) != ""
	},
	os: func(a Asset) string { return a.OS }, rel: rhelRelease, silenceAsks: true,
	pkgOf: rpmPkgOf, release: rpmRelease, source: func(src string) string { return src },
	own:      func(_, ver string, _ bool) bool { return rpmOwn(ver) },
	upstream: rpmUpstream,
	applies: func(_, _, installed, fixed string) bool {
		return rpmOwn(installed) && rpmModule(installed) == rpmModule(fixed)
	},
	compare: rpmCompare, choose: chooseRPM}

// StatesRHEL says whether the device's own OS statement (a person's, else its agent's, else its SNMP answer; never the folded OS,
// which can be a guess) names Red Hat Enterprise Linux, Rocky Linux or AlmaLinux 8 or 9: the feeds fetch the Red Hat family's data only
// while some device does (DistroLister), as for Alpine (StatesAlpine).
func StatesRHEL(a Asset) bool {
	return rhelData.is(cmp.Or(a.ManualOS, a.AgentOS, a.SNMPOS))
}
