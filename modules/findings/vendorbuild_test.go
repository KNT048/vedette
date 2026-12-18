package findings

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

const (
	vbNoble  = "Ubuntu 24.04.3 LTS"
	vbTrixie = "Debian GNU/Linux 13 (trixie)"
)

// vbTemurin is Eclipse Temurin's JRE 17 from Adoptium's own repository as an agent reads it on Ubuntu: a plain revision "0", no
// archive known, the maintainer's domain from the package.
func vbTemurin(full, maint string) Software {
	s := silPkg("s-tem", "Eclipse Adoptium", "Temurin", "17.0.21.1.0+2", full, "temurin-17-jre", "oracle|java se")
	s.Display, s.Meta = "temurin-17-jre", observe.PkgMeta{Maint: maint}
	return s
}

// vbOpenJDK is Ubuntu's own OpenJDK 17 built unchanged for 24.04, as an agent reads it.
func vbOpenJDK(full, maint string) Software {
	s := silPkg("s-jdk", "OpenJDK", "OpenJDK", "17.0.21.1+2", full, "openjdk-17", "oracle|java se")
	s.Display, s.Meta = "openjdk-17-jre-headless", observe.PkgMeta{Maint: maint}
	return s
}

// vbOn is what the match says of v for row s on a device whose OS is osName (silOutcome), a pair decided not affected told apart
// from one the match does not relate: "proof" for the upstream statements' proof, "proof Ubuntu" for Ubuntu's.
func vbOn(t *testing.T, osName string, s Software, v Vuln) string {
	t.Helper()
	a := Asset{ID: "d-1", Name: "host-01", OS: osName, AgentOS: osName, Software: []Software{s}}
	got := silOutcome(t, a, []Vuln{v})[v.CVE]
	if got != "-" {
		return got
	}
	for _, m := range MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, silNow).NotAffected {
		if m.CVE == v.CVE && strings.Contains(m.Evidence.Summary, "Ubuntu") {
			return "proof Ubuntu"
		}
		if m.CVE == v.CVE {
			return "proof"
		}
	}
	return got
}

// vbJava is a CVE of Oracle's Java SE as the feeds give it: Oracle's record (its own CNA, a patch reference) with rows aff, and
// Ubuntu 24.04's rows of its own OpenJDK 17 only.
func vbJava(cve string, aff ...Affected) Vuln {
	v := silCVE(cve, true, aff...)
	v.Distro = []DistroFix{silRow("ubuntu", "24.04", "openjdk-17", "fixed", "17.0.19+10-1~24.04.1")}
	return silFresh(v)
}

// vbKEV is v as an entry of CISA's list keyed to Oracle's Java, whose action is to apply the vendor's updates.
func vbKEV(v Vuln) Vuln {
	v.Vendor, v.Product, v.Source, v.RequiredAction = "Oracle", "Java Runtime Environment (JRE)", "cisa-kev", "Apply updates per vendor instructions."
	return v
}

// A vendor's own .deb whose revision is plain numbers (Temurin's "17.0.21.1.0+2-0") reads as a package Ubuntu took from Debian
// unchanged; its maintainer's domain says the vendor built it (eclipse.org is none of Ubuntu's builders), so it is matched as its
// upstream product: Oracle's statements of Java SE decide it both ways, a version past every affected one with a fix known is ruled
// out, an exploited CVE whose range holds it is a finding on the agent's version, a CVE of a later line only is asked about that line.
// Ubuntu's data, which speaks of its own OpenJDK only, never makes it a question for Ubuntu. Without the maintainer's domain (an older
// agent) every case stays as it was: the question waits for Ubuntu.
func TestMatchAsset_VendorDebWithPlainRevisionIsItsUpstreamProduct(t *testing.T) {
	t.Parallel()
	const java = "cpe:2.3:a:oracle:jdk:"
	cpu := vbJava("CVE-2026-21932", silExact(true, java+"17.0.19:*:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:17.0.19:*:*:*:*:*:*:*")...)
	java2010 := vbJava("CVE-2010-0840", silJava2010().Affected...)
	java2010 = vbKEV(java2010)
	inside := vbKEV(vbJava("CVE-2026-71101", Affected{CPE: java + "*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "17.0.0", EndIncl: "17.0.22"}, VendorCNA: true}))
	line25 := vbJava("CVE-2026-71102", Affected{CPE: java + "*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "25.0.0", EndExcl: "25.0.2"}, VendorCNA: true})
	for _, c := range []struct {
		name         string
		v            Vuln
		want, before string
	}{
		{"Oracle's update of 17.0.19, Ubuntu's rows of its OpenJDK only", cpu, "ruled out line_after_fix", "asked distro_other_packages"},
		{"CVE-2010-0840 of Java 1.4.2, 5 and 6, exploited", java2010, "ruled out line_after_fix", "asked distro_other_packages"},
		{"an exploited CVE whose range of line 17 holds the version", inside, "finding", "asked distro_other_packages"},
		{"a CVE of line 25 only", line25, "asked ranges_start_at_branch_only", "asked distro_other_packages"},
	} {
		got := vbOn(t, vbNoble, vbTemurin("17.0.21.1.0+2-0", "eclipse.org"), c.v)
		was := vbOn(t, vbNoble, vbTemurin("17.0.21.1.0+2-0", ""), c.v)
		t.Logf("%s: %s (no maintainer: %s)", c.name, got, was)
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if was != c.before {
			t.Errorf("%s with no maintainer known: %q, want %q as before", c.name, was, c.before)
		}
	}
	// the finding rests on the agent's version, compared as the upstream release, and names neither Ubuntu nor Ubuntu's fix
	a := Asset{ID: "d-1", Name: "host-01", OS: vbNoble, AgentOS: vbNoble, Software: []Software{vbTemurin("17.0.21.1.0+2-0", "eclipse.org")}}
	r := MatchAsset(a, []Vuln{inside}, nil, silNow)
	ms := slices.Concat(r.New, r.Existing)
	if len(ms) != 1 {
		t.Fatalf("the exploited CVE inside the range: %+v", r)
	}
	m := ms[0]
	if m.Basis != BasisVersion || m.Evidence.Read == nil || m.Evidence.Read.Source != SourceAgent || m.Evidence.Read.Pkg != "" ||
		strings.Contains(m.Evidence.Summary, "Ubuntu") {
		t.Errorf("the finding: basis %s, read %+v, %q", m.Basis, m.Evidence.Read, m.Evidence.Summary)
	}
	if f := FixedInFor(a, inside); f != nil && f.Kind == "distro" {
		t.Errorf("the fix is Ubuntu's: %+v", f)
	}
}

// Each fact the vendor's build rests on, taken away alone, keeps the line as it was read before: a maintainer of Ubuntu's builders
// (a subdomain too) or none known, Ubuntu's own revision, an archive that says who built it, another distribution, a kernel, a
// person's entry. A line that was already its upstream product stays one (Debian's revision on Ubuntu, a vendor's archive, a native
// version). Ubuntu's unchanged build for its release is Ubuntu's own. Launchpad's domain is no builder of Ubuntu's archive: the
// vendor's build.
func TestVendorBuild_EachFactAloneKeepsTheLineAsItWas(t *testing.T) {
	t.Parallel()
	cpu := vbJava("CVE-2026-21932", silExact(true, "cpe:2.3:a:oracle:jdk:17.0.19:*:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:17.0.19:*:*:*:*:*:*:*")...)
	// the same CVE with a row of the line's own source package: Ubuntu's fix below the installed build
	own := cpu
	own.CVE, own.Distro = "CVE-2026-21933", append(slices.Clone(cpu.Distro), silRow("ubuntu", "24.04", "temurin-17-jre", "fixed", "17.0.21.0.3+1-0"),
		silRow("ubuntu", "24.04", "temurin-17", "fixed", "17.0.21.0.3+1-0"))
	own = silFresh(own)
	with := func(f func(*Software)) Software {
		s := vbTemurin("17.0.21.1.0+2-0", "eclipse.org")
		f(&s)
		return s
	}
	kernel := silPkg("s-kernel", "Linux", "Kernel", "6.8.0", "6.8.0-45", "linux-signed", "linux|kernel")
	kernel.Meta.Maint = "kernel.example"
	for _, c := range []struct {
		name     string
		os       string
		s        Software
		upstream bool   // the line is its upstream product
		changes  bool   // the maintainer changes how the line is read (the vendor's build)
		want     string // what the match says of cpu
	}{
		{"a maintainer of lists.ubuntu.com", vbNoble, with(func(s *Software) { s.Meta.Maint = "lists.ubuntu.com" }), false, false, "asked distro_other_packages"},
		{"a maintainer of packages.debian.org", vbNoble, with(func(s *Software) { s.Meta.Maint = "packages.debian.org" }), false, false, "asked distro_other_packages"},
		{"a maintainer of canonical.com", vbNoble, with(func(s *Software) { s.Meta.Maint = "canonical.com" }), false, false, "asked distro_other_packages"},
		{"no maintainer known", vbNoble, with(func(s *Software) { s.Meta.Maint = "" }), false, false, "asked distro_other_packages"},
		{"Ubuntu's own revision 0ubuntu1", vbNoble, with(func(s *Software) { s.PkgVersion = "17.0.21.1.0+2-0ubuntu1" }), false, false, "asked distro_other_packages"},
		{"the archive says Ubuntu built it", vbNoble, with(func(s *Software) { s.PkgOrigin = PkgOriginDistribution }), false, false, "asked distro_other_packages"},
		{"on Debian", vbTrixie, vbTemurin("17.0.21.1.0+2-0", "eclipse.org"), false, false, "asked distro_not_listed"},
		{"a kernel's source package", vbNoble, kernel, false, false, "-"},
		{"a person's entry of the package release", vbNoble, with(func(s *Software) { s.Source, s.Packaged = "manual", false }), false, false, "-"},
		{"Debian's revision on Ubuntu", vbNoble, with(func(s *Software) { s.PkgVersion = "17.0.21.1.0+2-1+deb12u1" }), true, false, "ruled out line_after_fix"},
		{"a vendor's archive", vbNoble, with(func(s *Software) { s.PkgOrigin = PkgOriginVendor }), true, false, "ruled out line_after_fix"},
		{"a native version", vbNoble, with(func(s *Software) { s.PkgVersion = "17.0.21.1.0" }), true, false, "ruled out line_after_fix"},
		{"a maintainer of launchpad.net", vbNoble, with(func(s *Software) { s.Meta.Maint = "lists.launchpad.net" }), true, true, "ruled out line_after_fix"},
		{"a maintainer of a subdomain of the vendor", vbNoble, with(func(s *Software) { s.Meta.Maint = "adoptium.eclipse.org" }), true, true, "ruled out line_after_fix"},
	} {
		a := Asset{ID: "d-1", Name: "host-01", OS: c.os, AgentOS: c.os, Software: []Software{c.s}}
		in := rowInfo(c.s, a)
		got := vbOn(t, c.os, c.s, cpu)
		t.Logf("%s: upstream %v, %s", c.name, in.upstreamBuild, got)
		if in.upstreamBuild != c.upstream {
			t.Errorf("%s: read as its upstream product %v, want %v", c.name, in.upstreamBuild, c.upstream)
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		// the line as an agent that reads no maintainer reports it: read as before unless the maintainer is the vendor's
		bare := c.s
		bare.Meta = observe.PkgMeta{}
		for _, v := range []Vuln{cpu, own} {
			if was, now := vbOn(t, c.os, bare, v), vbOn(t, c.os, c.s, v); (was != now) != c.changes {
				t.Errorf("%s, %s: %q, with no maintainer %q", c.name, v.CVE, now, was)
			}
		}
	}
	// Ubuntu's unchanged build for 24.04, whoever the maintainer: its own build, and Ubuntu's fix of it applies
	for _, maint := range []string{"eclipse.org", "", "packages.debian.org"} {
		s := with(func(s *Software) { s.PkgVersion, s.Meta.Maint = "17.0.21.1.0+2-1~24.04.1", maint })
		in := rowInfo(s, Asset{OS: vbNoble})
		if !in.packaged || in.upstreamBuild {
			t.Errorf("Ubuntu's unchanged build, maintainer %q: packaged %v, upstream %v", maint, in.packaged, in.upstreamBuild)
		}
		if got := vbOn(t, vbNoble, s, own); got != "proof Ubuntu" {
			t.Errorf("Ubuntu's unchanged build, maintainer %q, below Ubuntu's fix's later build: %q, want Ubuntu's proof", maint, got)
		}
	}
}

// Ubuntu builds a newer OpenJDK for its released LTS releases unchanged ("17.0.21.1+2-1~24.04.1"): its own build. Its fixed rows decide
// it (at or past the fix it is fixed here, below it a finding), a CVE its fresh data lists for no package of the release is ruled out,
// and the build of another release left on the device is never proved fixed by this release's rows. A "not affected", which compares no
// version, holds only with a maintainer of Ubuntu's builders.
func TestDistroVerdict_UbuntuNoChangeBackportIsUbuntusBuild(t *testing.T) {
	t.Parallel()
	const deb = "packages.debian.org"
	fixed := func(cve, fix string) Vuln {
		return silKEV(cve, "Oracle", "Java Runtime Environment (JRE)", []DistroFix{silRow("ubuntu", "24.04", "openjdk-17", "fixed", fix)})
	}
	notAffected := silKEV("CVE-2026-71111", "Oracle", "Java Runtime Environment (JRE)", []DistroFix{silRow("ubuntu", "24.04", "openjdk-17", "not_affected", "")})
	unlisted := silFresh(Vuln{CVE: "CVE-2015-4902", Vendor: "Oracle", Product: "Java Runtime Environment (JRE)", Source: "cisa-kev", NVDAnswered: true,
		Origin: RangeNVD, Published: silPublished, Affected: silExact(true, "cpe:2.3:a:oracle:jre:1.8.0:update60:*:*:*:*:*:*"),
		RequiredAction: "Apply updates per vendor instructions."})
	for _, c := range []struct {
		name string
		s    Software
		v    Vuln
		want string
	}{
		{"a fix at an earlier build of 24.04", vbOpenJDK("17.0.21.1+2-1~24.04.1", deb), fixed("CVE-2026-71107", "17.0.21.0.3+1-1~24.04.1"), "proof Ubuntu"},
		{"a fix at the installed build", vbOpenJDK("17.0.21.1+2-1~24.04.1", deb), fixed("CVE-2026-71108", "17.0.21.1+2-1~24.04.1"), "proof Ubuntu"},
		{"a fix at a later build", vbOpenJDK("17.0.21.1+2-1~24.04.1", deb), fixed("CVE-2026-71109", "17.0.22+7-1~24.04.1"), "finding"},
		{"a CVE Ubuntu's fresh data lists for no package of 24.04", vbOpenJDK("17.0.21.1+2-1~24.04.1", deb), unlisted, "ruled out distro_unlisted"},
		{"the build for 22.04 left on 24.04, a fix of 24.04 below it", vbOpenJDK("17.0.21.1+2-1~22.04.1", deb), fixed("CVE-2026-71110", "17.0.21.0.3+1-1~24.04.1"), "asked distro_other_build"},
		{"not affected, a maintainer of Ubuntu's builders", vbOpenJDK("17.0.21.1+2-1~24.04.1", deb), notAffected, "proof Ubuntu"},
		{"not affected, no maintainer known", vbOpenJDK("17.0.21.1+2-1~24.04.1", ""), notAffected, "asked distro_other_build"},
		{"not affected, a vendor's maintainer", vbOpenJDK("17.0.21.1+2-1~24.04.1", "vendor.example"), notAffected, "asked distro_other_build"},
	} {
		got := vbOn(t, vbNoble, c.s, c.v)
		t.Logf("%s: %s", c.name, got)
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// One reading of who built a line: every rule that asks reads it alike. A line read as its upstream product is never the
// distribution's package, its data never decides or speaks for it, and the upstream ranges judge it; a line the distribution's data
// alone decides is the distribution's package and the upstream ranges never rule it out.
func TestVendorBuild_EveryRuleReadsOneClassification(t *testing.T) {
	t.Parallel()
	v := silKEV("CVE-2026-71120", "Oracle", "Java Runtime Environment (JRE)", []DistroFix{
		silRow("ubuntu", "24.04", "temurin-17-jre", "fixed", "17.0.21.0.3+1-0"), silRow("ubuntu", "24.04", "openjdk-17", "fixed", "17.0.21.0.3+1-1~24.04.1"),
		silRow("debian", "13", "temurin-17-jre", "fixed", "17.0.21.0.3+1-0")},
		silExact(true, "cpe:2.3:a:oracle:jdk:17.0.19:*:*:*:*:*:*:*")...)
	var rows []Software
	for _, full := range []string{"17.0.21.1.0+2-0", "17.0.21.1.0+2-0ubuntu1", "17.0.21.1.0+2-1~24.04.1", "17.0.21.1.0+2-1~22.04.1",
		"17.0.21.1.0+2-1+deb12u1", "17.0.21.1.0", "17.0.21.1.0+2-1~noble", "17.0.21.1.0+2-1~ubuntu24.04.3"} {
		for _, maint := range []string{"eclipse.org", "", "lists.ubuntu.com", "lists.launchpad.net"} {
			for _, origin := range []string{"", PkgOriginDistribution, PkgOriginVendor} {
				s := vbTemurin(full, maint)
				s.PkgOrigin = origin
				rows = append(rows, s)
			}
		}
	}
	for _, osName := range []string{vbNoble, vbTrixie} {
		d := distroOfOS(osName)
		for _, s := range rows {
			in := rowInfo(s, Asset{OS: osName})
			name := osName + " " + s.PkgVersion + " " + s.Meta.Maint + " " + s.PkgOrigin
			if in.packaged == in.upstreamBuild || upstreamPackage(d, s) != in.upstreamBuild {
				t.Errorf("%s: packaged %v, upstream %v, upstreamPackage %v", name, in.packaged, in.upstreamBuild, upstreamPackage(d, s))
				continue
			}
			decides, judged, speaks := distroDecides(in, v), judgedUpstream(in, v), distroSpeaks(in, v)
			if in.upstreamBuild && (in.pkgBuilt() || decides || speaks || !judged || !offListReading(s, in, v) || in.build().Kind != OriginUpstream) {
				t.Errorf("%s, its upstream product: pkgBuilt %v, distroDecides %v, distroSpeaks %v, judgedUpstream %v, offListReading %v, build %+v",
					name, in.pkgBuilt(), decides, speaks, judged, offListReading(s, in, v), in.build())
			}
			if decides && (!in.pkgBuilt() || judged || in.build().Kind != OriginDistro) {
				t.Errorf("%s, decided by the distribution's data: pkgBuilt %v, judgedUpstream %v, build %+v", name, in.pkgBuilt(), judged, in.build())
			}
			if speaks && !in.pkgBuilt() {
				t.Errorf("%s: the distribution's data speaks for a line that is not its package", name)
			}
		}
	}
}

// A finding the distribution's word opened stays open when the line it was found on is later read as a vendor's build (its maintainer
// came in) on the very package release the distribution spoke of: the upstream range that places the version past the flaw is about
// the upstream build, so the gate holds it with origin_other_build and a person decides. The same finding the upstream ranges opened
// closes on it. A vendor's newer build installed in place of the distribution's (a version move, with the vendor's mark or its
// maintainer) is decided by what is stated of it: past the upstream range, it closes.
func TestGate_DistroOpenedFindingHeldWhenBuildBecomesUpstream(t *testing.T) {
	t.Parallel()
	v := silKEV("CVE-2026-71130", "Acme", "Runtime", []DistroFix{silRow("ubuntu", "24.04", "acme-runtime", "fixed", "9.2.0-0ubuntu1")},
		Affected{CPE: "cpe:2.3:a:acme:runtime:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "9.0.0", EndExcl: "9.2.1"}, VendorCNA: true})
	vulns := map[string]Vuln{v.CVE: v}
	line := func(ver, full, maint string) Asset {
		s := silPkg("s-acme", "Acme", "Runtime", ver, full, "acme-runtime", "acme|runtime")
		s.Meta.Maint = maint
		if in := rowInfo(s, Asset{OS: vbNoble}); !in.upstreamBuild {
			t.Fatalf("%s: the line is not read as the vendor's build: %+v", full, in)
		}
		return Asset{ID: "d-1", Name: "host-01", OS: vbNoble, AgentOS: vbNoble, Software: []Software{s}}
	}
	gone := func(a Asset, f Finding) (Via, gateGone) {
		how := goneVia(a, deviceLines(a), f, nil, false, sharedGone{})
		return how.via, gateGoneOf(a, deviceLines(a), vulns, nil, f, how.via, false, nil, silNow)
	}
	distro := func(matched string) Finding {
		return Finding{ID: "f-1", AssetID: "d-1", CVE: v.CVE, SoftwareID: "s-acme", Detected: true, Basis: DetectPackage, RangeOrigin: RangeDistro,
			MatchedVersion: matched}
	}
	// the same release, now read as the vendor's build: the upstream range is past it, yet only a person closes what Ubuntu's data opened
	same := line("9.3.0", "9.3.0-1", "acme.example")
	upstream := Finding{ID: "f-1", AssetID: "d-1", CVE: v.CVE, SoftwareID: "s-acme", Detected: true, Basis: DetectDeviceVersion, RangeOrigin: RangeNVD,
		MatchedVersion: "9.3.0"}
	if via, g := gone(same, upstream); !g.closes() {
		t.Fatalf("%s: the finding the upstream ranges opened is not closed by them (%s, %s): the case proves nothing", via, g.would, g.cause)
	}
	if via, g := gone(same, distro("9.3.0-1")); via == ViaVersionMoved || g.closes() || g.would != gateWouldHeld || g.cause != string(CauseOriginOtherBuild) {
		t.Errorf("the same release read anew (%s): %s, cause %s, want held with origin_other_build", via, g.would, g.cause)
	}
	// Ubuntu's build 9.1.0-0ubuntu1 replaced by the vendor's 9.3.0, past the upstream range: the new build's statement decides it
	for _, a := range []Asset{line("9.3.0", "9.3.0-1~noble", ""), line("9.3.0", "9.3.0-1", "acme.example")} {
		via, g := gone(a, distro("9.1.0-0ubuntu1"))
		if via != ViaVersionMoved || !g.closes() {
			t.Errorf("%s in place of Ubuntu's 9.1.0-0ubuntu1 (%s): %s, cause %s, want closed by the upstream range", a.Software[0].PkgVersion, via, g.would, g.cause)
		}
	}
}
