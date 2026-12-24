package findings

import (
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/debver"
)

// Who built an Ubuntu package whose version alone does not tell (upstreamPackage, ownBuild).
//
// A plain Debian revision ("17.0.21.1.0+2-0", "1.0.6-1") is the form of a package Ubuntu took from Debian unchanged, and also the form a
// vendor writes for its own .deb (Eclipse Temurin, Azul Zulu, Amazon Corretto, Datadog, Kubernetes). The maintainer's domain tells them
// apart on Ubuntu: every binary package of Ubuntu's archive for 22.04, 24.04 and 26.04 whose version carries no Ubuntu or Debian mark
// names a maintainer of Ubuntu's builders (builderDomains), while the vendors' repositories name their own. Such a package with another
// maintainer is the vendor's build (vendorPlainBuild): its upstream product, judged by the upstream ranges like a vendor's package with
// a mark of its own ("1.28.0-1~noble"). An empty maintainer (an older agent, a source that does not read it) decides nothing. Debian's
// own maintainers write their own addresses, so on Debian the domain does not tell and nothing changes there.
//
// Ubuntu builds some newer upstream releases (OpenJDK, Go, Tomcat) for its released LTS releases unchanged, under Debian's revision
// and the release after a tilde ("17.0.21.1+2-1~24.04.1"): its own build (ubuntuBackport), compared with its fixes like any other.
// No vendor's repository uses the form; a statement that compares no version ("not affected") still asks for a maintainer of Ubuntu's
// builders (strictOwn).

// builderDomains are, per distribution, the maintainer domains of the distribution's own builds, each matched as the domain or a
// subdomain of it ("lists.ubuntu.com", "packages.debian.org"). Launchpad's is none: no package of Ubuntu's archive names it, while PPAs
// and Launchpad teams do.
var builderDomains = map[string][]string{"ubuntu": {"ubuntu.com", "canonical.com", "debian.org", "debian.net"}}

// builderMaint says maintainer domain maint (Software.Meta.Maint) is one of distribution distro's builders (builderDomains); false for
// "".
func builderMaint(distro, maint string) bool {
	maint = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(maint)), ".")
	return maint != "" && slices.ContainsFunc(builderDomains[distro], func(d string) bool {
		return maint == d || strings.HasSuffix(maint, "."+d)
	})
}

// plainRevisionRE is a Debian revision of plain numbers ("0", "1", "2.1"): the form ownBuild reads as a package Ubuntu took from Debian
// unchanged.
var plainRevisionRE = regexp.MustCompile(`^[0-9][0-9.]*$`)

// vendorPlainBuild says agent package row s on an Ubuntu device (distro), its source package pkg as the data names it, is a vendor's
// own build though its version reads as one Ubuntu took from Debian, when every fact holds: no archive told who built it (PkgOrigin
// "": an archive's word decides as before); not a kernel's (kernelSource: a kernel keeps its own rule); a Debian version with a plain
// revision and no mark of Ubuntu or Debian anywhere (a native version is already the upstream product, debBuildOf; a marked one is
// another case); and a maintainer domain that is known and none of Ubuntu's builders (builderMaint). Any other distribution: false.
func vendorPlainBuild(distro, pkg string, s Software) bool {
	if distro != "ubuntu" || s.PkgOrigin != "" || kernelSource(pkg) || !debver.Valid(s.PkgVersion) {
		return false
	}
	if m := strings.TrimSpace(s.Meta.Maint); m == "" || builderMaint(distro, m) {
		return false
	}
	return plainRevisionRE.MatchString(debver.Revision(s.PkgVersion)) && !ubuntuMarkRE.MatchString(s.PkgVersion) &&
		!debianMarkRE.MatchString(s.PkgVersion)
}

// ubuntuBackportRE is the revision of Ubuntu's unchanged build of a package for one of its releases: Debian's revision and, after a
// tilde, the release ("1~24.04.1" of openjdk-17 17.0.21.1+2-1~24.04.1, "0~22.04"), optionally an Ubuntu Pro (ESM) upload after it.
var ubuntuBackportRE = regexp.MustCompile(`^[0-9][0-9.]*~([0-9]{2}\.(?:04|10))(?:\.[0-9]+)*(?:[+~]esm[0-9]+)*$`)

// ubuntuBackport says revision rev is Ubuntu's unchanged build for one of its releases (ubuntuBackportRE), a release distro-info names.
func ubuntuBackport(rev string) bool {
	m := ubuntuBackportRE.FindStringSubmatch(rev)
	if m == nil {
		return false
	}
	_, ok := releaseDay("ubuntu", m[1])
	return ok
}

// strictOwn says the installed release ver of row in, source package pkg as distribution d's data names it, is d's own build for a
// statement that compares no version (a "not affected"): d's own revision form (distroData.own, strict), or Ubuntu's unchanged build
// for a release (ubuntuBackport) whose maintainer is one of Ubuntu's builders, or any form of d's own build (a plain revision, a
// backport) that the device's package manager says d's archive holds.
func strictOwn(d *distroData, in swInfo, pkg, ver string) bool {
	return d.own(pkg, ver, true) || d.id == "ubuntu" && ubuntuBackport(debver.Revision(ver)) && builderMaint(d.id, in.pkgMaint) ||
		in.pkgOrigin == PkgOriginDistribution && d.own(pkg, ver, false)
}
