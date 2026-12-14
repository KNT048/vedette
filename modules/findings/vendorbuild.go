package findings

import (
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/debver"
)

// Who built an Ubuntu package whose version alone does not tell (upstreamPackage).
//
// A plain Debian revision ("17.0.21.1.0+2-0", "1.0.6-1") is the form of a package Ubuntu took from Debian unchanged, and also the form a
// vendor writes for its own .deb (Eclipse Temurin, Azul Zulu, Amazon Corretto, Datadog, Kubernetes). The maintainer's domain tells them
// apart on Ubuntu: every binary package of Ubuntu's archive for 22.04, 24.04 and 26.04 whose version carries no Ubuntu or Debian mark
// names a maintainer of Ubuntu's builders (builderDomains), while the vendors' repositories name their own. Such a package with another
// maintainer is the vendor's build (vendorPlainBuild): its upstream product, judged by the upstream ranges like a vendor's package with
// a mark of its own ("1.28.0-1~noble"). An empty maintainer (an older agent, a source that does not read it) decides nothing. Debian's
// own maintainers write their own addresses, so on Debian the domain does not tell and nothing changes there.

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
