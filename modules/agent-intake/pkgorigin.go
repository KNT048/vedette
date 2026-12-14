package agentintake

import (
	"regexp"
	"strings"

	"github.com/knt048/vedette/core/observe"
)

// Who built a package (core/observe PkgMeta.Origin), told from what the package database records, against the device's own
// distribution (its os-release ID: osquery's os_version.platform, the package reporter's ID, vedette-host's distro). The rule is the
// same for every package; nothing in it names a product.
//
//  1. An apt archive holds the installed version (Archive): the device's distribution built it when the archive's Origin label is the
//     distribution's ("Ubuntu", "UbuntuESM" on ubuntu; "Debian", "Debian Backports" on debian) and the archive is read from one of
//     the distribution's own hosts (Repo, archiveHosts); another party did when the label is not the distribution's (a vendor's
//     repository, a PPA, another distribution's archive), whatever the host. This is how the distribution's own tools tell
//     third-party packages apart (ubuntu-security-status: a version no Ubuntu archive offers). The label is written by whoever
//     publishes the archive, so any repository can call itself "Ubuntu": a label that names the distribution on any other host, or
//     with no host known, proves nothing either way (not known), since a local mirror or caching proxy of the real archive is as
//     common as a third party's archive and is not a vendor's build.
//  2. An rpm's Vendor tag: the distribution's when it names the distribution, another party's otherwise (EPEL's "Fedora Project" on
//     Rocky Linux is not Rocky's build). The Vendor is the builder's word too, and no row carries where the package came from (the
//     repository, or the key that signed it), so it is taken as written; nothing proves a pair closed from an rpm's origin.
//  3. Anything else, or no known distribution: not known (""). A maintainer address alone decides nothing either way: Debian's own
//     maintainers often write a personal address, so another domain never says a vendor built the package, and a vendor's
//     repository that rebuilds the distribution's source keeps the distribution's Maintainer, so the distribution's domain never says
//     the distribution built it. The domain stays as evidence.
//
// A label names the distribution when its first word is the distribution's ID ("Debian Backports" on debian, "Rocky Enterprise
// Software Foundation" on rocky; not a longer word that only begins like a short ID), or it begins with one of the distribution's own marks (distroBuilders), and does not begin with one
// of the marks of a build service the distribution runs for others.

// distroMarks is what a distribution's own builds carry where it is not the distribution's ID as a first word: one row per
// DISTRIBUTION, never per product. Without a row a distribution is known by its ID alone (archive "Debian" on debian, rpm Vendor
// "Rocky Enterprise Software Foundation" on rocky, "Fedora Project" on fedora).
type distroMarks struct {
	vendors []string // archive label or rpm Vendor beginnings of its own builds, lower case letters and digits only
	others  []string // beginnings of the builds of a service it runs for third parties, which are not its builds
}

var distroBuilders = map[string]distroMarks{
	// Ubuntu's archives other than the main one are Canonical's too: "UbuntuESM", "UbuntuESMApps", "UbuntuFIPS".
	"ubuntu": {vendors: []string{"ubuntu"}},
	// Fedora's COPR builds anyone's packages ("Fedora Project COPR (owner/project)").
	"fedora": {others: []string{"fedoraprojectcopr"}},
	// osquery names every distribution of the Red Hat family "rhel" (os_version.platform on Rocky Linux and AlmaLinux too), so the family's
	// rebuilds are its builders: Rocky's "Rocky Enterprise Software Foundation", "AlmaLinux", CentOS's "CentOS".
	"rhel": {vendors: []string{"redhat", "rocky", "almalinux", "centos"}},
	// Oracle Linux's own Vendor; Oracle's other product lines ("Oracle Corporation", "Oracle and/or its affiliates") are not its builds.
	"ol":                  {vendors: []string{"oracleamerica"}},
	"amzn":                {vendors: []string{"amazon"}},
	"sles":                {vendors: []string{"suse"}},
	"sled":                {vendors: []string{"suse"}},
	"opensuse-leap":       {vendors: []string{"suse", "opensuse"}},
	"opensuse-tumbleweed": {vendors: []string{"suse", "opensuse"}},
}

// archiveHosts are the hosts a distribution publishes its own apt archives from, as its installer and documentation write them into
// apt's sources: one row per DISTRIBUTION, never per product. An entry is an exact host; "*." before it also takes every host under
// it (a country or cloud mirror the distribution names in its own domain); a "*" label inside it is one label (Debian's
// ftp.<country>.debian.org). A host is never matched by substring. A distribution without a row has no host its label is proved on.
var archiveHosts = map[string][]string{
	// The archive and its country and cloud mirrors (<cc>.archive.ubuntu.com, <region>.ec2.archive.ubuntu.com), the security
	// archive, the archive of other architectures and its mirrors, Ubuntu Pro's archives (ESM, FIPS: esm.ubuntu.com), and the
	// archive of releases past their end of life.
	"ubuntu": {"archive.ubuntu.com", "*.archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com", "*.ports.ubuntu.com",
		"esm.ubuntu.com", "old-releases.ubuntu.com"},
	// The CDN and its back ends (debian, debian-security), the security archive, the per-country mirror aliases
	// (ftp.<cc>.debian.org), the old redirector, and the archive of past releases.
	"debian": {"deb.debian.org", "*.deb.debian.org", "security.debian.org", "ftp.debian.org", "ftp.*.debian.org",
		"httpredir.debian.org", "archive.debian.org"},
}

// officialHost says whether host (a cleaned host name, observe.PkgMeta.Repo) is one of distribution id's archive hosts.
func officialHost(host, id string) bool {
	if host == "" {
		return false
	}
	for _, p := range archiveHosts[id] {
		if hostIs(host, p) {
			return true
		}
	}
	return false
}

// hostIs says whether host is the archiveHosts entry p, label by label.
func hostIs(host, p string) bool {
	if under, ok := strings.CutPrefix(p, "*."); ok {
		return strings.HasSuffix(host, "."+under) && len(host) > len(under)+1
	}
	hl, pl := strings.Split(host, "."), strings.Split(p, ".")
	if len(hl) != len(pl) {
		return false
	}
	for i := range pl {
		if pl[i] != "*" && pl[i] != hl[i] {
			return false
		}
	}
	return true
}

// distroIDRE is an os-release ID: lower case letters, digits and "._-" (os-release(5)).
var distroIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// distroID is s as an os-release ID, "" when it is not one.
func distroID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if !distroIDRE.MatchString(s) {
		return ""
	}
	return s
}

// letters is s lower case, its letters and digits only ("LP-PPA-Example" is "lpppaexample").
func letters(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, s)
}

// firstWord is the letters and digits label begins with, lower case ("pop" of "pop-os-release", "rocky" of "Rocky Enterprise").
func firstWord(label string) string {
	end := strings.IndexFunc(label, func(r rune) bool { return letters(string(r)) == "" })
	if end < 0 {
		end = len(label)
	}
	return strings.ToLower(label[:end])
}

// namesDistro says whether a label (an archive's Origin, an rpm Vendor) is the distribution's: its first word is the distribution's
// ID, or it begins with one of its row's vendor marks, and it does not begin with one of the row's marks of others' builds.
func namesDistro(label, id string) bool {
	l := letters(label)
	if l == "" {
		return false
	}
	marks := distroBuilders[id]
	for _, o := range marks.others {
		if strings.HasPrefix(l, o) {
			return false
		}
	}
	if firstWord(label) == letters(id) {
		return true
	}
	for _, v := range marks.vendors {
		if strings.HasPrefix(l, v) {
			return true
		}
	}
	return false
}

// originOf is who built a package with the cleaned metadata m on a device of distribution id (the rule at the top of this file).
func originOf(m observe.PkgMeta, id string) string {
	if id == "" {
		return ""
	}
	switch {
	case m.Archive != "":
		switch {
		case !namesDistro(m.Archive, id):
			return observe.OriginVendor
		case officialHost(m.Repo, id):
			return observe.OriginDistribution
		}
		return "" // the distribution's label on a host that is not its own: a third party's archive or a mirror, not known
	case m.Vendor != "":
		if namesDistro(m.Vendor, id) {
			return observe.OriginDistribution
		}
		return observe.OriginVendor
	}
	return ""
}

// debMeta is who built a deb row, on a device of distribution id.
func debMeta(r row, id string) observe.PkgMeta {
	m := observe.PkgMeta{Archive: r["archive"], Repo: r["repo"], Maint: observe.MailDomain(r["maintainer"]), Home: observe.URLHost(r["homepage"])}.Clean()
	m.Origin = originOf(m, id)
	return m
}

// rpmMeta is who built an rpm row: its Vendor, the domain of its Packager's address, the host of its URL; and the source package it
// was built from (sourceRPMName).
func rpmMeta(r row, id string) observe.PkgMeta {
	m := observe.PkgMeta{Vendor: r["vendor"], Maint: observe.MailDomain(r["packager"]), Home: observe.URLHost(r["url"]),
		SourcePackage: sourceRPMName(r["source"])}.Clean()
	m.Origin = originOf(m, id)
	return m
}

// sourceRPMName is the name of the source package an rpm row's source column names: the column as osquery's query cuts it ("rpm"), or
// a source rpm's whole file name ("perl-5.32.1-481.el9.src.rpm" is "perl", a .nosrc.rpm too), whose version and release are cut off;
// "" for rpm's "(none)" (gpg-pubkey), an empty column, or a file name without a version and a release. Clean keeps the result only
// when it is a package name.
func sourceRPMName(s string) string {
	s = strings.TrimSpace(s)
	if s == "(none)" {
		return ""
	}
	base, ok := strings.CutSuffix(s, ".src.rpm")
	if !ok {
		if base, ok = strings.CutSuffix(s, ".nosrc.rpm"); !ok {
			return s
		}
	}
	rest, release, ok1 := cutLast(base, "-")
	name, version, ok2 := cutLast(rest, "-")
	if !ok1 || !ok2 || release == "" || version == "" {
		return ""
	}
	return name
}

// cutLast is s around the last sep: before, after, and whether sep was there.
func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// joinMeta is the metadata of one row two packages give (binaries of one source at one release): the first's, with the second's origin
// when the first knows none, and no origin when the two say different ones (one build is the distribution's, the other is not). The
// row keeps a source package only when both name the same one: packages of two source rpms in one row are of no single source.
func joinMeta(kept, other observe.PkgMeta) observe.PkgMeta {
	src := kept.SourcePackage
	if other.SourcePackage != src {
		src = ""
	}
	who := kept
	who.SourcePackage = ""
	switch {
	case who.IsZero(): // the first says nothing of who built it
		kept = other
	case kept.Origin == "":
		kept.Origin = other.Origin
	case other.Origin != "" && other.Origin != kept.Origin:
		kept.Origin = ""
	}
	kept.SourcePackage = src
	return kept
}

// snapsDistro is the distribution of the device a request's snapshots are about: its os_version row's platform, else the one the
// node enrolled with (withDistro); "" when neither names one.
func snapsDistro(snaps map[string][]row) string {
	for _, q := range []string{"os_version", "distro"} {
		if rows := snaps[q]; len(rows) > 0 {
			if id := distroID(rows[0]["platform"]); id != "" {
				return id
			}
		}
	}
	return ""
}

// withDistro adds the platform the node enrolled with ("ubuntu") as a "distro" snapshot, on a copy, for a request without an
// os_version row (osquery sends each query's results when that query runs). "" leaves the snapshots as they are.
func withDistro(snaps map[string][]row, platform string) map[string][]row {
	if distroID(platform) == "" {
		return snaps
	}
	out := make(map[string][]row, len(snaps)+1)
	for k, v := range snaps {
		out[k] = v
	}
	out["distro"] = []row{{"platform": platform}}
	return out
}
