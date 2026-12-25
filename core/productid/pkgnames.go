package productid

import (
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/domainfence/proofat"
	"github.com/knt048/vedette/core/observe"
)

// A Linux package that another party than the distribution built names its program in the packager's short way ("acme-db-org-server",
// "vault"), with no publisher beside it. Its package database says who made it (observe.PkgMeta): the domains of its maintainer's address,
// its homepage and its repository, an rpm's Vendor, an apt archive's label. PackageNames read the two together into the same Names a
// program has, so one set of rules and one reviewed table answer for every maker on every system.

// distributionDomains are the registrable domains of the projects that build operating system distributions. A package maintained
// at one of these domains is the distribution's build (or a person's who also works on the distribution), never a sign of a vendor
// of its own. One row per distribution project, never per product.
var distributionDomains = map[string]bool{
	"debian.org": true, "debian.net": true, // Debian
	"ubuntu.com": true, "canonical.com": true, "launchpad.net": true, // Ubuntu and its build service
	"fedoraproject.org": true, "redhat.com": true, "centos.org": true, // Fedora, Red Hat Enterprise Linux, CentOS
	"rockylinux.org": true, "almalinux.org": true, // Rocky Linux, AlmaLinux
	"opensuse.org": true, "suse.com": true, "suse.de": true, // openSUSE, SUSE Linux Enterprise
	"alpinelinux.org": true, "archlinux.org": true, "gentoo.org": true, // Alpine, Arch, Gentoo
}

// sharedDomains are registrable domains of services that many unrelated organizations use for their projects: code hosts, mailing
// list services and hosted pages. Vendor repositories set them as a package's Homepage (a project page on a code host) or Maintainer
// (a code host's noreply address). They say nothing about who made a package. One row per service.
var sharedDomains = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "sourceforge.net": true, // code hosts
	"codeberg.org": true, "gitee.com": true, "sr.ht": true, "pagure.io": true,
	"googlegroups.com": true, "groups.io": true, "openwall.com": true, // mailing list services and archives
	"sharepoint.com": true, // hosted pages and forms
}

// distributionNames begin the label a distribution's archive or its packages' Vendor carries, in letters and digits.
var distributionNames = []string{"debian", "ubuntu", "raspbian", "kali", "linuxmint", "popos", "fedora", "redhat", "centos", "rocky", "almalinux",
	"oracleamerica", "amazonlinux", "suse", "opensuse", "alpine", "archlinux", "gentoo"}

// DistributionName says label (an apt archive's Origin, an rpm's Vendor) is a distribution's.
func DistributionName(label string) bool {
	l := Norm(label)
	return slices.ContainsFunc(distributionNames, func(n string) bool { return strings.HasPrefix(l, n) })
}

// DistributionDomain says registrable domain d is a distribution project's: never a sign of a vendor.
func DistributionDomain(d string) bool { return distributionDomains[d] }

// DistributionDomains are the domains DistributionDomain knows, sorted.
func DistributionDomains() []string {
	out := make([]string, 0, len(distributionDomains))
	for d := range distributionDomains {
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

// SharedDomain says registrable domain d is of a service many organizations use: it says nothing of who made what stands there.
func SharedDomain(d string) bool { return sharedDomains[d] }

// RegistrableDomain is the domain one label below the longest public suffix of host (the Public Suffix List with its private
// section: "mongodb.org" of repo.mongodb.org, "example.github.io" of a project page), "" for an address, a public suffix itself, or
// what is not a DNS name. Two hosts of one registrable domain are one owner's; two registrable domains are two owners as far as
// names tell (mongodb.com and mongodb.org are not joined by their names).
func RegistrableDomain(host string) string {
	h := observe.URLHost(host)
	if h == "" || ipv4.MatchString(h) {
		return ""
	}
	d, ok := proofat.Registered(h)
	if !ok {
		return ""
	}
	return d
}

var ipv4 = regexp.MustCompile(`^\d+(\.\d+){3}$`)

// packageMakers are the names of who made a package, as its metadata gives them: the first label of each domain that is a maker's own, the
// rpm Vendor and the apt archive's label.
func packageMakers(m observe.PkgMeta) []string {
	var out []string
	for _, h := range [3]string{m.Maint, m.Home, m.Repo} {
		if d := RegistrableDomain(h); d != "" && !SharedDomain(d) && !DistributionDomain(d) {
			label, _, _ := strings.Cut(d, ".")
			out = addName(out, label)
		}
	}
	for _, l := range [2]string{m.Vendor, m.Archive} {
		if !DistributionName(l) {
			out = addName(out, l)
		}
	}
	return out
}

// PackageNames are the names of package pkg at version, which another party than the distribution built and m says who (Names of a program:
// LineNames). known are as LineNames'. nil when nothing names it.
func PackageNames(pkg, version string, m observe.PkgMeta, known ...[2]string) *Names {
	makers := packageMakers(m)
	return keptNames("\x01"+pkg+"\x00"+strings.Join(makers, "\x00"), known, func() *Names {
		n := &Names{pkg: true, name: strings.Join(packageWords(pkg), " ")}
		forms := packageForms(pkg)
		for _, mk := range makers {
			n.addMaker(mk, false, forms)
		}
		for _, f := range forms { // an open project's package is filed under its own name as the vendor
			if len(letters(f)) >= 3 {
				n.addMaker(f, len(makers) > 0, forms)
			}
		}
		n.addWholes(forms)
		n.readPackage(forms, makers, known)
		return n.indexed()
	})
}

func packageWords(pkg string) []string {
	return strings.FieldsFunc(strings.ToLower(pkg), func(r rune) bool { return r == '-' || r == '_' || r == ' ' })
}

// packageTails are the words after a program's name that say which build, channel, edition or packaging of it a package holds. A word that
// names another program of the maker ("client", "cli", "agent", "desktop", "plugin", "tools", "doc", "dev") is none, nor is "release": a
// package named so ("zabbix-release") holds the settings of the maker's repository and no program.
var packageTails = map[string]bool{
	"server": true, "common": true, "static": true, "base": true, "bin": true, "core": true, "full": true, "org": true, "oss": true, "ce": true,
	"ee": true, "enterprise": true, "community": true, "professional": true, "pro": true, "edition": true, "stable": true, "beta": true,
	"latest": true, "lts": true, "nightly": true, "standalone": true,
}

var (
	// joinedNumber is a word with the program's major release written onto it: "acmedb8", "acme8.3".
	joinedNumber = regexp.MustCompile(`^([a-z][a-z+.]*[a-z+])\d+(?:\.\d+)*$`)
	// numberWord is a release written as a word of a package's name: "17", "7.1", "4x".
	numberWord = regexp.MustCompile(`^\d[\d.]*x?$`)
)

// packageForms are a package's name in words, then every shorter form of it: without a version, a major release or a word of packageTails at
// its end, one step at a time; last the whole name without the releases inside it ("acmedb 17 search 3" is "acmedb search").
func packageForms(pkg string) []string {
	ws := packageWords(pkg)
	whole := withoutNumbers(strings.Join(ws, " "))
	var out []string
	for len(ws) > 0 {
		out = addName(out, strings.Join(ws, " "))
		w := ws[len(ws)-1]
		if m := joinedNumber.FindStringSubmatch(w); m != nil && len(m[1]) >= 3 {
			ws = append(slices.Clone(ws[:len(ws)-1]), m[1])
			continue
		}
		if len(ws) == 1 || !packageTails[w] && !numberWord.MatchString(w) {
			break
		}
		ws = ws[:len(ws)-1]
	}
	return addName(out, whole)
}

// withoutNumbers is a package's name in words without the releases written in it: one row of the table serves every release.
func withoutNumbers(form string) string {
	var out []string
	for i, w := range strings.Fields(form) {
		if m := joinedNumber.FindStringSubmatch(w); m != nil && len(m[1]) >= 3 {
			w = m[1]
		} else if i > 0 && numberWord.MatchString(w) {
			continue
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}
