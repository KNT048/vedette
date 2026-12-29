package observe

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Who built an installed package (PkgMeta.Origin).
const (
	// OriginDistribution: the device's own distribution built the installed version (the Origin label of the archive it came from
	// names the distribution, whichever host served it: the distribution's own, a mirror or a caching proxy; or its rpm Vendor is the
	// distribution's), so the distribution's security data speaks for it. A maintainer address alone never says so.
	OriginDistribution = "distribution"
	// OriginVendor: another party built it: a vendor's own repository, a PPA, another distribution's archive, a vendor's rpm.
	OriginVendor = "vendor"
	// OriginUpstream: the reading is not a package release but the upstream release the machine runs, of a build that carries no
	// fixes of its distribution's own under it: the running kernel of Alpine or Arch Linux, read from uname -r (agent-intake's apk and
	// pacman Kernel row). The upstream project's data judges it, in both directions; no distribution's data speaks for it.
	OriginUpstream = "upstream"
)

// Bounds of PkgMeta's fields.
const (
	maxMetaLabel = 64  // Archive and Vendor, runes
	maxMetaHost  = 253 // Repo, Maint and Home: a DNS name
	maxMetaVer   = 100 // SourceVersion, bytes (the inventory's bound on a package version)
)

// PkgMeta is what the package database records about who built one installed package: the agent's deb or rpm row, the package
// reporter's, the box's own dpkg list. It is evidence only and stays on the box. The zero value says nothing (a source that does not
// read it, an older agent). A sender builds it with MailDomain and URLHost; the inventory keeps only what Clean keeps.
type PkgMeta struct {
	// Origin is OriginDistribution, OriginVendor, OriginUpstream (a reading that is the upstream release the machine runs, on a row
	// that is not packaged) or "" (not known: no evidence, or evidence that does not decide).
	Origin string
	// Archive is the Origin label of the apt archive whose package list holds the installed version ("Ubuntu", "Debian",
	// "LP-PPA-example"), "" when no list holds it or lists of different labels do.
	Archive string
	// Repo is the host that archive is read from (the apt list's address). It may be a mirror.
	Repo string
	// Maint is the domain of the maintainer's (deb Maintainer) or packager's (rpm Packager) address, lower case. Never a person's
	// name or the full address.
	Maint string
	// Vendor is the rpm Vendor tag ("Example Corp"), without an address part.
	Vendor string
	// Home is the host of the package's homepage (deb Homepage, rpm URL).
	Home string
	// SourcePackage is the source package an rpm row was built from, as its source rpm names it ("python3.9" for python3 and
	// python3-libs, "rpm" for rpm-libs); "" for every other row and when not known. A package name, never a person's.
	SourcePackage string
	// SourceVersion is the version of the source package a deb row was built from, when it differs from the binary's (dpkg's
	// ${source:Version}); "" for every other row and when not known. The distributions' security data names source versions.
	SourceVersion string
	// Parts are the parts of the product the same list shows installed at the row's version, for a product whose vendor files the flaws
	// of several under one name (.NET: "runtime", "desktop" for the Windows Desktop runtime, "sdk"; the ids of
	// content/catalog/dotnet-parts.json), sorted, one space apart; "" when the source does not say. A part it does not name is not on
	// the device.
	Parts string
}

// IsZero says whether m holds nothing.
func (m PkgMeta) IsZero() bool { return m == PkgMeta{} }

// hostRE is a DNS name of at least two labels, lower case (an IPv4 address passes too: an apt list read from an address).
var hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// packageNameRE is a package name as rpm writes it, case kept ("NetworkManager", "python3.9"): the inventory's rule for a package name.
var packageNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$`)

// labelRE is an archive label: letters, digits and the punctuation archive names use; no quote, bracket, '@' or control character.
var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+:/(),&~-]*$`)

// partsRE is a list of part ids: lower-case words, one space apart.
var partsRE = regexp.MustCompile(`^[a-z]{1,20}(?: [a-z]{1,20}){0,7}$`)

// debianVersionRE is a Debian version ("1:9.6p1-3ubuntu13.5"): every text it takes is one core/debver compares.
var debianVersionRE = regexp.MustCompile(`^(?:[0-9]{1,9}:)?[0-9](?:[A-Za-z0-9.+~-]*[A-Za-z0-9.+~])?$`)

// Clean is m as the inventory keeps it: each field that does not fit its rule is dropped (Origin outside the three values, a host that
// is not a DNS name, a label with other characters or an address, a source package that is not a package name, a source version that is
// not a Debian version, a part list that is not plain words); Archive and Vendor
// are cut to 64 characters. It never keeps an e-mail address or a name: Maint and Home are host names only.
func (m PkgMeta) Clean() PkgMeta {
	var out PkgMeta
	if m.Origin == OriginDistribution || m.Origin == OriginVendor || m.Origin == OriginUpstream {
		out.Origin = m.Origin
	}
	out.Archive = cleanLabel(m.Archive)
	out.Vendor = cleanLabel(m.Vendor)
	out.Repo, out.Maint, out.Home = cleanHost(m.Repo), cleanHost(m.Maint), cleanHost(m.Home)
	if packageNameRE.MatchString(m.SourcePackage) {
		out.SourcePackage = m.SourcePackage
	}
	if len(m.SourceVersion) <= maxMetaVer && debianVersionRE.MatchString(m.SourceVersion) {
		out.SourceVersion = m.SourceVersion
	}
	if partsRE.MatchString(m.Parts) {
		words := strings.Fields(m.Parts)
		slices.Sort(words)
		out.Parts = strings.Join(slices.Compact(words), " ")
	}
	return out
}

// cleanHost is s as a lower-case DNS name, "" when it is not one.
func cleanHost(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if len(s) > maxMetaHost || !hostRE.MatchString(s) {
		return ""
	}
	return s
}

// cleanLabel is a free-text label without its address part ("Example Corp <https://example.com/>" is "Example Corp"), its spaces
// folded, cut to maxMetaLabel runes; "" when what is left is not plain text, names an address, or is rpm's "(none)".
func cleanLabel(s string) string {
	if i := strings.IndexByte(s, '<'); i >= 0 {
		s = s[:i]
	}
	s = strings.Join(strings.Fields(s), " ")
	s = strings.TrimRight(s, " ,;")
	if !utf8.ValidString(s) || strings.ContainsAny(s, "@\"\\") || s == "(none)" || !labelRE.MatchString(s) {
		return ""
	}
	if utf8.RuneCountInString(s) > maxMetaLabel {
		s = strings.TrimRight(string([]rune(s)[:maxMetaLabel]), " ,;")
	}
	return s
}

// MailDomain is the domain of the e-mail address in s ("Example Packagers <pkg@lists.example.com>" is "lists.example.com"), or s
// itself when it is already a bare domain; "" when there is none. The name and the local part are never returned.
func MailDomain(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
		if j := strings.IndexAny(s, "> \t,;"); j >= 0 {
			s = s[:j]
		}
	}
	return cleanHost(s)
}

// URLHost is the host of an http(s) or ftp address ("https://www.example.com:8443/widget" is "www.example.com"), or of a bare
// "host/path"; "" when there is none. The path, the port and any user part are never returned.
func URLHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return cleanHost(s)
}
