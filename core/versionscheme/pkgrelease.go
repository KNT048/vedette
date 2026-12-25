package versionscheme

import (
	"regexp"
	"strings"
)

// A maker's own Linux package writes words of its packager's after the release it holds: the distribution it was built for ("3.5.4.2~bookworm",
// "7.8-debian12", "12.4+deb12", "2.14.3.bookworm"), an edition or a repackaging ("2.1.1+ent", "3.7.1+dfsg", "11.4.14+maria~deb12"). Lists of
// affected versions name the release alone, so a comparison that reads such a word takes the package for a build before the release, or
// cannot read it at all.
var (
	// packagedFor is one word at the end that names a distribution or its release, by name or by code name.
	packagedFor = regexp.MustCompile(`(?i)[-.~+_](?:debian|deb|ubuntu|bpo|rhel|centos|fedora|suse|sles|opensuse|el|fc|amzn|` +
		`buster|bullseye|bookworm|trixie|forky|sid|bionic|focal|jammy|noble|oracular|plucky|questing|resolute)[0-9.]*$`)
	// packagedAs is a word without a number after the release's "+". One with a number ("11.6.14+security-04", "1.34.6+k3s1") is the maker's
	// own count of its builds, which its lists may give.
	packagedAs = regexp.MustCompile(`^([0-9][^+]*)\+[A-Za-z][A-Za-z.]*$`)
	// packagerWord is a last word of letters after a dot ("13.0.5.citus").
	packagerWord = regexp.MustCompile(`^([0-9][0-9.]*[0-9])\.([A-Za-z]{3,})$`)
)

// releaseWords are the words of packagerWord's form that belong to the release: they place it, or say it is one.
var releaseWords = map[string]bool{"final": true, "release": true, "stable": true, "lts": true, "esr": true, "rtm": true, "ga": true,
	"milestone": true, "eap": true, "unstable": true, "trunk": true, "git": true, "svn": true, "incubating": true}

// PackageRelease is the release that version of a package its maker built holds, without its packager's words. Debian's "X+reallyY" is left
// as it is: Y is the release.
func PackageRelease(version string) string {
	v := version
	for {
		cut := packagedFor.ReplaceAllString(v, "")
		if cut == v || cut == "" || cut[0] < '0' || cut[0] > '9' {
			break
		}
		v = cut
	}
	if m := packagedAs.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	if m := packagerWord.FindStringSubmatch(v); m != nil && !qualifierWords[strings.ToLower(m[2])] && !releaseWords[strings.ToLower(m[2])] {
		v = m[1]
	}
	return v
}
