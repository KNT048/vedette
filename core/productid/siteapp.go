package productid

import (
	"regexp"
	"strings"
)

// A web site a browser installs as an app stands in the list of programs of a Windows computer like any program: its name is the
// title of the page, and its version a constant of the browser that says nothing of the site. "Jenkins 1.0" is then somebody's page of
// a Jenkins, not a Jenkins of release 1.0, which every fix is newer than.

var (
	// siteVersion: Chromium browsers write "1.0" in the Uninstall list, Edge also makes an app package at 1.0.0.n.
	siteVersion = regexp.MustCompile(`^1\.0(?:\.0\.[0-9]{1,3})?$`)
	// siteHost is a site's host as Edge writes it for the package's publisher: lower case, with a dot or a port. A host of one word
	// ("intranet") reads like a maker's name.
	siteHost = regexp.MustCompile(`^(?:[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]+)?|[a-z0-9-]+:[0-9]+)$`)
	// siteBrowsers are the folders of Chromium browsers that hold no maker's folder; the others are "Google\Chrome".
	siteBrowsers = map[string]bool{"Chromium": true, "Vivaldi": true}
)

// SiteVersion says v is a version browsers give the sites they install as apps. A few programs have it too.
func SiteVersion(v string) bool { return siteVersion.MatchString(v) }

// edgeSites is the maker of a site Edge installed when Edge's own entry does not name Edge.
const edgeSites = `Microsoft\Edge`

// SiteApp says program name of a Windows computer, stored under this maker, is a web site a browser installed as an app: a Chromium
// browser writes its own folder as the publisher, Edge the site's host name on the app package it makes. A program that states no
// publisher is stored under its own name, whatever that name looks like ("paint.net"), and is no site.
func SiteApp(name, maker, version string) bool {
	switch {
	case maker == name:
		return false
	case version == "1.0":
		return strings.Contains(maker, `\`) || siteBrowsers[maker]
	}
	return SiteVersion(version) && (maker == edgeSites || siteHost.MatchString(maker))
}

// SiteMaker is the maker a web site of the Windows program list is stored under, "" when the entry is a program: the publisher as sent,
// but Edge's folder where the publisher is the site's title again. Edge writes that in the Uninstall list, and on the package when the
// host is the title in lower case. Of 17,620 programs of the public package index two write their own name at "1.0".
func SiteMaker(name, publisher, version string) string {
	title := publisher == name
	if version != "1.0" {
		title = publisher == strings.ToLower(name) && !strings.Contains(publisher, " ")
	}
	switch {
	case title && SiteVersion(version):
		return edgeSites
	case SiteApp(name, publisher, version):
		return publisher
	}
	return ""
}
