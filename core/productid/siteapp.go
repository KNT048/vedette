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

// SiteApp says an entry of the Windows program list is a web site a browser installed as an app. The publisher tells: a Chromium
// browser writes its own folder, Edge the site's title again and, on the app package, the site's host name. Of 17,620 programs of the
// public package index two have such an entry, both at "1.0" with their own name as the publisher.
func SiteApp(name, publisher, version string) bool {
	if !SiteVersion(version) {
		return false
	}
	if strings.EqualFold(publisher, name) {
		return true
	}
	if version == "1.0" {
		return strings.Contains(publisher, `\`) || siteBrowsers[publisher]
	}
	return siteHost.MatchString(publisher)
}
