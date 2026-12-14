package surface

import (
	"net/netip"
	"strings"
)

// WPComponent is a WordPress plugin or theme to ask a site about: Kind "plugin" or "theme", Slug its folder under /wp-content.
//
// OnlyIfLinked: the folder is known only from a CVE record, not from the curated table or NVD's names: it is asked about only when the
// site's own pages link to it, so the many folders a record can name never reach a site's request cap.
type WPComponent struct {
	Kind, Slug   string
	OnlyIfLinked bool
}

// WPReading is what one read of a WordPress site said. Kind "core", "plugin" or "theme"; URL the file read; Outcome "installed",
// "denied" (401/403) or "unreadable" (an answer of the wrong shape). A plugin's version is in Stable (its readme's Stable tag) and
// Changelog (the first version under its Changelog), which exposure compares; a theme's and WordPress's own in Version. From says
// where the version came from: "readme", "style.css", "generator" or "opml"; "page" for a component the home page links to whose file
// is not there (installed, no version; URL the page). Ver is the ?ver= of the plugin's assets on the home page, kept as evidence only.
type WPReading struct {
	Kind, Slug, URL string
	Outcome         string
	Stable          string
	Changelog       string
	Version         string
	From            string
	Ver             string
}

// WPSite is one WordPress site a scan read: its page URL, the name asked, address and port; Core the version of WordPress itself;
// Readings the components found (Outcome set); Asked the "<kind>:<slug>" requests that got an HTTP answer ("core:" for
// WordPress's own version, when the page named it or /wp-links-opml.php answered), so one asked with no reading is not installed
// (404, 410, or the site's own answer to a missing file) and one with no answer is not concluded about; SkippedByPath how many
// paths the target's settings left out; Stopped why the reads stopped early ("" when they finished: "waf:<name>", "status:429",
// "status:503", "conn", "cap", "time"), or that they never started (NotStarted) because WordPress is under a path ("subpath:/blog/",
// "subpath"), the settings of the box's own target at its address could not be read ("settings") or skip its port ("port").
type WPSite struct {
	URL, Host     string
	IP            netip.Addr
	Port          int
	Core          WPReading
	Readings      []WPReading
	Asked         []string
	SkippedByPath int
	Stopped       string
}

// NotStarted says the site's reads never started (WordPress under a path, or the settings of the box's own target at its address):
// it was sent nothing, and it takes no place among the sites a scan reads (Result.WordPressCut).
func (s WPSite) NotStarted() bool {
	return strings.HasPrefix(s.Stopped, "subpath") || s.Stopped == "settings" || s.Stopped == "port"
}
