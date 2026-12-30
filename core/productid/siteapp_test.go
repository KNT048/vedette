package productid

import (
	"cmp"
	"testing"
)

// What an entry is stored under must tell the next reader the same: a site's maker reads as a site, and a program's (its publisher, or
// its own name when it states none) does not.
func TestSiteMaker(t *testing.T) {
	t.Parallel()
	for _, s := range []struct{ name, publisher, version, want string }{
		{"Jenkins", `Google\Chrome`, "1.0", `Google\Chrome`}, {"Jenkins", `BraveSoftware\Brave-Browser`, "1.0", `BraveSoftware\Brave-Browser`}, {"Jenkins", "Vivaldi", "1.0", "Vivaldi"},
		{"3CX", "3CX", "1.0", `Microsoft\Edge`}, {"All Zabbix Problem", "All Zabbix Problem", "1.0", `Microsoft\Edge`}, // Edge's own entry: github.com/wazuh/wazuh/issues/41788
		{"Google Photos", "photos.google.com", "1.0.0.0", "photos.google.com"}, {"Outlook (PWA)", "outlook.office.com", "1.0.0.4", "outlook.office.com"},
		{"HR", "hr.corp.example:8443", "1.0.0.12", "hr.corp.example:8443"}, {"Jenkins", "ci:8080", "1.0.0.0", "ci:8080"},
		// the title is the host, or a browser's name
		{"Jenkins", "jenkins", "1.0.0.0", `Microsoft\Edge`}, {"wiki", "wiki", "1.0.0.0", `Microsoft\Edge`}, {"ci.corp.example", "ci.corp.example", "1.0.0.3", `Microsoft\Edge`},
		{"Vivaldi", "Vivaldi", "1.0", `Microsoft\Edge`},
	} {
		if got := SiteMaker(s.name, s.publisher, s.version); got != s.want || !SiteApp(s.name, got, s.version) {
			t.Errorf("%q is stored under %q (a site to its readers: %v), want %q", s, got, SiteApp(s.name, got, s.version), s.want)
		}
	}
	for _, s := range []struct{ name, publisher, version string }{
		{"Jenkins", "Jenkins Project", "1.0"}, {"Zalo", "Zalo", "24.12.1"}, {"Google Chrome", `Google\Chrome`, "143.0.7499.170"}, {"TickTick", "Appest.com", "8.1.0.1"},
		{"OneNote Virtual Printer", "Microsoft Corporation", "1.0.0.0"}, {"GMX MillionenKlick", "Q14siX.de", "1.0.0.0"}, {"void Image Viewer", "voidtools", "1.0.0.15"},
		{"360 Folder", "360.cn", "1.0.0.1220"}, {"Tool", "", "1.0"}, {"Tool", "", "1.0.0.0"}, {"tool", "", "1.0.0.110"}, {"Tool", "Tool", ""},
		{"OP Auto Clicker", "OP Auto Clicker", "1.0.0.2"}, {"disk tool", "disk tool", "1.0.0.0"},
		// no publisher, and a name that reads like a site's maker
		{"paint.net", "", "1.0.0.1"}, {"Vivaldi", "", "1.0"}, {`Acme\Tool`, "", "1.0"},
	} {
		if got := SiteMaker(s.name, s.publisher, s.version); got != "" || SiteApp(s.name, cmp.Or(s.publisher, s.name), s.version) {
			t.Errorf("%q is taken as a site (%q)", s, got)
		}
	}
}
