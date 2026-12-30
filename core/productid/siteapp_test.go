package productid

import "testing"

// The forms are those of a Windows 11 computer with sites installed by Chrome and by Edge.
func TestSiteApp(t *testing.T) {
	t.Parallel()
	for _, s := range [][3]string{
		{"Jenkins", `Google\Chrome`, "1.0"}, {"Jenkins", `BraveSoftware\Brave-Browser`, "1.0"}, {"Jenkins", "Vivaldi", "1.0"},
		{"All Zabbix Problem", "All Zabbix Problem", "1.0"}, {"Google Photos", "photos.google.com", "1.0.0.0"},
		{"HR", "hr.corp.example:8443", "1.0.0.12"}, {"Outlook (PWA)", "outlook.office.com", "1.0.0.4"}, {"Jenkins", "ci:8080", "1.0.0.0"}, {"Jenkins", "jenkins", "1.0.0.0"},
	} {
		if !SiteApp(s[0], s[1], s[2]) {
			t.Errorf("%q is taken as a program", s)
		}
	}
	for _, s := range [][3]string{
		{"Jenkins", "Jenkins Project", "1.0"}, {"Zalo", "Zalo", "24.12.1"}, {"Google Chrome", `Google\Chrome`, "143.0.7499.170"}, {"TickTick", "Appest.com", "8.1.0.1"},
		{"OneNote Virtual Printer", "Microsoft Corporation", "1.0.0.0"}, {"GMX MillionenKlick", "Q14siX.de", "1.0.0.0"}, {"void Image Viewer", "voidtools", "1.0.0.15"},
		{"360 Folder", "360.cn", "1.0.0.1220"}, {"Tool", "", "1.0"}, {"Tool", "Tool", ""},
	} {
		if SiteApp(s[0], s[1], s[2]) {
			t.Errorf("%q is taken as a site", s)
		}
	}
}
