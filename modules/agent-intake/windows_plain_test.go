package agentintake

import (
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// A Windows machine windowsRow gives no row still has one: a release before 10 with its revision at once, one without a revision
// only after the node's first hour, and a list that has the row already keeps it alone.
func TestWithPlainWindows(t *testing.T) {
	progs := []row{{"name": "7-Zip 24.08 (x64)", "version": "24.08"}}
	osv := func(name, version string) row {
		return row{"name": name, "version": version, "platform": "windows", "arch": "64-bit"}
	}
	for name, c := range map[string]struct {
		snaps   map[string][]row
		stored  winOS
		young   bool
		version string // "" for no row
		cpe     string
	}{
		"2012 R2 with its revision": {snaps: map[string][]row{"programs": progs, "os_revision": {{"name": "Microsoft Windows Server 2012 R2 Standard", "version": "6.3.9600", "revision": "22000", "arch": "64-bit"}}},
			young: true, version: "6.3.9600.22000", cpe: "cpe:2.3:o:microsoft:windows_server_2012:6.3.9600.22000:*:*:*:*:*:x64:*"},
		"a list after the revision's request": {snaps: map[string][]row{"programs": progs}, stored: winOS{name: "Microsoft Windows 8.1 Pro", version: "6.3.9600.22000", target: "x64"},
			young: true, version: "6.3.9600.22000", cpe: "cpe:2.3:o:microsoft:windows_8.1:6.3.9600.22000:*:*:*:*:*:x64:*"},
		"2012 without a revision, first hour": {snaps: map[string][]row{"programs": progs, "os_version": {osv("Microsoft Windows Server 2012 Standard", "6.2.9200")}}, young: true},
		"2012 without a revision": {snaps: map[string][]row{"programs": progs, "os_version": {osv("Microsoft Windows Server 2012 Standard", "6.2.9200")}},
			version: "6.2.9200", cpe: "cpe:2.3:o:microsoft:windows_server_2012:6.2.9200:*:*:*:*:*:x64:*"},
		"11 without a revision": {snaps: map[string][]row{"programs": progs, "os_version": {osv("Microsoft Windows 11 Pro", "10.0.26100")}},
			version: "10.0.26100", cpe: "cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100:*:*:*:*:*:x64:*"},
		"11 whose stored revision is of this build": {snaps: map[string][]row{"programs": progs, "os_version": {osv("Microsoft Windows 11 Pro", "10.0.26100")}},
			stored: winOS{name: "Microsoft Windows 11 Pro", version: "10.0.26100", target: "x64"}, version: "10.0.26100", cpe: "cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100:*:*:*:*:*:x64:*"},
		"linux":           {snaps: map[string][]row{"deb_packages": progs, "os_version": {{"name": "Ubuntu", "version": "24.04", "platform": "ubuntu"}}}},
		"no program list": {snaps: map[string][]row{"os_version": {osv("Microsoft Windows 7 Professional", "6.1.7601")}}},
	} {
		got := withPlainWindows(nil, c.snaps, c.stored, c.young)
		switch {
		case c.version == "" && len(got) != 0:
			t.Errorf("%s: %+v", name, got)
		case c.version != "" && (len(got) != 1 || got[0].Version != c.version || got[0].CPE != c.cpe || !isWindowsRow(got[0])):
			t.Errorf("%s: %+v", name, got)
		}
	}
	have := []observe.Software{{Product: "Windows 11 24H2", KevKeys: []string{"microsoft|windows"}}}
	if got := withPlainWindows(have, map[string][]row{"programs": progs, "os_version": {osv("Microsoft Windows 11 Pro", "10.0.26100")}}, winOS{}, false); len(got) != 1 {
		t.Errorf("a second Windows row: %+v", got)
	}
}
