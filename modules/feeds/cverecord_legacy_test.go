package feeds

import (
	"slices"
	"testing"
)

// Microsoft's records name the Windows releases before 10 in words: each is NVD's product of it, its rows ending at the fixed
// update revision, and the generic readers take them (CVE-2024-35250's entries).
func TestCVERecord_WindowsBefore10(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"Windows Server 2012 R2 (Server Core installation)":     "windows_server_2012",
		"Windows Server 2012":                                   "windows_server_2012",
		"Windows 8.1":                                           "windows_8.1",
		"Windows 7 Service Pack 1":                              "windows_7",
		"Windows 7 for x64-based Systems Service Pack 1":        "windows_7",
		"Windows Server 2008 R2 Service Pack 1":                 "windows_server_2008",
		"Windows Server 2008 Service Pack 2":                    "windows_server_2008",
		"Windows Server 2008 for 32-bit Systems Service Pack 2": "windows_server_2008",
		"Windows RT 8.1":                                        "",
	} {
		got, _ := windowsRelease("Microsoft", name)
		if got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	recs, err := ParseCVERecord(record(`{"vendor":"Microsoft","product":"Windows Server 2012 R2","platforms":["x64-based Systems"],"versions":[{"version":"6.3.9600.0","lessThan":"6.3.9600.22023","versionType":"custom","status":"affected"}]}`), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(recs.Ranges, func(r Range) bool { return r.Product == "windows_server_2012" })
	if i < 0 {
		t.Fatalf("%+v", recs.Ranges)
	}
	row, ok := recs.Ranges[i].MatchRow()
	if !ok || row.EndExcl != "6.3.9600.22023" {
		t.Errorf("%v %+v", ok, row)
	}
}
