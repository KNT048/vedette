package feeds

import (
	"slices"
	"strings"
	"testing"
)

// The platforms of CVE records name operating systems with their releases, editions and driver branches ("Windows Server 2019",
// "Windows 10 Version 1809 for x64-based Systems", "Linux(R580)": 170 records with a Windows release word, 123 with a Linux one, of the
// 121,793 a box kept on 10 Dec 2026). Each is read as its system's family, never as a release of it, and only when every word of it is
// the family's name or a word of a release; any other word leaves the entry unread, as before.
func TestRecordSystems_ReleaseWordsReadAsTheFamily(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		word string
		want []string // nil: not read (ok false)
		some bool
	}{
		// a system's own name: as before, the vendor's word on the whole system
		{"Windows", []string{"windows"}, false},
		{"  Mac OS X ", []string{"macos"}, false},
		{"iPadOS", []string{"iphone_os"}, false},
		// releases, editions, processors and driver branches of a family
		{"Windows Server 2019", []string{"windows"}, true},
		{"Windows Server 2012 R2 (Server Core installation)", []string{"windows"}, true},
		{"Windows 10 Version 1809 for x64-based Systems", []string{"windows"}, true},
		{"Windows 11 Version 26H1 for ARM64-based Systems", []string{"windows"}, true},
		{"Windows Server 2022, 23H2 Edition (Server Core installation)", []string{"windows"}, true},
		{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", []string{"windows"}, true},
		{"Windows RT 8.1", []string{"windows"}, true},
		{"Windows(R580)", []string{"windows"}, true},
		{"Windows(vGPU 20)", []string{"windows"}, true},
		{"Linux(R580)", []string{"linux"}, true},
		{"Linux(R580 vGPU 19)", []string{"linux"}, true},
		{"Linux(cloud gaming)", []string{"linux"}, true},
		{"Azure Linux 3.0", []string{"linux"}, true},
		{"Jetson Linux", []string{"linux"}, true},
		{"Cumulus Linux(5.11)", []string{"linux"}, true},
		{"Red Hat Enterprise Linux KVM", []string{"linux"}, true},
		{"Ubuntu 24.04 LTS", []string{"linux"}, true},
		{"Ubuntu(vGPU 19)", []string{"linux"}, true},
		{"openEuler CentOS", []string{"linux"}, true},
		{"Linux / amd64, arm64", []string{"linux"}, true},
		{"Linux Power 64 LE", []string{"linux"}, true},
		{"Linux/macOS", []string{"linux", "macos"}, true},
		{"macOS 15 Sequoia", nil, false}, // "sequoia" is no release word: not read rather than guessed
		{"iPadOS 17", []string{"iphone_os"}, true},
		// a build of the product for one system
		{".NET 8.0 runtime installed on Mac OS", []string{"macos"}, true},
		{".NET 10.0 runtime installed on Windows", []string{"windows"}, true},
		{"Microsoft Teams for Android", []string{"android"}, true},
		// not one family: left unread as before
		{"Chrome OS", nil, false},
		{"ChromeOS", nil, false},
		{"Cisco IOS XE", nil, false},
		{"Unix", nil, false},
		{"Red Hat", nil, false},
		{"XenServer, VMware vSphere, Red Hat Enterprise Linux KVM, Ubuntu(vGPU 20)", nil, false},
		{"Azure Local, Windows Server(vGPU 20)", nil, false},
		{"Windows Subsystem for Linux", nil, false},
		{"Linux for Windows", nil, false},
		{"Snapdragon Compute", nil, false},
		{"EX Series", nil, false},
		{"all platforms where SQLITE_ENABLE_FTS5 is defined", nil, false},
		// hostile or damaged words: never read
		{"", nil, false},
		{"Windows; rm -rf /", nil, false},
		{`Windows"`, nil, false},
		{"Windows\\Server", nil, false},
		{"Windоws Server 2019", nil, false}, // a Cyrillic o
		{"Windows​ Server", nil, false},
		{"Windows\x00", nil, false},
		{"Windows Server 2019 <script>", nil, false},
		{"Linux " + strings.Repeat("9", 95), nil, false}, // longer than 100 bytes
		{strings.Repeat("windows ", 2000), nil, false},
		{"for linux " + strings.Repeat("x", 200), nil, false},
	} {
		got, some, ok := recordSystems([]string{tc.word})
		if tc.want == nil {
			if ok || got != nil {
				t.Errorf("%.60q read as %v", tc.word, got)
			}
			continue
		}
		if !ok || !slices.Equal(got, tc.want) || some != tc.some {
			t.Errorf("%.60q: %v some=%v ok=%v, want %v some=%v", tc.word, got, some, ok, tc.want, tc.some)
		}
	}

	// processors, and "unknown" (the vendor did not say), limit nothing; beside a release word the family stays
	for _, ps := range [][]string{{"unknown"}, {"MIPS32 big-endian"}, {"power8", "x64"}, {"RISC-V", "s390x"}} {
		if got, some, ok := recordSystems(ps); !ok || got != nil || some {
			t.Errorf("%q: %v %v %v, want no limit", ps, got, some, ok)
		}
		if !anyPlatform(ps) {
			t.Errorf("%q limits the entry", ps)
		}
	}
	got, some, ok := recordSystems([]string{"Windows Server 2019", "Windows", "unknown", "Linux(R580)"})
	if !ok || !slices.Equal(got, []string{"linux", "windows"}) || !some {
		t.Errorf("mixed: %v %v %v", got, some, ok)
	}
	if got, _, ok := recordSystems([]string{"Windows Server 2019", "Snapdragon Compute"}); ok || got != nil {
		t.Errorf("a model beside a release word: %v", got)
	}
}

// An entry read as a family through a release word says the versions it lists are affected on the family, and nothing of a version
// it does not list: on another release that version may be affected. The system's own name keeps the vendor's whole word.
func TestRecordSystems_AReleaseWordNeverStatesTheRestUnaffected(t *testing.T) {
	t.Parallel()
	read := func(plats string) []Range {
		t.Helper()
		got, err := ParseCVERecord(record(`{"vendor":"Example","product":"Text Editor","defaultStatus":"unaffected","platforms":[`+plats+`],`+
			`"versions":[{"version":"0","lessThan":"8.9.4","status":"affected","versionType":"semver"}]}`), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		return genericRows(got.Ranges)
	}
	whole := read(`"Windows"`)
	if len(whole) != 1 || !slices.Equal(whole[0].Platforms, []string{"windows"}) || whole[0].DefaultStatus != DefaultUnaffected {
		t.Fatalf("the system's own name: %+v", whole)
	}
	for _, plats := range []string{`"Windows Server 2019"`, `"Windows 11 Version 24H2 for x64-based Systems","Windows"`, `".NET 8.0 runtime installed on Windows"`} {
		rows := read(plats)
		if len(rows) != 1 || !slices.Equal(rows[0].Platforms, []string{"windows"}) || rows[0].EndExcl != "8.9.4" {
			t.Errorf("%s: rows %+v", plats, rows)
			continue
		}
		if rows[0].DefaultStatus != DefaultUnknown {
			t.Errorf("%s: defaultStatus %q, want unknown (not the vendor's word on the family's other releases)", plats, rows[0].DefaultStatus)
		}
	}

	// "unknown" limits nothing: one row for every system
	if rows := read(`"unknown"`); len(rows) != 1 || rows[0].Platforms != nil || rows[0].DefaultStatus != DefaultUnaffected {
		t.Errorf("unknown: %+v", rows)
	}
	// a platform no family reads still leaves the product's rows out
	got, err := ParseCVERecord(record(`{"vendor":"Example","product":"Text Editor","platforms":["XenServer, VMware vSphere, Red Hat Enterprise Linux KVM"],`+
		`"versions":[{"version":"0","lessThan":"8.9.4","status":"affected","versionType":"semver"}]}`), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	if rows := genericRows(got.Ranges); len(rows) != 0 || got.Skipped != 1 {
		t.Errorf("hypervisors: rows %+v skipped %d", rows, got.Skipped)
	}
}
