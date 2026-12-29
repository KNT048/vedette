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
		of   string // the entry's vendor and product ("Example Text Editor" when empty)
	}{
		// a system's own name: as before, the vendor's word on the whole system
		{"Windows", []string{"windows"}, false, ""},
		{"  Mac OS X ", []string{"macos"}, false, ""},
		{"iPadOS", []string{"iphone_os"}, false, ""},
		// releases, editions, processors and driver branches of a family
		{"Windows Server 2019", []string{"windows"}, true, ""},
		{"Windows Server 2012 R2 (Server Core installation)", []string{"windows"}, true, ""},
		{"Windows 10 Version 1809 for x64-based Systems", []string{"windows"}, true, ""},
		{"Windows 11 Version 26H1 for ARM64-based Systems", []string{"windows"}, true, ""},
		{"Windows Server 2022, 23H2 Edition (Server Core installation)", []string{"windows"}, true, ""},
		{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", []string{"windows"}, true, ""},
		{"Windows RT 8.1", []string{"windows"}, true, ""},
		{"Windows(R580)", []string{"windows"}, true, ""},
		{"Windows(vGPU 20)", []string{"windows"}, true, ""},
		{"Linux(R580)", []string{"linux"}, true, ""},
		{"Linux(R580 vGPU 19)", []string{"linux"}, true, ""},
		{"Linux(cloud gaming)", []string{"linux"}, true, ""},
		{"Azure Linux 3.0", []string{"linux"}, true, ""},
		{"Jetson Linux", []string{"linux"}, true, ""},
		{"Cumulus Linux(5.11)", []string{"linux"}, true, ""},
		{"Red Hat Enterprise Linux KVM", []string{"linux"}, true, ""},
		{"Ubuntu 24.04 LTS", []string{"linux"}, true, ""},
		{"Ubuntu(vGPU 19)", []string{"linux"}, true, ""},
		{"openEuler CentOS", []string{"linux"}, true, ""},
		{"Linux / amd64, arm64", []string{"linux"}, true, ""},
		{"Linux Power 64 LE", []string{"linux"}, true, ""},
		{"Linux/macOS", []string{"linux", "macos"}, true, ""},
		{"macOS 15 Sequoia", nil, false, ""}, // "sequoia" is no release word: not read rather than guessed
		{"iPadOS 17", []string{"iphone_os"}, true, ""},
		// a build of the product for one system: the product's own words, numbers and the runtime's words before it
		{".NET 8.0 runtime installed on Mac OS", []string{"macos"}, true, "Microsoft System.Security.Cryptography.Xml"},
		{".NET 10.0 runtime installed on Windows", []string{"windows"}, true, "Microsoft Microsoft.AspNetCore.SignalR.Common"},
		{".NET 11.0 installed on Linux", []string{"linux"}, true, "Microsoft Microsoft.AspNetCore.SignalR.StackExchangeRedis"},
		{"Microsoft Teams for Android", []string{"android"}, true, "Microsoft Microsoft Teams"},
		{"Text Editor 8 for Linux", []string{"linux"}, true, ""},
		{"Microsoft Teams for Android", nil, false, ""},                          // another product's build
		{"No Code Studio for Linux", nil, false, "Example No Code Studio"},       // the product's own words, but one of them is a negation
		{"Windows Terminal for Linux", nil, false, "Microsoft Windows Terminal"}, // names two systems
		// a negation, or a part of another system: never the system it names
		{"All platforms except for Windows", nil, false, ""},
		{"Not for Linux", nil, false, ""},
		{"Everything other than for Windows", nil, false, ""},
		{"Unaffected for Windows", nil, false, ""},
		{"Subsystem for Linux", nil, false, ""},
		{"Text Editor not for Linux", nil, false, ""},
		{"Text Editor except installed on Windows", nil, false, ""},
		{"Text Editor only for Android", nil, false, ""},
		{"Windows except Server 2019", nil, false, ""},
		{"Linux (non-KVM)", nil, false, ""},
		{"Windows without Server Core", nil, false, ""},
		// not one family: left unread as before
		{"Chrome OS", nil, false, ""},
		{"ChromeOS", nil, false, ""},
		{"Cisco IOS XE", nil, false, ""},
		{"Unix", nil, false, ""},
		{"Red Hat", nil, false, ""},
		{"XenServer, VMware vSphere, Red Hat Enterprise Linux KVM, Ubuntu(vGPU 20)", nil, false, ""},
		{"Azure Local, Windows Server(vGPU 20)", nil, false, ""},
		{"Windows Subsystem for Linux", nil, false, ""},
		{"Linux for Windows", nil, false, ""},
		{"Snapdragon Compute", nil, false, ""},
		{"EX Series", nil, false, ""},
		{"all platforms where SQLITE_ENABLE_FTS5 is defined", nil, false, ""},
		// hostile or damaged words: never read
		{"", nil, false, ""},
		{"Windows; rm -rf /", nil, false, ""},
		{`Windows"`, nil, false, ""},
		{"Windows\\Server", nil, false, ""},
		{"Windоws Server 2019", nil, false, ""}, // a Cyrillic o
		{"Windows\u200b Server", nil, false, ""},
		{"Windows\x00", nil, false, ""},
		{"Windows Server 2019 <script>", nil, false, ""},
		{"Red Hat Enterprise Linux \u212aVM", nil, false, ""}, // a Kelvin sign: not ASCII before lower case
		{"Linux " + strings.Repeat("9", 95), nil, false, ""},  // longer than 100 bytes
		{strings.Repeat("windows ", 2000), nil, false, ""},
		{"for linux " + strings.Repeat("x", 200), nil, false, ""},
	} {
		of := tc.of
		if of == "" {
			of = "Example Text Editor"
		}
		vendor, product, _ := strings.Cut(of, " ")
		got, some, ok := recordSystems([]string{tc.word}, vendor, product)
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

	// processors limit nothing; "unknown" (the vendor did not say) limits nothing, beside a system it names too
	for _, ps := range [][]string{{"unknown"}, {"MIPS32 big-endian"}, {"MIPS32  big-endian"}, {"power8", "x64"}, {"RISC-V", "s390x"}} {
		if got, some, ok := recordSystems(ps, "Example", "Text Editor"); !ok || got != nil || some {
			t.Errorf("%q: %v %v %v, want no limit", ps, got, some, ok)
		}
		if !anyPlatform(ps) {
			t.Errorf("%q limits the entry", ps)
		}
	}
	for _, ps := range [][]string{{"unknown", "Windows"}, {"Windows Server 2019", "Windows", "unknown", "Linux(R580)"}} {
		if got, some, ok := recordSystems(ps, "Example", "Text Editor"); !ok || got != nil || some {
			t.Errorf("%q: %v %v %v, want no limit (unknown)", ps, got, some, ok)
		}
	}
	got, some, ok := recordSystems([]string{"Windows Server 2019", "Windows", "x64", "Linux(R580)"}, "Example", "Text Editor")
	if !ok || !slices.Equal(got, []string{"linux", "windows"}) || !some {
		t.Errorf("mixed: %v %v %v", got, some, ok)
	}
	for _, ps := range [][]string{{"Windows Server 2019", "Snapdragon Compute"}, {"unknown", "Snapdragon Compute"}} {
		if got, _, ok := recordSystems(ps, "Example", "Text Editor"); ok || got != nil {
			t.Errorf("%q: a model is not read: %v", ps, got)
		}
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

	// an entry whose unlisted versions are affected, with ranges that end: a release word reads as the system's own name does (the
	// ranges and the versions below their lowest start), never as every version affected
	older := func(plats string) []string {
		t.Helper()
		got, err := ParseCVERecord(record(`{"vendor":"Example","product":"Text Editor","defaultStatus":"affected","platforms":[`+plats+`],`+
			`"versions":[{"version":"1.0","lessThan":"2.0","status":"affected","versionType":"semver"}]}`), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range genericRows(got.Ranges) {
			out = append(out, strings.Join([]string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl, r.DefaultStatus, strings.Join(r.Platforms, "+")}, "|"))
		}
		slices.Sort(out)
		return out
	}
	if bare, release := older(`"Windows"`), older(`"Windows Server 2019"`); len(bare) == 0 || !slices.Equal(bare, release) {
		t.Errorf("defaultStatus affected: %q with a release word, %q with the system's name", release, bare)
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
	if rows := genericRows(got.Ranges); len(rows) != 0 || got.LeftOut.Products() != 1 {
		t.Errorf("hypervisors: rows %+v skipped %d", rows, got.LeftOut.Products())
	}
}
