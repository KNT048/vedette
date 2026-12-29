package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/cvereadings"
)

// The forms real records limit a flaw to a system in, and the ones that name a system and limit nothing.
func TestReadingsSystems(t *testing.T) {
	t.Parallel()
	entry := func(product string, platforms []string, versions ...string) cvereadings.Stated {
		s := cvereadings.Stated{Vendor: "Acme", Product: product, Platforms: platforms}
		for _, v := range versions {
			s.Versions = append(s.Versions, cvereadings.StatedVersion{LessThan: v, Version: "0"})
		}
		return s
	}
	until := func(v ...string) (out []cvereadings.Version) {
		for _, x := range v {
			out = append(out, cvereadings.Version{Version: "0", LessThan: x})
		}
		return out
	}
	for _, c := range []struct {
		name, product, text string
		entries             []cvereadings.Stated
		want                string
		device              bool
	}{
		{name: "platforms", product: "Client Connector", text: "A flaw.", want: "android,other",
			entries: []cvereadings.Stated{entry("Client Connector", []string{"Android", "ChromeOS"})}},
		{name: "unix", product: "UnRAR", text: "A flaw.", want: "linux,macos,other", entries: []cvereadings.Stated{entry("UnRAR", []string{"Unix"})}},
		{name: "a word beside one that names a system", product: "Analyzer", text: "A flaw.", want: "linux",
			entries: []cvereadings.Stated{entry("Analyzer", []string{"Linux", "64 bit"})}},
		{name: "hypervisors and models name none", product: "vGPU", text: "A flaw.", want: "",
			entries: []cvereadings.Stated{entry("vGPU", []string{"XenServer, VMware vSphere, Red Hat Enterprise Linux KVM, Ubuntu(vGPU 20)", "7280R Series", "On-premises"})}},
		{name: "a router's IOS is no phone", product: "Widget", text: "A flaw.", want: "", entries: []cvereadings.Stated{entry("Widget", []string{"IOS XE"})}},
		{name: "the name and the system", product: "PDF Pro", text: "An issue in Nitro PDF Pro for macOS v.14.7 allows code execution.", want: "macos"},
		{name: "for Linux", product: "Virtual GPU Manager", text: "NVIDIA GPU Display Driver for Linux contains a vulnerability in the Virtual GPU Manager.", want: "linux"},
		{name: "windows with others", product: "OO-Agents", text: "OO-Agents for Windows and Linux contains a vulnerability.", want: "linux,windows"},
		{name: "the only phrase", product: "Color Management", text: "A flaw before 3.7.0. On Windows, a symbolic link lets a local user escalate.", want: "windows"},
		{name: "the product's own name", product: "CH341 Windows Driver", text: "A flaw.", want: "windows"},
		{name: "a name after it", product: "SirenGPS", text: "SirenGPS Android Application 2.19.44 is vulnerable.", want: "android"},
		{name: "an example", product: "Widget", text: "Widget mishandles paths on file systems such as on Windows.", want: ""},
		{name: "the attacker's side", product: "file_picker", text: "A malicious app for Android can return a filename.", want: ""},
		{name: "a base", product: "Access Manager", text: "The Access Manager is based on Linux instead of Windows CE.", want: ""},
		{name: "two systems of other things", product: "Widget", text: "Gadget on Linux talks to Doodad on Windows; the Widget parser fails.", want: ""},
		{name: "Windows named further on", product: "Chrome", want: "android,linux,macos,windows",
			text: "V8 in Google Chrome prior to 54.0.2840.90 for Linux, and 54.0.2840.85 for Android, and in every other release of the same day for Windows and Mac allowed it."},
		{name: "for Windows", product: "SAP GUI", text: "SAP GUI for Windows allows DLL files to be loaded.", want: "windows"},
		{name: "in brackets", product: "GG", text: "A buffer overflow in SteelSeries GG (macOS) v.107.0.0.", want: "macos"},
		{name: "after the name", product: "iTerm2", text: "An issue in iTerm2 macOS before 3.6.12.", want: "macos"},
		{name: "before the name", product: "Anti Rootkit", text: "aswArPot.sys in the Avast and AVG Windows Anti Rootkit driver before 22.1.", want: "windows"},
		{name: "a distribution of it", product: "HTTP Server", text: "The Apache Lounge Windows distribution of Apache HTTP Server build.", want: "windows"},
		{name: "a system no box tells", product: "OpenSSH", text: "scp in OpenSSH before 10.7 on the Cygwin platform mishandles a backslash character.", want: "other"},
		{name: "an app of another system", product: "Canva", text: "The Canva Mobile App for HarmonyOS before v1.15.1 did not restrict it.", want: "other"},
		{name: "a system of the list that is the product", product: "VxWorks 7", text: "A flaw in VxWorks 7 on VxWorks systems.", want: ""},
		{name: "posix", product: "OpenVPN", text: "A flaw.", want: "linux,macos,other", entries: []cvereadings.Stated{entry("OpenVPN", []string{"MacOS", "Linux", "POSIX"})}},
		{name: "a platform the text ties it to", device: true, product: "PAN-OS", want: "other",
			text:    "A vulnerability in Palo Alto Networks PAN-OS® software on Panorama enables an administrator to execute code.",
			entries: []cvereadings.Stated{entry("PAN-OS", []string{"Panorama"})}},
		{name: "a platform the text does not name", device: true, product: "EOS", text: "On affected platforms running Arista EOS, a crafted packet stops it.", want: "",
			entries: []cvereadings.Stated{entry("EOS", []string{"710 Series", "750X Series"})}},
		{name: "virtual appliances", device: true, product: "SonicOS", text: "A weak password hashing vulnerability has been identified on SonicOS virtual appliances.", want: "other",
			entries: []cvereadings.Stated{entry("SonicOS", []string{"Gen7", "Gen8"})}},
		{name: "a phone's own system", device: true, product: "Pova7", text: "A flaw in TECNO Pova7 on Android allows it.", want: "",
			entries: []cvereadings.Stated{entry("Pova7", []string{"Android"})}},
		{name: "a runtime is no device", product: "Logback-classic", text: "A flaw in Logback-classic on Java allows it.", want: "",
			entries: []cvereadings.Stated{entry("Logback-classic", []string{"Java"})}},
		{name: "a system that is the product", product: "QNX Neutrino", text: "A flaw in the QNX Neutrino kernel affects QNX Software Development Platform 8.0.", want: ""},
		{name: "an emulator of a system", product: "MEmu", text: "An issue in Microvirt MEmu Android Emulator 9.2.7.0.", want: ""},
		{name: "platforms win over the text", product: "Widget", text: "Widget for Android.", want: "",
			entries: []cvereadings.Stated{entry("Widget", []string{"7280R Series"})}},
		{name: "no platforms: the text", product: "Widget", text: "Widget for Android.", want: "android",
			entries: []cvereadings.Stated{entry("Widget", nil, "2.0")}},
		{name: "a system itself", product: "Android", text: "A flaw in Widget for Android.", want: ""},
		{name: "not a system name", product: "Android Studio", text: "A flaw in Android Studio.", want: ""},
	} {
		rec := cvereadings.Record{CVE: "CVE-2026-1000", Text: c.text, Affected: c.entries}
		got := newRDChecker(nil).limitSystems(rec, cvereadings.Affected{Vendor: "Acme", Product: c.product, Versions: until("2.0")}, c.device, nil)
		if len(got) != 1 || strings.Join(got[0].Systems, ",") != c.want {
			t.Errorf("%s: %v, want %q", c.name, got, c.want)
		}
		if err := got[0].Check(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// a device's firmware has a platform it is built on, which limits nothing
	firmware := cvereadings.Record{CVE: "CVE-2026-1000", Affected: []cvereadings.Stated{entry("VX800v", []string{"Linux"})}}
	if got := newRDChecker(nil).limitSystems(firmware, cvereadings.Affected{Vendor: "Acme", Product: "VX800v", Versions: until("2.0")}, true, nil); got[0].Systems != nil {
		t.Errorf("%+v", got)
	}
	// releases of different systems stay apart
	rec := cvereadings.Record{CVE: "CVE-2026-1000", Affected: []cvereadings.Stated{entry("Widget", []string{"Windows"}, "6.6.0"), entry("Widget", []string{"MacOS"}, "6.7.0")}}
	got := newRDChecker(nil).limitSystems(rec, cvereadings.Affected{Vendor: "Acme", Product: "Widget", Versions: until("6.6.0", "6.7.0")}, false, nil)
	if len(got) != 2 || !slices.Equal(got[0].Systems, []string{"windows"}) || !slices.Equal(got[1].Systems, []string{"macos"}) || got[1].Versions[0].LessThan != "6.7.0" {
		t.Errorf("%+v", got)
	}
	if len(whole(got)) != 1 || len(whole(got)[0].Versions) != 2 {
		t.Errorf("whole: %+v", whole(got))
	}
}

// One fixed release on several systems is limited to all of them, or to what the whole text names; never to the first only.
func TestEndSystems_OneEndOnSeveralSystems(t *testing.T) {
	t.Parallel()
	all, two := []string{"linux", "macos", "windows"}, []string{"macos", "windows"}
	for _, c := range []struct {
		text, end string
		want      []string
	}{
		{"Client before 9.3 on Windows and before 9.3 on macOS.", "9.3", two},
		{"Client before 9.3 on Windows, macOS, and Linux.", "9.3", all},
		{"Client before 9.3 on Windows, macOS and Linux allows remote code execution.", "9.3", all},
		{"Client on Windows before 9.3 and on macOS before 9.3.", "9.3", two},
		{"Client before 9.3 for Windows and prior to 9.3 for Android.", "9.3", []string{"android", "windows"}},
		{"Adobe Reader 9.x before 9.4.4 and 10.x through 10.0.1 on Windows, Adobe Reader 9.x before 9.4.4 and 10.x before 10.0.3 on " +
			"Mac OS X, and Adobe Acrobat 9.x before 9.4.4 and 10.x before 10.0.3 on Windows and Mac OS X allows remote attackers " +
			"to execute arbitrary code.", "10.0.3", two},
		{"Unspecified vulnerability in Opera before 12.01 on Windows and UNIX, and before 11.66 and 12.x before 12.01 on Mac OS X, " +
			"has unknown impact.", "12.01", []string{"linux", "macos", "other", "windows"}},
		// a place that cannot be read, or a list with a name not known here: no limit of the end's own
		{"Client before 9.3 on Windows. Upgrade to 9.3.", "9.3", nil},
		{"Client before 9.3 on Windows, Chromebooks, and macOS.", "9.3", nil},
		{"Client before 9.3 on Windows and before 19.3 on macOS.", "9.3", []string{"windows"}},
	} {
		if got := endSystems(cvereadings.Record{Text: c.text}, c.end); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.text, got, c.want)
		}
	}
}
