package productid

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

func TestKey(t *testing.T) {
	t.Parallel()
	for _, c := range [][3]string{
		{"Oracle", "Java SE", "oracle|java se"},
		{" Microsoft ", " Windows ", "microsoft|windows"},
		{"Microsoft", "", "microsoft|"},
	} {
		if got := Key(c[0], c[1]); got != c[2] {
			t.Errorf("Key(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
	if Norm("Photo Station") != "photostation" || Norm("photo_station") != "photostation" {
		t.Error("Norm")
	}
	if NormVendor("Progress Software Corporation") != "progress" || NormVendor("Juniper Networks") != "juniper" {
		t.Error("NormVendor")
	}
	if NormProduct("Apache HTTP Server", "Apache Software Foundation") != "httpserver" || NormProduct("HTTP Server", "Apache") != "httpserver" {
		t.Error("NormProduct")
	}
}

// The catalogue loads, and every exploited-list key it names is a pair of CISA's list (no dead key).
func TestCatalogue_Loads(t *testing.T) {
	t.Parallel()
	if _, err := load(catalogdata.Products, catalogdata.Curated, catalogdata.KEVProducts); err != nil {
		t.Fatal(err)
	}
	var kev []struct{ Vendor, Product string }
	if err := json.Unmarshal(catalogdata.KEVProducts, &kev); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, k := range kev {
		listed[Key(k.Vendor, k.Product)] = true
	}
	for _, p := range Products() {
		for _, k := range p.KEV[1:] {
			if !listed[k] {
				t.Errorf("%s: kev %q is not in kev-products.json", p.ID, k)
			}
		}
	}
	if n := len(AgentProducts()); n < 90 {
		t.Errorf("only %d products have agent names", n)
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		src                  Source
		name                 string
		id, dist, ver, line  string
		upstream, versionNot bool
	}{
		{Windows, "Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "openjdk", "Temurin", "21.0.7", "21", false, true},
		{Windows, "Eclipse Temurin JRE with Hotspot 8u442-b06 (x64)", "openjdk", "Temurin", "1.8.0_442", "8", false, true},
		{Windows, "Java 8 Update 491 (64-bit)", "openjdk", "Oracle", "", "", false, false},
		{Windows, "Java(TM) SE Development Kit 21.0.7 (64-bit)", "openjdk", "Oracle", "21.0.7", "21", false, true},
		{Windows, "Microsoft Build of OpenJDK with Hotspot 17.0.15+6 (x64)", "openjdk", "Microsoft", "17.0.15", "17", false, true},
		{Windows, "Amazon Corretto 21.0.7.6.1 (x64)", "openjdk", "Corretto", "21.0.7", "21", false, true},
		{Windows, "Zulu JDK 17.44 (17.0.8), 64-bit", "openjdk", "Zulu", "17.0.8", "17", false, true},
		{Windows, "IBM Semeru Runtime Open Edition 21.0.7.0 (x64)", "openjdk", "Semeru", "21.0.7", "21", false, true}, // a fourth number not followed by "+build" may be a build: not read
		{Windows, "Eclipse Temurin JDK with Hotspot 17.0.20.1+1 (x64)", "openjdk", "Temurin", "17.0.20.1", "17", false, true},
		{Windows, "Red Hat build of OpenJDK 17.0.13.0.11-1", "openjdk", "Red Hat", "17.0.13", "17", false, true},       // no "+build": the release's first three numbers
		{Windows, "Red Hat build of OpenJDK 17.0.13.1+11 (x64)", "openjdk", "Red Hat", "17.0.13.1", "17", false, true}, // Red Hat's fifth number is its build: four at most
		{Windows, "Amazon Corretto 17.0.16.8.1 (x64)", "openjdk", "Corretto", "17.0.16", "17", false, true},            // Corretto's fourth number is its build
		{Windows, "Liberica JDK 21.0.7+9 (64-bit)", "openjdk", "Liberica", "21.0.7", "21", false, true},
		{Windows, "AdoptOpenJDK JDK with Hotspot 11.0.6.10 (x64)", "openjdk", "Temurin", "11.0.6", "11", false, true}, // the old installers' fourth number is the build
		{Windows, "Microsoft Build of OpenJDK with Hotspot 11.0.32.1+1 (x64)", "openjdk", "Microsoft", "11.0.32.1", "11", false, true},
		{Windows, "Microsoft Build of OpenJDK  17.0.21.1+2 (x64)", "openjdk", "Microsoft", "17.0.21.1", "17", false, true}, // its installer writes two spaces
		{Windows, "Java(TM) SE Development Kit 25.0.5.1 (64-bit)", "openjdk", "Oracle", "25.0.5.1", "25", false, true},     // a patch between the quarterly releases
		{Windows, "AdoptOpenJDK 11.0.10+9 (x64)", "openjdk", "Temurin", "11.0.10", "11", false, true},
		{Windows, "AdoptOpenJDK 8.0.282.8 (x64)", "openjdk", "Temurin", "1.8.0_282", "8", false, true},
		{Windows, "Eclipse Temurin JDK with Hotspot 21+35 (x64)", "openjdk", "Temurin", "21", "21", false, true},
		{Windows, "Azul Zulu JDK 8.98.0.201 (8u514), 64-bit", "openjdk", "Zulu", "1.8.0_514", "8", false, true},
		{Windows, "Zulu 9.0.1.3 (64-bit)", "openjdk", "Zulu", "", "", false, true}, // Zulu's own numbers: the Java release is not said
		{Windows, "IBM Semeru Runtime Open Edition (JDK) 17.0.7+7", "openjdk", "Semeru", "17.0.7", "17", false, true},
		{Windows, "OpenLogic-OpenJDK JDK with Hotspot 8u512-b09 (x64)", "openjdk", "OpenJDK", "1.8.0_512", "8", false, true},
		{Windows, "OpenJDK 1.8.0_332-1-ojdkbuild", "openjdk", "OpenJDK", "1.8.0_332", "8", false, true},
		{Windows, "Amazon Corretto (x64)", "openjdk", "Corretto", "", "", false, false}, // the reported version is the release (TestCanonical_JavaInstallers)
		{Windows, "SapMachine 21 JDK", "openjdk", "OpenJDK", "", "", false, false},
		{Linux, "openjdk-17-jre-headless", "openjdk", "OpenJDK", "", "", false, false},
		{Linux, "java-21-openjdk-headless", "openjdk", "OpenJDK", "", "", false, false},
		{Windows, "Microsoft .NET Runtime - 8.0.19 (x64)", "dotnet", "", "8.0.19", "8.0", false, true},
		{Windows, "Microsoft.NETCore.App", "dotnet", "", "", "", false, false}, // a shared framework as the installers register it
		{Windows, "Microsoft.WindowsDesktop.App", "dotnet", "", "", "", false, false},
		{Windows, "Microsoft.AspNetCore.App", "aspnet-core", "", "", "", false, false},
		{Windows, "Microsoft Windows Desktop Runtime 10.0.1 (x64)", "dotnet", "", "10.0.1", "10.0", false, true},
		{Windows, "Microsoft ASP.NET Core 8.0.19 Shared Framework (x64)", "aspnet-core", "", "8.0.19", "8.0", false, true},
		{Windows, "Microsoft .NET 8.0.19 - Windows Server Hosting", "aspnet-core", "", "8.0.19", "8.0", false, true},
		{Windows, "Python 3.14.10 (64-bit)", "python", "python.org", "3.14.10", "3.14", false, true},
		{Linux, "libpython3.13-stdlib", "python", "", "", "", false, false},
		{Windows, "Microsoft Visual C++ 2013 Redistributable (x64) - 12.0.40664", "visual-cpp-redistributable", "", "12.0.40664", "12", false, true},
		{Windows, "Microsoft Visual C++ 2022 X64 Minimum Runtime - 14.50.35719", "visual-cpp-redistributable", "", "14.50.35719", "14", false, true},
		{Windows, "Microsoft Visual C++ 2005 Redistributable (x64)", "visual-cpp-redistributable", "", "", "", false, false},
		{Windows, "OpenSSL 3.5.0 Light (64-bit)", "openssl", "Win32/Win64 OpenSSL", "3.5.0", "", false, true},
		{Linux, "openssh-server", "openssh", "", "", "", false, false},
		{Linux, "google-chrome-stable", "google-chrome", "", "", "", true, false},
		{Linux, "linux-image-7.0.0-43-generic", "linux-kernel", "", "", "", false, false},
		{Windows, "Mozilla Firefox 128.0 (x64 en-US)", "firefox", "", "", "", false, false},
		{Windows, "PuTTY release 0.80 (64-bit)", "putty", "", "0.80", "", false, true},
	} {
		p, ok := Resolve(c.src, c.name, "", "")
		if !ok || p.ID != c.id || p.Distribution != c.dist || p.Version != c.ver || p.Line(p.Version) != c.line ||
			p.Upstream != c.upstream || p.VersionNotOwn != c.versionNot {
			t.Errorf("%s %q = %v %+v (line %q)", c.src, c.name, ok, p, p.Line(p.Version))
		}
	}
	for _, name := range []string{"Java Auto Updater", "Python Install Manager", "Microsoft .NET SDK 8.0.413 (x64)", "javascript-common", "python3",
		"Microsoft .NET Host FX Resolver - 6.0.25 (x86)", "Microsoft .NET Host - 8.0.19 (x64)"} { // the host is not the runtime
		if p, ok := Resolve(Windows, name, "", ""); ok {
			t.Errorf("%q resolves to %s", name, p.ID)
		}
		if p, ok := Resolve(Linux, name, "", ""); ok {
			t.Errorf("package %q resolves to %s", name, p.ID)
		}
	}
}

func TestLine(t *testing.T) {
	t.Parallel()
	java := Product{Scheme: "java", Trains: TrainsMajor}
	for v, want := range map[string]string{"1.8.0_491": "8", "8.0.4910.10": "8", "21.0.7": "21", "": "", "latest": ""} {
		if got := java.Line(v); got != want {
			t.Errorf("Java line of %q = %q, want %q", v, got, want)
		}
	}
	if got := (Product{Trains: TrainsMajorMinor}).Line("8.0.19-0ubuntu1"); got != "8.0" {
		t.Errorf(".NET line = %q", got)
	}
	if got := (Product{}).Line("3.0.13"); got != "" {
		t.Errorf("no trains: %q", got)
	}
}

func TestResolveCPE(t *testing.T) {
	t.Parallel()
	p, ok := Resolve(CPE, "", "", "cpe:/a:igor_sysoev:nginx:1.18.0")
	if !ok || p.ID != "nginx" || p.Key != "f5|nginx" {
		t.Errorf("nmap's nginx = %+v", p)
	}
	p, ok = Resolve(CPE, "", "", "cpe:/a:nlnetlabs:ldns")
	if !ok || p.ID != "" || p.Key != "nlnetlabs|ldns" || len(p.CPEs) != 1 || p.CPEs[0].Base() != "a:nlnetlabs:ldns" {
		t.Errorf("a CPE the catalogue does not list = %+v", p)
	}
	if _, ok := Resolve(CPE, "", "", "cpe:/x:bad"); ok {
		t.Error("a malformed CPE resolved")
	}
	if got := NmapAliases("a:igor_sysoev:nginx"); !slices.Equal(got, []string{"a:f5:nginx", "a:nginx:nginx", "a:f5:nginx_open_source"}) {
		t.Errorf("NmapAliases = %v", got)
	}
}

// A stored row resolves by its other names too: nmap's lower-case vendor and product, a publisher's legal name.
func TestResolveStored(t *testing.T) {
	t.Parallel()
	for _, c := range [][5]string{
		{"igor sysoev", "nginx", "nginx", "", "nginx"},
		{"apple", "mac os x", "", "", "macos"},
		{"Node.js Foundation", "Node.js", "Node.js", "", "nodejs"},
		{"Eclipse Adoptium", "Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "", "openjdk"},
		{"juniper", "junos", "", "cpe:/o:juniper:junos", "juniper-junos-os"},
		// a product a person declares by the name its maker or the exploited list gives it, not the catalogue's own
		{"Synology", "DiskStation Manager (DSM)", "Synology DiskStation Manager (DSM)", "", "synology-dsm"},
		{"Synology", "DiskStation Manager", "Synology NAS (DSM)", "", "synology-dsm"},
		{"F5", "NGINX Open Source", "F5 NGINX Open Source", "", "nginx"},
		{"", "", "", "cpe:2.3:a:f5:nginx_open_source:1.30.5:*:*:*:*:*:*:*", "nginx"},
		// every OpenJDK build is the one Java product, with its distribution
		{"Eclipse Adoptium", "Temurin", "Eclipse Adoptium Temurin", "", "openjdk"},
		{"Red Hat", "OpenJDK", "Red Hat OpenJDK", "", "openjdk"},
		{"Red Hat", "build of OpenJDK", "Red Hat build of OpenJDK", "", "openjdk"},
		{"Amazon", "Corretto", "Amazon Corretto", "", "openjdk"},
		{"Azul", "Zulu", "Azul Zulu", "", "openjdk"},
		{"Microsoft", "Build of OpenJDK", "Microsoft Build of OpenJDK", "", "openjdk"},
		{"OpenJDK", "OpenJDK", "OpenJDK", "", "openjdk"},
	} {
		p, ok := ResolveStored(c[0], c[1], c[2], c[3])
		if !ok || p.ID != c[4] {
			t.Errorf("%v = %v %+v", c, ok, p)
		}
	}
	for _, c := range [][3]string{
		{"Brother Industries Ltd.", "BrLauncher", "BrLauncher"},
		{"Veeam Software", "Veeam Agent for Microsoft Windows", "Veeam Agent for Microsoft Windows"}, // not the package "veeam*"
		{"Claris", "Code", "Code"}, // not Visual Studio Code's package "code"
		{"Foo", "Bind", "Bind"},    // not ISC BIND's package "bind"
	} {
		if p, ok := ResolveStored(c[0], c[1], c[2], ""); ok {
			t.Errorf("%v resolves to %+v", c, p)
		}
	}
	if p, ok := ResolveStored("bind9", "bind9", "bind9", ""); !ok || p.ID != "isc-bind" {
		t.Errorf("the package bind9 = %v %+v", ok, p)
	}
	if p, ok := ResolveStored("Wazuh, Inc.", "Wazuh Agent", "Wazuh Agent", ""); !ok || p.ID != "wazuh-agent" || p.HasCPE() {
		t.Errorf("the Wazuh agent must not carry the server's NVD name: %v %+v", ok, p)
	}
	if p, ok := Resolve(Linux, "wazuh-manager", "", ""); !ok || p.ID != "wazuh-server" || !p.Upstream || !p.HasCPE() {
		t.Errorf("wazuh-manager = %v %+v", ok, p)
	}
	if strings.Contains(Products()[0].Key, " |") {
		t.Error("keys are trimmed")
	}
}

// Every curated product (what a person picks when declaring a device) resolves, edge and management devices with their class.
func TestCuratedProductsResolve(t *testing.T) {
	t.Parallel()
	var rows []curatedRow
	if err := json.Unmarshal(catalogdata.Curated, &rows); err != nil {
		t.Fatal(err)
	}
	classes := map[Class]int{}
	for _, r := range rows {
		p, ok := ResolveStored(r.Vendor, r.Product, r.Display, "")
		if !ok {
			t.Errorf("curated %q (%s|%s) does not resolve", r.Display, r.Vendor, r.Product)
			continue
		}
		if !p.Class.Valid() {
			t.Errorf("%q: class %q", r.Display, p.Class)
		}
		classes[p.Class]++
	}
	for name, want := range map[string]Class{
		"FortiGate": ClassFirewall, "Ivanti Connect Secure (Pulse Secure VPN)": ClassVPN, "VMware ESXi": ClassHypervisor,
		"Progress MOVEit Transfer": ClassFileTransfer, "ConnectWise ScreenConnect": ClassRemoteAccess, "MikroTik RouterOS": ClassRouter,
	} {
		i := slices.IndexFunc(rows, func(r curatedRow) bool { return r.Display == name })
		if i < 0 {
			t.Errorf("no curated %q", name)
			continue
		}
		if p, ok := ResolveStored(rows[i].Vendor, rows[i].Product, rows[i].Display, ""); !ok || p.Class != want {
			t.Errorf("%q = %v class %q, want %q", name, ok, p.Class, want)
		}
	}
	if p, ok := ByKey("Fortinet|FortiOS"); !ok || p.Class != ClassFirewall || !slices.Contains(p.KEV, "fortinet|fortios") {
		t.Errorf("ByKey(fortinet|fortios) = %v %+v", ok, p)
	}
	if classes[ClassNone] == len(rows) || classes[ClassFirewall] < 5 {
		t.Errorf("classes = %v", classes)
	}
}

// The OS a network device states is a product of the catalogue with the exploited-list keys of network-os.json, and the card its own
// announcement must come with.
func TestStatedOS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text, key, version string
		cards              []string
	}{
		{"JUNOS 15.1R7.9", "juniper|junos os", "15.1R7.9", []string{"Juniper Networks"}},
		{"FortiOS 7.0.1", "fortinet|fortios", "7.0.1", nil},
		{"RouterOS 7.25.2", Key("MikroTik", "RouterOS"), "7.25.2", []string{"Routerboard.com"}},
		{"Cisco IOS XR 6.6.3", "cisco|ios xr", "6.6.3", []string{"Cisco Systems, Inc", "Cisco Systems Inc"}},
		{"Arista EOS 4.28.6.1M", "arista|eos", "4.28.6.1M", []string{"Arista Networks", "Arista Networks, Inc.", "Arista Network, Inc."}},
		{"Cisco ASA 9.16(4)57", Key("Cisco", "ASA Software"), "9.16.4.57", nil}, // restated as Cisco's advisories and NVD write it
		{"Cisco ASA 9.12(2)", Key("Cisco", "ASA Software"), "9.12.2", nil},
		{"Cisco NX-OS 7.0(3)I7(8)", Key("Cisco", "NX-OS"), "7.0(3)I7(8)", nil}, // NVD writes NX-OS as the device does
	} {
		st, ok := ReadStatement(c.text)
		if !ok || st.Product.Key != c.key || st.Version != c.version || !slices.Equal(st.CardOUIs, c.cards) {
			t.Fatalf("%q: %q %q %q %v", c.text, st.Product.Key, st.Version, st.CardOUIs, ok)
		}
		q, ok := ByKey(st.Product.Key)
		if !ok || !slices.Contains(q.KEV, st.Product.Key) || c.key == "fortinet|fortios" && !slices.Contains(q.KEV, "fortinet|multiple products") {
			t.Fatalf("%q: ByKey %v %v", c.text, q.KEV, ok)
		}
	}
	if _, ok := ReadStatement("Linux 4.15 - 5.19"); ok {
		t.Fatal("a fingerprint is no statement")
	}
	for _, text := range []string{"Cisco ASA 9.16.4.57", "Cisco ASA 9.16(4)57a", "Cisco ASA", "Cisco NX-OS", "Cisco NX-OS v9.3(10)"} {
		if st, ok := ReadStatement(text); ok {
			t.Errorf("%q is no statement: %+v", text, st)
		}
	}
	asa, _ := ReadStatement("Cisco ASA 9.16(4)57")
	fixed, _ := ReadStatement("Cisco ASA 9.16(4)85")
	if c, ok := asa.Compare(fixed); !ok || c != -1 || !asa.Orderable() {
		t.Errorf("9.16(4)57 is before 9.16(4)85: %d %v", c, ok)
	}
	if nx, _ := ReadStatement("Cisco NX-OS 9.3(10)"); nx.Orderable() {
		t.Error("an NX-OS release is never ordered (scheme none)")
	}
}

// A device's own announcement counts only on a card whose maker its row names, read from the card a sighting confirmed at its address.
func TestStatement_OnCard(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		os, mac string
		want    bool
	}{
		{"JUNOS 15.1R7.9", "3c:8a:b0:9c:85:ff", true},
		{"JUNOS 15.1R7.9", "3C:8A:B0:9C:85:FF", true},
		{"JUNOS 15.1R7.9", "00:0c:29:9c:85:ff", false}, // another maker's card
		{"JUNOS 15.1R7.9", "3e:8a:b0:9c:85:ff", false}, // a private MAC has no maker
		{"JUNOS 15.1R7.9", "", false},                  // no card confirmed at the address
		{"JUNOS 15.1R7.9", "not a mac", false},
		{"RouterOS 7.25.2", "48:a9:8a:00:00:01", true},  // Routerboard.com
		{"RouterOS 7.25.2", "3c:8a:b0:9c:85:ff", false}, // a Juniper card does not vouch for RouterOS
		{"Cisco IOS XR 6.6.3", "00:00:0c:12:34:56", true},
		{"Arista EOS 4.28.6.1M", "00:1c:73:12:34:56", true},
		{"FortiOS 7.0.1", "00:09:0f:aa:bb:cc", false}, // a row without card_ouis: SNMP only
	} {
		st, ok := ReadStatement(c.os)
		if !ok {
			t.Fatalf("%q does not read", c.os)
		}
		if got := st.OnCard(c.mac); got != c.want {
			t.Errorf("%q on %q = %v, want %v", c.os, c.mac, got, c.want)
		}
	}
	if CardVouches(nil, "3c:8a:b0:9c:85:ff") || !CardVouches([]string{"juniper networks"}, "3c:8a:b0:9c:85:ff") {
		t.Error("CardVouches: an empty list vouches for nothing; names compare without case")
	}
}

// Two statements order only under one row and its scheme: the lowest of a device's announcements is picked with it.
func TestStatement_Compare(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"RouterOS 7.25.2", "RouterOS 7.25.10", -1, true},
		{"RouterOS 7.25", "RouterOS 7.25.0", 0, true},
		{"RouterOS 6.49.10", "RouterOS 7.1", -1, true},
		{"RouterOS 7.14rc1", "RouterOS 7.14", 0, false}, // not of the scheme
		{"Arista EOS 4.28.6.1M", "Arista EOS 4.28.10M", -1, true},
		{"Arista EOS 4.28.6.1M", "Arista EOS 4.28.6.1M", 0, true},
		{"Cisco IOS XR 7.0.2", "Cisco IOS XR 6.6.3", 1, true},
		{"Cisco IOS XE 17.3.1a", "Cisco IOS XE 17.3.1", 1, true},
		{"JUNOS 15.1R7.9", "JUNOS 15.1R6.7", 1, true},
		{"JUNOS 15.1R7-S2", "JUNOS 15.1R7.9", 1, true},
		{"JUNOS 21.4R3", "JUNOS 15.1R7.9", 1, true},
		{"JUNOS 15.1R7.9", "JUNOS 15.1X49-D200", 0, false}, // two trains of one release
		{"JUNOS 15.1R7.9", "RouterOS 7.25.2", 0, false},    // two rows
		{"Cisco IOS 15.2(4)M3", "Cisco IOS 15.2(5)E", 0, false},
	} {
		a, okA := ReadStatement(c.a)
		b, okB := ReadStatement(c.b)
		if !okA || !okB {
			t.Fatalf("%q or %q does not read", c.a, c.b)
		}
		if got, ok := a.Compare(b); ok != c.ok || ok && got != c.want {
			t.Errorf("%q vs %q = %d %v, want %d %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

// A statement's group is its product, and for Junos its train: the versions that order against each other as one OS. A stored line's
// product and version give the same group, which names no row by its place (it is stored).
func TestStatement_Group(t *testing.T) {
	t.Parallel()
	group := func(text string) string {
		t.Helper()
		st, ok := ReadStatement(text)
		if !ok {
			t.Fatalf("%q does not read", text)
		}
		return st.Group()
	}
	if group("JUNOS 15.1R7.9") != group("JUNOS 12.3R12.4") || group("JUNOS 15.1R7.9") == group("JUNOS 15.1X49-D200") ||
		group("Cisco IOS XE 17.3.1") != group("Cisco IOS XE 17.9.4") || group("Cisco IOS XE 17.3.1") == group("Cisco IOS XR 7.3.2") {
		t.Error("groups: one per product, one per Junos train")
	}
	if g := group("JUNOS 15.1X49-D200"); g != "juniper|junos os/x49" {
		t.Errorf("Junos X49 group %q", g)
	}
	for _, c := range []struct{ key, version, like string }{
		{"juniper|junos os", "15.1R7.9", "JUNOS 15.1R7.9"},
		{"juniper|junos os", "15.1X49-D200", "JUNOS 15.1X49-D200"},
		{"cisco|ios xe", "17.9.4", "Cisco IOS XE 17.3.1"},
	} {
		if g, ok := GroupOf(c.key, c.version); !ok || g != group(c.like) {
			t.Errorf("GroupOf(%q, %q) = %q %v, want %q", c.key, c.version, g, ok, group(c.like))
		}
	}
	if _, ok := GroupOf("fortinet|fortigate", "7.0.1"); ok {
		t.Error("a product of no row has no group")
	}
}

// The version a Java installer reports holds the release in four fields: the fourth is the build, or a patch between two quarterly
// releases, alone or with its build. A build is no part of the release: read as one it would stand past the patch that fixes a flaw.
func TestCanonical_JavaInstallers(t *testing.T) {
	t.Parallel()
	java, ok := ByKey("oracle|java se")
	if !ok {
		t.Fatal("the catalogue has no Java SE")
	}
	for v, want := range map[string]string{
		"11.0.22.7": "11.0.22", "17.0.8.12": "17.0.8", "21.0.13.1": "21.0.13.1", "17.0.12.0": "17.0.12.0", "17.0.21.102": "17.0.21.1", "11.0.33.10005": "11.0.33.1",
		"25.0.5.256": "25.0.5.1", "1.8.0.402": "1.8.0_402", "8.0.514.1": "1.8.0_514", "8.0.281": "1.8.0_281", "8.0.4910.10": "1.8.0_491-b10", "8.0.510.13": "1.8.0_51-b13",
		"25.0.5.0.3": "25.0.5.0.3", "17.0.9.0.9": "17.0.9.0.9", "1.8.0.392.b08": "1.8.0.392.b08",
	} {
		if got := java.Canonical(v); got != want {
			t.Errorf("Java %s is read as %s, want %s", v, got, want)
		}
	}
}
