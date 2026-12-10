package agentintake

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
)

// Every product the old package map named is still named by the same package and program names (the catalogue took them over).
func TestCatalogueKeepsThePackageNames(t *testing.T) {
	t.Parallel()
	for name, key := range map[string]string{
		"openssh-server": "openbsd|openssh", "libssl3t64": "openssl|openssl", "libc6": "gnu|gnu c library", "policykit-1": "red hat|polkit",
		"linux-image-6.8.0-45-generic": "linux|kernel", "php8.3": "php|php", "google-chrome-stable": "google|chrome", "tomcat9": "apache|tomcat",
	} {
		if p, ok := linuxProduct(name); !ok || p.Key != key {
			t.Errorf("package %q = %v %q, want %q", name, ok, p.Key, key)
		}
	}
	for name, key := range map[string]string{
		"7-Zip 24.08 (x64)": "7-zip|7-zip", "Java 8 Update 491 (64-bit)": "oracle|java se", "Microsoft Edge": "microsoft|edge",
		"Veeam Backup & Replication": "veeam|backup & replication", "Microsoft SQL Server 2022 (64-bit)": "microsoft|sql server",
	} {
		if p, ok := productid.Resolve(productid.Windows, name, "", ""); !ok || p.Key != key {
			t.Errorf("program %q = %v %q, want %q", name, ok, p.Key, key)
		}
	}
}

// Golden: 20 real package names and what they become.
func TestMapPackagesGolden(t *testing.T) {
	snaps := map[string][]row{
		"deb_packages": {
			{"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.5"},
			{"name": "openssh-client", "version": "1:9.6p1-3ubuntu13.5"}, // the same product and version once
			{"name": "apache2", "version": "2.4.58-1ubuntu8.4"},
			{"name": "libssl3t64", "version": "3.0.13-0ubuntu3.4"},
			{"name": "sudo", "version": "1.9.15p5-3ubuntu5"},
			{"name": "linux-image-6.8.0-45-generic", "version": "6.8.0-45.45"},
			{"name": "policykit-1", "version": "124-2ubuntu1"},
			{"name": "libc6", "version": "2.39-0ubuntu8.3", "source": "glibc"},
			{"name": "libssl-dev", "version": "3.0.13-0ubuntu3.4", "source": "openssl"}, // by source
			{"name": "tomcat9", "version": "9.0.70-2"},
			{"name": "tomcatjss", "version": "8.4.0"}, // a prefix of tomcat but not tomcat8/9/10: not Apache Tomcat
			{"name": "postgresql-common", "version": "261"},
			{"name": "htop", "version": "3.3.0-4build1"},
		},
		"rpm_packages": {
			{"name": "nginx", "version": "1.20.1", "release": "14.el9", "epoch": "1"},
			{"name": "httpd", "version": "2.4.57", "release": "5.el9"},
			{"name": "bash", "version": "5.1.8", "release": "6.el9_1"},
		},
		"programs": {
			{"name": "7-Zip 23.01 (x64 edition)", "version": "23.01", "publisher": "Igor Pavlov"},
			{"name": "Google Chrome", "version": "130.0.6723.92", "publisher": "Google LLC"},
			{"name": "Microsoft Office Professional Plus 2019 - en-us", "version": "16.0.10412.20002", "publisher": "Microsoft Corporation"},
			{"name": "Git", "version": "2.46.0", "publisher": "The Git Development Community"},
			{"name": "GitHub Desktop", "version": "3.4", "publisher": "GitHub, Inc."}, // not Git
			{"name": "Notepad++ (64-bit x64)", "version": "8.6.9", "publisher": "Notepad++ Team"},
			{"name": "Mystery Tool", "version": "1.0"},
		},
	}
	items, dropped := mapPackages(snaps, maxRows)
	if dropped != 0 {
		t.Fatalf("dropped %d", dropped)
	}
	type g struct{ vendor, product, version, key string }
	want := []g{
		{"OpenBSD", "OpenSSH", "9.6p1", "openbsd|openssh"},
		{"Apache", "HTTP Server", "2.4.58", "apache|http server"},
		{"OpenSSL", "OpenSSL", "3.0.13", "openssl|openssl"},
		{"Sudo", "Sudo", "1.9.15p5", "sudo|sudo"},
		{"Linux", "Kernel", "6.8.0", "linux|kernel"},
		{"Red Hat", "Polkit", "124", "red hat|polkit"},
		{"GNU", "GNU C Library", "2.39", "gnu|gnu c library"},
		{"Apache", "Tomcat", "9.0.70", "apache|tomcat"},
		{"tomcatjss", "tomcatjss", "8.4.0", ""},
		{"postgresql-common", "postgresql-common", "261", ""},
		{"htop", "htop", "3.3.0", ""},
		{"F5", "nginx", "1.20.1", "f5|nginx"},
		{"Apache", "HTTP Server", "2.4.57", "apache|http server"},
		{"GNU", "GNU Bash", "5.1.8", "gnu|gnu bash"},
		{"7-Zip", "7-Zip", "23.01", "7-zip|7-zip"},
		{"Google", "Chrome", "130.0.6723.92", "google|chrome"},
		{"Microsoft", "Office", "16.0.10412.20002", "microsoft|office"},
		{"Git", "Git", "2.46.0", "git|git"},
		{"GitHub, Inc.", "GitHub Desktop", "3.4", ""},
		{"Notepad++", "Notepad++", "8.6.9", "notepad++|notepad++"},
		{"Mystery Tool", "Mystery Tool", "1.0", ""},
	}
	if len(items) != len(want) {
		for _, it := range items {
			t.Logf("%s | %s | %s | %v", it.Vendor, it.Product, it.Version, it.KevKeys)
		}
		t.Fatalf("%d items, want %d", len(items), len(want))
	}
	for i, w := range want {
		it := items[i]
		key := ""
		if len(it.KevKeys) > 0 {
			key = it.KevKeys[0]
		}
		if it.Vendor != w.vendor || it.Product != w.product || it.Version != w.version || key != w.key || it.Confidence != softwareConfidence {
			t.Errorf("item %d = %s | %s | %s | %v, want %+v", i, it.Vendor, it.Product, it.Version, it.KevKeys, w)
		}
		if packaged := i < 14; it.Packaged != packaged { // MK-2: the 11 deb and 3 rpm rows came from the package database, programs did not
			t.Errorf("item %d (%s) packaged = %v, want %v", i, it.Product, it.Packaged, packaged)
		}
	}
}

func TestDebUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"1:9.6p1-3ubuntu13.5": "9.6p1", "2.4.58-1ubuntu8.4": "2.4.58", "5.1.8": "5.1.8", "1.2-3-4": "1.2-3", "": "", "10:abc": "abc",
		"a:b-1": "a:b", "-1": "-1", "1:": "",
	} {
		if got := debUpstream(in); got != want {
			t.Errorf("debUpstream(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMapPackagesBoundsAndKeyLength(t *testing.T) {
	long := strings.Repeat("x", 200)
	items, dropped := mapPackages(map[string][]row{"deb_packages": {{"name": long, "version": "1"}, {"name": "ok", "version": strings.Repeat("9", 101)}, {"name": "", "version": "1"}}}, maxRows)
	if len(items) != 0 || dropped != 3 { // a 200+200+1 byte key is over the inventory's 400, so the row is dropped, not the list
		t.Fatalf("%d items, %d dropped", len(items), dropped)
	}
	many := make([]row, 6000)
	for i := range many {
		many[i] = row{"name": "p" + strings.Repeat("a", i%50) + string(rune('a'+i%26)) + strings.Repeat("b", i/50), "version": "1"}
	}
	items, _ = mapPackages(map[string][]row{"deb_packages": many}, maxRows)
	if len(items) > maxRows {
		t.Fatalf("%d items over the cap", len(items))
	}
}

// The kind comes from the OS and stays within the inventory's kind list; an unknown platform gives none.
func TestKindFromTheOS(t *testing.T) {
	for _, c := range []struct{ platform, name, want string }{
		{"ubuntu", "Ubuntu", "server"},
		{"rhel", "Red Hat Enterprise Linux", "server"},
		{"rocky", "Rocky Linux", "server"},
		{"windows", "Microsoft Windows Server 2022 Datacenter", "server"},
		{"windows", "Microsoft Windows 11 Pro", "pc"},
		{"darwin", "macOS", "pc"},
		{"Ubuntu", "Ubuntu", "server"},
		{"linuxmint", "Linux Mint", ""},
		{"", "", ""},
	} {
		if got := kindOf(row{"platform": c.platform, "name": c.name}); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.platform, c.name, got, c.want)
		}
	}
	obs := observations(observe.AssetHint{}, map[string][]row{"os_version": {{"name": "Ubuntu", "version": "26.04.1 LTS", "platform": "ubuntu"}}}, "")
	if len(obs) != 2 || obs[1].Field != observe.Kind || obs[1].Value != "server" || obs[1].Source != observe.Agent {
		t.Fatalf("observations %+v", obs)
	}
}

// A deb row carries its full Debian version and source package; binaries of one source that become one row keep the
// lowest full version (a binary that was not updated keeps its finding); rpm and programs rows carry neither.
func TestMapDebPackagesKeepsFullVersionAndSource(t *testing.T) {
	t.Parallel()
	items, dropped := MapDebPackages([]DebPackage{
		{Name: "openssh-client", Version: "1:9.6p1-3ubuntu13.14", Source: "openssh"},
		{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.5", Source: "openssh"},
		{Name: "openssh-sftp-server", Version: "1:9.6p1-3ubuntu13.14", Source: "openssh (1:9.6p1-3ubuntu13.14)"},
		{Name: "sudo", Version: "1.9.15p5-3ubuntu5.24.04.1"}, // osquery leaves source empty when it is the package's own name
		{Name: "htop", Version: "not a version"},
	})
	if dropped != 0 || len(items) != 3 {
		t.Fatalf("%d items, %d dropped: %+v", len(items), dropped, items)
	}
	want := map[string][2]string{"OpenSSH": {"1:9.6p1-3ubuntu13.5", "openssh"}, "Sudo": {"1.9.15p5-3ubuntu5.24.04.1", "sudo"}, "htop": {}}
	for _, it := range items {
		if got := [2]string{it.PkgVersion, it.PkgSource}; got != want[it.Product] || !it.Packaged {
			t.Errorf("%s: %v packaged %v, want %v", it.Product, got, it.Packaged, want[it.Product])
		}
	}
	rpm, _ := mapPackages(map[string][]row{"rpm_packages": {{"name": "sudo", "version": "1.9.5p2"}}, "programs": {{"name": "Google Chrome", "version": "130.0"}}}, 10)
	for _, it := range rpm {
		if it.PkgVersion != "" || it.PkgSource != "" {
			t.Errorf("%s carries a Debian version: %+v", it.Product, it)
		}
	}
}

// An rpm row carries its full version "epoch:version-release" (epoch 0 when it names none) and its binary package name, the key the
// distributions' data uses; binaries of one product and version keep the lowest full version in rpm's order. A row with no release, a
// version rpm never writes or a vendor's own package the catalogue marks upstream carries neither.
func TestMapRpmPackagesKeepFullVersionAndBinaryName(t *testing.T) {
	t.Parallel()
	items, _ := mapPackages(map[string][]row{"rpm_packages": {
		{"name": "glibc", "version": "2.34", "release": "60.el9_2.7"},
		{"name": "openssl-libs", "version": "3.0.7", "release": "17.el9_2", "epoch": "1"},
		{"name": "openssl", "version": "3.0.7", "release": "16.el9_2", "epoch": "1"},
		{"name": "sudo", "version": "1.9.5p2"},
		{"name": "bash", "version": "5.1.8", "release": "6 el9"},
		{"name": "google-chrome-stable", "version": "121.0.6167.85", "release": "1"},
	}}, 20)
	got := map[string][2]string{}
	for _, it := range items {
		got[it.Display] = [2]string{it.PkgVersion, it.PkgSource}
	}
	want := map[string][2]string{
		"GNU C Library": {"0:2.34-60.el9_2.7", "glibc"},
		"GNU Bash":      {},
		"Sudo":          {},
	}
	for d, w := range want {
		if got[d] != w {
			t.Errorf("%s: %v, want %v (all %v)", d, got[d], w, got)
		}
	}
	for d, g := range got {
		switch {
		case strings.Contains(strings.ToLower(d), "openssl"):
			if g != [2]string{"1:3.0.7-16.el9_2", "openssl"} {
				t.Errorf("%s: %v, want the lower release of the two binaries", d, g)
			}
		case strings.Contains(strings.ToLower(d), "chrome") && g != [2]string{}:
			t.Errorf("%s: a vendor package carries %v", d, g)
		}
	}
}

// The Kernel row takes the version of the kernel that RUNS (the "kernel" column of the deb rows,
// osquery kernel_info.version): running 7.0.0-43 with 7.0.0-30 installed gives 43, running 30 with 43 installed (not
// rebooted yet) gives 30, and an unknown or unlisted running kernel gives the lowest installed image, as every package. The
// metapackage linux-image-generic (source linux-meta) never gives the row its version, whatever the order.
func TestMapPackagesKernelFollowsTheRunningKernel(t *testing.T) {
	t.Parallel()
	list := func(running string, order ...int) []row {
		all := []row{
			{"name": "linux-image-7.0.0-30-generic", "version": "7.0.0-30.30", "source": "linux-signed"},
			{"name": "linux-image-7.0.0-43-generic", "version": "7.0.0-43.43", "source": "linux-signed"},
			{"name": "linux-image-generic", "version": "7.0.0-43.44", "source": "linux-meta"},
		}
		var out []row
		for _, i := range order {
			r := all[i]
			r["kernel"] = running
			out = append(out, r)
		}
		return out
	}
	for _, c := range []struct {
		running, want string
	}{
		{"7.0.0-43-generic", "7.0.0-43.43"},
		{"7.0.0-30-generic", "7.0.0-30.30"},
		{"", "7.0.0-30.30"},                    // not known (an old report, the box's own list): the lowest
		{"7.0.0-50-generic", "7.0.0-30.30"},    // a kernel no installed image is: the lowest
		{"7.0.0-43-generic; x", "7.0.0-30.30"}, // not a kernel release: unknown
	} {
		for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 2, 0}} {
			items, _ := mapPackages(map[string][]row{"deb_packages": list(c.running, order...)}, 10)
			var kernels []observe.Software
			own := map[string]string{} // the other images, listed under their own names: name -> full version
			for _, it := range items {
				if it.Product == "Kernel" {
					kernels = append(kernels, it)
				} else {
					own[it.Product] = it.PkgVersion
				}
			}
			if len(kernels) != 1 || kernels[0].PkgVersion != c.want || kernels[0].PkgSource != "linux-signed" {
				t.Fatalf("running %q, order %v: %+v, want one Kernel row at %s", c.running, order, items, c.want)
			}
			// the metapackage names no kernel: never the Kernel row, whatever runs
			if own["linux-image-generic"] != "7.0.0-43.44" {
				t.Fatalf("running %q, order %v: the metapackage %+v", c.running, order, items)
			}
			// a known running kernel: the image that does not run keeps its own name and release (a restart would bring it)
			other := map[string]string{"7.0.0-43-generic": "linux-image-7.0.0-30-generic", "7.0.0-30-generic": "linux-image-7.0.0-43-generic"}[c.running]
			if other != "" && own[other] == "" || other == "" && len(own) != 1 {
				t.Fatalf("running %q, order %v: the other image %+v", c.running, order, items)
			}
		}
	}
	if items, _ := mapPackages(map[string][]row{"deb_packages": list("7.0.0-43-generic", 2)}, 10); len(items) != 1 || items[0].Product == "Kernel" {
		t.Fatalf("a metapackage alone made a Kernel row: %+v", items)
	}
	// Wazuh: the running kernel is the third field of the agent's uname
	var a wzAgent
	a.OS.Uname = "Linux |srv01 |7.0.0-43-generic |#43-Ubuntu SMP PREEMPT_DYNAMIC |x86_64"
	if k := wazuhKernel(a); k != "7.0.0-43-generic" {
		t.Fatalf("wazuhKernel = %q", k)
	}
	if rows := wazuhSnaps([]wzPackage{{Name: "linux-image-7.0.0-43-generic", Version: "7.0.0-43.43", Format: "deb", Source: "linux-signed"}}, "7.0.0-43-generic"); rows["deb_packages"][0]["kernel"] != "7.0.0-43-generic" {
		t.Fatalf("wazuh rows %+v", rows)
	}
}

// Review L1 of #732: a binary built from another source release (its Source names another epoch or upstream) gives no full
// version; a binNMU of the same release and the signed kernels keep it.
func TestMapPackagesSourceOfAnotherRelease(t *testing.T) {
	t.Parallel()
	items, _ := mapPackages(map[string][]row{"deb_packages": {
		{"name": "openssh-server", "version": "1:9.6p1-3ubuntu13.5", "source": "openssh (1:9.7p1-1)"},
		{"name": "sudo", "version": "1.9.15p5-3ubuntu5+b1", "source": "sudo (1.9.15p5-3ubuntu5)"},
		{"name": "linux-image-6.1.0-18-amd64", "version": "6.1.76-1", "source": "linux-signed-amd64 (6.1.76+1)"},
	}}, 10)
	want := map[string]string{"OpenSSH": "", "Sudo": "1.9.15p5-3ubuntu5+b1", "Kernel": "6.1.76-1"}
	for _, it := range items {
		if it.PkgVersion != want[it.Product] {
			t.Errorf("%s: %q, want %q", it.Product, it.PkgVersion, want[it.Product])
		}
	}
}

// #910, review r1 (4) of #913: a vendor's own package (Google's, Microsoft's repository) carries the product's own release, so its
// row is not Packaged and findings compares it with NVD's ranges; the distribution's own browser package stays Packaged.
func TestMapPackagesVendorBuildIsNotTheDistributions(t *testing.T) {
	t.Parallel()
	items, _ := mapPackages(map[string][]row{
		"deb_packages": {
			{"name": "google-chrome-stable", "version": "120.0.6099.109-1"},
			{"name": "microsoft-edge-stable", "version": "120.0.2210.61-1"},
			{"name": "firefox-esr", "version": "115.6.0esr-1~deb12u1", "source": "firefox-esr"},
		},
		"rpm_packages": {{"name": "google-chrome-stable", "version": "121.0.6167.85"}},
	}, 10)
	want := map[string]bool{"Chrome 120.0.6099.109": false, "Edge 120.0.2210.61": false, "Firefox 115.6.0esr": true, "Chrome 121.0.6167.85": false}
	if len(items) != len(want) {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	for _, it := range items {
		k := it.Product + " " + it.Version
		if p, ok := want[k]; !ok || it.Packaged != p || !p && (it.PkgVersion != "" || it.PkgSource != "") || len(it.KevKeys) == 0 {
			t.Errorf("%s: packaged %v pkg %q/%q keys %v", k, it.Packaged, it.PkgVersion, it.PkgSource, it.KevKeys)
		}
	}
}

// A JDK of any distribution is the one Java product, with the release its name states: Windows lists Temurin 21.0.7+6 as
// 21.0.7.6, which compared as a number would be newer than 21.0.7 and miss every fix in 21.0.8.
func TestMapPackages_JDKDistributions(t *testing.T) {
	t.Parallel()
	items, _ := mapPackages(map[string][]row{"programs": {
		{"name": "Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "version": "21.0.7.6", "publisher": "Eclipse Adoptium"},
		{"name": "Java 8 Update 491 (64-bit)", "version": "8.0.4910.10", "publisher": "Oracle Corporation"},
		{"name": "Zulu JDK 17.44, 64-bit", "version": "17.44.15", "publisher": "Azul Systems, Inc."},
		{"name": "Java Auto Updater", "version": "2.8.491.10", "publisher": "Oracle Corporation"},
	}}, 100)
	want := []struct{ display, product, version string }{
		{"Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "Java SE", "21.0.7"},
		{"Java 8 Update 491 (64-bit)", "Java SE", "8.0.4910.10"},
		{"Zulu JDK 17.44, 64-bit", "Java SE", ""}, // Zulu's own build number is not Java's release
		{"Java Auto Updater", "Java Auto Updater", "2.8.491.10"},
	}
	if len(items) != len(want) {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	for i, w := range want {
		it := items[i]
		java := w.product == "Java SE"
		if it.Display != w.display || it.Product != w.product || it.Version != w.version || java != slices.Contains(it.KevKeys, "oracle|java se") {
			t.Errorf("item %d = %+v, want %+v", i, it, w)
		}
	}
}

// A vendor's package of a pre-release channel keeps its channel in the name it is listed under: the catalogue maps every channel's
// package to the one product, and a channel build's version may carry no pre-release word, so the name is what tells it from the
// line's stable release. A stable package, and a product whose own name holds the word, keep the product's name.
func TestUpstreamDisplay_PreReleaseChannel(t *testing.T) {
	t.Parallel()
	browser := productid.Product{Vendor: "Example", Product: "Browser", Upstream: true}
	for pkg, want := range map[string]string{
		"example-browser-beta": "Browser Beta", "example-browser-unstable": "Browser Unstable", "example-browser-canary": "Browser Canary",
		"example-browser-stable": "Browser", "example-browser": "Browser",
	} {
		if got := upstreamDisplay(browser, pkg); got != want {
			t.Errorf("%s: %q, want %q", pkg, got, want)
		}
	}
	if got := upstreamDisplay(productid.Product{Vendor: "Example", Product: "Dev Studio", Upstream: true}, "example-dev-studio"); got != "Dev Studio" {
		t.Errorf("a product named after the word: %q", got)
	}
	if got := upstreamDisplay(productid.Product{Vendor: "Example", Product: "Crypto Library"}, "libexample-crypto-dev"); got != "Crypto Library" {
		t.Errorf("a distribution's own -dev package (the headers) names no channel: %q", got)
	}
	// the catalogue's own channel packages, from every package manager's list (Arch's from the AUR too)
	for list, rows := range map[string][]row{
		"deb_packages":    {{"name": "microsoft-edge-dev", "version": "158.0.3700.5-1"}},
		"rpm_packages":    {{"name": "microsoft-edge-dev", "version": "158.0.3700.5"}},
		"pacman_packages": {{"name": "microsoft-edge-dev", "version": "158.0.3700.5-1"}},
	} {
		items, _ := mapPackages(map[string][]row{list: rows}, 10)
		if len(items) != 1 || items[0].Display != "Edge Dev" || items[0].Product != "Edge" || items[0].Packaged {
			t.Errorf("%s: items %+v", list, items)
		}
	}
	items, _ := mapPackages(map[string][]row{"pacman_packages": {{"name": "google-chrome-beta", "version": "158.0.7380.5-1"}}}, 10)
	if len(items) != 1 || items[0].Display != "Chrome Beta" || items[0].Product != "Chrome" || items[0].Version != "158.0.7380.5" {
		t.Errorf("pacman google-chrome-beta: items %+v", items)
	}
}

// On the Red Hat family the Kernel row is the running kernel's kernel-core build (column "kernel": uname's release, with or without the
// architecture): dnf keeps several kernels installed, and every other kernel-core build is listed under its own name with its own full
// version. An unknown running kernel, or one no installed build is, gives the lowest build, as every package. Wazuh's rpm rows (no arch
// column) carry the agent's kernel too.
// The Red Hat family's kernel flavours: the running flavour's running build is the Kernel row, whatever other flavours are installed.
func TestMapRpmPackagesKernelFollowsTheRunningFlavour(t *testing.T) {
	t.Parallel()
	pkg := func(name, release, arch string) row {
		return row{"name": name, "version": "5.14.0", "release": release, "arch": arch}
	}
	for _, c := range []struct {
		name, running    string
		rows             []row
		wantPkg, wantVer string
	}{
		{"64k on aarch64", "5.14.0-427.13.1.el9_4.aarch64+64k",
			[]row{pkg("kernel-64k-core", "427.13.1.el9_4", "aarch64"), pkg("kernel-core", "427.13.1.el9_4", "aarch64")}, "kernel-64k-core", "0:5.14.0-427.13.1.el9_4"},
		{"real-time on RHEL 9", "5.14.0-427.13.1.el9_4.x86_64+rt",
			[]row{pkg("kernel-core", "427.13.1.el9_4", "x86_64"), pkg("kernel-rt-core", "427.13.1.el9_4", "x86_64"), pkg("kernel-rt-core", "362.8.1.el9_3", "x86_64")}, "kernel-rt-core", "0:5.14.0-427.13.1.el9_4"},
		{"real-time on RHEL 8: the flavour in the release", "4.18.0-553.22.1.rt7.363.el8_10.x86_64",
			[]row{{"name": "kernel-core", "version": "4.18.0", "release": "553.16.1.el8_10", "arch": "x86_64"}, {"name": "kernel-rt-core", "version": "4.18.0", "release": "553.22.1.rt7.363.el8_10", "arch": "x86_64"}},
			"kernel-rt-core", "0:4.18.0-553.22.1.rt7.363.el8_10"},
		{"debug", "5.14.0-570.12.1.el9_6.x86_64+debug",
			[]row{pkg("kernel-core", "570.12.1.el9_6", "x86_64"), pkg("kernel-debug-core", "570.12.1.el9_6", "x86_64")}, "kernel-debug-core", "0:5.14.0-570.12.1.el9_6"},
		{"a unified kernel image", "5.14.0-570.12.1.el9_6.x86_64",
			[]row{pkg("kernel-uki-virt", "570.12.1.el9_6", "x86_64"), pkg("kernel-core", "503.11.1.el9_5", "x86_64")}, "kernel-uki-virt", "0:5.14.0-570.12.1.el9_6"},
		{"the plain flavour while a real-time build is installed", "5.14.0-427.13.1.el9_4.x86_64",
			[]row{pkg("kernel-core", "427.13.1.el9_4", "x86_64"), pkg("kernel-rt-core", "427.13.1.el9_4", "x86_64")}, "kernel-core", "0:5.14.0-427.13.1.el9_4"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows := make([]row, len(c.rows))
			for i, r := range c.rows {
				rows[i] = maps.Clone(r)
				rows[i]["kernel"] = c.running
			}
			items, _ := mapPackages(map[string][]row{"rpm_packages": rows}, 10)
			var kernels []observe.Software
			for _, it := range items {
				if it.Product == "Kernel" {
					kernels = append(kernels, it)
				}
			}
			if len(kernels) != 1 || kernels[0].PkgSource != c.wantPkg || kernels[0].PkgVersion != c.wantVer {
				t.Fatalf("%+v, want one Kernel row %s %s", items, c.wantPkg, c.wantVer)
			}
		})
	}
}

func TestMapRpmPackagesKernelFollowsTheRunningKernel(t *testing.T) {
	t.Parallel()
	list := func(running string, order ...int) []row {
		all := []row{
			{"name": "kernel-core", "version": "5.14.0", "release": "503.11.1.el9_5", "arch": "x86_64"},
			{"name": "kernel-core", "version": "5.14.0", "release": "570.12.1.el9_6", "arch": "x86_64"},
		}
		var out []row
		for _, i := range order {
			r := maps.Clone(all[i])
			if running != "" {
				r["kernel"] = running
			}
			out = append(out, r)
		}
		return out
	}
	for _, c := range []struct {
		running, want, other string
	}{
		{"5.14.0-570.12.1.el9_6.x86_64", "0:5.14.0-570.12.1.el9_6", "0:5.14.0-503.11.1.el9_5"},
		{"5.14.0-503.11.1.el9_5.x86_64", "0:5.14.0-503.11.1.el9_5", "0:5.14.0-570.12.1.el9_6"},
		{"5.14.0-570.12.1.el9_6", "0:5.14.0-570.12.1.el9_6", "0:5.14.0-503.11.1.el9_5"},
		{"5.14.0-570.12.1.el9_6.aarch64", "0:5.14.0-503.11.1.el9_5", ""}, // another architecture's build: not installed, the lowest
		{"", "0:5.14.0-503.11.1.el9_5", ""},                              // not known: the lowest
		{"5.14.0-611.5.1.el9_7.x86_64", "0:5.14.0-503.11.1.el9_5", ""},   // a kernel no installed build is: the lowest
	} {
		for _, order := range [][]int{{0, 1}, {1, 0}} {
			items, _ := mapPackages(map[string][]row{"rpm_packages": list(c.running, order...)}, 10)
			var kernels, own []observe.Software
			for _, it := range items {
				if it.Product == "Kernel" {
					kernels = append(kernels, it)
				} else {
					own = append(own, it)
				}
			}
			if len(kernels) != 1 || kernels[0].PkgVersion != c.want || kernels[0].PkgSource != "kernel-core" {
				t.Fatalf("running %q, order %v: %+v, want one Kernel row at %s", c.running, order, items, c.want)
			}
			if c.other == "" && len(own) != 0 || c.other != "" && (len(own) != 1 || own[0].Product != "kernel-core" || own[0].PkgVersion != c.other ||
				own[0].PkgSource != "kernel-core" || !own[0].Packaged) {
				t.Fatalf("running %q, order %v: the other build %+v, want kernel-core at %q", c.running, order, own, c.other)
			}
		}
	}
	snaps := wazuhSnaps([]wzPackage{{Name: "kernel-core", Version: "5.14.0-503.11.1.el9_5", Format: "rpm"},
		{Name: "kernel-core", Version: "5.14.0-570.12.1.el9_6", Format: "rpm"}}, "5.14.0-570.12.1.el9_6.x86_64")
	items, _ := mapPackages(snaps, 10)
	if i := slices.IndexFunc(items, func(s observe.Software) bool { return s.Product == "Kernel" }); len(items) != 2 || i < 0 ||
		items[i].PkgVersion != "0:5.14.0-570.12.1.el9_6" {
		t.Fatalf("wazuh rows: %+v", items)
	}
	if snaps := wazuhSnaps([]wzPackage{{Name: "glibc", Version: "2.34-60.el9_2.7", Format: "rpm"}}, ""); snaps["rpm_packages"][0]["kernel"] != "" {
		t.Fatalf("an unknown kernel is no column: %+v", snaps)
	}
	// osquery: ingest puts the node's running kernel on the rpm rows as on the deb rows
	in := map[string][]row{"rpm_packages": {{"name": "kernel-core", "version": "5.14.0", "release": "570.12.1.el9_6"}}}
	if out := withKernel(in, "5.14.0-570.12.1.el9_6.x86_64"); out["rpm_packages"][0]["kernel"] != "5.14.0-570.12.1.el9_6.x86_64" || in["rpm_packages"][0]["kernel"] != "" {
		t.Fatalf("withKernel: %+v (input %+v)", out, in)
	}
}

// A Wazuh rpm package ("[epoch:]version-release" in one field, the rpm Vendor tag apart) gives the same row as osquery's rpm_packages:
// its full version, its binary package name and who built it.
func TestWazuhRpmRowsCarryFullVersionAndVendor(t *testing.T) {
	t.Parallel()
	snaps := wazuhSnaps([]wzPackage{
		{Name: "glibc", Version: "2.34-60.el9_2.7", Format: "rpm", Vendor: "Rocky Enterprise Software Foundation"},
		{Name: "openssl-libs", Version: "1:3.0.7-17.el9_2", Format: "rpm", Vendor: "Rocky Enterprise Software Foundation"},
		{Name: "nginx", Version: "1.26.2", Format: "rpm", Vendor: "Nginx, Inc."},
	}, "")
	want := []row{
		{"name": "glibc", "version": "2.34", "release": "60.el9_2.7", "vendor": "Rocky Enterprise Software Foundation"},
		{"name": "openssl-libs", "version": "3.0.7", "release": "17.el9_2", "epoch": "1", "vendor": "Rocky Enterprise Software Foundation"},
		{"name": "nginx", "version": "1.26.2", "vendor": "Nginx, Inc."},
	}
	got := snaps["rpm_packages"]
	if len(got) != len(want) {
		t.Fatalf("rows %+v", got)
	}
	for i := range want {
		if !maps.Equal(got[i], want[i]) {
			t.Errorf("row %d: %v, want %v", i, got[i], want[i])
		}
	}
	// through the pull's own path: the agent's platform names the distribution, so the builder is read as for osquery
	var a wzAgent
	a.OS.Platform, a.OS.Name, a.OS.Version = "rocky", "Rocky Linux", "9.4 (Blue Onyx)"
	items, _ := wazuhItems(a, []wzPackage{
		{Name: "glibc", Version: "2.34-60.el9_2.7", Format: "rpm", Vendor: "Rocky Enterprise Software Foundation"},
		{Name: "nginx", Version: "1:1.26.2-1.el9.ngx", Format: "rpm", Vendor: "Nginx, Inc."},
	})
	origin := map[string]string{}
	for _, it := range items {
		if it.PkgVersion == "" || it.PkgSource == "" {
			t.Errorf("%s: no full version from a Wazuh row: %+v", it.Product, it)
		}
		origin[it.PkgSource] = it.Meta.Origin
	}
	if origin["glibc"] != observe.OriginDistribution || origin["nginx"] != observe.OriginVendor {
		t.Errorf("origins %v: want glibc the distribution's, nginx a vendor's", origin)
	}
}

// INV-31: a firmware's placeholder for the maker or the model (systemd's hwdb.d/20-dmi-id.hwdb lists) is no vendor or model of the
// device, however it is spaced or cased; a real value is kept, and a Supermicro server's "Super Server" is no model.
func TestObservationsDropFirmwarePlaceholders(t *testing.T) {
	t.Parallel()
	got := func(vendor, model string) (v, m string) {
		for _, o := range observations(observe.AssetHint{}, map[string][]row{"system_info": {{"hostname": "srv", "hardware_vendor": vendor, "hardware_model": model}}}, "") {
			switch o.Field {
			case observe.Vendor:
				v = o.Value
			case observe.Model:
				m = o.Value
			}
		}
		return v, m
	}
	for _, c := range []struct{ vendor, model, wantV, wantM string }{
		{"Default string", "Default string", "", ""},
		{"To Be Filled By O.E.M.", "To be filled by O.E.M.", "", ""},
		{"System manufacturer", "System Product Name", "", ""},
		{" OEM ", "System Name", "", ""},
		{"O.E.M.", "N/A", "", ""},
		{"N/A", "o.e.m.", "", ""},
		{"Supermicro", "Super Server", "Supermicro", ""},
		{"Acme", "Super Server", "Acme", "Super Server"},
		{"Dell Inc.", "PowerEdge R650", "Dell Inc.", "PowerEdge R650"},
		{"QEMU", "Standard PC (Q35 + ICH9, 2009)", "QEMU", "Standard PC (Q35 + ICH9, 2009)"},
		{"Default", "OEM Board", "Default", "OEM Board"},
	} {
		if v, m := got(c.vendor, c.model); v != c.wantV || m != c.wantM {
			t.Errorf("%q / %q: vendor %q model %q, want %q %q", c.vendor, c.model, v, m, c.wantV, c.wantM)
		}
	}
}

// A binary_only catalogue entry (iperf3, kea) names its own package only: the other packages built from the same source keep their own
// name and get no product, while an entry without the flag still spreads to its source's other packages (openssh).
func TestMapPackages_BinaryOnlyNamesItsOwnPackage(t *testing.T) {
	t.Parallel()
	items, dropped := mapPackages(map[string][]row{"apk_packages": {
		{"name": "iperf3", "version": "3.19.1-r1", "origin": "iperf3"},
		{"name": "iperf3-openrc", "version": "3.19.1-r1", "origin": "iperf3"},
		{"name": "iperf3-doc", "version": "3.19.1-r1", "origin": "iperf3"},
		{"name": "kea", "version": "3.0.0-r0", "origin": "kea"},
		{"name": "kea-libs", "version": "3.0.0-r0", "origin": "kea"},
		{"name": "libkea", "version": "3.0.0-r0", "origin": "kea"},
		{"name": "openssh-doc", "version": "10.2_p1-r1", "origin": "openssh"},
	}}, maxRows)
	if dropped != 0 {
		t.Fatalf("dropped %d", dropped)
	}
	got := map[string]string{}
	for _, it := range items {
		got[it.Display] = it.Vendor + " " + it.Product
	}
	n := 0
	for _, it := range items {
		if it.Vendor == "esnet" {
			n++ // the -openrc and -doc packages never become iperf3 (some are listed under their own name, some not at all)
		}
	}
	if n != 1 {
		t.Errorf("%d rows are iperf3, want 1: %v", n, got)
	}
	for display, want := range map[string]string{"iperf3": "esnet iperf3", "kea": "isc kea", "kea-libs": "kea-libs kea-libs", "libkea": "libkea libkea", "OpenSSH": "OpenBSD OpenSSH"} {
		if got[display] != want {
			t.Errorf("%s = %q, want %q (all: %v)", display, got[display], want, got)
		}
	}
}
