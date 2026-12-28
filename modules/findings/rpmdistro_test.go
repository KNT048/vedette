package findings

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The class of Red Hat family packages, through the whole pass: an agent's rpm row on Red Hat Enterprise Linux, Rocky Linux or
// AlmaLinux 8/9 is decided by Red Hat's and AlmaLinux's fixed releases (below every fix: a finding; at or above one: decided not
// affected, an AlmaLinux rebuild mark compared away), and every pair their data has no word on is a question with its reason, never
// NVD's upstream ranges (silence, another build such as a module stream, the feeds off). A vendor's build keeps NVD; CentOS Stream
// and RHEL 7, which the data does not speak for, are asked as before.
func TestCoverage_RedHatFamilyPackagesAreDecidedByTheirData(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := *e.clock
	pkg := func(id, vendor, product, version, full, source, cpe string) Software {
		return Software{ID: id, Display: product, Vendor: vendor, Product: product, Version: version, CPE: cpe, Source: "agent", Packaged: true,
			PkgVersion: full, PkgSource: source}
	}
	const glibc, node, nginx = "cpe:2.3:a:gnu:glibc:*:*:*:*:*:*:*:*", "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
	vendorNginx := pkg("s-nginx", "F5", "nginx", "1.26.2", "1:1.26.2-1.el9.ngx", "nginx", "")
	vendorNginx.PkgOrigin = PkgOriginVendor
	r92 := Asset{ID: "r-92", Name: "rocky92", OS: "Rocky Linux Rocky Linux release 9.2 (Blue Onyx)", Software: []Software{
		pkg("s-glibc", "GNU", "glibc", "2.34", "0:2.34-60.el9", "glibc", ""),
		pkg("s-node", "Node.js", "Node.js", "18.19.0", "1:18.19.0-1.module+el9.3.0+21000+abcdef12", "nodejs", ""),
		vendorNginx,
	}}
	r99 := Asset{ID: "r-99", Name: "rocky99", OS: "Rocky Linux Rocky Linux release 9.9 (Blue Onyx)", Software: []Software{
		pkg("s-glibc", "GNU", "glibc", "2.34", "0:2.34-231.el9_7.2", "glibc", "")}}
	a99 := Asset{ID: "a-99", Name: "alma99", OS: "AlmaLinux AlmaLinux release 9.9 (Chartreuse Bobcat)", Software: []Software{
		pkg("s-glibc", "GNU", "glibc", "2.34", "0:2.34-231.el9_7.2.alma.1", "glibc", "")}}
	cs9 := Asset{ID: "c-9", Name: "stream9", OS: "CentOS Stream release 9", Software: []Software{
		pkg("s-glibc", "GNU", "glibc", "2.34", "0:2.34-200.el9", "glibc", "")}}
	r7 := Asset{ID: "r-7", Name: "rhel7", OS: "Red Hat Enterprise Linux Server release 7.9 (Maipo)", Software: []Software{
		pkg("s-glibc", "GNU", "glibc", "2.17", "0:2.17-326.el7_9", "glibc", "")}}
	r94 := Asset{ID: "r-94", Name: "rocky94", OS: "Rocky Linux release 9.4 (Blue Onyx)", Software: []Software{
		pkg("s-glibc", "GNU", "glibc", "2.34", "", "glibc", "")}} // an rpm row with no full version (an agent that sent no release)
	r98 := Asset{ID: "r-98", Name: "rocky98", OS: "Rocky Linux release 9.8 (Blue Onyx)", Software: []Software{
		pkg("s-node", "Node.js", "Node.js", "20.5.1", "1:20.5.1-1.module+el9.8.0+41000+abcdef01", "nodejs", ""),
		pkg("s-ssh", "OpenBSD", "OpenSSH", "9.9p1", "0:9.9p1-5.el9_8", "openssh-server", ""),
		pkg("s-nginx", "F5", "nginx", "1.26.3", "2:1.26.3-9.module+el9.8.0+40235+8be1317a.2", "nginx", ""),
		pkg("s-old", "Acme", "libfoo", "1.2", "0:1.2-30.el8", "libfoo", ""),
	}}
	r98.Software = append(r98.Software, pkg("s-php", "PHP", "PHP", "8.1.14", "0:8.1.14-1.module+el9.2.0+15000+abcdef02", "php", ""))
	kernel := func(full string) Software {
		return Software{ID: "s-kernel", Display: "Kernel", Vendor: "Linux", Product: "Kernel", Version: "5.14.0", Source: "agent", Packaged: true,
			PkgVersion: full, PkgSource: "kernel-core"}
	}
	kernel8 := kernel("0:4.18.0-553.121.1.el8_10")
	kernel8.Version = "4.18.0"
	rocky8 := Asset{ID: "r-8", Name: "rocky8", OS: "Rocky Linux release 8.10 (Green Obsidian)", Software: []Software{kernel8}}
	alma8 := Asset{ID: "a-8", Name: "alma8", OS: "AlmaLinux release 8.10 (Cerulean Leopard)", Software: []Software{kernel8}}
	rhel8 := Asset{ID: "h-8", Name: "rhel8", OS: "Red Hat Enterprise Linux release 8.10 (Ootpa)", Software: []Software{kernel8}}
	eus := kernel("0:5.14.0-284.70.1.el9_2")
	rhel92 := Asset{ID: "h-92", Name: "rhel92", OS: "Red Hat Enterprise Linux release 9.2 (Plow)", Software: []Software{eus}}
	rhel94 := Asset{ID: "h-94", Name: "rhel94", OS: "Red Hat Enterprise Linux release 9.4 (Plow)", Software: []Software{eus}}
	rocky92 := Asset{ID: "r-92k", Name: "rocky92k", OS: "Rocky Linux release 9.2 (Blue Onyx)", Software: []Software{eus}}
	devices := []Asset{r92, r99, a99, cs9, r7, r94, r98, rocky8, alma8, rhel8, rhel92, rhel94, rocky92}

	vuln := func(cve, cpe, end string, on bool, rows ...DistroFix) Vuln {
		v := Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{CPE: cpe, Range: VersionRange{EndExcl: end}}}, Distro: rows,
			Published: now.AddDate(0, -1, 0)}
		if on {
			v.DistroOn = map[string]bool{DistroRHEL: true}
		}
		return v
	}
	fix := func(release, pkg, fixed string) DistroFix {
		return DistroFix{Distro: DistroRHEL, Release: release, Package: pkg, Status: "fixed", Fixed: fixed}
	}
	looney := vuln("CVE-2023-4911", glibc, "2.39", true, fix("9", "glibc", "0:2.34-60.el9_2.7"), fix("9", "glibc", "2.34-60.el9_2.7.alma.1"),
		fix("8", "glibc", "0:2.28-225.el8_8.6"))
	silent := vuln("CVE-2026-61001", glibc, "2.39", true)
	off := vuln("CVE-2026-61002", glibc, "2.39", false) // the feeds off: their rows are not read (feeds serve enabled feeds only)
	module := vuln("CVE-2026-61003", node, "18.20.0", true, fix("9", "nodejs", "1:16.20.2-3.el9_3"))
	vendor := vuln("CVE-2026-61004", nginx, "1.27.0", true)
	almaOnly := vuln("CVE-2026-61005", glibc, "2.39", true, fix("9", "glibc", "0:2.34-231.el9_7.2.alma.1"))
	epoch := vuln("CVE-2026-61006", glibc, "2.39", true, fix("9", "glibc", "1:2.34-1.el9")) // a later epoch: every build of epoch 0 is below it
	const ssh, foo = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "cpe:2.3:a:acme:libfoo:*:*:*:*:*:*:*:*"
	streams := vuln("CVE-2023-44487", node, "20.8.1", true, fix("9", "nodejs", "1:16.20.2-3.module+el9.3.0+20000+11111111"),
		fix("9", "nodejs", "1:18.18.2-1.module+el9.3.0+20001+22222222"), fix("9", "nodejs", "1:20.8.1-1.module+el9.3.0+20002+33333333"))
	rebase := vuln("CVE-2026-61007", ssh, "10.3", true, fix("9", "openssh-server", "0:8.7p1-49.el9_7"), fix("9", "openssh-server", "0:9.9p1-7.el9_8"))
	moduleIDs := vuln("CVE-2026-61008", nginx, "1.27.0", true, fix("9", "nginx", "2:1.26.3-9.module+el9.8.0+24845+a897661e.4"))
	leftover := vuln("CVE-2026-61009", foo, "1.3", true, fix("9", "libfoo", "0:1.2-5.el9_2"))
	const linux, php = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"
	// AlmaLinux's own kernel fix (ALSA-2026:A001: no .alma mark) before Red Hat's 553.123.1
	almaFirst := fix("8", "kernel-core", "4.18.0-553.121.1.el8_10")
	almaFirst.AlmaOwn = true
	almaOwn := vuln("CVE-2026-31431", linux, "6.20", true, almaFirst, fix("8", "kernel-core", "4.18.0-553.123.1.el8_10"))
	almaOwnOnly := vuln("CVE-2026-61010", linux, "6.20", true, almaFirst)
	stream18 := vuln("CVE-2026-61011", node, "22.0.0", true, fix("9", "nodejs", "1:18.20.4-1.module+el9.4.0+21000+44444444"))
	stream22 := vuln("CVE-2026-61012", node, "23.0.0", true, fix("9", "nodejs", "1:22.11.0-1.module+el9.5.0+22000+55555555"))
	php82 := vuln("CVE-2026-61013", php, "8.3.0", true, fix("9", "php", "0:8.2.13-1.module+el9.4.0+20500+66666666"))
	php81 := vuln("CVE-2026-61014", php, "8.3.0", true, fix("9", "php", "0:8.2.13-1.module+el9.4.0+20500+66666666"),
		fix("9", "php", "0:8.1.27-1.module+el9.4.0+20501+77777777"))
	mainline := vuln("CVE-2026-61015", linux, "6.20", true, fix("9", "kernel-core", "0:5.14.0-427.13.1.el9_4"))
	plainMainline := vuln("CVE-2026-61016", linux, "6.20", true, fix("9", "kernel-core", "0:5.14.0-427.el9")) // a later minor's own build, no minor mark
	ownMinor := vuln("CVE-2026-61017", linux, "6.20", true, fix("9", "kernel-core", "0:5.14.0-284.80.1.el9_2"), fix("9", "kernel-core", "0:5.14.0-427.el9"))

	cases := []distroCase{
		{name: "below Red Hat's fix: a finding", device: "r-92", sw: "s-glibc", vuln: looney, by: RangeDistro, affect: true},
		{name: "at or above Red Hat's fix: not affected", device: "r-99", sw: "s-glibc", vuln: looney, by: RangeDistro},
		{name: "AlmaLinux's own rebuild above the fix", device: "a-99", sw: "s-glibc", vuln: looney, by: RangeDistro},
		// AlmaLinux's own build (ALSA-…:A…, fixed before Red Hat in a build Red Hat never made) is not a Rocky or RHEL build
		{name: "an AlmaLinux build of its own does not decide a Rocky package", device: "r-99", sw: "s-glibc", vuln: almaOnly, cause: CauseDistroSilent,
			detail: DistroOtherBuild},
		{name: "a module stream's own line: the 20 stream below its fix", device: "r-98", sw: "s-node", vuln: streams, by: RangeDistro, affect: true},
		{name: "a rebase inside the release: the 9.9p1 line below its fix", device: "r-98", sw: "s-ssh", vuln: rebase, by: RangeDistro, affect: true},
		{name: "Rocky's module build against Red Hat's: build ids set aside", device: "r-98", sw: "s-nginx", vuln: moduleIDs, by: RangeDistro, affect: true},
		{name: "an el8 package left on Rocky 9: another build", device: "r-98", sw: "s-old", vuln: leftover, cause: CauseDistroSilent, detail: DistroOtherBuild},
		{name: "a fix of a later epoch", device: "r-99", sw: "s-glibc", vuln: epoch, by: RangeDistro, affect: true},
		{name: "the data has no word: asked, not NVD's range", device: "r-99", sw: "s-glibc", vuln: silent, cause: CauseDistroSilent, detail: DistroNotListed},
		{name: "the feeds off: asked", device: "r-99", sw: "s-glibc", vuln: off, cause: CauseDistroSilent, detail: DistroNoData},
		{name: "a module stream's build: the base fix is another build", device: "r-92", sw: "s-node", vuln: module, cause: CauseDistroSilent, detail: DistroOtherBuild},
		{name: "a vendor's build: NVD's range", device: "r-92", sw: "s-nginx", vuln: vendor, by: RangeNVD, affect: true},
		{name: "an rpm row with no full version: asked for it, not NVD's range", device: "r-94", sw: "s-glibc", vuln: looney, cause: CauseVersionNeeded, detail: UndecidedPackage},
		{name: "CentOS Stream: no data", device: "c-9", sw: "s-glibc", vuln: looney, cause: CauseDistroSilent, detail: DistroNoData},
		{name: "RHEL 7: no data", device: "r-7", sw: "s-glibc", vuln: looney, cause: CauseDistroSilent, detail: DistroNoData},
		{name: "AlmaLinux's own earlier fix never decides a Rocky kernel", device: "r-8", sw: "s-kernel", vuln: almaOwn, by: RangeDistro, affect: true},
		{name: "AlmaLinux's own earlier fix never decides a RHEL kernel", device: "h-8", sw: "s-kernel", vuln: almaOwn, by: RangeDistro, affect: true},
		{name: "AlmaLinux's own earlier fix decides an AlmaLinux kernel", device: "a-8", sw: "s-kernel", vuln: almaOwn, by: RangeDistro},
		{name: "only AlmaLinux's own fix: no word on Rocky", device: "r-8", sw: "s-kernel", vuln: almaOwnOnly, cause: CauseDistroSilent, detail: DistroOtherBuild},
		{name: "the 18 stream's fix never fixes a 20 stream build", device: "r-98", sw: "s-node", vuln: stream18, cause: CauseDistroSilent, detail: DistroOtherBuild},
		{name: "the 22 stream's fix never opens on an 18 stream build", device: "r-92", sw: "s-node", vuln: stream22, cause: CauseDistroSilent, detail: DistroOtherBuild},
		{name: "php 8.2's fix never opens on php 8.1", device: "r-98", sw: "s-php", vuln: php82, cause: CauseDistroSilent, detail: DistroOtherBuild},
		{name: "php 8.1's own fix decides php 8.1", device: "r-98", sw: "s-php", vuln: php81, by: RangeDistro, affect: true},
		{name: "RHEL pinned to 9.2: a later minor's mainline fix gives no word", device: "h-92", sw: "s-kernel", vuln: mainline, cause: CauseDistroSilent,
			detail: DistroOtherBuild},
		{name: "RHEL pinned to 9.2: a later minor's plain build gives no word", device: "h-92", sw: "s-kernel", vuln: plainMainline, cause: CauseDistroSilent,
			detail: DistroOtherBuild},
		{name: "RHEL pinned to 9.2: a fix of its own minor decides", device: "h-92", sw: "s-kernel", vuln: ownMinor, by: RangeDistro, affect: true},
		{name: "RHEL 9.4 with a 9.2 kernel: the mainline fix decides", device: "h-94", sw: "s-kernel", vuln: mainline, by: RangeDistro, affect: true},
		{name: "Rocky 9.2: the mainline fix decides", device: "r-92k", sw: "s-kernel", vuln: mainline, by: RangeDistro, affect: true},
	}
	seen := map[string]bool{}
	var vulns []Vuln
	for _, c := range cases {
		if !seen[c.vuln.CVE] {
			seen[c.vuln.CVE] = true
			vulns = append(vulns, c.vuln)
		}
	}
	e.inv.assets = map[string]AssetView{}
	e.inv.match = map[string]Asset{}
	for _, a := range devices {
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Hostname: ptr(a.Name), IP: "192.0.2.10", Kind: "server", Approved: true}
		e.inv.match[a.ID] = a
	}
	e.feeds.vulns = vulns
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	states := map[string]pairState{}
	for _, a := range devices {
		rows, err := readDeviceRows(t.Context(), e.db.Reader(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		in, err := e.svc.causeInputsOf(t.Context(), rows.questions, cveSet(vulns))
		if err != nil {
			t.Fatal(err)
		}
		read := inWindow(vulns)
		st, _, _ := pairStates(t.Context(), newDevMatch(a, read, now), rows, in)
		for k, v := range st {
			states[a.ID+"/"+k] = v
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, ok := states[c.device+"/"+lineKey(c.vuln.CVE, c.sw)]
			if !ok {
				t.Fatalf("the pair is not related")
			}
			if st.by != c.by || st.affected != c.affect || st.cause != c.cause || st.detail != c.detail {
				t.Errorf("state %+v, want by %q affected %v cause %q detail %q", st, c.by, c.affect, c.cause, c.detail)
			}
		})
	}
}

// rpm releases as the Red Hat family's data and devices write them: the major release of an OS name, the distribution's own build, a
// module stream's build and AlmaLinux's rebuild mark.
func TestRPMDistro_Reads(t *testing.T) {
	t.Parallel()
	for os, want := range map[string]string{
		"Rocky Linux Rocky Linux release 9.2 (Blue Onyx)": "9", "AlmaLinux release 8.10 (Cerulean Leopard)": "8", "Red Hat Enterprise Linux 9.4": "9",
		"Red Hat Enterprise Linux Server release 7.9 (Maipo)": "", "Rocky Linux 10.0 (Red Quartz)": "", "CentOS Stream release 9": "", "Ubuntu 24.04": "",
	} {
		if got := rhelRelease(os); got != want || rhelData.is(os) != (want != "") {
			t.Errorf("%q: release %q is %v, want %q", os, got, rhelData.is(os), want)
		}
	}
	for v, own := range map[string]bool{"0:2.34-60.el9_2.7": true, "1:18.19.0-1.module+el9.3.0+21000+abcdef12": true, "1:1.26.2-1.el9.ngx": true,
		"0:3.0.7-27.el8": true, "0:1.26.2-1": false, "0:2.4.62-1.fc40": false} {
		if rpmOwn(v) != own {
			t.Errorf("%s: own %v", v, !own)
		}
	}
	for _, c := range []struct {
		a, b string
		want int
	}{{"0:2.34-60.el9_2.7.alma.1", "2.34-60.el9_2.7", 0}, {"0:2.34-60.el9_2.7", "2.34-60.el9_2.7.alma.1", -1},
		{"0:2.34-60.el9_2.7.alma.1", "0:2.34-60.el9_2.7.alma.2", -1},
		{"0:2.34-60.el9", "0:2.34-60.el9_2.7", -1}, {"0:2.34-231.el9_7.2", "0:2.34-60.el9_2.7", 1}} {
		if got, ok := rpmCompare(c.a, c.b); !ok || got != c.want {
			t.Errorf("%s vs %s: %d %v, want %d", c.a, c.b, got, ok, c.want)
		}
	}
}

// A Red Hat family kernel is judged once per CVE, on its Kernel row (intake makes it the running kernel's kernel-core build): dnf keeps
// three kernels installed, each as kernel, kernel-core, kernel-modules and kernel-modules-core of its own build, and every kernel
// advisory lists tens of binary packages of the kernel's source under the one fix, so every package of the kernel's source but the
// Kernel row is a part of a kernel, never matched on its own. A Debian package named kernel-* is not a part.
func TestRHELKernelOnceOnTheRunningKernel(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const osName = "Rocky Linux release 9.6 (Blue Onyx)"
	const running, kept = "0:5.14.0-570.12.1.el9_6", "0:5.14.0-503.11.1.el9_5"
	pkg := func(name, full string) Software {
		return Software{ID: "s-" + name, Display: name, Vendor: name, Product: name, Version: "5.14.0", Source: "agent", Packaged: true, PkgVersion: full, PkgSource: name}
	}
	kernel := Software{ID: "s-kernel", Display: "Kernel", Vendor: "Linux", Product: "Kernel", Version: "5.14.0", Source: "agent", Packaged: true,
		PkgVersion: running, PkgSource: "kernel-core", KevKeys: []string{"linux|kernel"}}
	a := Asset{ID: "a", Name: "rocky96", OS: osName, AgentOS: osName, Software: []Software{kernel,
		pkg("kernel-core", kept), pkg("kernel", kept), pkg("kernel-modules", kept), pkg("kernel-modules-core", kept),
		pkg("kernel-tools", running), pkg("kernel-tools-libs", running), pkg("perf", running), pkg("bpftool", "0:7.5.0-570.12.1.el9_6"),
		pkg("glibc", "0:2.34-168.el9_6.14"),
	}}
	vuln := func(cve, fixed string) Vuln {
		v := Vuln{CVE: cve, Vendor: "Linux", Product: "Kernel", NVDAnswered: true, DistroOn: map[string]bool{DistroRHEL: true}}
		for _, p := range []string{"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-tools", "kernel-tools-libs", "perf"} {
			v.Distro = append(v.Distro, DistroFix{Distro: DistroRHEL, Release: "9", Package: p, Status: "fixed", Fixed: fixed})
		}
		v.Distro = append(v.Distro, DistroFix{Distro: DistroRHEL, Release: "9", Package: "bpftool", Status: "fixed", Fixed: "0:7.5.0-" + strings.SplitN(fixed, "-", 2)[1]})
		return v
	}

	// fixed in a build below the running one: nothing, whatever the older kernels kept
	below := vuln("CVE-2026-90011", "0:5.14.0-570.5.1.el9_6")
	if res := MatchAsset(a, []Vuln{below}, nil, now); len(res.New)+len(res.Existing) != 0 {
		t.Fatalf("fixed below the running kernel: new %+v", res.New)
	}
	// fixed only above the running build: one finding, on the Kernel row, an update to install (no restart hint on rpm)
	above := vuln("CVE-2026-90012", "0:5.14.0-570.17.1.el9_6")
	m := onlyMatch(t, "fixed above the running kernel", MatchAsset(a, []Vuln{above}, nil, now))
	if m.SoftwareID != kernel.ID {
		t.Fatalf("fixed above the running kernel: on %s", m.SoftwareID)
	}
	if f := FixOf(a, kernel, above); f.Kind != FixDistroUpdate || f.Version != "0:5.14.0-570.17.1.el9_6" {
		t.Fatalf("fix %+v", f)
	}
	if d, rel, pkgs := DevicePackages(a); d != DistroRHEL || rel != "9" || !slices.Equal(pkgs, []string{"glibc", "kernel-core"}) {
		t.Fatalf("device packages %s %s %v", d, rel, pkgs)
	}
	// Debian's kernel-wedge is no part of a kernel
	deb := Asset{ID: "d", Name: "deb", OS: "Debian GNU/Linux 13 (trixie)", AgentOS: "Debian GNU/Linux 13 (trixie)", Software: []Software{
		{ID: "s-kw", Display: "kernel-wedge", Vendor: "kernel-wedge", Product: "kernel-wedge", Version: "2.105", Source: "agent", Packaged: true,
			PkgVersion: "2.105", PkgSource: "kernel-wedge"}}}
	if sws := deviceSoftware(deb); len(sws) != 1 {
		t.Fatalf("Debian kernel-wedge: %+v", sws)
	}
}
