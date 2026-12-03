package findings

import (
	"testing"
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
	devices := []Asset{r92, r99, a99, cs9, r7, r94, r98}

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
		read, _ := inWindow(vulns)
		st, _ := pairStates(newDevMatch(a, read, now), rows, in)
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
	}{{"0:2.34-60.el9_2.7", "2.34-60.el9_2.7.alma.1", 0}, {"0:2.34-60.el9_2.7.alma.1", "0:2.34-60.el9_2.7.alma.2", -1},
		{"0:2.34-60.el9", "0:2.34-60.el9_2.7", -1}, {"0:2.34-231.el9_7.2", "0:2.34-60.el9_2.7", 1}} {
		if got, ok := rpmCompare(c.a, c.b); !ok || got != c.want {
			t.Errorf("%s vs %s: %d %v, want %d", c.a, c.b, got, ok, c.want)
		}
	}
}
