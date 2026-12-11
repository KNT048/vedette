package findings

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// silNow is the day the cases are matched on.
var silNow = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

// silOutcome is what the match says about each CVE for device a: "ruled out <cause>" (a rule of what the match no longer opens:
// no question, no finding, its gate step naming the cause), "asked <undecided reason>", "need", "finding", "proof" or "-".
func silOutcome(t *testing.T, a Asset, vulns []Vuln, have map[string]bool) map[string]string {
	t.Helper()
	res := MatchAsset(a, vulns, have, silNow)
	out := map[string]string{}
	for _, v := range vulns {
		out[v.CVE] = "-"
	}
	for _, u := range res.Silenced {
		out[u.CVE] = "ruled out " + string(silCause(t, a, vulns, u.CVE))
	}
	for _, u := range res.Unchecked {
		r := string(u.Reason)
		if u.undecided != nil {
			r = u.undecided.Reason
		}
		out[u.CVE] = "asked " + r
	}
	for _, n := range res.NeedVersion {
		for _, c := range n.CVEs {
			out[c] = "need"
		}
	}
	for _, m := range slices.Concat(res.New, res.Existing) {
		out[m.CVE] = "finding"
	}
	for _, m := range res.NotAffected {
		out[m.CVE] = "proof"
	}
	return out
}

// silCause is the cause the gate step of the rule that ruled cve out names, as every pass records it (shadowGate).
func silCause(t *testing.T, a Asset, vulns []Vuln, cve string) GateCause {
	t.Helper()
	i := slices.IndexFunc(vulns, func(v Vuln) bool { return v.CVE == cve })
	dm := newDevMatch(a, vulns[i:i+1], silNow)
	dm.shadowGate()
	for _, o := range dm.read(0).outs {
		if silenceStep(o.gate) {
			return o.gate.stop
		}
	}
	t.Fatalf("%s: ruled out with no gate step", cve)
	return ""
}

// silCase is one (row, CVE) pair and what the match must say of it.
type silCase struct {
	name string
	os   string
	sw   Software
	v    Vuln
	want string
}

// silRun runs every case as written and again with the product renamed to a made-up one (acme: the same record shapes, nothing the
// catalogue or a hand rule knows), each on a device of its own.
func silRun(t *testing.T, cases []silCase, acme func(silCase) silCase) {
	t.Helper()
	for _, c := range cases {
		for _, run := range []silCase{c, acme(c)} {
			if run.name == "" {
				continue
			}
			a := Asset{ID: "d-1", Name: "host-01", OS: run.os, AgentOS: run.os, Software: []Software{run.sw}}
			got := silOutcome(t, a, []Vuln{run.v}, nil)[run.v.CVE]
			t.Logf("%s: %s", run.name, got)
			if got != run.want {
				t.Errorf("%s: %q, want %q", run.name, got, run.want)
			}
		}
	}
}

const (
	silUbuntu = "Ubuntu 26.04 LTS"
	silDebian = "Debian GNU/Linux 13 (trixie)"
	silRocky  = "Rocky Linux 9.2 (Blue Onyx)"
	silWin    = "Microsoft Windows 11 Pro"
)

// silFresh is v as a box whose Ubuntu and Debian data is on and fresh, with rows of these releases, reads it.
func silFresh(v Vuln) Vuln {
	v.DistroOn = map[string]bool{"ubuntu": true, "debian": true, DistroRHEL: true}
	v.DistroFresh = map[string][]string{"ubuntu": {"14.04", "16.04", "18.04", "20.04", "22.04", "24.04", "26.04"}, "debian": {"11", "12", "13"}}
	return v
}

func silPkg(id, vendor, product, version, full, source string, keys ...string) Software {
	return Software{ID: id, Display: product, Vendor: vendor, Product: product, Version: version, Source: "agent", Packaged: true,
		PkgVersion: full, PkgSource: source, KevKeys: keys}
}

func silRow(distro, release, pkg, status, fixed string) DistroFix {
	return DistroFix{Distro: distro, Release: release, Package: pkg, Status: status, Fixed: fixed}
}

func silKEV(cve, vendor, product string, rows []DistroFix, aff ...Affected) Vuln {
	return silFresh(Vuln{CVE: cve, Vendor: vendor, Product: product, Source: "cisa-kev", NVDAnswered: true, Origin: RangeNVD,
		DateAdded: time.Date(2023, 6, 1, 0, 0, 0, 0, time.UTC), Published: time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC), Affected: aff, Distro: rows,
		RequiredAction: "Apply updates per vendor instructions."})
}

// The distribution's data decides its own build alone (INV-14): a CVE its fresh data lists for no build of the device's release is
// not matched, exploited or not, and NVD's upstream ranges never raise a finding on such a build. Silence decides nothing while the
// data is stale, holds no row of the release, or lists only other packages (the package may be named otherwise); a triage waits; the
// Red Hat family's data (fixed rows only) keeps asking. Every case runs again on a made-up package of the same shape.
func TestSilence_ADistributionsDataThatNeverListsTheCVEForTheRelease(t *testing.T) {
	t.Parallel()
	kernel := silPkg("s-kernel", "Linux", "Kernel", "7.0.0", "7.0.0-44.44", "linux-signed", "linux|kernel")
	ssl := silPkg("s-ssl", "OpenSSL", "OpenSSL", "3.5.5", "3.5.5-1ubuntu2", "openssl", "openssl|openssl")
	ssh := silPkg("s-ssh", "OpenBSD", "OpenSSH", "10.2p1", "1:10.2p1-2ubuntu1", "openssh")
	debSSL := silPkg("s-dssl", "OpenSSL", "OpenSSL", "3.5.1", "3.5.1-1+deb13u1", "openssl", "openssl|openssl")
	rockySSL := silPkg("s-rssl", "OpenSSL", "OpenSSL", "3.0.7", "1:3.0.7-27.el9", "openssl", "openssl|openssl")
	const kernelCPE, sslCPE, sshCPE = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
		"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
	rng := func(cpe, start, end string) Affected {
		return Affected{CPE: cpe, Range: VersionRange{StartIncl: start, EndExcl: end}}
	}
	ubuntu := func(release, pkg, status, fixed string) DistroFix {
		return silRow("ubuntu", release, pkg, status, fixed)
	}
	rds := silKEV("CVE-2010-3904", "Linux", "Kernel", []DistroFix{ubuntu("10.04", "linux", "fixed", "2.6.32-25.45")}, rng(kernelCPE, "2.6.30", "2.6.36"))
	dirtyPipe := silKEV("CVE-2022-0847", "Linux", "Kernel", []DistroFix{ubuntu("18.04", "linux", "not_affected", ""), ubuntu("20.04", "linux", "fixed", "5.13.0-35.40")},
		rng(kernelCPE, "5.8", "5.10.102"))
	heartbleed := silKEV("CVE-2014-0160", "OpenSSL", "OpenSSL", []DistroFix{ubuntu("12.04", "openssl", "fixed", "1.0.1-4ubuntu5.12"), ubuntu("13.10", "openssl", "fixed", "1.0.1e-3ubuntu1.2")},
		rng(sslCPE, "1.0.1", "1.0.1g"))
	terrapin := silFresh(Vuln{CVE: "CVE-2023-48795", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{CPE: sshCPE, Range: VersionRange{EndExcl: "9.6"}}},
		Distro: []DistroFix{ubuntu("14.04", "openssh", "fixed", "1:6.6p1-2ubuntu2.13+esm2"), ubuntu("20.04", "openssh", "fixed", "1:8.2p1-4ubuntu0.10"),
			ubuntu("24.04", "openssh", "fixed", "1:9.6p1-3ubuntu13"), ubuntu("26.04", "libssh2", "open", "")},
		Signalled: true}) // a public exploit keeps it inside the window
	triage := silKEV("CVE-2026-71101", "Linux", "Kernel", []DistroFix{ubuntu("26.04", "linux", distroTriage, "")}, rng(kernelCPE, "6.0", "7.1"))
	triage.Source, triage.Vendor, triage.Product, triage.RequiredAction = "", "", "", "" // on no list
	stale, newRelease := rds, rds
	stale.CVE, newRelease.CVE = "CVE-2010-3905", "CVE-2010-3906"
	stale.DistroFresh = nil                                           // ubuntu-vex's last good pull six days ago (feeds' DistroFresh)
	newRelease.DistroFresh = map[string][]string{"ubuntu": {"24.04"}} // the feed holds no row of 26.04 yet
	otherPkgs := silFresh(Vuln{CVE: "CVE-2026-61002", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "3.0", "3.6")},
		Distro: []DistroFix{ubuntu("26.04", "openssl-legacy", "fixed", "1.0-1ubuntu1")}})
	inRange := silKEV("CVE-2026-61003", "OpenSSL", "OpenSSL", []DistroFix{ubuntu("24.04", "openssl", "fixed", "3.0.13-0ubuntu3.6")}, rng(sslCPE, "3.0", "3.6"))
	inRangeStale := inRange
	inRangeStale.CVE, inRangeStale.DistroFresh = "CVE-2026-61004", nil
	debian := silFresh(Vuln{CVE: "CVE-2014-3566", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "1.0.1", "1.0.1j")},
		Distro: []DistroFix{silRow("debian", "11", "openssl", "fixed", "1.1.1n-0+deb11u5")}, Signalled: true})
	rocky := silFresh(Vuln{CVE: "CVE-2026-61005", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "3.0", "3.6")}, Signalled: true})
	// a build left from 24.04 after the upgrade: 24.04's rows are about it, so their silence on 26.04 says nothing
	leftover := silPkg("s-left", "Acme", "Gadget", "1.2.0", "1.2.0-0ubuntu0.24.04.1", "acme-gadget")
	leftoverCVE := silFresh(Vuln{CVE: "CVE-2026-61006", NVDAnswered: true, Origin: RangeNVD, Signalled: true,
		Affected: []Affected{rng("cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*", "1.0", "1.3")},
		Distro:   []DistroFix{ubuntu("24.04", "acme-gadget", "fixed", "1.2.0-0ubuntu0.24.04.2")}})
	cases := []silCase{
		{"Kernel 7.0.0 on Ubuntu 26.04, CVE-2010-3904 (exploited, Ubuntu lists 10.04 only)", silUbuntu, kernel, rds, "ruled out distro_unlisted"},
		{"Kernel 7.0.0, CVE-2022-0847 (rows of 18.04 and 20.04 only)", silUbuntu, kernel, dirtyPipe, "ruled out distro_unlisted"},
		{"OpenSSL 3.5.5 of Ubuntu, CVE-2014-0160", silUbuntu, ssl, heartbleed, "ruled out distro_unlisted"},
		{"OpenSSH 10.2p1, CVE-2023-48795 (openssh listed in 14.04 to 24.04, libssh2 only in 26.04)", silUbuntu, ssh, terrapin, "ruled out distro_unlisted"},
		{"Ubuntu still triaging the CVE for the package and release", silUbuntu, kernel, triage, "asked distro_triage"},
		{"the Ubuntu data is stale", silUbuntu, kernel, stale, "asked distro_other_releases"},
		{"the Ubuntu data holds no row of 26.04", silUbuntu, kernel, newRelease, "asked distro_other_releases"},
		{"only another package listed in the release, this one in none", silUbuntu, ssl, otherPkgs, "asked distro_other_packages"},
		{"an exploited CVE whose NVD range covers the Ubuntu build, Ubuntu lists 24.04 only", silUbuntu, ssl, inRange, "ruled out distro_unlisted"},
		{"the same with stale data: asked, never NVD's finding", silUbuntu, ssl, inRangeStale, "asked distro_other_releases"},
		{"Debian 13's OpenSSL, a CVE Debian lists for 11 only", silDebian, debSSL, debian, "ruled out distro_unlisted"},
		{"Rocky Linux 9: the fixed-only data's silence asks", silRocky, rockySSL, rocky, "asked distro_not_listed"},
		{"a build left from 24.04 on 26.04, a CVE Ubuntu lists for 24.04 only", silUbuntu, leftover, leftoverCVE, "asked distro_other_releases"},
	}
	acme := []silName{
		{"Linux", "Kernel", "linux", "linux-signed", "cpe:2.3:o:linux:linux_kernel", "Acme", "Acme Kernel", "acme-kernel", "acme-kernel", "cpe:2.3:a:acme:acme_kernel"},
		{"OpenSSL", "OpenSSL", "openssl", "openssl", "cpe:2.3:a:openssl:openssl", "Acme", "Acme TLS", "acme-tls", "acme-tls", "cpe:2.3:a:acme:acme_tls"},
		{"OpenBSD", "OpenSSH", "openssh", "openssh", "cpe:2.3:a:openbsd:openssh", "Acme", "Acme Shell", "acme-shell", "acme-shell", "cpe:2.3:a:acme:acme_shell"},
	}
	silRun(t, cases, func(c silCase) silCase { return silRename(c, acme) })

	// the upstream OpenSSL of the same release on Windows is judged by NVD's ranges as before
	win := Asset{ID: "w-1", Name: "pc-01", OS: silWin, AgentOS: silWin, Software: []Software{{ID: "s-wssl", Display: "OpenSSL", Vendor: "OpenSSL",
		Product: "OpenSSL", Version: "1.0.1f", Source: "agent", KevKeys: []string{"openssl|openssl"}}}}
	if got := silOutcome(t, win, []Vuln{heartbleed}, nil)["CVE-2014-0160"]; got != "finding" {
		t.Errorf("OpenSSL 1.0.1f on Windows, CVE-2014-0160: %q, want NVD's finding", got)
	}
	// the sentence says which data, which release and which build
	res := MatchAsset(Asset{ID: "u-1", Name: "web-01", OS: silUbuntu, AgentOS: silUbuntu, Software: []Software{kernel}}, []Vuln{rds},
		map[string]bool{"CVE-2010-3904": true}, silNow)
	if len(res.Unlisted) != 1 || !strings.Contains(res.Unlisted[0].Evidence.Summary,
		"The Ubuntu security data Vedette keeps has no entry for CVE-2010-3904 on Ubuntu 26.04 (it lists linux in other releases only); Ubuntu tracks a CVE for every release it affects") {
		t.Errorf("the sentence: %+v", res.Unlisted)
	}
}

// silName renames one product: its vendor, product, the distribution's source package and the installed package's source, and the
// CPE prefix its rows name it by.
type silName struct {
	vendor, product, pkg, src, cpe           string
	toVendor, toProduct, toPkg, toSrc, toCPE string
}

// silRename is c with the product renamed by the first of names that names it: the row's names, package, release mark and keys, the
// entry's names, rows and the distribution's rows of the package. A case of no product of names is left out.
func silRename(c silCase, names []silName) silCase {
	i := slices.IndexFunc(names, func(n silName) bool { return n.vendor == c.sw.Vendor && n.product == c.sw.Product })
	if i < 0 {
		return silCase{}
	}
	n := names[i]
	c.name = "made-up: " + c.name
	s := c.sw
	s.ID, s.Display, s.Vendor, s.Product = s.ID+"-acme", n.toProduct, n.toVendor, n.toProduct
	if s.PkgSource == n.src {
		s.PkgSource = n.toSrc
	}
	if strings.HasSuffix(s.PkgVersion, "-44.44") { // a kernel's ABI revision: the made-up package carries Ubuntu's own mark instead
		s.PkgVersion = strings.TrimSuffix(s.PkgVersion, "-44.44") + "-44ubuntu1"
	}
	if len(s.KevKeys) > 0 {
		s.KevKeys = []string{strings.ToLower(n.toVendor + "|" + n.toProduct)}
	}
	c.sw = s
	v := c.v
	if v.Vendor != "" {
		v.Vendor, v.Product = n.toVendor, n.toProduct
	}
	v.Affected = slices.Clone(v.Affected)
	for i := range v.Affected {
		v.Affected[i].CPE = strings.Replace(v.Affected[i].CPE, n.cpe, n.toCPE, 1)
	}
	v.Distro = slices.Clone(v.Distro)
	for i := range v.Distro {
		if v.Distro[i].Package == n.pkg {
			v.Distro[i].Package = n.toPkg
		} else if rest, ok := strings.CutPrefix(v.Distro[i].Package, n.pkg+"-"); ok {
			v.Distro[i].Package = n.toPkg + "-" + rest
		}
	}
	c.v = v
	return c
}

// silExact is one exact row per CPE, of a record the product's own vendor assigned when vendor is true.
func silExact(vendor bool, cpes ...string) []Affected {
	var out []Affected
	for _, c := range cpes {
		out = append(out, Affected{CPE: c, VendorCNA: vendor})
	}
	return out
}

// silCVE is an entry on no exploited list with rows aff, published in the window; refs: a reference tagged as the vendor's fix.
func silCVE(cve string, refs bool, aff ...Affected) Vuln {
	return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Affected: aff, FixRefs: refs, Published: silNow.AddDate(0, -2, 0)}
}

// silProgram is a program an agent reports on Windows.
func silProgram(id, display, vendor, product, version string, keys ...string) Software {
	return Software{ID: id, Display: display, Vendor: vendor, Product: product, Version: version, Source: "agent", KevKeys: keys}
}

// An upstream product's version later than every version the CVE states affected, a fix of it known, is not matched, exploited or not
// (INV-14y): Java 8 Update 491 past rows of Java 1.4.2, 5 and 6; Temurin 21 past Java 6 to 8; ESXi 8.0.3 past 6.0 to 6.7; .NET 6 past
// .NET Core 2.1 and 3.1. It stays asked when no fix is known (a third party's "up to (including)" with references to an exploit only),
// when a listed bound is at or above the version (an older branch, a version between listed lines, a later release of its own line),
// when a row is open, when the version is a pre-release, and when the version does not order against a row in the product's scheme.
// Every real case runs again on a made-up product with the same rows.
func TestSilence_AVersionPastEveryAffectedOneWithAFixKnown(t *testing.T) {
	t.Parallel()
	java := silProgram("s-java", "Java 8 Update 491", "Oracle", "Java SE", "8.0.4910.10", "oracle|java se")
	temurin := silProgram("s-tem", "Eclipse Temurin JDK with Hotspot 21.0.7 (x64)", "Eclipse Adoptium", "Temurin", "21.0.7", "oracle|java se")
	esxi := silProgram("s-esxi", "VMware ESXi", "VMware", "ESXi", "8.0.3")
	dotnet := silProgram("s-net", "Microsoft .NET Core Runtime 6.0.25", "Microsoft", ".NET Core", "6.0.25")
	ffmpeg := silProgram("s-ff", "FFmpeg", "FFmpeg", "FFmpeg", "9.1")
	rsfx := silProgram("s-rsfx", "Microsoft SQL Server RsFx Driver", "Microsoft", "SQL Server", "16.0.1000.6", "microsoft|sql server")
	acme := func(ver string) Software { return silProgram("s-acme", "Acme Runtime", "Acme", "Runtime", ver) }
	const ac = "cpe:2.3:a:acme:runtime:"
	java2010 := silCVE("CVE-2010-0840", true, silExact(true, "cpe:2.3:a:oracle:jre:1.4.2_25:*:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.5.0:update23:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jre:1.6.0:update18:*:*:*:*:*:*")...)
	java2010.Vendor, java2010.Product, java2010.Source = "Oracle", "Java Runtime Environment (JRE)", "cisa-kev"
	java2016 := silCVE("CVE-2016-3427", true, silExact(true, "cpe:2.3:a:oracle:jdk:1.6.0:update113:*:*:*:*:*:*", "cpe:2.3:a:oracle:jdk:1.7.0:update99:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jdk:1.8.0:update77:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.6.0:update113:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.7.0:update99:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jre:1.8.0:update77:*:*:*:*:*:*")...)
	slp := silCVE("CVE-2019-5544", true, silExact(true, "cpe:2.3:o:vmware:esxi:6.0:-:*:*:*:*:*:*", "cpe:2.3:o:vmware:esxi:6.5:-:*:*:*:*:*:*",
		"cpe:2.3:o:vmware:esxi:6.7:-:*:*:*:*:*:*")...)
	dataset := silCVE("CVE-2020-1147", false, silExact(false, "cpe:2.3:a:microsoft:.net_core:2.1:*:*:*:*:*:*:*", "cpe:2.3:a:microsoft:.net_core:3.1:*:*:*:*:*:*:*")...)
	dataset.Vendor, dataset.Product, dataset.Source, dataset.RequiredAction = "Microsoft", ".NET Core", "cisa-kev", "Apply updates per vendor instructions."
	dotnet.KevKeys = []string{"microsoft|.net core"}
	ffmpegCVE := silCVE("CVE-2026-30997", false, Affected{CPE: "cpe:2.3:a:ffmpeg:ffmpeg:*:*:*:*:*:*:*:*", Range: VersionRange{EndIncl: "8.0.1"}})
	branches := silCVE("CVE-2026-26130", true, Affected{CPE: "cpe:2.3:a:microsoft:.net_core:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "8.0.0", EndExcl: "8.0.33"}, VendorCNA: true},
		Affected{CPE: "cpe:2.3:a:microsoft:.net_core:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "9.0.0", EndExcl: "9.0.22"}, VendorCNA: true})
	mscomctl := silCVE("CVE-2012-1856", true, silExact(true, "cpe:2.3:a:microsoft:sql_server:2005:sp4:*:*:*:*:*:*", "cpe:2.3:a:microsoft:sql_server:2008:sp3:*:*:*:*:*:*",
		"cpe:2.3:a:microsoft:sql_server:2012:sp1:*:*:*:*:*:*")...)
	mscomctl.Vendor, mscomctl.Product, mscomctl.Source = "Microsoft", "SQL Server", "cisa-kev"
	refsOnly := func(v Vuln) Vuln { v.FixRefs, v.RequiredAction = false, ""; return v }
	for _, tc := range []struct {
		name string
		sw   Software
		v    Vuln
		want string
	}{
		{"Java 8 Update 491, CVE-2010-0840 (Oracle's record, a patch reference)", java, java2010, "ruled out line_after_fix"},
		{"made-up: the same rows", acme("8.0.4910.10"), silCVE("CVE-2026-80001", true, silExact(true, ac+"1.4.2:*:*:*:*:*:*:*", ac+"1.5.0:update23:*:*:*:*:*:*", ac+"1.6.0:update18:*:*:*:*:*:*")...), "ruled out line_after_fix"},
		{"Temurin 21.0.7, CVE-2016-3427 (Java 6 to 8)", temurin, java2016, "ruled out line_after_fix"},
		{"made-up: 21.0.7 past 1.6 to 1.8", acme("21.0.7"), silCVE("CVE-2026-80002", true, silExact(true, ac+"1.6.0:*:*:*:*:*:*:*", ac+"1.7.0:*:*:*:*:*:*:*", ac+"1.8.0:*:*:*:*:*:*:*")...), "ruled out line_after_fix"},
		{"ESXi 8.0.3, CVE-2019-5544 (6.0, 6.5, 6.7)", esxi, slp, "ruled out line_after_fix"},
		{"made-up: 8.0.3 past 6.0, 6.5, 6.7", acme("8.0.3"), silCVE("CVE-2026-80003", true, silExact(true, ac+"6.0:-:*:*:*:*:*:*", ac+"6.5:-:*:*:*:*:*:*", ac+"6.7:-:*:*:*:*:*:*")...), "ruled out line_after_fix"},
		{".NET 6.0.25, CVE-2020-1147 (.NET Core 2.1 and 3.1, the exploited list says apply updates)", dotnet, dataset, "ruled out line_after_fix"},
		{"made-up: past 2.1 and 3.1, the list says apply updates", silProgram("s-acme", "Acme Runtime", "Acme", "Runtime", "6.0.25", "acme|runtime"), func() Vuln {
			v := silCVE("CVE-2026-80004", false, silExact(false, ac+"2.1:*:*:*:*:*:*:*", ac+"3.1:*:*:*:*:*:*:*")...)
			v.Vendor, v.Product, v.Source, v.RequiredAction = "Acme", "Runtime", "cisa-kev", "Apply updates per vendor instructions."
			return v
		}(), "ruled out line_after_fix"},
		{"SQL Server 2022 past SQL Server 2005 to 2012 (the scheme reads a release name as its major)", rsfx, mscomctl, "ruled out line_after_fix"},
		// stays asked
		// NVD's "up to (including) 8.0.1" already decides 9.1 as before: no question, and the rule takes nothing from it
		{"FFmpeg 9.1, CVE-2026-30997 (NVD's last affected release)", ffmpeg, ffmpegCVE, "-"},
		{"FFmpeg 9.1, a third party's record listing the build it tested, no fix stated", ffmpeg, silCVE("CVE-2026-30998", false,
			silExact(false, "cpe:2.3:a:ffmpeg:ffmpeg:8.0.1:*:*:*:*:*:*:*")...), "asked third_party_tested_build"},
		{"made-up: a third party's tested build, no fix stated", acme("9.1"), silCVE("CVE-2026-80005", false, silExact(false, ac+"8.0.1:*:*:*:*:*:*:*")...), "asked third_party_tested_build"},
		{".NET 6.0.25, a CVE of the 8 and 9 branches only (an older branch)", dotnet, branches, "asked ranges_start_at_branch_only"},
		{"made-up: 6.0.25 below branches 8 and 9", acme("6.0.25"), silCVE("CVE-2026-80006", true, Affected{CPE: ac + "*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "8.0.0", EndExcl: "8.0.33"}, VendorCNA: true},
			Affected{CPE: ac + "*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "9.0.0", EndExcl: "9.0.22"}, VendorCNA: true}), "asked ranges_start_at_branch_only"},
		{"made-up: a version between listed lines (6.0 and 9.0, the device 8.0)", acme("8.0"), silCVE("CVE-2026-80007", true, silExact(true, ac+"6.0:*:*:*:*:*:*:*", ac+"9.0:*:*:*:*:*:*:*")...), "asked exact_releases_only"},
		{"made-up: an open row beside an older exact one", acme("2.0"), silCVE("CVE-2026-80008", true, Affected{CPE: ac + "1.0:*:*:*:*:*:*:*", VendorCNA: true},
			Affected{CPE: ac + "*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "0.5"}, VendorCNA: true}), "asked ranges_do_not_decide"},
		{"made-up: a pre-release past every row", acme("160.0b1"), silCVE("CVE-2026-80009", true, silExact(true, ac+"140.0:*:*:*:*:*:*:*", ac+"150.0:*:*:*:*:*:*:*")...), "asked exact_releases_only"},
		{"made-up: the plain release past every row", acme("160.0"), silCVE("CVE-2026-80010", true, silExact(true, ac+"140.0:*:*:*:*:*:*:*", ac+"150.0:*:*:*:*:*:*:*")...), "ruled out line_after_fix"},
		{"made-up: a later release of its own line is listed", acme("3.5.5"), silCVE("CVE-2026-80011", true, silExact(true, ac+"2.0:*:*:*:*:*:*:*", ac+"3.5.6:*:*:*:*:*:*:*")...), "asked exact_releases_only"},
		{"made-up: a release named by its year does not order against the build (scheme mismatch)", acme("16.0.1000.6"), silCVE("CVE-2026-80012", true, silExact(true, ac+"2012:*:*:*:*:*:*:*")...), "asked exact_releases_only"},
		{"Java 8 Update 491, CVE-2010-0840 without a fix reference", java, refsOnly(java2010), "asked exact_releases_only"},
		{"made-up: no fix reference", acme("8.0.4910.10"), silCVE("CVE-2026-80013", false, silExact(true, ac+"1.4.2:*:*:*:*:*:*:*", ac+"1.6.0:*:*:*:*:*:*:*")...), "asked exact_releases_only"},
		{"made-up: a fix reference on a third party's record", acme("8.0.4910.10"), silCVE("CVE-2026-80014", true, silExact(false, ac+"1.4.2:*:*:*:*:*:*:*", ac+"1.6.0:*:*:*:*:*:*:*")...), "asked third_party_tested_build"},
	} {
		a := Asset{ID: "w-1", Name: "pc-07", OS: silWin, AgentOS: silWin, Software: []Software{tc.sw}}
		got := silOutcome(t, a, []Vuln{tc.v}, nil)[tc.v.CVE]
		t.Logf("%s: %s", tc.name, got)
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// silWorld is one device of a service under test, matched pass after pass.
type silWorld struct {
	e   *env
	dev Asset
}

func newSilWorld(t *testing.T, os string, sw Software) *silWorld {
	t.Helper()
	e := newEnv(t)
	e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "host-01", Hostname: ptr("host-01"), IP: "192.0.2.31", Kind: "server", Approved: true}
	return &silWorld{e: e, dev: Asset{ID: "a-1", Name: "host-01", OS: os, AgentOS: os, Software: []Software{sw}}}
}

// pass matches the device against v and returns its findings and questions.
func (w *silWorld) pass(t *testing.T, v Vuln) ([]Finding, []Question) {
	t.Helper()
	w.e.advance(time.Hour)
	w.dev.Software[0].SeenAt = *w.e.clock
	if _, err := w.e.svc.UpsertFromMatch(t.Context(), w.dev, []Vuln{v}); err != nil {
		t.Fatal(err)
	}
	fs, err := w.e.svc.Findings(t.Context(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	qs, err := questionsOf(t.Context(), w.e.db.Reader(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	return fs, qs
}

// None of the rules of what the match no longer opens closes anything (M-3a): an open finding of a pair a rule now rules out stays
// open and detected, held with the rule's cause and words that do not wait for the data; it is not closed as outside the reporting
// window either. No question opens for the pair.
func TestSilence_AnOpenFindingOfARuledOutPairIsHeldNeverClosed(t *testing.T) {
	t.Parallel()
	widget := silPkg("s-1", "Acme", "Widget", "2.0", "2.0-1ubuntu3", "acme-widget", "acme|widget")
	const cpe = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
	program := silProgram("s-1", "Acme Runtime", "Acme", "Runtime", "8.0.3", "acme|runtime")
	listed := func(v Vuln) Vuln {
		v.Vendor, v.Product, v.Source = "Acme", "Widget", "cisa-kev"
		return v
	}
	for _, tc := range []struct {
		name          string
		os            string
		sw            Software
		before, after Vuln
		cause         GateCause
	}{
		{"the distribution's data stops listing the CVE for the release", silUbuntu, widget,
			listed(silFresh(Vuln{CVE: "CVE-2026-62001", NVDAnswered: true, Distro: []DistroFix{silRow("ubuntu", "26.04", "acme-widget", "open", "")}})),
			listed(silFresh(Vuln{CVE: "CVE-2026-62001", NVDAnswered: true, Distro: []DistroFix{silRow("ubuntu", "24.04", "acme-widget", "fixed", "1.9-1ubuntu0.1")}})),
			CauseDistroUnlisted},
		{"the record now lists only older releases, with the vendor's fix", "", program,
			func() Vuln {
				v := silCVE("CVE-2026-62002", true, silExact(true, "cpe:2.3:a:acme:runtime:8.0.3:*:*:*:*:*:*:*")...)
				v.Vendor, v.Product, v.Source = "Acme", "Runtime", "cisa-kev"
				return v
			}(),
			func() Vuln {
				v := silCVE("CVE-2026-62002", true, silExact(true, "cpe:2.3:a:acme:runtime:6.5:*:*:*:*:*:*:*", "cpe:2.3:a:acme:runtime:6.7:*:*:*:*:*:*:*")...)
				v.Vendor, v.Product, v.Source = "Acme", "Runtime", "cisa-kev"
				return v
			}(),
			CauseLineAfterFix},
		{"the latest evidence of exploitation turns eleven years old", "", silProgram("s-1", "Acme Widget", "Acme", "Widget", "2.0", "acme|widget"),
			listed(Vuln{CVE: "CVE-2015-62003", NVDAnswered: true, Affected: []Affected{{CPE: cpe, Range: VersionRange{EndExcl: "2.5"}}}, EvidenceAt: silNow.AddDate(-9, 0, 0)}),
			listed(Vuln{CVE: "CVE-2015-62003", NVDAnswered: true, Affected: []Affected{{CPE: cpe, Range: VersionRange{EndExcl: "2.5"}}}, EvidenceAt: silNow.AddDate(-11, 0, 0)}),
			CauseEvidenceAged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSilWorld(t, tc.os, tc.sw)
			fs, _ := w.pass(t, tc.before)
			if len(fs) != 1 || fs[0].State != StateOpen || !fs[0].Detected {
				t.Fatalf("setup: want one open finding, got %+v", fs)
			}
			fs, qs := w.pass(t, tc.after)
			if len(fs) != 1 || fs[0].State != StateOpen || !fs[0].Detected || fs[0].held() != tc.cause || w.e.heldEvents(t, fs[0].ID) != 1 {
				t.Fatalf("ruled out: want open, detected, held by %s with one held event; got %+v (held %q, %d events)", tc.cause, fs, fs[0].held(),
					w.e.heldEvents(t, fs[0].ID))
			}
			if slices.ContainsFunc(qs, func(q Question) bool { return q.CVE == tc.after.CVE }) {
				t.Errorf("a question of the ruled-out pair: %+v", qs)
			}
			if fs, _ := w.pass(t, tc.after); fs[0].State != StateOpen || fs[0].held() != tc.cause || w.e.heldEvents(t, fs[0].ID) != 1 {
				t.Errorf("the next pass: %+v, want still held, no new event", fs[0])
			}
			if h := HeldWords(tc.cause); strings.Contains(h, "until the data decides") || !strings.Contains(h, "until you handle it") {
				t.Errorf("held words %q", h)
			}
		})
	}
}

// A person's answer to a question survives the rules: .NET 10.0.1 answered not affected for CVE-2020-1147 (listed for .NET Core 2.1
// and 3.1) keeps its question, its answer and who gave it, and stays in the answered list, when a later pass knows the vendor's fix
// and rules the pair out. An unanswered question of such a pair goes.
func TestSilence_APersonsAnswerHolds(t *testing.T) {
	t.Parallel()
	dotnet := silProgram("s-1", "Microsoft .NET Runtime - 10.0.1 (x64)", "Microsoft", ".NET Core", "10.0.1")
	before := silCVE("CVE-2020-1147", false, silExact(true, "cpe:2.3:a:microsoft:.net_core:2.1:*:*:*:*:*:*:*", "cpe:2.3:a:microsoft:.net_core:3.1:*:*:*:*:*:*:*")...)
	after := before
	after.FixRefs = true
	for _, answered := range []bool{true, false} {
		w := newSilWorld(t, silWin, dotnet)
		_, qs := w.pass(t, before)
		i := slices.IndexFunc(qs, func(q Question) bool { return q.CVE == before.CVE })
		if i < 0 {
			t.Fatalf("setup: no question %+v", qs)
		}
		if answered {
			if _, err := w.e.svc.AnswerQuestion(t.Context(), qs[i].ID, AnswerNotAffected, "the vendor lists .NET Core 2.1 and 3.1 only", "ana@example.com"); err != nil {
				t.Fatal(err)
			}
		}
		_, qs = w.pass(t, after)
		j := slices.IndexFunc(qs, func(q Question) bool { return q.CVE == before.CVE })
		if !answered {
			if j >= 0 {
				t.Errorf("an unanswered question of a ruled-out pair stays: %+v", qs[j])
			}
			continue
		}
		if j < 0 || qs[j].ID != qs[i].ID || qs[j].Answer != AnswerNotAffected || qs[j].AnsweredBy != "ana@example.com" {
			t.Fatalf("the answered question after the rule: %+v", qs)
		}
		list, err := w.e.svc.Answered(t.Context(), "", Page{Limit: PageMax})
		if err != nil || len(list.Items) != 1 || list.Items[0].By != "ana@example.com" {
			t.Fatalf("the answered list: %+v %v", list, err)
		}
		if n := w.e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.question_answered' AND detail LIKE '%the vendor lists .NET Core 2.1 and 3.1 only%'`); n != 1 {
			t.Errorf("the answer's note: %d audit rows", n)
		}
	}
}

// The pairs a distribution states it is still triaging wait in one group per (distribution, release) (P-11): the CVEs once each, the
// exploited ones among them, the devices, and the packages with the most of them; a pair the distribution never lists for the release
// is in no group.
func TestSilence_TriageWaitsByDistributionAndRelease(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	kernel := silPkg("s-k", "Linux", "Kernel", "7.0.0", "7.0.0-44.44", "linux-signed", "linux|kernel")
	busybox := silPkg("s-b", "BusyBox", "BusyBox", "1.37.0", "1:1.37.0-6ubuntu1", "busybox")
	var vulns []Vuln
	triage := func(cve, pkg string, exploited bool) {
		v := silFresh(Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Distro: []DistroFix{silRow("ubuntu", "26.04", pkg, distroTriage, "")}})
		if exploited {
			v.Vendor, v.Product, v.Source = "Linux", "Kernel", "cisa-kev"
		}
		vulns = append(vulns, v)
	}
	triage("CVE-2026-63001", "linux", true)
	triage("CVE-2026-63002", "linux", false)
	triage("CVE-2026-63003", "busybox", false)
	vulns = append(vulns, silKEV("CVE-2010-3904", "Linux", "Kernel", []DistroFix{silRow("ubuntu", "10.04", "linux", "fixed", "2.6.32-25.45")}))
	e.feeds.vulns = slices.DeleteFunc(slices.Clone(vulns), func(v Vuln) bool { return !v.listed() }) // the exploited list the possible list reads
	for _, id := range []string{"u-1", "u-2"} {
		e.inv.assets[id] = AssetView{ID: id, Name: id, Hostname: ptr(id), IP: "192.0.2.40", Kind: "server", Approved: true}
		a := Asset{ID: id, Name: id, OS: silUbuntu, AgentOS: silUbuntu, Software: []Software{kernel, busybox}}
		if _, err := e.svc.UpsertFromMatch(t.Context(), a, vulns); err != nil {
			t.Fatal(err)
		}
	}
	list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	want := []DistroWaiting{{Distribution: "Ubuntu", Release: "26.04", Count: 3, Exploited: 1, DeviceCount: 2,
		Packages: []DistroWaitingPackage{{Name: "linux", Count: 2}, {Name: "busybox", Count: 1}}, PackagesTotal: 2}}
	if got := list.Counts.DistroWaiting; len(got) != 1 || got[0].Distribution != want[0].Distribution || got[0].Release != want[0].Release ||
		got[0].Count != 3 || got[0].Exploited != 1 || got[0].DeviceCount != 2 || got[0].PackagesTotal != 2 || !slices.Equal(got[0].Packages, want[0].Packages) {
		t.Fatalf("distro_waiting %+v, want %+v", got, want)
	}
	if list.Counts.DistroPending != 6 || list.Counts.DistroPendingExploited != 2 {
		t.Errorf("distro_pending %d (%d exploited), want 6 (2): the triage rows of both devices", list.Counts.DistroPending, list.Counts.DistroPendingExploited)
	}
}

// An exploited CVE, or one with a public exploit, is compared only while its latest evidence of exploitation, by the evidence's own
// date, is less than ten years old (INV-14z): past that it opens no finding and no question, on any row. With no dated evidence it is
// never aged. Every case runs on a real product and a made-up one.
func TestSilence_AnExploitedCVEWhoseEvidenceIsTenYearsOld(t *testing.T) {
	t.Parallel()
	for _, p := range []struct{ vendor, product, cpe string }{
		{"Microsoft", "SQL Server", "cpe:2.3:a:microsoft:sql_server:*:*:*:*:*:*:*:*"}, {"Acme", "Widget", "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"},
	} {
		key := strings.ToLower(p.vendor + "|" + p.product)
		v := func(cve string, at time.Time, aff ...Affected) Vuln {
			return Vuln{CVE: cve, Vendor: p.vendor, Product: p.product, Source: "cisa-kev", NVDAnswered: true, Origin: RangeNVD, Affected: aff, EvidenceAt: at,
				DateAdded: time.Date(2022, 3, 3, 0, 0, 0, 0, time.UTC), Published: time.Date(2012, 8, 14, 0, 0, 0, 0, time.UTC)}
		}
		inRange := Affected{CPE: p.cpe, Range: VersionRange{EndExcl: "20.0"}}
		vulns := []Vuln{
			v("CVE-2012-0001", silNow.AddDate(-11, 0, 0), inRange),                                                        // inside the range, evidence eleven years old
			v("CVE-2012-0002", silNow.AddDate(-9, 0, 0), inRange),                                                         // nine years old
			v("CVE-2012-0003", time.Time{}, inRange),                                                                      // no dated evidence
			v("CVE-2012-0004", silNow.AddDate(-11, 0, 0), Affected{CPE: p.cpe}),                                           // every version: a finding on the name
			v("CVE-2012-0005", silNow.AddDate(-11, 0, 0), silExact(false, p.cpe[:len(p.cpe)-15]+"2008:*:*:*:*:*:*:*")...), // a question
		}
		a := Asset{ID: "w-1", Name: "db-01", OS: silWin, AgentOS: silWin, Software: []Software{silProgram("s-1", p.product, p.vendor, p.product, "16.0.1000.6", key)}}
		got := silOutcome(t, a, vulns, nil)
		want := map[string]string{"CVE-2012-0001": "ruled out evidence_aged", "CVE-2012-0002": "finding", "CVE-2012-0003": "finding",
			"CVE-2012-0004": "ruled out evidence_aged", "CVE-2012-0005": "ruled out evidence_aged"}
		for cve, w := range want {
			if got[cve] != w {
				t.Errorf("%s %s: %q, want %q", p.product, cve, got[cve], w)
			}
		}
	}
	if evidenceAged(Vuln{EvidenceAt: silNow.AddDate(-EvidenceAge, 0, 1)}, silNow) || !evidenceAged(Vuln{EvidenceAt: silNow.AddDate(-EvidenceAge, 0, -1)}, silNow) {
		t.Error("ten years to the day")
	}
}

// The coverage counts a pair a rule ruled out as undecided under unproved with the rule's cause, never as decided and never under an
// unnamed class (M-14).
func TestSilence_TheCoverageNamesTheRule(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	kernel := silPkg("s-k", "Linux", "Kernel", "7.0.0", "7.0.0-44.44", "linux-signed", "linux|kernel")
	java := silProgram("s-j", "Java 8 Update 491", "Oracle", "Java SE", "8.0.4910.10", "oracle|java se")
	old := silProgram("s-w", "Acme Widget", "Acme", "Widget", "2.0", "acme|widget")
	rds := silKEV("CVE-2010-3904", "Linux", "Kernel", []DistroFix{silRow("ubuntu", "10.04", "linux", "fixed", "2.6.32-25.45")})
	j := silCVE("CVE-2010-0840", true, silExact(true, "cpe:2.3:a:oracle:jre:1.5.0:update23:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.6.0:update18:*:*:*:*:*:*")...)
	j.Vendor, j.Product, j.Source = "Oracle", "Java Runtime Environment (JRE)", "cisa-kev"
	aged := Vuln{CVE: "CVE-2012-0001", Vendor: "Acme", Product: "Widget", Source: "cisa-kev", NVDAnswered: true, Origin: RangeNVD, EvidenceAt: silNow.AddDate(-11, 0, 0),
		Affected: []Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.5"}}}}
	vulns := []Vuln{rds, j, aged}
	e.inv.assets, e.inv.match = map[string]AssetView{}, map[string]Asset{}
	for _, a := range []Asset{{ID: "u-1", Name: "web-01", OS: silUbuntu, AgentOS: silUbuntu, Software: []Software{kernel}},
		{ID: "w-1", Name: "pc", OS: silWin, AgentOS: silWin, Software: []Software{java, old}}} {
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Hostname: ptr(a.Name), IP: "192.0.2.10", Kind: "server", Approved: true}
		e.inv.match[a.ID] = a
	}
	e.feeds.vulns = vulns
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok {
		t.Fatalf("coverage %v %v", ok, err)
	}
	got := map[string]int{}
	for _, p := range c.Possible {
		if strings.HasPrefix(p.Cause, CoverageOther) {
			t.Errorf("unnamed %+v", p)
		}
		for _, d := range p.Details {
			got[p.Cause+"/"+d.Detail] += d.Count
		}
	}
	for _, k := range []string{"unproved/distro_unlisted", "unproved/line_after_fix", "unproved/evidence_aged"} {
		if got[k] != 1 {
			t.Errorf("%s = %d, want 1 (all: %v)", k, got[k], got)
		}
	}
	if len(c.Decided) != 0 {
		t.Errorf("decided %+v, want none", c.Decided)
	}
}
