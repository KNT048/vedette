package findings

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/productid"
)

// silNow is the day the cases are matched on.
var silNow = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

// silOutcome is what the match says about each CVE for device a: "ruled out <cause>" (a rule of what the match no longer opens:
// no question, no finding, its gate step naming the cause), "asked <undecided reason>", "need", "finding", "proof" or "-".
func silOutcome(t *testing.T, a Asset, vulns []Vuln) map[string]string {
	t.Helper()
	res := MatchAsset(a, vulns, nil, silNow)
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
	for _, m := range res.NameOnly {
		out[m.CVE] = "name only"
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
			got := silOutcome(t, a, []Vuln{run.v})[run.v.CVE]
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

// silContent is the oldest content time of the distributions' files in the cases; silPublished a CVE's publication long before it.
var (
	silContent   = silNow.Add(-2 * time.Hour)
	silPublished = time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC)
)

// silFresh is v as a box whose Ubuntu and Debian data is on and fresh reads it: every file lists these releases, and lists v's CVE for
// each release v's rows name (the rows are lines of the files) and for each release also names ("ubuntu/26.04": in a package whose rows
// the box did not keep).
func silFresh(v Vuln, also ...string) Vuln {
	v.DistroOn = map[string]bool{"ubuntu": true, "debian": true, DistroRHEL: true}
	v.DistroFresh = map[string]DistroFresh{}
	for d, rels := range map[string][]string{"ubuntu": {"14.04", "16.04", "18.04", "20.04", "22.04", "24.04", "26.04"}, "debian": {"11", "12", "13"}} {
		listed := map[string]cveset.Set{}
		for _, r := range rels {
			var keys []uint64
			if k, ok := cveset.Key(v.CVE); ok && (slices.Contains(also, d+"/"+r) ||
				slices.ContainsFunc(v.Distro, func(f DistroFix) bool { return f.Distro == d && f.Release == r })) {
				keys = append(keys, k)
			}
			listed[r] = cveset.Of(keys)
		}
		v.DistroFresh[d] = DistroFresh{Releases: rels, ContentAt: silContent, Listed: listed}
	}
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
		DateAdded: time.Date(2023, 6, 1, 0, 0, 0, 0, time.UTC), Published: silPublished, Affected: aff, Distro: rows,
		RequiredAction: "Apply updates per vendor instructions."})
}

// The distribution's data decides its own build alone (INV-14): a CVE its fresh files list for no package of the device's release is
// not matched, exploited or not, and NVD's upstream ranges never raise a finding on such a build. Silence decides nothing while the data
// is stale or while a file does not list the release; a CVE published after the files' content or on an unknown day, or one the files
// list for the release in another package, is ruled out only where the package's upstream release is past the fix (INV-14y); a triage
// keeps the pair asked; the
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
	// as reads v again with another id (and what the files list for it: also)
	as := func(v Vuln, cve string, also ...string) Vuln { v.CVE = cve; return silFresh(v, also...) }
	rds := silKEV("CVE-2010-3904", "Linux", "Kernel", []DistroFix{ubuntu("10.04", "linux", "fixed", "2.6.32-25.45")}, rng(kernelCPE, "2.6.30", "2.6.36"))
	dirtyPipe := silKEV("CVE-2022-0847", "Linux", "Kernel", []DistroFix{ubuntu("18.04", "linux", "not_affected", ""), ubuntu("20.04", "linux", "fixed", "5.13.0-35.40")},
		rng(kernelCPE, "5.8", "5.10.102"))
	heartbleed := silKEV("CVE-2014-0160", "OpenSSL", "OpenSSL", []DistroFix{ubuntu("12.04", "openssl", "fixed", "1.0.1-4ubuntu5.12"), ubuntu("13.10", "openssl", "fixed", "1.0.1e-3ubuntu1.2")},
		rng(sslCPE, "1.0.1", "1.0.1g"))
	terrapin := silFresh(Vuln{CVE: "CVE-2023-48795", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{CPE: sshCPE, Range: VersionRange{EndExcl: "9.6"}}},
		Distro: []DistroFix{ubuntu("14.04", "openssh", "fixed", "1:6.6p1-2ubuntu2.13+esm2"), ubuntu("20.04", "openssh", "fixed", "1:8.2p1-4ubuntu0.10"),
			ubuntu("24.04", "openssh", "fixed", "1:9.6p1-3ubuntu13")},
		Signalled: true, Published: silPublished}) // a public exploit keeps it inside the window
	terrapinLib := terrapin
	terrapinLib.Distro = append(slices.Clone(terrapin.Distro), ubuntu("26.04", "libssh2", "open", ""))
	terrapinLib = as(terrapinLib, "CVE-2023-48796")
	triage := silKEV("CVE-2026-71101", "Linux", "Kernel", []DistroFix{ubuntu("26.04", "linux", distroTriage, "")}, rng(kernelCPE, "6.0", "7.1"))
	triage.Source, triage.Vendor, triage.Product, triage.RequiredAction = "", "", "", "" // on no list
	stale, newRelease := as(rds, "CVE-2010-3905"), as(rds, "CVE-2010-3906")
	stale.DistroFresh = nil // ubuntu-vex's last good pull six days ago (feeds' DistroFresh)
	newRelease.DistroFresh = map[string]DistroFresh{"ubuntu": {Releases: []string{"24.04"}, ContentAt: silContent,
		Listed: map[string]cveset.Set{"24.04": {}}}} // no file lists 26.04 yet
	// a CVE published after the files' content may be in none of them yet; one whose publication day is not known decides nothing
	published, unknown := as(rds, "CVE-2026-3907"), as(rds, "CVE-2010-3909")
	published.Published, unknown.Published = silContent.Add(time.Minute), time.Time{}
	// an old CVE that came into the window (a new public exploit) or onto the CISA list since the last parse: its rows were not kept then,
	// what the whole files list for 26.04 decides
	newSignal := as(rds, "CVE-2010-3912", "ubuntu/26.04")
	newSignal.DateAdded, newSignal.Source, newSignal.Vendor, newSignal.Product, newSignal.Signalled = time.Time{}, "", "", "", true
	newSignalUnlisted := as(newSignal, "CVE-2010-3913")
	listedSince := as(rds, "CVE-2010-3908", "ubuntu/26.04")
	// a kernel left from 24.04 without its release's mark, below 24.04's fix; another release's affected or triaged word refuses nothing
	oldKernel := silPkg("s-k68", "Linux", "Kernel", "6.8.0", "6.8.0-49.49", "linux-signed", "linux|kernel")
	below := silKEV("CVE-2024-3910", "Linux", "Kernel", []DistroFix{ubuntu("24.04", "linux", "fixed", "6.8.0-60.63")}, rng(kernelCPE, "5.0", "6.9"))
	openElsewhere := silKEV("CVE-2024-3911", "Linux", "Kernel", []DistroFix{ubuntu("22.04", "linux", "open", ""), ubuntu("20.04", "linux", distroTriage, ""),
		ubuntu("24.04", "linux", "fixed", "6.8.0-60.63")}, rng(kernelCPE, "5.0", "6.9"))
	// Alpine's data lists fixes only: its silence never rules out, NVD's ranges decide as before
	apk := silPkg("s-apk", "OpenSSL", "OpenSSL", "3.5.5", "3.5.5-r0", "openssl", "openssl|openssl")
	alpineCVE := silFresh(Vuln{CVE: "CVE-2026-61007", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "3.0", "3.6")}, Signalled: true,
		Distro: []DistroFix{silRow("alpine", "3.22", "openssl", "fixed", "3.5.4-r0")}, Published: silPublished})
	otherPkgs := silFresh(Vuln{CVE: "CVE-2026-61002", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "3.0", "3.6")},
		Distro: []DistroFix{ubuntu("26.04", "openssl-legacy", "fixed", "1.0-1ubuntu1")}, Published: silPublished})
	otherPkgsNotKept := as(silFresh(Vuln{NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "3.0", "3.6")}, Published: silPublished}),
		"CVE-2026-61008", "ubuntu/26.04")
	inRange := silKEV("CVE-2026-61003", "OpenSSL", "OpenSSL", []DistroFix{ubuntu("24.04", "openssl", "fixed", "3.0.13-0ubuntu3.6")}, rng(sslCPE, "3.0", "3.6"))
	inRangeStale := inRange
	inRangeStale.CVE, inRangeStale.DistroFresh = "CVE-2026-61004", nil
	debian := silFresh(Vuln{CVE: "CVE-2014-3566", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "1.0.1", "1.0.1j")},
		Distro: []DistroFix{silRow("debian", "11", "openssl", "fixed", "1.1.1n-0+deb11u5")}, Signalled: true, Published: silPublished})
	rocky := silFresh(Vuln{CVE: "CVE-2026-61005", NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "3.0", "3.6")}, Signalled: true,
		Published: silPublished})
	// a build left from 24.04 after the upgrade: 24.04's rows are about it, so their silence on 26.04 says nothing
	leftover := silPkg("s-left", "Acme", "Gadget", "1.2.0", "1.2.0-0ubuntu0.24.04.1", "acme-gadget")
	leftoverCVE := silFresh(Vuln{CVE: "CVE-2026-61006", NVDAnswered: true, Origin: RangeNVD, Signalled: true,
		Affected: []Affected{rng("cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*", "1.0", "1.3")},
		Distro:   []DistroFix{ubuntu("24.04", "acme-gadget", "fixed", "1.2.0-0ubuntu0.24.04.2")}, Published: silPublished})
	// an interim release past its support (25.04 ended on 2026-01-15, 25.10 on 2026-07-09): Ubuntu deleted almost all of its data,
	// yet the files still name it, so their silence decides nothing, whenever the CVE was published; 26.10 is still supported
	plucky := silPkg("s-p", "OpenSSL", "OpenSSL", "3.4.1", "3.4.1-1ubuntu3", "openssl", "openssl|openssl")
	onRelease := func(cve, release string, published time.Time) Vuln {
		v := silFresh(Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{rng(sslCPE, "3.0", "3.6")}, Signalled: true, Published: published})
		u := v.DistroFresh["ubuntu"]
		u.Releases = []string{"24.04", release, "26.04"}
		u.Listed = map[string]cveset.Set{"24.04": {}, release: {}, "26.04": {}}
		v.DistroFresh["ubuntu"] = u
		return v
	}
	onPlucky := func(cve string, published time.Time) Vuln { return onRelease(cve, "25.04", published) }
	// the files hold no line of the CVE for 26.04, but the box keeps a row of it for that release: a row is the data's word, whatever
	// the listing read (a line its scan missed)
	missed := func(v Vuln) Vuln {
		u := v.DistroFresh["ubuntu"]
		listed := maps.Clone(u.Listed)
		listed["26.04"] = cveset.Set{}
		u.Listed = listed
		v.DistroFresh = map[string]DistroFresh{"ubuntu": u, "debian": v.DistroFresh["debian"]}
		return v
	}
	triageMissed := missed(silKEV("CVE-2026-71102", "Linux", "Kernel", []DistroFix{ubuntu("26.04", "linux", distroTriage, "")}, rng(kernelCPE, "6.0", "7.1")))
	openMissed := missed(silKEV("CVE-2026-71103", "Linux", "Kernel", []DistroFix{ubuntu("26.04", "linux", "open", "")}, rng(kernelCPE, "6.0", "7.1")))
	otherMissed := missed(silKEV("CVE-2026-71104", "Linux", "Kernel", []DistroFix{ubuntu("26.04", "linux-hwe", "open", "")}, rng(kernelCPE, "6.0", "7.1")))
	// published within DistroTriageGrace of the files' content: maybe not triaged yet
	// an id core/cveset cannot hold (before 1999, or more than 12 digits) is in no listing: its absence says nothing
	uncoded, uncodedLong := as(rds, "CVE-1998-0001"), as(rds, "CVE-2010-1234567890123")
	graceIn, graceOut := as(rds, "CVE-2026-3914"), as(rds, "CVE-2026-3915")
	graceIn.Published, graceOut.Published = silContent.Add(-DistroTriageGrace+time.Hour), silContent.Add(-DistroTriageGrace-time.Hour)
	// files whose content time is not known (feeds' listedAt: Debian's undated file at a mirror with no Last-Modified) rule nothing out
	undated := as(rds, "CVE-2010-3916")
	undated.DistroFresh = maps.Clone(undated.DistroFresh)
	u := undated.DistroFresh["ubuntu"]
	u.ContentAt = time.Time{}
	undated.DistroFresh["ubuntu"] = u
	const pluckyOS = "Ubuntu 25.04"
	cases := []silCase{
		{"OpenSSL of Ubuntu 25.04 past its support, a CVE published while 25.04 was supported, listed for no release", pluckyOS, plucky,
			onPlucky("CVE-2025-61009", time.Date(2025, 9, 1, 0, 0, 0, 0, time.UTC)), "asked distro_not_listed"},
		{"OpenSSL of Ubuntu 25.04, a CVE published after its support ended", pluckyOS, plucky,
			onPlucky("CVE-2026-61010", time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)), "asked distro_not_listed"},
		{"OpenSSL of Ubuntu 25.10 past its support (2026-07-09), a CVE published before", "Ubuntu 25.10", plucky,
			onRelease("CVE-2025-61011", "25.10", time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)), "asked distro_not_listed"},
		{"OpenSSL of Ubuntu 26.10, still supported, a CVE no file lists for it", "Ubuntu 26.10", plucky,
			onRelease("CVE-2025-61012", "26.10", time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)), "ruled out distro_unlisted"},
		{"a triage row of 26.04 the listing missed", silUbuntu, kernel, triageMissed, "asked distro_triage"},
		{"an exploited open row of 26.04 the listing missed", silUbuntu, kernel, openMissed, "finding"},
		{"another package's row of 26.04 the listing missed", silUbuntu, kernel, otherMissed, "asked distro_other_packages"},
		{"published within the triage grace before the files' content", silUbuntu, kernel, graceIn, "ruled out line_after_fix"},
		{"published just past the triage grace before the files' content", silUbuntu, kernel, graceOut, "ruled out distro_unlisted"},
		{"the files' content time is not known", silUbuntu, kernel, undated, "ruled out line_after_fix"},
		{"a CVE id from before 1999 no listing holds", silUbuntu, kernel, uncoded, "ruled out line_after_fix"},
		{"a CVE id of more than 12 digits no listing holds", silUbuntu, kernel, uncodedLong, "ruled out line_after_fix"},
		{"Kernel 7.0.0 on Ubuntu 26.04, CVE-2010-3904 (exploited, Ubuntu lists 10.04 only)", silUbuntu, kernel, rds, "ruled out distro_unlisted"},
		{"Kernel 7.0.0, CVE-2022-0847 (rows of 18.04 and 20.04 only)", silUbuntu, kernel, dirtyPipe, "ruled out distro_unlisted"},
		{"OpenSSL 3.5.5 of Ubuntu, CVE-2014-0160", silUbuntu, ssl, heartbleed, "ruled out distro_unlisted"},
		{"OpenSSH 10.2p1, CVE-2023-48795 (openssh listed in 14.04 to 24.04 only)", silUbuntu, ssh, terrapin, "ruled out distro_unlisted"},
		{"OpenSSH 10.2p1, the same CVE with libssh2 listed in 26.04 (another package of the release)", silUbuntu, ssh, terrapinLib, "ruled out line_after_fix"},
		{"Ubuntu still triaging the CVE for the package and release", silUbuntu, kernel, triage, "asked distro_triage"},
		{"the Ubuntu data is stale", silUbuntu, kernel, stale, "asked distro_other_releases"},
		{"no Ubuntu file lists 26.04", silUbuntu, kernel, newRelease, "asked distro_other_releases"},
		{"only another package listed in the release, this one in none", silUbuntu, ssl, otherPkgs, "asked distro_other_packages"},
		{"the files list the CVE for 26.04 in a package whose rows were not kept", silUbuntu, ssl, otherPkgsNotKept, "asked distro_other_packages"},
		{"an exploited CVE whose NVD range covers the Ubuntu build, Ubuntu lists 24.04 only", silUbuntu, ssl, inRange, "ruled out distro_unlisted"},
		{"the same with stale data: asked, never NVD's finding", silUbuntu, ssl, inRangeStale, "asked distro_other_releases"},
		{"Debian 13's OpenSSL, a CVE Debian lists for 11 only", silDebian, debSSL, debian, "ruled out distro_unlisted"},
		{"Rocky Linux 9: the fixed-only data's silence asks", silRocky, rockySSL, rocky, "asked distro_not_listed"},
		{"a build left from 24.04 on 26.04, a CVE Ubuntu lists for 24.04 only", silUbuntu, leftover, leftoverCVE, "asked distro_other_releases"},
		{"a CVE published after the files' content", silUbuntu, kernel, published, "ruled out line_after_fix"},
		{"a CVE whose publication day is not known", silUbuntu, kernel, unknown, "ruled out line_after_fix"},
		{"an old CVE a new public exploit brought into the window, the files list it for 26.04", silUbuntu, kernel, newSignal, "ruled out line_after_fix"},
		{"an old CVE a new public exploit brought into the window, no file lists it for 26.04", silUbuntu, kernel, newSignalUnlisted, "ruled out distro_unlisted"},
		{"an old CVE the CISA list added since the last parse, the files list it for 26.04", silUbuntu, kernel, listedSince, "ruled out line_after_fix"},
		{"kernel 6.8.0-49 left from 24.04 (no release mark), below 24.04's fix", silUbuntu, oldKernel, below, "asked distro_other_releases"},
		{"kernel 7.0.0 past 24.04's fix, 22.04 still affected and 20.04 triaging", silUbuntu, kernel, openElsewhere, "ruled out distro_unlisted"},
		{"Alpine 3.23: data of fixed releases only, NVD's range decides", "Alpine Linux v3.23", apk, alpineCVE, "finding"},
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
	if got := silOutcome(t, win, []Vuln{heartbleed})["CVE-2014-0160"]; got != "finding" {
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

// kernelABIRE is an Ubuntu kernel's package release ("7.0.0-44.44"): its upstream release and ABI.
var kernelABIRE = regexp.MustCompile(`^(.+)-([0-9]+)\.[0-9]+$`)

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
	if m := kernelABIRE.FindStringSubmatch(s.PkgVersion); m != nil { // a kernel's ABI revision: the made-up package carries Ubuntu's own mark
		s.PkgVersion = m[1] + "-" + m[2] + "ubuntu1"
	}
	if len(s.KevKeys) > 0 {
		s.KevKeys = []string{productid.Key(n.toVendor, n.toProduct)}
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

// silJava2010 is CVE-2010-0840 as the feeds give it: CISA's Oracle JRE entry, NVD's rows of Java 1.4.2, 5 and 6 from Oracle's record
// with a patch reference.
func silJava2010() Vuln {
	v := silCVE("CVE-2010-0840", true, silExact(true, "cpe:2.3:a:oracle:jre:1.4.2_25:*:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.5.0:update23:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jre:1.6.0:update18:*:*:*:*:*:*")...)
	v.Vendor, v.Product, v.Source = "Oracle", "Java Runtime Environment (JRE)", "cisa-kev"
	return v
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
	java2010 := silJava2010()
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
	// CISA's action for a product that may have no update: it states no fix
	discontinue := func(v Vuln) Vuln {
		v.RequiredAction = "Apply updates per vendor instructions or discontinue use of the product if updates are unavailable."
		return v
	}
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
		{".NET 6.0.25, CVE-2020-1147 were the list to say apply updates or discontinue use (no fix stated)", dotnet, discontinue(dataset), "asked third_party_tested_build"},
		{"made-up: the list says apply updates or discontinue use", silProgram("s-acme", "Acme Runtime", "Acme", "Runtime", "6.0.25", "acme|runtime"), discontinue(func() Vuln {
			v := silCVE("CVE-2026-80015", false, silExact(false, ac+"2.1:*:*:*:*:*:*:*", ac+"3.1:*:*:*:*:*:*:*")...)
			v.Vendor, v.Product, v.Source = "Acme", "Runtime", "cisa-kev"
			return v
		}()), "asked third_party_tested_build"},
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
		got := silOutcome(t, a, []Vuln{tc.v})[tc.v.CVE]
		t.Logf("%s: %s", tc.name, got)
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The rule reads the rows as the matcher reads them for the line's build (INV-14y). A vendor's .deb (no mark of the distribution) and
// Alpine's package its data names no fix of are their upstream releases: ruled out like a program. A package with the distribution's
// marks is the distribution's question (askRow), whoever built it, and so is the distribution's own build on a box whose feeds for it
// are off: never ruled out by an upstream statement. A row of the other Mozilla edition alone is past only by the fix the line's
// release carries (ESR M.k ships beside the normal release M+k). Each guard of the rule keeps a pair it cannot read as it was: a
// Windows release row (the Windows path reads it), a row that does not read or that the record reader lost, a banner's version for a
// CVE on no list, a pre-release channel, and a distribution's release keyed to
// its kernel. Every case that names a real product runs on a made-up one too, except where a hand rule names the product (Windows,
// Mozilla's editions, the platform list, the distributions).
func TestSilence_PastEveryAffectedOnlyWhereTheRowsSpeakForTheBuild(t *testing.T) {
	t.Parallel()
	const (
		ac     = "cpe:2.3:a:acme:runtime:"
		noble  = "Ubuntu 24.04.3 LTS"
		alpine = "Alpine Linux v3.23"
	)
	java2010 := silFresh(silJava2010())
	acmeCVE := func(cve string, aff ...Affected) Vuln { return silFresh(silCVE(cve, true, aff...)) }
	past := func(cve string) Vuln {
		return acmeCVE(cve, silExact(true, ac+"1.4.2:*:*:*:*:*:*:*", ac+"1.6.0:update18:*:*:*:*:*:*")...)
	}
	acmeDeb := func(full string) Software {
		s := silPkg("s-acme", "Acme", "Runtime", "9.1", full, "acme-runtime", "acme|runtime")
		s.Version = strings.SplitN(full, "-", 2)[0]
		return s
	}
	feedsOff := func(v Vuln) Vuln { v.DistroOn, v.DistroFresh = nil, nil; return v }
	temurin := silPkg("s-tem", "Eclipse Adoptium", "Temurin", "17.0.21.1.0+2", "17.0.21.1.0+2-0", "temurin-17", "oracle|java se")
	temurin.Display, temurin.PkgOrigin = "temurin-17-jre", PkgOriginVendor
	temurinUnknown := temurin
	temurinUnknown.PkgOrigin = ""
	openjdk := silPkg("s-jdk", "OpenJDK", "OpenJDK", "17.0.17+10", "17.0.17+10-3~ubuntu24.04.3", "openjdk-17", "oracle|java se")
	openjdk.Display = "openjdk-17-jre-headless"
	firefox := func(ver string) Software {
		return silProgram("s-ff", "Mozilla Firefox (x64 en-US)", "Mozilla", "Firefox", ver)
	}
	ffRow := func(edition, end string) Affected {
		return Affected{CPE: "cpe:2.3:a:mozilla:firefox:*:*:*:*:" + edition + ":*:*:*", Range: VersionRange{EndExcl: end}, VendorCNA: true}
	}
	esrOnly := silCVE("CVE-2026-80031", true, ffRow("esr", "140.9.0"), ffRow("esr", "115.33.0"))
	esrBeside := silCVE("CVE-2026-80032", true, ffRow("esr", "140.9.0"), ffRow("*", "149.0"))
	plainOnly := silCVE("CVE-2026-80033", true, ffRow("-", "150.0"))
	listed := func(v Vuln) Vuln {
		v.Source, v.RequiredAction = "cisa-kev", "Apply updates per vendor instructions."
		return v
	}
	arm := winPC(22631, false, "5189", "arm64")
	x64only := listed(nvdWindows("CVE-2099-0004", "2025-04-08", nvdRow{"windows_11_23h2", "*", "x64", "10.0.22631.5189"}))
	x64only.FixRefs = true
	srv := winPC(26100, true, "1742", "x64")
	posix := listed(cve0210)
	esxi := silProgram("s-esxi", "VMware ESXi", "VMware", "ESXi", "8.0.3")
	slp := silCVE("CVE-2019-5544", true, silExact(true, "cpe:2.3:o:vmware:esxi:6.0:-:*:*:*:*:*:*", "cpe:2.3:o:vmware:esxi:6.5:-:*:*:*:*:*:*",
		"cpe:2.3:o:vmware:esxi:6.7:-:*:*:*:*:*:*")...)
	with := func(v Vuln, cve string, aff ...Affected) Vuln {
		v.CVE, v.Affected = cve, append(slices.Clone(v.Affected), aff...)
		return v
	}
	banner := func(display, vendor, product, ver, cpe string) Software {
		return Software{ID: "s-net", Display: display, Vendor: vendor, Product: product, Version: ver, Source: "nmap", CPE: cpe}
	}
	sshExact := func(cve string) Vuln {
		return silCVE(cve, true, silExact(true, "cpe:2.3:a:openbsd:openssh:7.2:p2:*:*:*:*:*:*", "cpe:2.3:a:openbsd:openssh:7.4:-:*:*:*:*:*:*")...)
	}
	chrome := silCVE("CVE-2026-80034", true, silExact(true, "cpe:2.3:a:google:chrome:120.0.6099.62:*:*:*:*:*:*:*", "cpe:2.3:a:google:chrome:138.0.7204.49:*:*:*:*:*:*:*")...)
	kernelOS := Software{ID: "s-os", Display: "Ubuntu Linux", Vendor: "Canonical", Product: "Ubuntu Linux", Version: "22.04", KevKeys: []string{"linux|kernel"}}
	overlay := silCVE("CVE-2021-3493", true,
		Affected{CPE: "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:lts:*:*:*", Range: VersionRange{EndExcl: "18.04"}},
		Affected{CPE: "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:-:*:*:*", Range: VersionRange{EndExcl: "20.10"}})
	overlay.Vendor, overlay.Product = "Linux", "Kernel"
	overlay = listed(overlay)
	for _, tc := range []struct {
		name, os string
		sw       Software
		v        Vuln
		want     string
	}{
		// the build
		{"temurin-17-jre 17.0.21.1.0+2-0 from Adoptium's repository on Ubuntu 26.04, CVE-2010-0840", silUbuntu, temurin, java2010, "ruled out line_after_fix"},
		{"made-up: a vendor's .deb with no mark of the distribution", silUbuntu, acmeDeb("9.1.0-1acme1"), past("CVE-2026-80020"), "ruled out line_after_fix"},
		{"temurin-17-jre with no origin known (its revision 0 reads as one synced from Debian)", silUbuntu, temurinUnknown, java2010, "asked distro_not_listed"},
		{"made-up: a revision of Debian's form, no origin known", silUbuntu, acmeDeb("9.1.0-1"), past("CVE-2026-80024"), "asked distro_not_listed"},
		{"made-up: Alpine's package its data names no fix of", alpine, silPkg("s-acme", "Acme", "Runtime", "9.1.0", "9.1.0-r0", "acme-runtime", "acme|runtime"), past("CVE-2026-80021"), "ruled out line_after_fix"},
		{"openjdk-17 17.0.17+10-3~ubuntu24.04.3 on Ubuntu 24.04 (the distribution's mark outside its own form: the builder is not known)", noble, openjdk, java2010, "asked distro_not_listed"},
		{"made-up: a build with the distribution's mark outside its own form", noble, acmeDeb("9.1.0-3~ubuntu24.04.3"), past("CVE-2026-80022"), "asked distro_not_listed"},
		{"made-up: the distribution's own build, its feeds off", silUbuntu, acmeDeb("9.1.0-1ubuntu1"), feedsOff(past("CVE-2026-80023")), "asked distro_not_listed"},
		// the edition
		{"Firefox 160.0, a CVE listed for ESR 140 and 115 only", silWin, firefox("160.0"), esrOnly, "ruled out line_after_fix"},
		{"Firefox 145.0, the same rows (ESR 140.9.0 shipped beside 149.0)", silWin, firefox("145.0"), esrOnly, "asked attribute_unknown"},
		{"Firefox 160.0, an ESR row beside a row of every edition", silWin, firefox("160.0"), esrBeside, "-"},
		{"Firefox 160.0, rows of 100.0 and of ESR 140.9.0 (another edition's)", silWin, firefox("160.0"),
			silCVE("CVE-2026-80035", true, silExact(true, "cpe:2.3:a:mozilla:firefox:100.0:*:*:*:-:*:*:*", "cpe:2.3:a:mozilla:firefox:140.9.0:*:*:*:esr:*:*:*")...), "ruled out line_after_fix"},
		{"made-up: past every row beside a row of 10.0 for Android only", silWin, silProgram("s-acme", "Acme Runtime", "Acme", "Runtime", "9.1"),
			with(past("CVE-2026-80036"), "CVE-2026-80036", Affected{CPE: ac + "10.0:*:*:*:*:android:*:*", VendorCNA: true}), "ruled out line_after_fix"},
		{"Firefox 145.0, an ESR row beside a row of every edition it is inside", silWin, firefox("145.0"), esrBeside, "finding"},
		{"Firefox ESR 140.9.0, rows of the normal release only (a fix on a later major)", silWin, firefox("140.9.0"), plainOnly, "asked attribute_unknown"},
		// each guard
		{"ESXi 8.0.3, CVE-2019-5544 beside a row whose product does not read", "", esxi, with(slp, "CVE-2026-80040", Affected{CPE: "cpe:2.3:o:vmware:*:*:*:*:*:*:*:*:*"}), "asked exact_releases_only"},
		{"made-up: past every row beside one whose CPE does not parse", silWin, silProgram("s-acme", "Acme Runtime", "Acme", "Runtime", "9.1"), with(past("CVE-2026-80041"), "CVE-2026-80041", Affected{CPE: "cpe:2.3:a:acme"}), "asked exact_releases_only"},
		{"temurin-17-jre on Ubuntu, CVE-2010-0840 beside a row the record reader lost", silUbuntu, temurin, with(java2010, "CVE-2026-80042", Affected{CPE: "cpe:2.3:a:oracle:jre:1.7.0:update10:*:*:*:*:*:*", Lost: true}), "ruled out line_after_fix"},
		{"made-up: a vendor's .deb, a row the record reader lost beside NVD's", silUbuntu, acmeDeb("9.1.0-1acme1"), with(past("CVE-2026-80043"), "CVE-2026-80043", Affected{CPE: ac + "2.0:*:*:*:*:*:*:*", Lost: true}), "ruled out line_after_fix"},
		{"OpenSSH 9.6 read from a banner, a CVE on no list", "", banner("OpenSSH", "OpenBSD", "OpenSSH", "9.6", "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"), sshExact("CVE-2026-80044"), "asked version_from_network"},
		{"made-up: a banner's version, a CVE on no list", "", banner("Acme Runtime", "Acme", "Runtime", "9.1", ac+"9.1:*:*:*:*:*:*:*"), past("CVE-2026-80045"), "asked version_from_network"},
		{"Google Chrome Beta 150.0.7000.10, a record of two older builds", silWin, silProgram("s-chrome", "Google Chrome Beta", "Google", "Chrome", "150.0.7000.10"), chrome, "asked exact_releases_only"},
		{"made-up: a Beta channel past every row", silWin, silProgram("s-acme", "Acme Runtime Beta", "Acme", "Runtime", "9.1"), past("CVE-2026-80046"), "asked exact_releases_only"},
		{"Ubuntu Linux 22.04 keyed to the kernel, CVE-2021-3493 (Ubuntu releases before 20.10)", "Ubuntu 22.04.4 LTS", kernelOS, overlay, "name only"},
	} {
		a := Asset{ID: "d-1", Name: "host-01", OS: tc.os, AgentOS: tc.os, Software: []Software{tc.sw}}
		got := silOutcome(t, a, []Vuln{tc.v})[tc.v.CVE]
		t.Logf("%s: %s", tc.name, got)
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// a Windows release row: the Windows path reads its build (no made-up product reaches it)
	for _, tc := range []struct {
		name string
		a    Asset
		v    Vuln
	}{
		{"Windows 11 on arm64, a row for x64 only at its build, the list says apply updates", arm, x64only},
		{"Windows Server 2025, CVE-2004-0210 (Windows 2000, NT 4.0, Interix), the list says apply updates", srv, posix},
	} {
		got := silOutcome(t, tc.a, []Vuln{tc.v})[tc.v.CVE]
		t.Logf("%s: %s", tc.name, got)
		if got != "name only" {
			t.Errorf("%s: %q, want name only", tc.name, got)
		}
	}
}

// The question of a platform-limited CVE is never ruled out (only a person's answer settles it): the matcher asks it only for a version
// some reading places inside (a vendor's scheme, a release line, NVD's description), so the rule is asked directly here, with rows of
// NVD the version is past and a fix known.
func TestSilence_APlatformQuestionIsNeverRuledOut(t *testing.T) {
	t.Parallel()
	for _, sw := range []Software{
		{ID: "ssh", Display: "OpenSSH", Vendor: "OpenBSD", Product: "OpenSSH", Version: "10.7", Source: "agent", KevKeys: []string{"openbsd|openssh"}},
		silProgram("s-acme", "Acme Runtime", "Acme", "Runtime", "9.1", "acme|runtime"),
	} {
		v := silCVE("CVE-2026-123158", true, silExact(true, "cpe:2.3:a:openbsd:openssh:7.2:p2:*:*:*:*:*:*", "cpe:2.3:a:openbsd:openssh:7.4:-:*:*:*:*:*:*",
			"cpe:2.3:a:acme:runtime:1.4.2:*:*:*:*:*:*:*")...)
		v.Vendor, v.Product, v.Source = sw.Vendor, sw.Product, "cisa-kev"
		a := Asset{ID: "d-1", Name: "host-01", Software: []Software{sw}}
		in := rowInfo(sw, a)
		if _, _, ok := pastAffected(a, sw, in, v, true, Match{}, outNone); !ok {
			t.Fatalf("%s: the rule does not apply to the pair itself", sw.Display)
		}
		if _, note, ok := pastAffected(a, sw, in, v, true, Match{ask: askPlatform}, outQuestion); ok {
			t.Errorf("%s: a platform question was ruled out: %s", sw.Display, note)
		}
	}
}

// One line read twice (an older install beside the newer one): the reading inside the range matched, and its CVE's latest evidence of
// exploitation turns eleven years old, while the other reading's version is past the range. No rule of what the match no longer opens
// closes a finding, and another reading's proof does not either: the finding stays open, held with the rule's cause (M-3a).
func TestSilence_AnotherReadingsProofDoesNotCloseARuledOutLine(t *testing.T) {
	t.Parallel()
	row := func(ver string) Software {
		return silProgram("s-1", "Acme Widget", "Acme", "Widget", ver, "acme|widget")
	}
	cve := func(years int) Vuln {
		return Vuln{CVE: "CVE-2015-62004", Vendor: "Acme", Product: "Widget", Source: "cisa-kev", NVDAnswered: true,
			Affected:   []Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "2.0", EndExcl: "2.5"}}},
			EvidenceAt: silNow.AddDate(-years, 0, 0), Published: silNow.AddDate(-12, 0, 0)}
	}
	w := newSilWorld(t, "", row("2.0"))
	w.dev.Software = append(w.dev.Software, row("3.1"))
	if fs, _ := w.pass(t, cve(9)); len(fs) != 1 || fs[0].State != StateOpen {
		t.Fatalf("setup: want one open finding, got %+v", fs)
	}
	fs, _ := w.pass(t, cve(11))
	if len(fs) != 1 || fs[0].State != StateOpen || fs[0].held() != CauseEvidenceAged {
		t.Fatalf("one reading ruled out, the other past the range: want open, held by %s; got %+v (held %q)", CauseEvidenceAged, fs, fs[0].held())
	}
}

// A network OS whose releases do not order (classic IOS): an exploited CVE whose evidence is more than ten years old opens nothing on
// it either: listed apart (Silenced, so a person's answer to an earlier question holds), never as a CVE the version could not be
// compared with.
func TestSilence_ANetworkOSOpensNothingForAnAgedCVE(t *testing.T) {
	t.Parallel()
	a := snmpDevice("ios", "Cisco IOS 15.2(4)M3")
	vulns := loadGolden(t, "testdata/kev-nvd-snmp-os.json")
	res := MatchAsset(a, vulns, nil, silNow)
	if len(res.NotComparable) == 0 {
		t.Fatal("setup: no CVE the version could not be compared with")
	}
	cve := res.NotComparable[0].CVE
	for i := range vulns {
		if vulns[i].CVE == cve {
			vulns[i].EvidenceAt, vulns[i].Published = silNow.AddDate(-11, 0, 0), silNow.AddDate(-12, 0, 0)
		}
	}
	res = MatchAsset(a, vulns, nil, silNow)
	if !slices.ContainsFunc(res.Silenced, func(u Unchecked) bool { return u.CVE == cve }) ||
		slices.ContainsFunc(res.NotComparable, func(n NotComparable) bool { return n.CVE == cve }) ||
		slices.ContainsFunc(res.Unchecked, func(u Unchecked) bool { return u.CVE == cve }) {
		t.Errorf("%s aged: silenced %+v, not comparable %+v", cve, res.Silenced, res.NotComparable)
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
	for i := range w.dev.Software {
		w.dev.Software[i].SeenAt = *w.e.clock
	}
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
			listed(silFresh(Vuln{CVE: "CVE-2026-62001", NVDAnswered: true, Distro: []DistroFix{silRow("ubuntu", "26.04", "acme-widget", "open", "")}, Published: silPublished})),
			listed(silFresh(Vuln{CVE: "CVE-2026-62001", NVDAnswered: true, Distro: []DistroFix{silRow("ubuntu", "24.04", "acme-widget", "fixed", "1.9-1ubuntu0.1")}, Published: silPublished})),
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
			listed(Vuln{CVE: "CVE-2015-62003", NVDAnswered: true, Affected: []Affected{{CPE: cpe, Range: VersionRange{EndExcl: "2.5"}}}, EvidenceAt: silNow.AddDate(-9, 0, 0),
				Published: silNow.AddDate(-12, 0, 0)}),
			listed(Vuln{CVE: "CVE-2015-62003", NVDAnswered: true, Affected: []Affected{{CPE: cpe, Range: VersionRange{EndExcl: "2.5"}}}, EvidenceAt: silNow.AddDate(-11, 0, 0),
				Published: silNow.AddDate(-12, 0, 0)}),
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
			// a distribution's later statement is read by the gate and may close it; the other rules wait for a person
			h := HeldWords(tc.cause)
			if person := tc.cause != CauseDistroUnlisted; person == strings.Contains(h, "until the data decides") || !strings.Contains(h, "you handle it") {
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
	for _, tc := range []struct{ answered, scoped bool }{{true, false}, {false, false}, {true, true}} {
		answered := tc.answered
		w := newSilWorld(t, silWin, dotnet)
		if tc.scoped { // "I have this" on Home declared the device for a product it has without a version (haveScope rebuilds its match)
			w.dev.Software = append(w.dev.Software, silProgram("s-2", "Acme Photo", "Acme", "Photo", "", "acme|photo"))
			w.e.svc.cfg.HaveSince = func(context.Context) (map[string]Have, error) {
				return map[string]Have{"a-1": {Key: "Acme|Photo", Since: silNow.AddDate(-1, 0, 0)}}, nil
			}
		}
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
			t.Fatalf("the answered question after the rule (scoped %v): %+v", tc.scoped, qs)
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
	for _, id := range []string{"u-1", "u-2", "u-3"} {
		e.inv.assets[id] = AssetView{ID: id, Name: "host-" + id, Hostname: ptr(id), IP: "192.0.2.40", Kind: "server", Approved: true}
		k := kernel
		if id == "u-3" {
			k.Display = "Linux kernel" // another name of the same package's line
		}
		a := Asset{ID: id, Name: id, OS: silUbuntu, AgentOS: silUbuntu, Software: []Software{k, busybox}}
		if _, err := e.svc.UpsertFromMatch(t.Context(), a, vulns); err != nil {
			t.Fatal(err)
		}
	}
	list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	// the software as the device pages name its lines, not the source package ("linux"): the name most questions give
	want := []DistroWaiting{{Distribution: "Ubuntu", Release: "26.04", Count: 3, Exploited: 1, DeviceCount: 3,
		Packages: []DistroWaitingPackage{{Name: "Kernel", Count: 2, Exploited: 1}, {Name: "BusyBox", Count: 1}}, PackagesTotal: 2}}
	if got := list.Counts.DistroWaiting; len(got) != 1 || got[0].Distribution != want[0].Distribution || got[0].Release != want[0].Release ||
		got[0].Count != 3 || got[0].Exploited != 1 || got[0].DeviceCount != 3 || got[0].PackagesTotal != 2 || !slices.Equal(got[0].Packages, want[0].Packages) {
		t.Fatalf("distro_waiting %+v, want %+v", got, want)
	}
	// the group says which devices, by name, so the rows the device lists leave out can be found
	if g := list.Counts.DistroWaiting[0]; !slices.Equal(g.Devices, []DistroWaitingDevice{{ID: "u-1", Name: "host-u-1"}, {ID: "u-2", Name: "host-u-2"}, {ID: "u-3", Name: "host-u-3"}}) || g.DevicesMore != 0 {
		t.Errorf("devices %+v (+%d)", g.Devices, g.DevicesMore)
	}
	// the badge counts items, not CVEs: the count line stands for the items of the CVEs not exploited, the exploited ones are rows of their own
	if g := list.Counts.DistroWaiting[0]; g.Rows != 6 || g.ExploitedRows != 3 || g.Rows+g.ExploitedRows != list.Counts.DistroPending {
		t.Errorf("rows %d, exploited rows %d, want 6 and 3 of %d pending items", g.Rows, g.ExploitedRows, list.Counts.DistroPending)
	}
	if list.Counts.DistroPending != 9 || list.Counts.DistroPendingExploited != 3 {
		t.Errorf("distro_pending %d (%d exploited), want 9 (3): the triage rows of every device", list.Counts.DistroPending, list.Counts.DistroPendingExploited)
	}
	// each row names the distribution and the release it waits for ("Ubuntu is still assessing this exploited CVE for 26.04")
	i := slices.IndexFunc(list.Items, func(r PossibleRowJS) bool { return r.CVE == "CVE-2026-63001" })
	if i < 0 || list.Items[i].Distro == nil || *list.Items[i].Distro != (PossibleDistroJS{Distribution: "Ubuntu", Release: "26.04"}) {
		t.Errorf("the row's distribution: %+v", list.Items)
	}
	// more than ten devices: the first ten by name, the rest counted
	var many []PossibleItem
	for i := range 12 {
		id := fmt.Sprintf("m-%02d", i)
		e.inv.assets[id] = AssetView{ID: id, Name: "host-" + id, Hostname: ptr(id), IP: "192.0.2.50", Kind: "server", Approved: true}
		many = append(many, PossibleItem{CVE: "CVE-2026-63021", State: PossibleOpen, Question: Question{AssetID: id, Detail: QuestionDetail{Software: "Kernel",
			Undecided: &Undecided{Reason: DistroTriaging}, Distro: &DistroWait{Distribution: "Ubuntu", Release: "22.04", Package: "linux"}}}})
	}
	manyCounts := PossibleCounts{DistroWaiting: distroWaiting(many)}
	if err := e.svc.nameDistroDevices(t.Context(), &manyCounts); err != nil {
		t.Fatal(err)
	}
	if g := manyCounts.DistroWaiting[0]; g.DeviceCount != 12 || len(g.Devices) != 10 || g.DevicesMore != 2 || g.Devices[0].Name != "host-m-00" || g.Devices[9].Name != "host-m-09" {
		t.Errorf("12 devices: %d named, %d more, %+v", len(g.Devices), g.DevicesMore, g.Devices)
	}
	// source packages whose lines go by one name are one software
	item := func(cve, pkg, name string) PossibleItem {
		return PossibleItem{CVE: cve, State: PossibleOpen, Exploited: cve == "CVE-2026-63011", Question: Question{AssetID: "u-1", Detail: QuestionDetail{Software: name,
			Undecided: &Undecided{Reason: DistroTriaging}, Distro: &DistroWait{Distribution: "Ubuntu", Release: "24.04", Package: pkg}}}}
	}
	got := distroWaiting([]PossibleItem{item("CVE-2026-63011", "linux", "Linux kernel"), item("CVE-2026-63012", "linux-hwe-6.8", "Linux kernel"),
		item("CVE-2026-63011", "linux-hwe-6.8", "Linux kernel"), item("CVE-2026-63013", "python3.12", "python3.12-minimal"),
		item("CVE-2026-63013", "python3.12", "Python 3.12"), item("CVE-2026-63014", "python3.12", "Python 3.12")})
	if len(got) != 1 || got[0].PackagesTotal != 2 || !slices.Equal(got[0].Packages, []DistroWaitingPackage{{Name: "Linux kernel", Count: 2, Exploited: 1}, {Name: "Python 3.12", Count: 2}}) {
		t.Errorf("one name, two source packages: %+v", got)
	}
	// the same CVE in two items counts as one CVE but as two items
	if got[0].Count != 4 || got[0].Rows != 4 || got[0].ExploitedRows != 2 {
		t.Errorf("rows of one group: %d CVEs, %d rows, %d exploited rows", got[0].Count, got[0].Rows, got[0].ExploitedRows)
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
		key := productid.Key(p.vendor, p.product)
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
			v("CVE-2016-0006", silNow.AddDate(-10, -6, 0), inRange),                                                       // published this year (below)
		}
		vulns[len(vulns)-1].Published = silNow.AddDate(0, -6, 0) // an old exploit named under a new CVE: the publication is the floor
		a := Asset{ID: "w-1", Name: "db-01", OS: silWin, AgentOS: silWin, Software: []Software{silProgram("s-1", p.product, p.vendor, p.product, "16.0.1000.6", key)}}
		got := silOutcome(t, a, vulns)
		want := map[string]string{"CVE-2012-0001": "ruled out evidence_aged", "CVE-2012-0002": "finding", "CVE-2012-0003": "finding",
			"CVE-2012-0004": "ruled out evidence_aged", "CVE-2012-0005": "ruled out evidence_aged", "CVE-2016-0006": "finding"}
		for cve, w := range want {
			if got[cve] != w {
				t.Errorf("%s %s: %q, want %q", p.product, cve, got[cve], w)
			}
		}
	}
	old := silNow.AddDate(-EvidenceAge, 0, -1)
	if evidenceAged(Vuln{EvidenceAt: silNow.AddDate(-EvidenceAge, 0, 1), Published: old}, silNow) || !evidenceAged(Vuln{EvidenceAt: old, Published: old}, silNow) {
		t.Error("ten years to the day")
	}
	// the publication is the floor: VulnCheck names a 2016 Exploit-DB entry under a CVE published in 2026 (AnyDesk 9.7.6, CVE-2016-20094)
	if evidenceAged(Vuln{EvidenceAt: time.Date(2016, 5, 3, 0, 0, 0, 0, time.UTC), Published: time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)}, silNow) ||
		evidenceAged(Vuln{EvidenceAt: old}, silNow) {
		t.Error("a recent or unknown publication is never aged")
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
		Published: silNow.AddDate(-14, 0, 0),
		Affected:  []Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.5"}}}}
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

// A record of another party than the vendor lists each release line up to its fix. A program past the fix of its own line has nothing to ask
// about, though the record goes on with a later line; one of a line the record leaves out is still asked about.
func TestMatch_PastTheFixOfItsOwnLineAsksNothing(t *testing.T) {
	t.Parallel()
	rng := func(start, end string) Affected {
		return Affected{CPE: "cpe:2.3:*:acme:exchange:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: start, EndExcl: end}, CNARow: true}
	}
	v := Vuln{CVE: "CVE-2099-0201", NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrgPartial, Published: uncNew,
		Affected: []Affected{rng("", "20.20.1"), rng("21.0.0-pre1", "21.12.3"), rng("22.0.0-pre1", "22.10.1"), rng("24.0.0-pre1", "24.4.1")}}
	for ver, want := range map[string]struct{ findings, asked int }{
		"22.9.4": {1, 0}, "22.12.0": {0, 0}, "20.21.0": {0, 0}, "24.4.1": {0, 0}, "25.1.0": {0, 0}, "23.5.0": {0, 1},
	} {
		s := Software{ID: "s", Display: "Acme Exchange", Vendor: "Acme", Product: "Exchange", Version: ver, Source: "agent"}
		res := MatchAsset(Asset{ID: "a", Name: "a", Software: []Software{s}}, []Vuln{v}, nil, uncNow)
		if len(res.New) != want.findings || len(res.Unchecked) != want.asked {
			t.Errorf("%s: %d findings and %d questions, want %+v", ver, len(res.New), len(res.Unchecked), want)
		}
	}
}
