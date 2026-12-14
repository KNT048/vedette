package findings

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/feeds"
)

// The rows and versions here are written for these tests in the forms Ubuntu's data and Ubuntu Pro's streams use ("…+fips1",
// "…ubuntu2.fips.2.8.1" on 16.04, a kernel's ABI revision); none is copied from Ubuntu's files.

const (
	streamCVE      = "CVE-2026-73001"
	streamSSLCPE   = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"
	streamSSHCPE   = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
	streamLinuxCPE = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"
)

var streamNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// streamRow is a row of Ubuntu's data, of a stream's package key when stream is not "".
func streamRow(release, pkg, stream, status, fixed string) DistroFix {
	if stream != "" {
		pkg = streamPackage(pkg, stream)
	}
	return DistroFix{Distro: "ubuntu", Release: release, Package: pkg, Status: status, Fixed: fixed}
}

func fipsSSLRow(full string) Software {
	return silPkg("s-ssl", "OpenSSL", "OpenSSL", "3.0.2", full, "openssl", "openssl|openssl")
}

func fipsSSHRow(full string) Software {
	return silPkg("s-ssh", "OpenBSD", "OpenSSH", "7.2p2", full, "openssh", "openbsd|openssh")
}

func streamKernelRow(full, source string) Software {
	up, _, _ := strings.Cut(full, "-")
	return silPkg("s-kernel", "Linux", "Kernel", up, full, source, "linux|kernel")
}

// streamVuln is an exploited CVE whose NVD range calls every listed upstream release affected (what judges a build no distribution
// row speaks for), with rows.
func streamVuln(vendor, product, cpe string, rows ...DistroFix) Vuln {
	return silKEV(streamCVE, vendor, product, rows, Affected{CPE: cpe, Range: VersionRange{EndExcl: "99"}})
}

// streamJudged is the distribution's word on row s of a device running osName for v, the cause when it has none, and the match.
type streamJudged struct {
	a      distroAnswer
	ok     bool
	cause  string
	result MatchResult
}

func judgeStream(osName string, s Software, v Vuln, have bool) streamJudged {
	dev := Asset{ID: "a-1", Name: "host-01", OS: osName, Software: []Software{s}}
	in := swInfoOn(s, dev)
	a, ok := distroVerdict(in, v)
	return streamJudged{a: a, ok: ok, cause: distroSilence(in, v), result: MatchAsset(dev, []Vuln{v}, map[string]bool{v.CVE: have}, streamNow)}
}

func (j streamJudged) finding() bool { return len(j.result.New)+len(j.result.Existing) > 0 }
func (j streamJudged) closed() bool  { return len(j.result.NotAffected) > 0 }
func (j streamJudged) asked() bool {
	return slices.ContainsFunc(j.result.Unchecked, func(u Unchecked) bool { return u.Reason == UncheckedDistroSilent })
}

// findings keys a stream's rows as feeds stores them.
func TestUbuntuStream_KeysAreTheFeedsKeys(t *testing.T) {
	t.Parallel()
	got := map[string]bool{}
	for _, ss := range familyStreams {
		for _, s := range ss {
			got[s] = true
			k, ok := feeds.UbuntuStreamPackage("openssl", s)
			if !ok || k != streamPackage("openssl", s) {
				t.Errorf("%s: feeds keys %q, findings %q", s, k, streamPackage("openssl", s))
			}
			if pkg, st, ok := streamOfKey(k); !ok || pkg != "openssl" || st != s {
				t.Errorf("%s: %q reads as %q %q %v", s, k, pkg, st, ok)
			}
		}
	}
	for _, s := range feeds.UbuntuStreams {
		if !got[s] {
			t.Errorf("feeds keeps stream %s, which no family of findings reads", s)
		}
	}
}

// A build's mark tells the streams it may come from: the FIPS mark after Ubuntu's own revision form, or a kernel's name. A release's
// own build, a vendor's version with "fips" in it and a kernel of no stream carry none.
func TestUbuntuStream_TheBuildsMark(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		pkg, ver string
		want     ubuntuFamily
	}{
		{"openssh", "1:7.2p2-4ubuntu2.fips.2.8", familyFIPS},
		{"openssh", "1:7.2p2-4ubuntu2.fips.2.8.1", familyFIPS},
		{"openssl", "3.0.2-0ubuntu1.12+fips1", familyFIPS},
		{"openssl", "1.1.1-1ubuntu2.fips.2.1~18.04.23.8", familyFIPS}, // a backport's suffix after the mark (18.04)
		{"libgcrypt20", "1.12.0-2ubuntu0.1~Fips1~rc11", familyFIPS},   // "~Fips" with a release candidate (24.04)
		{"openssl", "3.0.2-0ubuntu1.12+Fips1", familyFIPS},
		{"openssl", "3.0.2-0ubuntu1.18", familyNone},
		{"openssl", "3.0.2-1+fips1", familyNone},            // no Ubuntu form before the mark: another builder's
		{"openssl", "3.0.2-0ubuntu1.12+fipsy1", familyNone}, // not the mark
		{"openssl", "3.0.2fips-0ubuntu1.12", familyNone},    // in the upstream version, not the revision
		{"linux-fips", "4.15.0-1011.13", familyFIPS},
		{"linux-aws-fips", "5.4.0-1100.108", familyFIPS},
		{"linux-realtime", "6.8.1-1015.16", familyRealtime},
		{"linux-realtime-6.8", "6.8.1-1015.16~22.04.1", familyRealtime},
		{"linux-intel-iot-realtime", "5.15.0-1040.45", familyRealtime},
		{"linux-bluefield", "5.15.0-1060.62", familyBlueField},
		{"linux", "6.8.0-49.49", familyNone},
		{"linux-aws", "6.8.0-1015.16", familyNone},
		{"linux-realtime", "6.8.1-1015.16~ppa1", familyNone}, // a kernel Ubuntu did not build
		{"", "3.0.2-0ubuntu1.12+fips1", familyNone},
	} {
		if got := ubuntuFamilyOf(c.pkg, c.ver); got != c.want {
			t.Errorf("%s %s: family %d, want %d", c.pkg, c.ver, got, c.want)
		}
	}
}

// A FIPS build is judged by its FIPS streams' rows alone, and the release's own package by the release's rows alone (16.04's openssh:
// the plain fix 4ubuntu2.7, the FIPS fix 4ubuntu2.fips.2.8.1, which sorts above it).
func TestUbuntuStream_AFIPSBuildReadsItsStreamsAndThePlainPackageItsRelease(t *testing.T) {
	t.Parallel()
	const xenial = "Ubuntu 16.04.7 LTS"
	plainFix := streamRow("16.04", "openssh", "", "fixed", "1:7.2p2-4ubuntu2.7")
	fipsFix := streamRow("16.04", "openssh", "fips", "fixed", "1:7.2p2-4ubuntu2.fips.2.8.1")
	v := streamVuln("OpenBSD", "OpenSSH", streamSSHCPE, plainFix, fipsFix)

	// between the plain fix and the FIPS fix: affected, the FIPS fix named (the build sorts above the plain fix, which is not its fix)
	j := judgeStream(xenial, fipsSSHRow("1:7.2p2-4ubuntu2.fips.2.8"), v, true)
	if !j.ok || j.a.kind != distroNeeded || j.a.fixed != "1:7.2p2-4ubuntu2.fips.2.8.1" || j.a.stream != "fips" || j.a.pro || !j.finding() || j.closed() {
		t.Fatalf("a FIPS build below its stream's fix: %+v ok %v; %+v", j.a, j.ok, j.result)
	}
	if m := append(j.result.New, j.result.Existing...)[0]; !strings.Contains(m.Evidence.Summary, "1:7.2p2-4ubuntu2.fips.2.8.1 (Ubuntu Pro FIPS)") {
		t.Errorf("the evidence does not name the stream's fix: %s", m.Evidence.Summary)
	}
	if f := FixOf(Asset{ID: "a-1", OS: xenial, Software: []Software{fipsSSHRow("1:7.2p2-4ubuntu2.fips.2.8")}}, fipsSSHRow("1:7.2p2-4ubuntu2.fips.2.8"), v); f.Kind != FixDistroUpdate ||
		f.Version != "1:7.2p2-4ubuntu2.fips.2.8.1" || f.Channel != "" { // the stream's own update, not the ESM channel
		t.Errorf("the fix: %+v", f)
	}
	// at the FIPS fix: not affected
	if j := judgeStream(xenial, fipsSSHRow("1:7.2p2-4ubuntu2.fips.2.8.1"), v, true); !j.ok || j.a.kind != distroFixedHere || !j.closed() || j.finding() {
		t.Fatalf("a FIPS build at its stream's fix: %+v ok %v; %+v", j.a, j.ok, j.result)
	}
	// the release's own build reads the release's rows only, below and at its fix
	if j := judgeStream(xenial, fipsSSHRow("1:7.2p2-4ubuntu2.6"), v, false); !j.ok || j.a.kind != distroNeeded || j.a.fixed != "1:7.2p2-4ubuntu2.7" || j.a.stream != "" {
		t.Fatalf("the release's build below its fix: %+v ok %v", j.a, j.ok)
	}
	if j := judgeStream(xenial, fipsSSHRow("1:7.2p2-4ubuntu2.7"), v, true); !j.ok || j.a.kind != distroFixedHere || j.a.stream != "" || !j.closed() {
		t.Fatalf("the release's build at its fix: %+v ok %v", j.a, j.ok)
	}
	// the release's own "not affected" never closes a FIPS build below its stream's fix
	na := streamVuln("OpenBSD", "OpenSSH", streamSSHCPE, streamRow("16.04", "openssh", "", "not_affected", ""), fipsFix)
	if j := judgeStream(xenial, fipsSSHRow("1:7.2p2-4ubuntu2.fips.2.8"), na, true); !j.ok || j.a.kind != distroNeeded || j.closed() || !j.finding() {
		t.Fatalf("a FIPS build beside the release's not affected: %+v ok %v; %+v", j.a, j.ok, j.result)
	}
}

// A stream's word never speaks for the release's own package: the FIPS stream's "not affected" or fix leaves the plain build where
// the release's rows leave it.
func TestUbuntuStream_AStreamsWordNeverDecidesTheReleasesPackage(t *testing.T) {
	t.Parallel()
	const jammy = "Ubuntu 22.04.5 LTS"
	for _, rows := range [][]DistroFix{
		{streamRow("22.04", "openssl", "fips", "not_affected", "")},
		{streamRow("22.04", "openssl", "fips-updates", "fixed", "3.0.2-0ubuntu1.12+fips1")},
		{streamRow("22.04", "openssl", "fips", "not_affected", ""), streamRow("22.04", "openssl", "fips-updates", "not_affected", "")},
	} {
		v := streamVuln("OpenSSL", "OpenSSL", streamSSLCPE, rows...)
		j := judgeStream(jammy, fipsSSLRow("3.0.2-0ubuntu1.15"), v, true)
		if j.ok || j.closed() {
			t.Errorf("%+v: the release's build was decided by a stream: %+v; %+v", rows, j.a, j.result.NotAffected)
		}
		if j.cause == "" || j.cause == DistroOtherBuild && !slices.ContainsFunc(rows, func(f DistroFix) bool { return f.Package == "openssl" }) {
			t.Errorf("%+v: the release's build is silent with %q", rows, j.cause)
		}
	}
	// beside the release's own fix, a stream's later fix is not the plain build's: the release's fix decides
	v := streamVuln("OpenSSL", "OpenSSL", streamSSLCPE, streamRow("22.04", "openssl", "", "fixed", "3.0.2-0ubuntu1.18"),
		streamRow("22.04", "openssl", "fips-updates", "fixed", "3.0.2-0ubuntu1.19+fips1"))
	if j := judgeStream(jammy, fipsSSLRow("3.0.2-0ubuntu1.18"), v, true); !j.ok || j.a.kind != distroFixedHere || j.a.fixed != "3.0.2-0ubuntu1.18" || !j.closed() {
		t.Fatalf("the release's build at the release's fix: %+v ok %v", j.a, j.ok)
	}
}

// The FIPS streams' builds carry one mark, so a FIPS build may be of any of them: it is decided only when every stream that speaks for
// it agrees, affected (the highest fix named) or not affected; streams that disagree, or a triage beside a proof, leave it asked.
func TestUbuntuStream_TheFIPSStreamsDecideTogether(t *testing.T) {
	t.Parallel()
	const jammy, build = "Ubuntu 22.04.5 LTS", "3.0.2-0ubuntu1.12+fips1"
	r := func(stream, status, fixed string) DistroFix {
		return streamRow("22.04", "openssl", stream, status, fixed)
	}
	for _, c := range []struct {
		name  string
		rows  []DistroFix
		kind  distroKind // 0: no word
		fixed string
		cause string
	}{
		{"both fixed at or below", []DistroFix{r("fips", "fixed", "3.0.2-0ubuntu1.10+fips1"), r("fips-updates", "fixed", "3.0.2-0ubuntu1.12+fips1")},
			distroFixedHere, "3.0.2-0ubuntu1.12+fips1", ""},
		{"fixed and not affected", []DistroFix{r("fips", "not_affected", ""), r("fips-updates", "fixed", "3.0.2-0ubuntu1.11+fips1")},
			distroFixedHere, "3.0.2-0ubuntu1.11+fips1", ""},
		{"both above: the highest fix", []DistroFix{r("fips", "fixed", "3.0.2-0ubuntu1.13+fips1"), r("fips-updates", "fixed", "3.0.2-0ubuntu1.14+fips1")},
			distroNeeded, "3.0.2-0ubuntu1.14+fips1", ""},
		{"above and affected with no fix", []DistroFix{r("fips", "open", ""), r("fips-updates", "fixed", "3.0.2-0ubuntu1.13+fips1")},
			distroNeeded, "3.0.2-0ubuntu1.13+fips1", ""},
		{"fixed here and affected with no fix", []DistroFix{r("fips", "open", ""), r("fips-updates", "fixed", "3.0.2-0ubuntu1.12+fips1")},
			0, "", DistroOtherBuild},
		{"fixed here and above", []DistroFix{r("fips", "fixed", "3.0.2-0ubuntu1.10+fips1"), r("fips-preview", "fixed", "3.0.5-0ubuntu0.1+fips2")},
			0, "", DistroOtherBuild},
		{"not affected and affected", []DistroFix{r("fips", "not_affected", ""), r("fips-updates", "open", "")}, 0, "", DistroOtherBuild},
		{"fixed here and being triaged", []DistroFix{r("fips-updates", "fixed", "3.0.2-0ubuntu1.11+fips1"), r("fips-preview", distroTriage, "")},
			0, "", DistroTriaging},
		{"being triaged alone", []DistroFix{r("fips-updates", distroTriage, "")}, 0, "", DistroTriaging},
		{"one stream alone", []DistroFix{r("fips-preview", "fixed", "3.0.2-0ubuntu1.13+fips1")}, distroNeeded, "3.0.2-0ubuntu1.13+fips1", ""},
	} {
		// the release's own rows say the opposite of the case: never read for the FIPS build
		rows := append(slices.Clone(c.rows), streamRow("22.04", "openssl", "", "fixed", "3.0.2-0ubuntu1.11"))
		j := judgeStream(jammy, fipsSSLRow(build), streamVuln("OpenSSL", "OpenSSL", streamSSLCPE, rows...), true)
		switch {
		case c.kind == 0 && (j.ok || j.cause != c.cause || j.closed() || j.finding() || !j.asked()):
			t.Errorf("%s: want asked with %s, got %+v ok %v cause %q; %+v", c.name, c.cause, j.a, j.ok, j.cause, j.result)
		case c.kind != 0 && (!j.ok || j.a.kind != c.kind || j.a.fixed != c.fixed):
			t.Errorf("%s: want kind %d fixed %s, got %+v ok %v cause %q", c.name, c.kind, c.fixed, j.a, j.ok, j.cause)
		case c.kind == distroNeeded && (!j.finding() || j.closed()), c.kind == distroFixedHere && (!j.closed() || j.finding()):
			t.Errorf("%s: the match %+v", c.name, j.result)
		}
	}
	// with no row of a FIPS stream for the release, a FIPS build reads as before: no word from the release's rows (it is not the
	// release's build), and NVD's ranges judge it
	j := judgeStream(jammy, fipsSSLRow(build), streamVuln("OpenSSL", "OpenSSL", streamSSLCPE, streamRow("22.04", "openssl", "", "fixed", "3.0.2-0ubuntu1.11"),
		streamRow("20.04", "openssl", "fips", "fixed", "1.1.1f-1ubuntu2.fips.9")), true)
	if j.ok || j.closed() || !j.finding() {
		t.Fatalf("a FIPS build with no FIPS row of its release: %+v ok %v; %+v", j.a, j.ok, j.result)
	}
}

// A stream's kernel is told by its name and reads its stream's rows; where the release names a kernel of that name too, its rows join
// (the device may run either build): a word decides only when they agree. Ubuntu's plain kernel never reads a stream's rows.
func TestUbuntuStream_KernelsOfAStreamAreToldByTheirName(t *testing.T) {
	t.Parallel()
	const noble, jammy, focal = "Ubuntu 24.04.1 LTS", "Ubuntu 22.04.5 LTS", "Ubuntu 20.04.6 LTS"
	rt := func(rows ...DistroFix) Vuln { return streamVuln("Linux", "Kernel", streamLinuxCPE, rows...) }
	streamFix := streamRow("24.04", "linux-realtime", "realtime", "fixed", "6.8.1-1020.21")
	if j := judgeStream(noble, streamKernelRow("6.8.1-1015.16", "linux-realtime"), rt(streamFix), true); !j.ok || j.a.kind != distroNeeded || j.a.fixed != "6.8.1-1020.21" ||
		j.a.stream != "realtime" || !j.finding() {
		t.Fatalf("a real-time kernel below its stream's fix: %+v ok %v; %+v", j.a, j.ok, j.result)
	}
	if j := judgeStream(noble, streamKernelRow("6.8.1-1020.21", "linux-realtime"), rt(streamFix), true); !j.ok || j.a.kind != distroFixedHere || !j.closed() {
		t.Fatalf("a real-time kernel at its stream's fix: %+v ok %v; %+v", j.a, j.ok, j.result)
	}
	// the release's own rows of linux-realtime join: they agree, or the kernel is asked
	plainFix := streamRow("24.04", "linux-realtime", "", "fixed", "6.8.1-1018.19")
	if j := judgeStream(noble, streamKernelRow("6.8.1-1019.20", "linux-realtime"), rt(streamFix, plainFix), true); j.ok || j.cause != DistroOtherBuild || j.closed() {
		t.Fatalf("a real-time kernel the release calls fixed and the stream does not: %+v ok %v cause %q", j.a, j.ok, j.cause)
	}
	if j := judgeStream(noble, streamKernelRow("6.8.1-1020.21", "linux-realtime"), rt(streamFix, plainFix), true); !j.ok || j.a.kind != distroFixedHere || !j.closed() {
		t.Fatalf("a real-time kernel both call fixed: %+v ok %v", j.a, j.ok)
	}
	// a signed BlueField kernel the stream states not affected; a FIPS cloud kernel below its fix
	bf := streamVuln("Linux", "Kernel", streamLinuxCPE, streamRow("22.04", "linux-bluefield", "bluefield", "not_affected", ""))
	if j := judgeStream(jammy, streamKernelRow("5.15.0-1060.62", "linux-signed-bluefield"), bf, true); !j.ok || j.a.kind != distroNotAffected || j.a.pro || !j.closed() {
		t.Fatalf("a BlueField kernel its stream states not affected: %+v ok %v; %+v", j.a, j.ok, j.result)
	}
	fips := streamVuln("Linux", "Kernel", streamLinuxCPE, streamRow("20.04", "linux-aws-fips", "fips", "fixed", "5.4.0-1101.109"))
	if j := judgeStream(focal, streamKernelRow("5.4.0-1100.108", "linux-aws-fips"), fips, true); !j.ok || j.a.kind != distroNeeded || j.a.fixed != "5.4.0-1101.109" {
		t.Fatalf("a FIPS cloud kernel below its fix: %+v ok %v", j.a, j.ok)
	}
	// Ubuntu's own kernel never reads a stream's rows, nor a stream's kernel another stream's
	if j := judgeStream(noble, streamKernelRow("6.8.0-49.49", "linux-signed"), rt(streamFix, streamRow("24.04", "linux", "realtime", "not_affected", "")), true); j.ok || j.closed() {
		t.Fatalf("the release's kernel decided by a stream's rows: %+v; %+v", j.a, j.result)
	}
	if j := judgeStream(jammy, streamKernelRow("5.15.0-1060.62", "linux-bluefield"), streamVuln("Linux", "Kernel", streamLinuxCPE,
		streamRow("22.04", "linux-bluefield", "realtime", "not_affected", "")), true); j.ok || j.closed() {
		t.Fatalf("a BlueField kernel decided by the real-time stream: %+v; %+v", j.a, j.result)
	}
}

// A CVE only a stream lists for a package (no NVD row names the product) reaches the stream's build through the stream's rows, and
// never the release's own build of that package; the feeds are asked for the stream's rows by its keys.
func TestUbuntuStream_ACVEOnlyAStreamListsReachesItsBuilds(t *testing.T) {
	t.Parallel()
	const jammy = "Ubuntu 22.04.5 LTS"
	v := silKEV(streamCVE, "Acme", "Other", []DistroFix{streamRow("22.04", "openssl", "fips-updates", "fixed", "3.0.2-0ubuntu1.13+fips1")})
	if j := judgeStream(jammy, fipsSSLRow("3.0.2-0ubuntu1.12+fips1"), v, false); !j.finding() {
		t.Fatalf("the FIPS build: %+v", j.result)
	}
	if j := judgeStream(jammy, fipsSSLRow("3.0.2-0ubuntu1.12"), v, false); j.finding() || j.closed() {
		t.Fatalf("the release's build: %+v", j.result)
	}
	dev := Asset{ID: "a-1", OS: jammy, Software: []Software{fipsSSLRow("3.0.2-0ubuntu1.12+fips1")}}
	_, _, pkgs := DevicePackages(dev)
	if want := []string{"openssl", "openssl:fips", "openssl:fips-preview", "openssl:fips-updates"}; !slices.Equal(pkgs, want) {
		t.Fatalf("the packages the feeds keep rows for: %v, want %v", pkgs, want)
	}
	dev.Software = []Software{fipsSSLRow("3.0.2-0ubuntu1.12")}
	if _, _, pkgs = DevicePackages(dev); !slices.Equal(pkgs, []string{"openssl"}) {
		t.Fatalf("the release's build asks for %v", pkgs)
	}
}

// The closing gate reads the same scope: an open finding of a FIPS build closes on its stream's fix, and the release's own fix, which
// its revision sorts above, never closes it.
func TestUbuntuStream_TheGateClosesAFIPSBuildOnItsStreamsWordOnly(t *testing.T) {
	t.Parallel()
	const jammy = "Ubuntu 22.04.5 LTS"
	w := newSilWorld(t, jammy, fipsSSLRow("3.0.2-0ubuntu1.12+fips1"))
	open := streamVuln("OpenSSL", "OpenSSL", streamSSLCPE, streamRow("22.04", "openssl", "fips-updates", "fixed", "3.0.2-0ubuntu1.13+fips1"))
	if fs, _ := w.pass(t, open); len(fs) != 1 || fs[0].State != StateOpen {
		t.Fatalf("setup: want one open finding, got %+v", fs)
	}
	plain := streamVuln("OpenSSL", "OpenSSL", streamSSLCPE, streamRow("22.04", "openssl", "", "fixed", "3.0.2-0ubuntu1.11"))
	if fs, _ := w.pass(t, plain); len(fs) != 1 || fs[0].State != StateOpen {
		t.Fatalf("the release's fix closed the FIPS build's finding: %+v", fs)
	}
	fixed := streamVuln("OpenSSL", "OpenSSL", streamSSLCPE, streamRow("22.04", "openssl", "fips-updates", "fixed", "3.0.2-0ubuntu1.12+fips1"))
	if fs, _ := w.pass(t, fixed); len(fs) != 1 || fs[0].State == StateOpen || fs[0].held() != "" {
		t.Fatalf("the stream's fix did not close the FIPS build's finding: %+v", fs)
	}
	// the proof's scope: the FIPS pocket of the release, never its main archive
	in := swInfoOn(fipsSSLRow("3.0.2-0ubuntu1.12+fips1"), Asset{OS: jammy})
	in.shadow = true
	d, ok := distroVerdict(in, fixed)
	g := shadowDistro(in, fixed, d)
	if !ok || g == nil || len(g.proofs) != 1 {
		t.Fatalf("the shadow: %+v %v", g, ok)
	}
	b := g.proofs[0].Scope.Origin.Builds
	if len(b) != 1 || b[0].Pocket != "fips" || b[0].Release != "22.04" {
		t.Fatalf("the proof speaks for %+v", b)
	}
	if t2, _ := g.proofs[0].Scope.Origin.contains(packageBuild(Origin{Kind: OriginDistro, Distro: "ubuntu", Release: "22.04"}, "3.0.2-0ubuntu1.13")); t2 == Yes {
		t.Fatal("the stream's proof speaks for the release's own build")
	}
}
