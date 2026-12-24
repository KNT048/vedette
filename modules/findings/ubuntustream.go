package findings

import (
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/debver"
)

// Ubuntu Pro's streams of other builds. Beside a release's own packages (main archive and its Ubuntu Pro pocket, ESM), Ubuntu Pro ships
// builds of its own in streams: the FIPS 140 certified modules (fips), FIPS with security updates (fips-updates), the next
// certification's candidates (fips-preview), Real-time Ubuntu's kernels (realtime) and the kernels of Ubuntu for NVIDIA BlueField
// (bluefield). A stream's build of a source package is another build than the release's package of that name, with fixes of its own:
// Ubuntu fixed CVE-2018-20685 in 16.04's openssh at 1:7.2p2-4ubuntu2.7 and in its FIPS stream at 1:7.2p2-4ubuntu2.fips.2.8.1, and a
// FIPS build 1:7.2p2-4ubuntu2.fips.2.8 sorts above the plain fix while it does not carry it. So the two never speak for each other:
//   - feeds keeps a stream's rows under a package key of their own ("openssh:fips", feeds.UbuntuStreamPackage), which no source
//     package name can be: every reader of the release's package by its name (distroVerdict, distroSilence, the released-after-fix
//     rule, the closing gate) never sees them;
//   - a stream's rows are read only for a build that carries the stream's mark (ubuntuFamilyOf): a userland build whose revision is
//     Ubuntu's own form with the FIPS mark after it ("4ubuntu2.fips.2.8", "0ubuntu1.12+fips1"), or a kernel whose source package names
//     the stream ("linux-fips", "linux-aws-fips", "linux-realtime", "linux-intel-iot-realtime", "linux-bluefield"); such a build reads
//     its family's streams (FIPS: fips, fips-updates and fips-preview, whose builds carry the same mark) and never the release's own
//     word, which is about other builds (a FIPS revision is no own build of the release: ownBuild). A kernel's name is its only mark, and
//     the release may ship a kernel of that name in its own archive too, so its release's rows of that kernel join the family's;
//   - the members (each stream with a row of the package for the device's release, and a kernel's release) are read alone, each as
//     a release's rows are (chooseInRelease, rowVerdict), and the build is decided only when they agree: not affected when every one
//     that speaks for it proves it (at or above its fix, or not affected), affected when every one that speaks for it says it is (below
//     its fix, or affected with no fix yet: the highest fix is named); a member being triaged beside a proof, or members that disagree,
//     decide nothing (asked: distro_triage, distro_other_build). The build is not known to follow one stream rather than another, so
//     a stream's word never decides alone where another stream of its family says otherwise;
//   - with no row of its family's streams for the device's release, a build reads as before (a FIPS revision is no build of the
//     release's: NVD's ranges judge it; a kernel reads its release's rows).
// The closing gate reads the same scope: a FIPS build is of its release's "fips" pocket (packageBuild), and a stream's row speaks for
// that pocket only (a kernel's for the kernel of its name: rowBuilds).

// ubuntuFamily is the streams one build may come from, as its mark tells (ubuntuFamilyOf).
type ubuntuFamily uint8

const (
	familyNone      ubuntuFamily = iota
	familyFIPS                   // fips, fips-updates, fips-preview: a "fips" revision mark, or a kernel named "…-fips"
	familyRealtime               // realtime: a kernel named "…-realtime…"
	familyBlueField              // bluefield: a kernel named "linux-bluefield"
)

// familyStreams are each family's streams, as feeds keys their rows (feeds.UbuntuStreams).
var familyStreams = [...][]string{familyFIPS: {"fips", "fips-updates", "fips-preview"}, familyRealtime: {"realtime"},
	familyBlueField: {"bluefield"}}

// familyPocket is the pocket of a release a userland build of the family is of (Origin.Pocket, packageBuild), and streamPocket the
// pocket a stream's row of a userland package speaks for (rowBuilds).
var (
	familyPocket = [...]string{familyFIPS: "fips", familyRealtime: "realtime", familyBlueField: "bluefield"}
	streamPocket = map[string]string{"fips": familyPocket[familyFIPS], "fips-updates": familyPocket[familyFIPS], "fips-preview": familyPocket[familyFIPS],
		"realtime": familyPocket[familyRealtime], "bluefield": familyPocket[familyBlueField]}
)

// streamWords name a stream in a finding's evidence. A stream's fix is the stream's own update, not the ubuntu_pro channel's "attach
// Ubuntu Pro (ESM) and install the updates": a certified FIPS machine takes a fix only by enabling fips-updates, a compliance decision,
// so the finding names the stream and the fixed release and leaves the channel unset.
var streamWords = map[string]string{"fips": "Ubuntu Pro FIPS", "fips-updates": "Ubuntu Pro FIPS-updates", "fips-preview": "Ubuntu Pro FIPS-preview",
	"realtime": "Real-time Ubuntu", "bluefield": "Ubuntu for NVIDIA BlueField"}

// streamPackage is the package key of source package pkg's rows in stream s ("openssl:fips-updates"), as feeds keeps them
// (feeds.UbuntuStreamPackage: the two are checked equal by a test).
func streamPackage(pkg, s string) string { return pkg + ":" + s }

// streamOfKey is the source package and stream of a stream's package key, ok false for any other package.
func streamOfKey(key string) (pkg, stream string, ok bool) {
	pkg, stream, ok = strings.Cut(key, ":")
	if !ok || streamWords[stream] == "" {
		return "", "", false
	}
	return pkg, stream, true
}

// fipsRevisionRE is a revision with the FIPS streams' mark after Ubuntu's own form: ".fips.N[.N…]" (16.04, 18.04, 20.04:
// "4ubuntu2.fips.2.8.1"), with a backport's "~YY.MM.N…" after it (18.04's OpenSSL: "1ubuntu2.fips.2.1~18.04.23.8"), or "+fipsN[.N…]"
// or "~FipsN[.N…]" with a release candidate's "~rcN" after it (later releases: "0ubuntu1.12+fips1", 24.04's libgcrypt20
// "2ubuntu0.1~Fips1~rc11"), as the FIPS streams' fixes in Ubuntu's data are written (2026-12-14).
var fipsRevisionRE = regexp.MustCompile(`^(.+?)(?:\.(?i:fips)\.[0-9]+(?:\.[0-9]+)*(?:~[0-9]{2}\.[0-9]{2}(?:\.[0-9]+)*)?|[+~](?i:fips)[0-9]+(?:\.[0-9]+)*(?:~rc[0-9]+)?)$`)

// fipsBuild says revision rev is Ubuntu's own form with the FIPS mark after it: a build of the FIPS streams.
func fipsBuild(rev string) bool {
	if !strings.Contains(strings.ToLower(rev), "fips") {
		return false
	}
	m := fipsRevisionRE.FindStringSubmatch(rev)
	return m != nil && ubuntuOwn(m[1])
}

// ubuntuFamilyOf is the family of Ubuntu Pro's streams the installed release ver of source package pkg (as Ubuntu's data names it) is a
// build of, by its mark: a kernel by its name (a stream's word in it: "linux-aws-fips", "linux-realtime-6.8", "linux-bluefield"), built
// by Ubuntu (ownBuild); any other package by the FIPS mark of its revision (fipsBuild). familyNone for any other build.
func ubuntuFamilyOf(pkg, ver string) ubuntuFamily {
	if pkg == "" {
		return familyNone
	}
	if kernelSource(pkg) {
		if !ownBuild("ubuntu", pkg, ver, false) {
			return familyNone
		}
		for rest := pkg; rest != ""; {
			var word string
			word, rest, _ = strings.Cut(rest, "-")
			switch word {
			case "fips":
				return familyFIPS
			case "realtime":
				return familyRealtime
			case "bluefield":
				return familyBlueField
			}
		}
		return familyNone
	}
	if fipsBuild(debver.Revision(ver)) {
		return familyFIPS
	}
	return familyNone
}

// streamOwnBuild is the own-build rule of a stream's build (ubuntuStreamData.own): Ubuntu's own revision (a kernel's ABI revision
// included), or its own form with the FIPS mark after it.
func streamOwnBuild(pkg, ver string, strict bool) bool {
	return ownBuild("ubuntu", pkg, ver, strict) || !kernelSource(pkg) && fipsBuild(debver.Revision(ver))
}

// ubuntuStreamData reads a stream's rows as Ubuntu's own (ubuntuData), with its builds' own form (streamOwnBuild). It is never a
// device's adapter (distroAdapters): streamJudge reads a member through it.
var ubuntuStreamData = &distroData{id: "ubuntu", name: "Ubuntu", is: func(o string) bool { return osVendor(o) == "canonical" },
	os: func(a Asset) string { return a.OS }, rel: debRelease, kernelRule: true, pkgOf: debPkgOf, release: debReleaseOf,
	source: func(src string) string { return securitySource("ubuntu", src) }, own: streamOwnBuild, upstream: debUpstreamBuild("ubuntu"),
	applies: debAppliesBy("ubuntu", func(pkg, v string) bool { return streamOwnBuild(pkg, v, false) }), compare: debCompare, choose: chooseInRelease}

// streamKeys are the package keys of the streams build row in may be of (its family's), nil for a row of no stream: what the feeds keep
// and the match pass reaches the row's pairs by, beside its source package.
func streamKeys(in swInfo) []string {
	if in.pkgStream == familyNone || in.pkgDistro == nil {
		return nil
	}
	pkg := in.pkgDistro.source(in.pkgSrc)
	out := make([]string, 0, len(familyStreams[in.pkgStream]))
	for _, s := range familyStreams[in.pkgStream] {
		out = append(out, streamPackage(pkg, s))
	}
	return out
}

// streamRead is what the rows of Ubuntu Pro's streams say of one build (streamJudge).
type streamRead struct {
	// has: the build carries a stream's mark and some stream of its family has a row of its package for the device's release; only
	// those rows (and a kernel's release's own) decide it then
	has bool
	a   distroAnswer
	ok  bool
	// cause is, when has and not ok, why nothing decides: DistroTriaging (a member is still triaging it beside a proof, or alone), else
	// DistroOtherBuild (the members disagree, or none speaks for the installed build)
	cause string
}

// streamMember is one source of a word on a stream's build: a stream's rows, or (stream "") a kernel's release's own rows.
type streamMember struct {
	stream string
	rows   []DistroFix
}

// streamJudge reads the rows of the streams of the build row in carries the mark of (the rule at the top of this file).
func streamJudge(in swInfo, v Vuln) streamRead {
	d := in.pkgDistro
	if in.pkgStream == familyNone || d != ubuntuData || in.pkgRel == "" || in.pkgVer == "" || in.pkgSrc == "" || len(v.Distro) == 0 {
		return streamRead{}
	}
	pkg, ver := d.source(in.pkgSrc), d.release(in.pkgVer)
	if ver == "" {
		return streamRead{}
	}
	ofRelease := func(f DistroFix) bool { return f.Release == in.pkgRel }
	var members []streamMember
	for _, s := range familyStreams[in.pkgStream] {
		key := streamPackage(pkg, s)
		rows := distroRowsOf(v, key)
		if slices.ContainsFunc(rows, ofRelease) {
			members = append(members, streamMember{s, rows})
		}
	}
	if len(members) == 0 {
		return streamRead{}
	}
	if kernelSource(pkg) { // the release may ship a kernel of this name too: its own word on it joins
		if rows := distroRowsOf(v, pkg); slices.ContainsFunc(rows, ofRelease) {
			members = append(members, streamMember{"", rows})
		}
	}
	var closes, affects []distroAnswer
	triage := false
	for _, m := range members {
		md := ubuntuStreamData
		if m.stream == "" {
			md = ubuntuData
		}
		f, ok := md.choose(m.rows, in.osName, in.pkgRel, ver)
		if !ok {
			continue
		}
		a, ok := rowVerdict(in, md, pkg, ver, f, m.rows)
		switch {
		case ok:
			a.stream = m.stream
			if m.stream != "" {
				a.pro = false // not the ESM channel: the stream's own update (streamWords)
			}
			if a.kind == distroNeeded {
				affects = append(affects, a)
			} else {
				closes = append(closes, a)
			}
		case memberTriaging(m.rows, md, in.pkgRel, d.release(in.buildVer())):
			triage = true
		}
	}
	switch {
	case len(closes) > 0 && (len(affects) > 0 || triage): // the members disagree about this build: nothing decides
		if triage {
			return streamRead{has: true, cause: DistroTriaging}
		}
		return streamRead{has: true, cause: DistroOtherBuild}
	case len(affects) > 0:
		return streamRead{has: true, a: highestFix(affects), ok: true}
	case len(closes) > 0:
		return streamRead{has: true, a: highestFix(closes), ok: true}
	case triage:
		return streamRead{has: true, cause: DistroTriaging}
	}
	return streamRead{has: true, cause: DistroOtherBuild}
}

// distroRowsOf are v's Ubuntu rows of package key pkg, every release.
func distroRowsOf(v Vuln, pkg string) []DistroFix {
	var out []DistroFix
	for _, f := range v.Distro {
		if f.Distro == "ubuntu" && f.Package == pkg {
			out = append(out, f)
		}
	}
	return out
}

// memberTriaging says a member's rows state that the installed build is still being triaged on the release (a triage row that speaks
// for it).
func memberTriaging(rows []DistroFix, d *distroData, rel, ver string) bool {
	return slices.ContainsFunc(rows, func(f DistroFix) bool {
		return f.Release == rel && f.Status == distroTriage && speaksFor(f, rows, d, rel, ver)
	})
}

// highestFix is the answer of as (all of one kind) with the highest fixed release: the fix a build must reach for every member that
// names one; the first answer when none names one (one with the reason no fix comes, before one without).
func highestFix(as []distroAnswer) distroAnswer {
	best := as[0]
	for _, a := range as[1:] {
		switch {
		case a.fixed != "" && best.fixed == "":
			best = a
		case a.fixed != "" && best.fixed != "":
			if c, err := debver.Compare(a.fixed, best.fixed); err == nil && c > 0 {
				best = a
			}
		case a.fixed == "" && best.fixed == "" && best.reason == "" && a.reason != "":
			best = a
		}
	}
	return best
}

// streamSpeaks says some stream of the family of the build row in carries the mark of has a row of its package for the device's release
// (streamJudge decides the row, or names why it does not).
func streamSpeaks(in swInfo, v Vuln) bool {
	keys := streamKeys(in)
	return len(keys) > 0 && in.pkgRel != "" && slices.ContainsFunc(v.Distro, func(f DistroFix) bool {
		return f.Distro == "ubuntu" && f.Release == in.pkgRel && slices.Contains(keys, f.Package)
	})
}

// streamLabel is the words a finding's evidence names a stream's word by (" (Ubuntu Pro FIPS-updates)"), "" for the release's own.
func streamLabel(d distroAnswer) string {
	if w := streamWords[d.stream]; w != "" {
		return " (" + w + ")"
	}
	return ""
}
