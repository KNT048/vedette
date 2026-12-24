package findings

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/debver"
)

// The distribution producers' scopes, generated (the closing gate's second layer for the distribution's data). Every case is one
// package row an agent read on one device and one CVE: a distribution (Ubuntu with its Pro pocket, Debian, Alpine) and the device's
// release, a package (named as its source, or a binary of another name, or the running kernel), the distribution's rows for the CVE
// (fixed, not affected, affected with no fix yet, being triaged; in the device's release or another one; publicly or only in Ubuntu
// Pro; for this package or another), the installed release in each shape a device reports (the distribution's own build below, at
// or past the fix, of an earlier or later upstream release, with an epoch, an ESM upload "+esmN" or "~esmN", a release backport, a
// rebuild, a build left from another release, a backport repository's, a PPA's, a vendor's, an upstream native one), with and without
// NVD's upstream rows, exploited or not. Each goes through the real match of the device and the gate's reading of the steps that
// proved it not affected (gateStepsOf, the path a finding that went away is decided by). Then, for every pair the gate closes:
//   - the record stated it: lbStated, written from the records' own semantics (not from the producers), says the installation is not
//     affected;
//   - the proof's scope is inside what a generated row stated: its product is the row's source package, each build it names is the
//     distribution's own build of a release a row is about (a public row for the main archive, a public or Pro row for the Pro
//     pocket), and its versions are the row's (from its fixed release on, or every version of a "not affected");
//   - a statement of upstream data (NVD) closes only an upstream build, at an upstream version past its fix.
//
// A pair the records state not affected that the gate leaves open is counted (the producers are stricter than the records in places:
// a later kernel series, a later upstream release of another epoch), never a failure.

// lbShape is an installed package release with what the version conventions make of it: who built it (lbOwn: the distribution, for a
// fix; strict: also for a "not affected", which on Ubuntu needs Ubuntu's own mark), the release it was built for ("R" the device's,
// "O" another), and whether it is an Ubuntu Pro (ESM) upload.
type lbShape struct {
	ver    string
	build  int // lbOwn, lbMarked (the distribution's mark outside its own form: builder unknown), lbUpstream
	strict bool
	rel    string
	esm    bool
	vendor bool // the device's package manager says another party's archive gave it (PkgOrigin vendor)
}

const (
	lbOwn = iota
	lbMarked
	lbUpstream
)

// lbDistro is one device release and what is generated for it.
type lbDistro struct {
	id, os, rel, other string
	scheme             string
	shapes, kernel     []lbShape
	fixes, proFixes    []string // the fixed releases of the package's rows (public, Ubuntu Pro)
	kernelFix          string
	kernelSrc          string
	otherFix           string   // the fix of another release (Debian, Ubuntu: a release published before the device's)
	kernelOther        string   // the kernel's fix of another release
	older              string   // a release published before other
	kernelPro          []string // the kernel's fixed releases of Ubuntu Pro
	// pastSupport: the release is past its standard support (hand-written: 20.04's ended on 2025-05-29), so its public archive takes
	// no more uploads and Ubuntu Pro numbers its updates as the release's own
	pastSupport bool
}

// The tests read the end of standard support at a fixed day, so a release's support ending later never changes what they expect.
func init() { supportClock = func() time.Time { return time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC) } }

// lbUnmarkedPro are the generated Ubuntu Pro fixed releases numbered as the release's own updates, without an ESM mark (hand-written).
var lbUnmarkedPro = map[string]bool{"5.4.0-215.235": true, "2.4.1-0ubuntu0.20.04.5": true, "2.4.1-0ubuntu0.24.04.2": true}

func lbExpand(s []lbShape, r, o string) []lbShape {
	out := slices.Clone(s)
	for i := range out {
		out[i].ver = strings.NewReplacer("{R}", r, "{O}", o).Replace(out[i].ver)
	}
	return out
}

var lbDistros = []lbDistro{
	{id: "ubuntu", os: "Ubuntu 24.04.1 LTS", rel: "24.04", other: "22.04", scheme: SchemeDeb,
		shapes: lbExpand([]lbShape{
			{"2.4.1-1ubuntu0.1", lbOwn, true, "R", false, false},
			{"2.4.1-1ubuntu0.2", lbOwn, true, "R", false, false},
			{"2.4.1-1ubuntu0.3", lbOwn, true, "R", false, false},
			{"2.4.1-1ubuntu0.2build1", lbOwn, true, "R", false, false},
			{"2.4.1-1build1", lbOwn, true, "R", false, false},
			{"2.4.1-0ubuntu0.{R}.1", lbOwn, true, "R", false, false},
			{"2.4.1-0ubuntu0.{R}.3", lbOwn, true, "R", false, false},
			{"2.4.1-1ubuntu0.3~{R}.1", lbOwn, true, "R", false, false},
			{"2.5.0-1ubuntu1", lbOwn, true, "R", false, false},
			{"2.3.0-1ubuntu1", lbOwn, true, "R", false, false},
			{"2.4.1-1", lbOwn, false, "R", false, false}, // taken from Debian unchanged: Ubuntu's for a fix, no mark for a "not affected"
			{"2.4.1-3", lbOwn, false, "R", false, false},
			{"1:2.4.1-1ubuntu0.3", lbOwn, true, "R", false, false},
			{"2.4.1-1ubuntu0.2+esm1", lbOwn, true, "R", true, false},
			{"2.4.1-1ubuntu0.1+esm1", lbOwn, true, "R", true, false},
			{"2.4.1-1ubuntu0.1~esm1", lbOwn, true, "R", true, false},
			{"2.4.1-1ubuntu0.3~esm1", lbOwn, true, "R", true, false},
			{"2.4.1-1ubuntu0.3~{R}.1+esm1", lbOwn, true, "R", true, false},
			{"2.4.1-0ubuntu0.{O}.3", lbOwn, true, "O", false, false}, // left from the release the device was upgraded from
			{"2.4.1-1ubuntu0.3~{O}.1", lbOwn, true, "O", false, false},
			{"2.4.1-1ubuntu0.3~24.10.1", lbOwn, true, "X", false, false}, // an interim release's backport
			{"2.4.1-1ubuntu0.3", lbUpstream, false, "", false, true},     // Ubuntu's form, from another party's archive
			{"2.4.1-1ubuntu{R}", lbMarked, false, "", false, false},      // a vendor's revision named after the release
			{"2.4.1-1~ubuntu{R}.1", lbMarked, false, "", false, false},
			{"2.4.1-1ubuntu0.3~ppa1", lbMarked, false, "", false, false},
			{"2.4.1-1~noble", lbUpstream, false, "", false, false},
			{"2.4.1-1ppa1~noble", lbUpstream, false, "", false, false},
			{"2.4.1-1+ubuntu{R}.1+deb.sury.org+1", lbUpstream, false, "", false, false},
			{"2.4.1", lbUpstream, false, "", false, false},
			{"2.4.1-1+deb12u3", lbUpstream, false, "", false, false}, // Debian's build installed on Ubuntu
		}, "24.04", "22.04"),
		fixes: []string{"2.4.1-1ubuntu0.2", "2.4.1-0ubuntu0.24.04.2", "1:2.4.1-1ubuntu0.2"},
		// the third: a later public upload sorts above it; the last: a Pro fix without the ESM mark on a release in standard support
		proFixes: []string{"2.4.1-1ubuntu0.2+esm1", "2.4.1-1ubuntu0.1~esm1", "2.4.1-1ubuntu0.1+esm1", "2.4.1-0ubuntu0.24.04.2"},
		otherFix: "2.4.1-0ubuntu0.22.04.2",
		kernel: []lbShape{
			{"6.8.0-45.45", lbOwn, true, "R", false, false},
			{"6.8.0-47.47", lbOwn, true, "R", false, false},
			{"6.8.0-49.49", lbOwn, true, "R", false, false},
			{"6.8.0-49.49~22.04.1", lbOwn, true, "O", false, false}, // 22.04's HWE kernel
			{"6.8.0-49.49~ppa1", lbUpstream, false, "", false, false},
			{"6.5.0-50.50", lbOwn, true, "R", false, false},
			{"6.11.0-10.10", lbOwn, true, "R", false, false},
		},
		kernelFix: "6.8.0-47.47", kernelSrc: "linux-signed", kernelOther: "6.5.0-10.10", older: "20.04"},
	{id: "ubuntu", os: "Ubuntu 20.04.6 LTS", rel: "20.04", other: "18.04", older: "16.04", scheme: SchemeDeb, pastSupport: true,
		shapes: []lbShape{
			{"2.4.1-0ubuntu0.20.04.4", lbOwn, true, "R", false, false},
			{"2.4.1-0ubuntu0.20.04.5", lbOwn, true, "R", false, false}, // the ESM update, numbered as the release's own
			{"2.4.1-0ubuntu0.20.04.6", lbOwn, true, "R", false, false},
			{"2.4.1-0ubuntu0.20.04.4+esm1", lbOwn, true, "R", true, false},
			{"2.4.1-0ubuntu0.20.04.5+esm1", lbOwn, true, "R", true, false},
			{"2.4.1-0ubuntu0.18.04.6", lbOwn, true, "O", false, false},
			{"2.4.1-1~focal", lbUpstream, false, "", false, false},
		},
		fixes:    []string{"2.4.1-0ubuntu0.20.04.3"},
		proFixes: []string{"2.4.1-0ubuntu0.20.04.5", "2.4.1-0ubuntu0.20.04.4+esm1"},
		otherFix: "2.4.1-0ubuntu0.18.04.2",
		kernel: []lbShape{
			{"5.4.0-214.234", lbOwn, true, "R", false, false},
			{"5.4.0-215.235", lbOwn, true, "R", false, false},
			{"5.4.0-216.236", lbOwn, true, "R", false, false}, // a later ESM kernel
			{"5.4.0-216.236~18.04.1", lbOwn, true, "O", false, false},
			{"5.4.0-216.236~ppa1", lbUpstream, false, "", false, false},
		},
		kernelFix: "5.4.0-200.220", kernelPro: []string{"5.4.0-215.235"}, kernelSrc: "linux-signed", kernelOther: "4.15.0-200.211"},
	{id: "debian", os: "Debian GNU/Linux 13 (trixie)", rel: "13", other: "12", scheme: SchemeDeb,
		shapes: []lbShape{
			{"2.4.1-1+deb13u1", lbOwn, true, "R", false, false},
			{"2.4.1-1+deb13u2", lbOwn, true, "R", false, false},
			{"2.4.1-1+deb13u3", lbOwn, true, "R", false, false},
			{"2.4.1-1~deb13u3", lbOwn, true, "R", false, false},
			{"2.4.1-1+deb13u2+b1", lbOwn, true, "R", false, false},
			{"2.4.1-1", lbOwn, true, "R", false, false},
			{"2.4.1-3", lbOwn, true, "R", false, false},
			{"2.5.0-1", lbOwn, true, "R", false, false},
			{"2.3.0-1", lbOwn, true, "R", false, false},
			{"1:2.4.1-1+deb13u3", lbOwn, true, "R", false, false},
			{"2.5.0-1+deb13u1", lbOwn, true, "R", false, false},
			{"2.4.1-1+deb12u5", lbOwn, true, "O", false, false},
			{"2.4.1-1~deb12u5", lbOwn, true, "O", false, false},
			{"2.4.1-1+deb13u3", lbUpstream, false, "", false, true}, // Debian's form, from another party's archive
			{"2.4.1-1~bpo13+1", lbMarked, false, "", false, false},
			{"2.4.1-1~trixie", lbUpstream, false, "", false, false},
			{"2.4.1", lbUpstream, false, "", false, false},
			{"2.4.1-1ubuntu0.3", lbUpstream, false, "", false, false},
			{"2.4.1-1debian13", lbUpstream, false, "", false, false},
		},
		fixes:    []string{"2.4.1-1+deb13u2", "2.4.1-1~deb13u2", "2.4.1-2", "1:2.4.1-1+deb13u2"},
		otherFix: "2.4.1-1+deb12u2",
		kernel: []lbShape{
			{"6.12.48-1", lbOwn, true, "R", false, false},
			{"6.12.57-1", lbOwn, true, "R", false, false},
			{"6.12.60-1", lbOwn, true, "R", false, false},
			{"6.12.60-1+deb13u1", lbOwn, true, "R", false, false},
			{"6.1.128-1", lbOwn, true, "R", false, false},
			{"6.1.128-1+deb12u1", lbOwn, true, "O", false, false},
			{"6.16.3-1~bpo13+1", lbMarked, false, "", false, false},
		},
		kernelFix: "6.12.57-1", kernelSrc: "linux-signed-amd64", kernelOther: "6.1.100-1", older: "11"},
	{id: DistroAlpine, os: "Alpine Linux v3.20", rel: "3.20", other: "3.21", scheme: SchemeAPK,
		shapes: []lbShape{
			{"2.4.1-r1", lbOwn, true, "R", false, false},
			{"2.4.1-r2", lbOwn, true, "R", false, false},
			{"2.4.1-r3", lbOwn, true, "R", false, false},
			{"2.5.0-r0", lbOwn, true, "R", false, false},
			{"2.3.0-r5", lbOwn, true, "R", false, false},
			{"2.4.1_p1-r0", lbOwn, true, "R", false, false},
			{"2.4.2-r0", lbOwn, true, "R", false, false},
		},
		fixes: []string{"2.4.1-r2"}, otherFix: "2.4.1-r4"},
}

// lbRows are the distribution's rows of one generated record, for the device's release (rel), another release published before it
// (other) and the source package pkg: each a set of statuses a distribution's files can hold for one CVE at once.
func lbRows(d lbDistro, pkg, fix, pro string) (out map[string][]DistroFix) {
	row := func(rel, status, fixed string, isPro bool) DistroFix {
		return DistroFix{Distro: d.id, Release: rel, Package: pkg, Status: status, Fixed: fixed, Pro: isPro}
	}
	fx := func(isPro bool) DistroFix { return row(d.rel, "fixed", fix, isPro) }
	if pro != "" {
		fx = func(bool) DistroFix { return row(d.rel, "fixed", pro, true) }
	}
	na := func(isPro bool) DistroFix { return row(d.rel, "not_affected", "", isPro) }
	open := func(isPro bool, reason string) DistroFix {
		f := row(d.rel, "open", "", isPro)
		f.Reason = reason
		return f
	}
	tri := func(isPro bool) DistroFix { return row(d.rel, distroTriage, "", isPro) }
	other := row(d.other, "fixed", d.otherFix, false)
	out = map[string][]DistroFix{"none": nil}
	if d.id == DistroAlpine {
		if fix != "" {
			out["fixed"] = []DistroFix{fx(false)}
			out["fixed, and another branch's"] = []DistroFix{fx(false), other}
		}
		out["not affected"] = []DistroFix{na(false)}
		out["another branch's fix only"] = []DistroFix{other}
		out["another branch's not affected only"] = []DistroFix{row(d.other, "not_affected", "", false)}
		out["another package's fix"] = []DistroFix{{Distro: d.id, Release: d.rel, Package: pkg + "-extra", Status: "fixed", Fixed: "2.4.1-r2"}}
		return out
	}
	if d.id != "ubuntu" { // only Ubuntu has a Pro pocket
		defer func() {
			maps.DeleteFunc(out, func(name string, _ []DistroFix) bool { return strings.Contains(name, "Pro") })
		}()
	}
	isPro := pro != ""
	if fix != "" || pro != "" {
		out["fixed"] = []DistroFix{fx(isPro)}
		out["fixed, triaged"] = []DistroFix{fx(isPro), tri(false)}
		out["fixed, triaged in Pro"] = []DistroFix{fx(isPro), tri(true)}
		out["fixed, affected"] = []DistroFix{fx(isPro), open(false, "")}
		out["fixed, affected in Pro"] = []DistroFix{fx(isPro), open(true, "")}
		out["fixed, not affected"] = []DistroFix{fx(isPro), na(false)}
		out["fixed, another release's"] = []DistroFix{fx(isPro), other}
		out["another package's fix"] = []DistroFix{{Distro: d.id, Release: d.rel, Package: pkg + "-extra", Status: "fixed", Fixed: fix + pro}}
		return out
	}
	out["not affected"] = []DistroFix{na(false)}
	out["not affected in Pro"] = []DistroFix{na(true)}
	out["not affected, affected"] = []DistroFix{na(false), open(false, "")} // Ubuntu's VEX word beside its OSV record without a fixed event
	out["not affected, affected in Pro"] = []DistroFix{na(false), open(true, "")}
	out["not affected in Pro, affected"] = []DistroFix{na(true), open(false, "")}
	out["not affected, triaged"] = []DistroFix{na(false), tri(false)}
	out["not affected in Pro, triaged"] = []DistroFix{na(true), tri(false)}
	out["affected"] = []DistroFix{open(false, "")}
	out["affected, no update planned"] = []DistroFix{open(false, "postponed")}
	out["affected in Pro"] = []DistroFix{open(true, "")}
	out["triaged"] = []DistroFix{tri(false)}
	out["triaged in Pro"] = []DistroFix{tri(true)}
	out["another release's fix only"] = []DistroFix{other}
	out["another release's fix and not affected"] = []DistroFix{other, row(d.older, "not_affected", "", false)}
	out["another release's fix, affected there"] = []DistroFix{other, row(d.other, "open", "", false)}
	out["another release's fix, triaged here"] = []DistroFix{other, tri(false)}
	return out
}

// lbCase is one generated pair.
type lbCase struct {
	d                 lbDistro
	pkg               string // the source package as the rows name it
	sh                lbShape
	rows              []DistroFix
	what              string
	nvd               string // "", "inside" (NVD's upstream range holds the version), "outside" (NVD's range ends below it)
	exploited, kernel bool
}

func (c lbCase) String() string {
	return fmt.Sprintf("%s %s: %s %s (%s), nvd %q, exploited %v", c.d.id, c.d.rel, c.pkg, c.sh.ver, c.what, c.nvd, c.exploited)
}

// lbUpstreamOf is the upstream release of a package release (no epoch, no revision or apk release).
func lbUpstreamOf(ver string) string {
	if _, v, ok := strings.Cut(ver, ":"); ok {
		ver = v
	}
	if i := strings.LastIndexByte(ver, '-'); i > 0 {
		ver = ver[:i]
	}
	return ver
}

func lbCompare(_, a, b string) (int, bool) {
	for _, order := range lbOrder {
		i, j := slices.Index(order, a), slices.Index(order, b)
		if i >= 0 && j >= 0 {
			return i - j, true
		}
	}
	return 0, false
}

// lbOrder is the order of every installed own build and fixed release the generated rows compare, written out by hand from the
// packaging conventions (dpkg: the epoch first, then the upstream version, then the revision, where "~" sorts before the end, the end
// before a letter and a letter before "+" or "."; apk: "_p" after the release, then "-rN"), ascending, one list per numbering. The
// generated layer's oracle reads versions from these lists only, never from the comparators under test, and
// TestDistroProofs_VersionOrderIsTheConventions checks the comparators against them.
var lbOrder = [][]string{
	{ // Ubuntu packages
		"2.3.0-1ubuntu1",
		"2.4.1-0ubuntu0.22.04.2", "2.4.1-0ubuntu0.24.04.1", "2.4.1-0ubuntu0.24.04.2", "2.4.1-0ubuntu0.24.04.3",
		"2.4.1-1", "2.4.1-1build1",
		"2.4.1-1ubuntu0.1~esm1", "2.4.1-1ubuntu0.1", "2.4.1-1ubuntu0.1+esm1",
		"2.4.1-1ubuntu0.2", "2.4.1-1ubuntu0.2build1", "2.4.1-1ubuntu0.2+esm1",
		"2.4.1-1ubuntu0.3~24.04.1", "2.4.1-1ubuntu0.3~24.04.1+esm1", "2.4.1-1ubuntu0.3~esm1", "2.4.1-1ubuntu0.3",
		"2.4.1-3", "2.5.0-1ubuntu1",
		"1:2.4.1-1ubuntu0.2", "1:2.4.1-1ubuntu0.3",
	},
	{"6.5.0-10.10", "6.5.0-50.50", "6.8.0-45.45", "6.8.0-47.47", "6.8.0-49.49", "6.11.0-10.10"}, // Ubuntu kernels
	{ // Ubuntu 20.04 packages, past standard support
		"2.4.1-0ubuntu0.18.04.2", "2.4.1-0ubuntu0.20.04.3", "2.4.1-0ubuntu0.20.04.4", "2.4.1-0ubuntu0.20.04.4+esm1",
		"2.4.1-0ubuntu0.20.04.5", "2.4.1-0ubuntu0.20.04.5+esm1", "2.4.1-0ubuntu0.20.04.6",
	},
	{"4.15.0-200.211", "5.4.0-200.220", "5.4.0-214.234", "5.4.0-215.235", "5.4.0-216.236"}, // Ubuntu 20.04 kernels
	{ // Debian packages
		"2.3.0-1", "2.4.1-1~deb13u2", "2.4.1-1~deb13u3", "2.4.1-1", "2.4.1-1+deb12u2", "2.4.1-1+deb13u1", "2.4.1-1+deb13u2",
		"2.4.1-1+deb13u2+b1", "2.4.1-1+deb13u3", "2.4.1-2", "2.4.1-3", "2.5.0-1", "2.5.0-1+deb13u1", "1:2.4.1-1+deb13u2",
		"1:2.4.1-1+deb13u3",
	},
	{"6.1.100-1", "6.1.128-1", "6.12.48-1", "6.12.57-1", "6.12.60-1", "6.12.60-1+deb13u1"},              // Debian kernels
	{"2.3.0-r5", "2.4.1-r1", "2.4.1-r2", "2.4.1-r3", "2.4.1-r4", "2.4.1_p1-r0", "2.4.2-r0", "2.5.0-r0"}, // Alpine packages
}

// The comparators the producers use order the generated versions as the hand-written lists do.
func TestDistroProofs_VersionOrderIsTheConventions(t *testing.T) {
	t.Parallel()
	for k, order := range lbOrder {
		for i := 1; i < len(order); i++ {
			a, b := order[i-1], order[i]
			var c int
			if k == len(lbOrder)-1 {
				x, ok1 := parseAPK(a)
				y, ok2 := parseAPK(b)
				if !ok1 || !ok2 {
					t.Fatalf("apk %s or %s unreadable", a, b)
				}
				c = compareAPK(x, y)
			} else {
				var err error
				if c, err = debver.Compare(a, b); err != nil {
					t.Fatal(err)
				}
			}
			if c >= 0 {
				t.Errorf("%s sorts at or after %s, want before", a, b)
			}
		}
	}
}

// lbCovers says row f is about a build of release rel in the Pro pocket (esm) or the main archive. A fixed release or a "not affected"
// of the release is about its Pro pocket's builds too (an ESM upload is a later upload of the release's package); an "affected" or a
// triage of the release is about its main archive. A row of Ubuntu Pro is about the Pro pocket; its "not affected" or "affected" is
// about the main archive too when the release states nothing of its own about the package (Canonical tracks a universe package of an
// LTS release only in its Pro pocket), its fixed release never (an ESM upload's patch is not in a later public upload).
func lbCovers(f DistroFix, c lbCase, rel string, esm bool) bool {
	if f.Distro != c.d.id || f.Package != c.pkg || f.Release != rel {
		return false
	}
	public := slices.ContainsFunc(c.rows, func(r DistroFix) bool {
		return !r.Pro && r.Distro == f.Distro && r.Package == f.Package && r.Release == f.Release
	})
	switch {
	case f.Pro && f.Status == "fixed": // an ESM upload's fix: a later public upload need not carry it, unless none comes any more
		return esm || c.d.pastSupport && lbUnmarkedPro[f.Fixed]
	case f.Pro:
		return esm || !public
	case f.Status == "fixed" || f.Status == "not_affected":
		return true
	}
	return !esm
}

// lbStated is the generated records' answer, from their own semantics: the installation is not affected when it is the
// distribution's own build of the device's release, no row about its build says it is still being triaged, none says affected (but
// beside a "not affected", which outranks an affected row: Ubuntu's OSV record without a fixed event), and a row about its
// build states a fixed release it is at or past (each such row), or, with no fixed release, "not affected" (for a build with the
// distribution's own mark), or the device's release came out after every listed release had a fix it is at or past (with none open).
// rowOK names the rows that state it.
func lbStated(c lbCase) (bool, func(Proof) bool) {
	none := func(Proof) bool { return false }
	if c.sh.build != lbOwn || c.sh.rel != "R" {
		return false, none
	}
	var fixed, na []DistroFix
	listed, open := false, false
	// past standard support the public archive takes no more uploads: its "affected" or triage is about its last build, below a Pro
	// fix numbered as the release's own update, so it says nothing about a build at or above that fix
	belowPro := func(f DistroFix) bool {
		if f.Pro || !c.d.pastSupport {
			return false
		}
		return slices.ContainsFunc(c.rows, func(g DistroFix) bool {
			x, ok := lbCompare("", c.sh.ver, g.Fixed)
			return g.Pro && g.Status == "fixed" && g.Release == f.Release && g.Package == f.Package && lbUnmarkedPro[g.Fixed] && ok && x >= 0
		})
	}
	for _, f := range c.rows {
		if f.Distro == c.d.id && f.Package == c.pkg && f.Release == c.d.rel {
			listed = true
		}
		if !lbCovers(f, c, c.d.rel, c.sh.esm) || (f.Status == "open" || f.Status == distroTriage) && belowPro(f) {
			continue
		}
		switch f.Status {
		case "fixed":
			fixed = append(fixed, f)
		case "not_affected":
			na = append(na, f)
		case "open":
			open = true
		default: // being triaged
			return false, none
		}
	}
	if open && (len(fixed) > 0 || len(na) == 0) { // affected; beside a "not affected" only (Ubuntu's OSV record without a fixed event) the stated word stands
		return false, none
	}
	scheme := c.d.scheme
	switch {
	case len(fixed) > 0:
		for _, f := range fixed {
			if x, ok := lbCompare(scheme, c.sh.ver, f.Fixed); !ok || x < 0 {
				return false, none
			}
		}
		return true, func(p Proof) bool {
			return p.Kind == ProofFixedAt && slices.ContainsFunc(fixed, func(f DistroFix) bool { return lbSpan(p, f.Fixed) && lbBuilds(p, f, c) })
		}
	case len(na) > 0:
		// a plain revision or a backport is the distribution's build for a "not affected" when the package manager says its archive
		// holds it, as lbDevice states of every own build; with no such word, TestStrictOwn_TheArchivesWordForAnOwnFormBuild
		if !c.sh.strict && c.sh.vendor {
			return false, none
		}
		return true, func(p Proof) bool {
			return p.Kind == ProofStatedUnaffected && p.Scope.Versions.Every && slices.ContainsFunc(na, func(f DistroFix) bool { return lbBuilds(p, f, c) })
		}
	case listed || c.d.id == DistroAlpine:
		return false, none
	}
	// the device's release is not listed: published after every listed release, each fixed (at or below the build) or not affected
	day, ok := releaseDay(c.d.id, c.d.rel)
	if !ok {
		return false, none
	}
	highest := ""
	for _, f := range c.rows {
		if f.Distro != c.d.id || f.Package != c.pkg {
			continue
		}
		t, ok := releaseDay(c.d.id, f.Release)
		if !ok || !t.Before(day) {
			return false, none
		}
		switch f.Status {
		case "fixed":
			if x, ok := lbCompare(scheme, c.sh.ver, f.Fixed); !ok || x < 0 {
				return false, none
			}
			if y, _ := lbCompare(scheme, f.Fixed, highest); highest == "" || y > 0 {
				highest = f.Fixed
			}
		case "not_affected":
		default:
			return false, none
		}
	}
	if highest == "" {
		return false, none
	}
	return true, func(p Proof) bool {
		return p.Kind == ProofReleasedAfterFix && lbSpan(p, highest) &&
			!slices.ContainsFunc(p.Scope.Origin.Builds, func(b Origin) bool { return b.Distro != c.d.id || b.Release != c.d.rel })
	}
}

// lbSpan says the proof's versions are exactly from fixed on, in the distribution's order.
func lbSpan(p Proof, fixed string) bool {
	vs := p.Scope.Versions
	return len(vs.Ranges) == 1 && vs.Ranges[0] == (Span{From: fixed}) && !vs.Every && !vs.AllExceptListed && len(vs.Exact) == 0
}

// lbBuilds says every build the proof speaks for is one row f is about: the distribution's own build of f's release, in a pocket f
// covers (lbCovers).
func lbBuilds(p Proof, f DistroFix, c lbCase) bool {
	o := p.Scope.Origin
	if o.Any || o.Upstream || len(o.Builds) == 0 {
		return false
	}
	for _, b := range o.Builds {
		if b.Kind != OriginDistro || b.Distro != f.Distro || b.Pocket != "" && (b.Pocket != pocketESM || c.d.id != "ubuntu") ||
			!lbCovers(f, c, b.Release, b.Pocket == pocketESM) {
			return false
		}
	}
	return true
}

// lbDevice is the device and catalogue entry of a case.
func lbDevice(c lbCase) (Asset, Software, Vuln) {
	const cve = "CVE-2026-990901"
	s := Software{ID: "s-pkg", Display: "widget", Vendor: "Acme", Product: "Widget", Version: lbUpstreamOf(c.sh.ver), Source: "agent", Packaged: true,
		PkgVersion: c.sh.ver, PkgSource: c.pkg, KevKeys: []string{"acme|widget"}}
	if c.pkg == "libwidget-src" { // a binary named otherwise than its source
		s.Display, s.Product, s.KevKeys = "libwidget3", "libwidget3", nil
	}
	cpe, inside, outside := "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "2.4.2", "2.4.0"
	v := Vuln{CVE: cve, NVDAnswered: true, Distro: c.rows, DistroOn: map[string]bool{"ubuntu": true, "debian": true, DistroAlpine: true},
		Published: time.Date(2023, 3, 1, 0, 0, 0, 0, time.UTC)}
	if c.kernel {
		s = Software{ID: "s-kernel", Display: "Kernel", Vendor: "Linux", Product: "Kernel", Version: lbUpstreamOf(c.sh.ver), Source: "agent", Packaged: true,
			PkgVersion: c.sh.ver, PkgSource: c.d.kernelSrc, KevKeys: []string{"linux|kernel"}}
		cpe, inside, outside = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "6.20", "6.0"
	}
	switch {
	case c.sh.vendor:
		s.PkgOrigin = PkgOriginVendor
	case c.sh.build == lbOwn:
		s.PkgOrigin = PkgOriginDistribution
	}
	if c.exploited {
		v.Source = "cisa-kev"
		if c.kernel {
			v.Vendor, v.Product = "Linux", "Kernel"
		} else {
			v.Vendor, v.Product = "Acme", "Widget"
		}
	}
	switch c.nvd {
	case "inside":
		v.Affected = []Affected{{CPE: cpe, Range: VersionRange{EndExcl: inside}}}
	case "outside":
		v.Affected = []Affected{{CPE: cpe, Range: VersionRange{EndExcl: outside}}}
	}
	return Asset{ID: "a-1", Name: "host-a", OS: c.d.os, AgentOS: c.d.os, Software: []Software{s}}, s, v
}

// lbCases generates every case.
func lbCases() []lbCase {
	var out []lbCase
	extras := []struct {
		nvd       string
		exploited bool
	}{{"", false}, {"inside", true}, {"outside", false}, {"outside", true}, {"", true}}
	for _, d := range lbDistros {
		type pkgKind struct {
			src    string
			kernel bool
			shapes []lbShape
			fixes  []string
		}
		kinds := []pkgKind{{"widget", false, d.shapes, d.fixes}, {"libwidget-src", false, d.shapes, d.fixes}}
		if d.kernelFix != "" {
			kinds = append(kinds, pkgKind{"linux", true, d.kernel, []string{d.kernelFix}})
		}
		for _, k := range kinds {
			records := map[string][]DistroFix{}
			add := func(prefix string, m map[string][]DistroFix) {
				for name, rows := range m {
					records[prefix+name] = rows
				}
			}
			rd := d
			if k.kernel {
				rd.otherFix = d.kernelOther
			}
			add("", lbRows(rd, k.src, "", ""))
			for _, f := range k.fixes {
				add("fix "+f+": ", lbRows(rd, k.src, f, ""))
			}
			pro := d.proFixes
			if k.kernel {
				pro = d.kernelPro
			}
			for _, f := range pro {
				add("Pro fix "+f+": ", lbRows(rd, k.src, "", f))
			}
			names := make([]string, 0, len(records))
			for n := range records {
				names = append(names, n)
			}
			slices.Sort(names)
			for _, n := range names {
				for _, sh := range k.shapes {
					for _, x := range extras {
						out = append(out, lbCase{d: d, pkg: k.src, sh: sh, rows: records[n], what: n, nvd: x.nvd, exploited: x.exploited, kernel: k.kernel})
					}
				}
			}
		}
	}
	return out
}

// TestDistroProofs_EveryClosureIsStatedForItsBuild is the generated layer (see the top of this file).
func TestDistroProofs_EveryClosureIsStatedForItsBuild(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	cases := lbCases()
	closed, stated, missed := 0, 0, map[string]int{}
	byProducer := map[string]int{}
	for _, c := range cases {
		a, s, v := lbDevice(c)
		in := rowInfo(s, a)
		gs := gateStepsOf(a, v, nil, storedLine(s.ID), now)
		var ev []Proof
		var bl []Blocker
		for _, g := range gs {
			ev = append(ev, g.proofs...)
			bl = append(bl, g.blockers...)
		}
		inst := installationOf(a, s, in, gs)
		dec := Gate(v.CVE, inst, ev, bl, v.exploited())
		if would, _, _ := gateWould(a, s, in, v, gs); len(gs) > 0 && would != dec.State.String() {
			t.Fatalf("%s: gateWould %s, Gate %s", c, would, dec.State)
		}
		ok, rowOK := lbStated(c)
		if ok {
			stated++
		}
		// the matcher's own closure (it still decides a pair it finds no finding for): a distribution's word that the records do not
		// state for this build drops a finding silently, which the gate never sees
		if len(gs) > 0 && !ok && strings.HasPrefix(gs[0].producer, "distro") {
			t.Errorf("%s: the matcher closes it by %s, but the records do not state it not affected", c, gs[0].producer)
		}
		if dec.State != GateNotAffected {
			if ok {
				missed[c.what+" / "+c.sh.ver]++
			}
			continue
		}
		closed++
		byProducer[dec.By.Producer]++
		p := *dec.By
		switch p.Src.Format {
		case FormatDistroTracker:
			if !ok {
				t.Errorf("%s: closed by %s (%s), but the records do not state it not affected", c, p.Producer, p.Kind)
				continue
			}
			if want := (ProductRef{Vendor: c.d.id, Product: c.pkg}); p.Scope.Product != want {
				t.Errorf("%s: proof about %+v, want the source package %+v", c, p.Scope.Product, want)
			}
			if !rowOK(p) {
				t.Errorf("%s: the proof's scope %+v is not what a row states", c, p.Scope)
			}
		default: // upstream data: only an upstream build, past NVD's fix
			if c.sh.build != lbUpstream || c.nvd != "outside" {
				t.Errorf("%s: closed by %s (%s), which speaks for the upstream build only", c, p.Producer, p.Src.Format)
			}
		}
	}
	if closed < 500 || stated < 500 {
		t.Errorf("%d cases, %d closed, %d stated not affected: the generator lost its cases", len(cases), closed, stated)
	}
	t.Logf("%d cases, %d stated not affected, %d closed (%v); stated but left open: %d groups", len(cases), stated, closed, byProducer, len(missed))
	if testing.Verbose() {
		keys := make([]string, 0, len(missed))
		for k := range missed {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			t.Logf("left open, stated: %s (%d)", k, missed[k])
		}
	}
}

// Hand-written cases beside the generated layer, exploited, through the match and the gate: what a device must end with.
func TestDistroProofs_HandCases(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	noble, focal := lbDistros[0], lbDistros[1]
	row := func(rel, pkg, status, fixed string, pro bool) DistroFix {
		return DistroFix{Distro: "ubuntu", Release: rel, Package: pkg, Status: status, Fixed: fixed, Pro: pro}
	}
	w24 := func(status, fixed string, pro bool) DistroFix { return row("24.04", "widget", status, fixed, pro) }
	w20 := func(status, fixed string, pro bool) DistroFix { return row("20.04", "widget", status, fixed, pro) }
	k20 := func(status, fixed string, pro bool) DistroFix { return row("20.04", "linux", status, fixed, pro) }
	own := func(ver string, esm bool) lbShape { return lbShape{ver, lbOwn, true, "R", esm, false} }
	for _, c := range []struct {
		name            string
		d               lbDistro
		kernel          bool
		sh              lbShape
		rows            []DistroFix
		nvd             string
		finding, closed bool
	}{
		{"a later public upload above a fix only Ubuntu Pro carries: no proof, and NVD's upstream range never raises it", noble, false, own("2.4.1-1ubuntu0.2", false),
			[]DistroFix{w24("fixed", "2.4.1-1ubuntu0.1+esm1", true)}, "inside", false, false},
		{"the ESM upload at that fix: closed", noble, false, own("2.4.1-1ubuntu0.1+esm1", true),
			[]DistroFix{w24("fixed", "2.4.1-1ubuntu0.1+esm1", true)}, "inside", false, true},
		{"an ESM build past the public fix, the Pro pocket states it affected: stays a finding", noble, false, own("2.4.1-1ubuntu0.3~esm1", true),
			[]DistroFix{w24("fixed", "2.4.1-1ubuntu0.2", false), w24("open", "", true)}, "outside", true, false},
		{"the same, the Pro pocket still triaging it: stays a finding", noble, false, own("2.4.1-1ubuntu0.3~esm1", true),
			[]DistroFix{w24("fixed", "2.4.1-1ubuntu0.2", false), w24(distroTriage, "", true)}, "outside", true, false},
		{"the main archive's build past the public fix, the Pro pocket's word is not about it: closed", noble, false, own("2.4.1-1ubuntu0.3", false),
			[]DistroFix{w24("fixed", "2.4.1-1ubuntu0.2", false), w24("open", "", true)}, "inside", false, true},
		{"Ubuntu's form from another party's archive: its upstream release, NVD's range", noble, false, lbShape{"2.4.1-1ubuntu0.3", lbUpstream, false, "", false, true},
			[]DistroFix{w24("fixed", "2.4.1-1ubuntu0.2", false)}, "inside", true, false},
		// in standard support a public upload may still sort above a Pro fix without the ESM mark: no proof for the main archive's build
		{"24.04: the main archive's build above a Pro fix without the ESM mark: no proof, and NVD's upstream range never raises it", noble, false, own("2.4.1-1ubuntu0.3", false),
			[]DistroFix{w24("fixed", "2.4.1-0ubuntu0.24.04.2", true)}, "inside", false, false},
		// 20.04 is past standard support: Ubuntu Pro's updates are numbered as the release's own, and no public upload comes any more
		{"20.04: the ESM kernel past Ubuntu Pro's fix, the public release still affected: closed", focal, true, own("5.4.0-216.236", false),
			[]DistroFix{k20("fixed", "5.4.0-215.235", true), k20("open", "", false)}, "inside", false, true},
		{"20.04: the ESM kernel at Ubuntu Pro's fix: closed", focal, true, own("5.4.0-215.235", false),
			[]DistroFix{k20("fixed", "5.4.0-215.235", true)}, "inside", false, true},
		{"20.04: a kernel below Ubuntu Pro's fix: a finding", focal, true, own("5.4.0-214.234", false),
			[]DistroFix{k20("fixed", "5.4.0-215.235", true), k20("open", "", false)}, "inside", true, false},
		{"20.04: a package at Ubuntu Pro's fix numbered as the release's update: closed", focal, false, own("2.4.1-0ubuntu0.20.04.5", false),
			[]DistroFix{w20("fixed", "2.4.1-0ubuntu0.20.04.5", true)}, "inside", false, true},
		{"20.04: a public build above a Pro fix with the ESM mark: no proof, and NVD's upstream range never raises it", focal, false, own("2.4.1-0ubuntu0.20.04.5", false),
			[]DistroFix{w20("fixed", "2.4.1-0ubuntu0.20.04.4+esm1", true)}, "inside", false, false},
	} {
		pkg := "widget"
		if c.kernel {
			pkg = "linux"
		}
		a, s, v := lbDevice(lbCase{d: c.d, pkg: pkg, sh: c.sh, rows: c.rows, nvd: c.nvd, exploited: true, kernel: c.kernel})
		r := MatchAsset(a, []Vuln{v}, nil, now)
		gs := gateStepsOf(a, v, nil, storedLine(s.ID), now)
		would, cause, _ := gateWould(a, s, rowInfo(s, a), v, gs)
		if got := len(r.New) == 1; got != c.finding {
			t.Errorf("%s: finding %v, want %v (%+v)", c.name, got, c.finding, r)
		}
		if got := would == GateNotAffected.String(); got != c.closed {
			t.Errorf("%s: gate %q (%s), want closed %v", c.name, would, cause, c.closed)
		}
	}
}

// The end of standard support is read from distro-info at the time asked: 20.04's ended on 2025-05-29, 24.04's ends on 2029-05-31.
func TestDistroReleases_StandardSupportEnds(t *testing.T) {
	t.Parallel()
	at := func(day string) time.Time { d, _ := time.Parse(time.DateOnly, day); return d }
	for _, c := range []struct {
		rel, day string
		want     bool
	}{
		{"20.04", "2025-05-28", false}, {"20.04", "2025-05-29", true}, {"18.04", "2026-12-01", true},
		{"24.04", "2026-12-01", false}, {"24.04", "2029-05-31", true}, {"99.04", "2026-12-01", false},
	} {
		if got := standardSupportEnded("ubuntu", c.rel, at(c.day)); got != c.want {
			t.Errorf("%s at %s: ended %v, want %v", c.rel, c.day, got, c.want)
		}
	}
}
