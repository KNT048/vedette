package findings

import (
	"fmt"
	"time"

	"github.com/knt048/vedette/core/orgtime"
)

// A release published after every fix. Ubuntu's and Debian's security data lists, for a CVE and a source package, the releases that
// existed while the distribution tracked the CVE: once the CVE is fixed (or not affected) in every one of them it is closed there, and
// a release published later is never added to it. On such a release (Ubuntu 26.04 for a 2016 kernel CVE, Debian 13 for an OpenSSL CVE
// fixed in Debian 11 and 12) the data has no row, and silence never decides (INV-14). The dated release table (distroreleases.go) turns
// that silence into a proof from stated data, not from absence: every release the data lists states the CVE fixed or not affected,
// none states it open, being triaged or anything else, and the device's release was published after each of them, with a build at or
// above every fixed release the data names. The proof is scoped to the distribution's own build of that release and source package
// (Software.PkgOrigin), never to a vendor's, a PPA's or an unknown builder's build, nor to Alpine (whose data lists fixes per branch
// only) or an upstream product.

// PkgOriginDistribution is Software.PkgOrigin of a package the device's own distribution built (core/observe.OriginDistribution).
const PkgOriginDistribution = "distribution"

// PkgOriginVendor is Software.PkgOrigin of a package another party built: a vendor's repository, a PPA, another distribution's archive
// (core/observe.OriginVendor). Such a package is its upstream product, never the distribution's build, whatever its version looks like.
const PkgOriginVendor = "vendor"

// PkgOriginUpstream is Software.PkgOrigin of an agent's reading that is the upstream release the machine runs, of a build with no fixes
// of its distribution's own under it (core/observe.OriginUpstream): the running kernel of Alpine or Arch Linux, read from uname -r. It
// is not a package row (Packaged false): its build is the upstream one (swInfo.build), and it is no distribution's build (distroBuilt).
const PkgOriginUpstream = "upstream"

// ReasonReleasedAfterFix is the reason of a proof that the device's release was published after the distribution fixed the CVE in every
// release its data lists for the package: the coverage's source of such a decided pair (Coverage.Decided "by").
const ReasonReleasedAfterFix = "released_after_fix"

// distroReleasedAfterFix is distroVerdict's answer for a row whose release (in.pkgRel) the data has no row of for v: distroReleasedAfter
// when every fact holds, else no word. rows are the data's rows of this distribution for the source package pkg (every release); ver
// the installed package release. The facts, all required:
//   - the distribution's data lists every CVE it tracks for a package (Ubuntu, Debian; not Alpine's secdb, which lists fixes only, so
//     another branch's fix says nothing here) and its feed of fixed and affected rows is on (Vuln.DistroOn);
//   - the device's package manager says the distribution built the installed version (PkgOrigin), its version has the distribution's
//     own revision form, and it is not a build left from another release (otherReleaseBuild);
//   - no row is about the device's release, in any pocket and with any status (a row's word decides it, distroVerdict);
//   - every row is "fixed" with a fixed release or "not affected", and at least one is fixed: an open, deferred, ignored or
//     being-triaged row anywhere (an "affected, no fix" of any release) leaves the pair undecided, except an end-of-life word on a
//     release older than the newest release stated fixed (outOfSupport: not assessed because its support had ended);
//   - the release table (distro-info-data) dates the device's release and every listed one, and the device's was published after each
//     of them, and after the CVE when its publication day is known (a CVE published after the release came out may simply not be
//     tracked for it yet);
//   - the installed release is at or above every fixed release the data names (the release's own build carries each fix the
//     distribution made before it existed); a release the order cannot read decides nothing.
func distroReleasedAfterFix(in swInfo, v Vuln, d *distroData, pkg, ver string, rows []DistroFix) (distroAnswer, bool) {
	if d.fixedOnly || d.anyRelease || !v.DistroOn[d.id] || in.pkgOrigin != PkgOriginDistribution || in.pkgRel == "" || len(rows) == 0 {
		return distroAnswer{}, false
	}
	if build := d.release(in.buildVer()); !d.own(pkg, build, false) || otherReleaseBuild(d.id, in.pkgRel, build) {
		return distroAnswer{}, false
	}
	day, ok := releaseDay(d.id, in.pkgRel)
	if !ok || !v.Published.IsZero() && !v.Published.Before(day) {
		return distroAnswer{}, false
	}
	// the newest release the data states a fix for: an end-of-life word of an older release does not block (outOfSupport)
	var newestFix time.Time
	for _, f := range rows {
		if t, ok := releaseDay(d.id, f.Release); ok && f.Status == "fixed" && t.After(newestFix) {
			newestFix = t
		}
	}
	var latest, highest string
	var latestDay time.Time
	for _, f := range rows {
		if f.Release == in.pkgRel {
			return distroAnswer{}, false
		}
		if outOfSupport(d.id, f, newestFix) {
			continue
		}
		switch f.Status {
		case "fixed":
			if f.Fixed == "" {
				return distroAnswer{}, false
			}
			c, ok := d.compare(ver, f.Fixed)
			if !ok || c < 0 {
				return distroAnswer{}, false
			}
			if highest == "" {
				highest = f.Fixed
			} else if c, ok := d.compare(f.Fixed, highest); !ok {
				return distroAnswer{}, false
			} else if c > 0 {
				highest = f.Fixed
			}
		case "not_affected":
		default: // open (affected, no fix yet, whatever the reason), being triaged, or a word this matcher does not read
			return distroAnswer{}, false
		}
		listed, ok := releaseDay(d.id, f.Release)
		if !ok || !listed.Before(day) {
			return distroAnswer{}, false
		}
		if listed.After(latestDay) {
			latest, latestDay = f.Release, listed
		}
	}
	if highest == "" { // no release states a fix: "not affected" everywhere says nothing about a later release's code
		return distroAnswer{}, false
	}
	return distroAnswer{kind: distroReleasedAfter, pkg: pkg, name: d.name, release: in.pkgRel, fixed: highest, latest: latest}, true
}

// outOfSupport says row f is the distribution's "affected" word for a release out of security support (reason end_of_life: Debian's
// end-of-life) on a release published before newestFix, the newest release the data states a fix for: that release was not assessed
// because its support had ended, the fix is stated for the newer ones, so it does not block the rule. An end-of-life word on the newest
// listed release, or on one newer than every fixed release (newestFix zero: none), or on a release the table does not date, still blocks.
func outOfSupport(distro string, f DistroFix, newestFix time.Time) bool {
	if f.Status != "open" || f.Reason != "end_of_life" || newestFix.IsZero() {
		return false
	}
	t, ok := releaseDay(distro, f.Release)
	return ok && t.Before(newestFix)
}

// afterFixWords is the sentence of a distroReleasedAfter answer d: the reason, the releases it rests on and the device's build.
func afterFixWords(in swInfo, v Vuln, d distroAnswer) string {
	when := ""
	if in.pkgDistro != nil {
		if t, ok := releaseDay(in.pkgDistro.id, d.release); ok {
			when = " on " + orgtime.CalendarDay(t)
		}
	}
	return fmt.Sprintf("%s %s was released%s, after %s was fixed (or not affected) in every %s release its data lists for the %s package (newest listed: %s; highest fixed release: %s). %s's data does not list %s for this CVE, and this device has %s, at or above every fix (%s; release dates from Debian's distro-info-data).",
		d.name, d.release, when, v.CVE, d.name, clean(d.pkg), d.latest, clean(d.fixed), d.name, d.release, in.shownPkg(), DistroSource(d.name))
}
