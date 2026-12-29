package findings

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/winrel"
)

// Windows before 10 (6.x: Server 2012 and 2012 R2, 8.1, 7, Server 2008 R2) by its monthly update. NVD lists these releases without
// build ranges, and Microsoft's CVE records end each one's affected builds at the fixed revision ("6.3.9600.23074"), revisions that
// come only with Extended Security Updates included. A device line with its revision is compared with that end: below it, affected;
// at or past it, not affected. A release named with no fixed build is "not checked", with the reason; one without its revision is one
// question per device (windows_buildonly.go). The records' rows of Microsoft are not compared by the generic rules
// (Vuln.VendorRecord); a build number belongs to one code base, so the end says which release it is about, whatever the row's name.

// legacyWin is a device's row of a Windows release before 10.
type legacyWin struct {
	rel        winrel.Legacy
	build, rev int
}

// legacyWinDevice reads a software line as a Windows release before 10: an operating-system CPE NVD names it by and a 6.x version
// with its update revision.
func legacyWinDevice(in swInfo) (legacyWin, bool) {
	if !in.hasCPE {
		return legacyWin{}, false
	}
	p, ok := windowsProduct(in.cpe)
	if !ok {
		return legacyWin{}, false
	}
	build, rev, ok := winrel.ParseLegacyVersion(strings.TrimSpace(in.ver))
	if !ok || rev == 0 {
		return legacyWin{}, false
	}
	rel, ok := winrel.LegacyByProduct(p, build)
	if !ok {
		return legacyWin{}, false
	}
	return legacyWin{rel: rel, build: build, rev: rev}, true
}

// legacyFix is the revision that fixes entry v on a release before 10 of build: the highest end any Windows row states at that build,
// NVD's or the maker's record's (the higher of two is the later update, which holds the earlier).
func legacyFix(v Vuln, build int) (rev int, end string) {
	for _, rows := range [][]Affected{v.Affected, v.VendorRecord} {
		for _, af := range rows {
			c, err := af.cpe()
			if err != nil {
				continue
			}
			if p, ok := c.Product.Literal(); !ok || !strings.HasPrefix(p, "windows") {
				continue
			}
			e, incl := af.Range.EndExcl, 0
			if e == "" {
				e, incl = af.Range.EndIncl, 1
			}
			if b, r, ok := winrel.ParseLegacyVersion(e); ok && b == build && r > 0 && r+incl > rev {
				rev, end = r+incl, e[:strings.LastIndexByte(e, '.')+1]+strconv.Itoa(r+incl)
			}
		}
	}
	return rev, end
}

// legacyNames says entry v names the release itself in a row without a build: NVD's "windows_server_2012" version "r2".
func legacyNames(v Vuln, rel winrel.Legacy) bool {
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA || af.CNARow || af.VendorCNA { // a record's row speaks by its build (legacyFix)
			continue
		}
		if p, ok := windowsProduct(c); !ok || p != rel.Product {
			continue
		}
		edition := "-"
		for _, a := range []Attr{c.Version, c.Update} {
			if s, ok := a.Literal(); ok && a.Kind == Value && strings.EqualFold(s, "r2") {
				edition = "r2"
			}
		}
		if edition == rel.Edition {
			return true
		}
	}
	return false
}

// legacyDecide is windowsDecide for a Windows release before 10. ok is false for a software line that is none, and for an entry that
// states neither a fixed build of the release nor names it: the ordinary rules decide.
func legacyDecide(in swInfo, v Vuln) (winVerdict, bool) {
	d, ok := legacyWinDevice(in)
	if !ok {
		return winVerdict{}, false
	}
	rev, end := legacyFix(v, d.build)
	switch {
	case rev > 0 && d.rev < rev:
		return winVerdict{t: Yes, within: VersionRange{StartIncl: fmt.Sprintf("6.%d.%d.0", d.rel.Minor, d.build), EndExcl: end}, build: d.build,
			note: fmt.Sprintf("Microsoft fixed %s for %s in build %s; this device runs %s. Microsoft ended support for %s on %s: an update after that day comes only with Extended Security Updates.",
				v.CVE, d.rel.Display, end, in.ver, d.rel.Display, orgtime.CalendarDay(d.rel.Ended))}, true
	case rev > 0:
		return winVerdict{t: No, proof: proofRange}, true
	case legacyNames(v, d.rel):
		return winVerdict{t: Unknown, note: fmt.Sprintf("NVD lists %s for %s without the build that fixes it, and Microsoft's CVE record gives none this box has: compare with Microsoft's advisory.",
			v.CVE, d.rel.Display)}, true
	}
	return winVerdict{}, false
}

// legacyRelease is the release before 10 a line's CPE names at its build-only version.
func legacyRelease(in swInfo) (winrel.Legacy, bool) {
	p, ok := windowsProduct(in.cpe)
	if !in.hasCPE || !ok {
		return winrel.Legacy{}, false
	}
	return winrel.LegacyByProduct(p, in.winOnly)
}

// LegacyWindowsEnd says a CVE record row's end is a build of a Windows release before 10 with its revision ("6.3.9600.23074"): the
// rows of the maker's record the reading of those releases needs (Vuln.VendorRecord), of an exploited-list entry too.
func LegacyWindowsEnd(endExcl, endIncl string) bool {
	_, rev, ok := winrel.ParseLegacyVersion(cmp.Or(endExcl, endIncl))
	return ok && rev > 0
}
