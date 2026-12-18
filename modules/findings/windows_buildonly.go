package findings

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/winrel"
)

// A Windows line with its build and no update revision (winBuildOnly). A network read can give a Windows machine's build without its
// monthly update (NTLM's version field: "10.0.26100"). Every Windows fix is stated as a revision of a build ("< 10.0.26100.7092"), and
// a build alone may be any monthly update of it: it is never inside or outside such a range, and the release it names does not tell
// either (24H2 and Server 2025 are both 26100, 17763, 19044 and 26100 also ship as LTSC, a preview build may sit below the first public
// one). So such a line decides no CVE either way: one gate at the start of every reading of a (line, CVE) pair (rowReader.row) makes
// each CVE that reaches the line a windows_patch_level question, before any comparison, NVD's or CVE.org's ranges, the Windows rules,
// the exploited list's key, a scan template or an advisory check could read it. It opens no finding, proves nothing, names no fix
// (windowsFixedIn, FixOf), is no reached line of the device's check (MatchResult.Reached), and beside a row of the full build the
// line is not read at all (withoutCoveredWindows). The lists show its questions as one entry per device (WindowsPatchWaiting).

// winBuildOnlyRE is a Windows 10.0 version with a build and no update revision.
var winBuildOnlyRE = regexp.MustCompile(`^10\.0\.([1-9][0-9]{4})$`)

// winBuildOnlyOf is the build of a Microsoft Windows line whose version is exactly "10.0.<build>" (winBuildOnly); 0 for every other
// row. A Windows line is an operating-system CPE of Windows, or a Microsoft row CISA's "Microsoft | Windows" key reaches.
func winBuildOnlyOf(s Software, in swInfo) int {
	m := winBuildOnlyRE.FindStringSubmatch(strings.TrimSpace(in.ver))
	if m == nil || !windowsLine(s, in) {
		return 0
	}
	b, _ := strconv.Atoi(m[1])
	return b
}

// windowsLine says the row is a Microsoft Windows line: an operating-system CPE of Windows, or a Microsoft row keyed to CISA's
// "Microsoft | Windows".
func windowsLine(s Software, in swInfo) bool {
	if _, ok := windowsProduct(in.cpe); in.hasCPE && ok {
		return true
	}
	return productid.Norm(s.Vendor) == "microsoft" && slices.ContainsFunc(s.KevKeys, func(k string) bool {
		return productid.NormalizeKey(k) == "microsoft|windows"
	})
}

// winBuildOnlyRow says s is a Windows line without its update revision.
func winBuildOnlyRow(s Software) bool { return newSWInfo(s, "").winOnly != 0 }

// winFullBuildRow says s is a Windows line with its full build ("10.0.26100.7092"): an agent's release row, or one of a build the
// release table does not know.
func winFullBuildRow(s Software) bool {
	in := newSWInfo(s, "")
	return winVersionRE.MatchString(strings.TrimSpace(in.ver)) && windowsLine(s, in)
}

// winBuildCandidates is the client and the server release of a build core/winrel knows, the client first; one when it knows one.
func winBuildCandidates(build int) []winrel.Release {
	var out []winrel.Release
	for _, server := range []bool{false, true} {
		if r, ok := winrel.ByBuild(build, server); ok {
			out = append(out, r)
		}
	}
	return out
}

// winBuildReleases is the release a build-only line is: the one its CPE names when that release has the line's build, else every
// release of the build (winBuildCandidates); nil when core/winrel knows none.
func winBuildReleases(in swInfo) []winrel.Release {
	if p, ok := windowsProduct(in.cpe); in.hasCPE && ok {
		if r, ok := winrel.ByProduct(p); ok && r.Build == in.winOnly {
			return []winrel.Release{r}
		}
	}
	return winBuildCandidates(in.winOnly)
}

// winBuildOnlyReaches says entry v reaches a build-only line: CISA's key reaches it (keyed), or NVD's list may name its vendor
// (named) and, for an entry on an exploited list, a row of it names Windows or a component its monthly update services (as windowsDecide
// reads a release row); for any other entry, a row names one of the line's releases, a release of its client line, or a family row of
// its kind (the rows an agent's release row of it would be judged by).
func winBuildOnlyReaches(in swInfo, v Vuln, keyed, named bool) bool {
	if keyed {
		return true
	}
	if !named {
		return false
	}
	var rels []winrel.Release
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if v.listed() {
			if winNamesWindows(c) {
				return true
			}
			continue
		}
		l, ok := winListedOf(c)
		if !ok || l.old {
			continue
		}
		if rels == nil {
			rels = winBuildReleases(in)
		}
		for _, r := range rels {
			d := winDev{rel: r}
			if l.family != "" && l.mayBe(d) || l.build != 0 && l.server == r.Server && d.sameLine(l.build) {
				return true
			}
		}
	}
	return false
}

// buildOnlyRow is rowReader.row for a build-only line: an entry that reaches it (winBuildOnlyReaches) is asked, windows_patch_level,
// and nothing else is read: no finding, no proof, no outcome the closing gate or the coverage reads as one. An entry whose evidence of
// exploitation is too old (evidenceAged, INV-14z) opens no question here either: listed apart only, so a person's earlier answer holds.
func (r *rowReader) buildOnlyRow(e *entryRead, i int, keyed bool) {
	d, v := r.d, r.v
	s, in := d.sws[i], d.infos[i]
	if s.Guess || !winBuildOnlyReaches(in, v, keyed, d.named[i][r.vi]) {
		return
	}
	e.unproved = true // whatever another row of the device proves, this line is not proved
	if evidenceAged(v, d.now) {
		e.silenced = append(e.silenced, uncheckedOf(s, v, ""))
		return
	}
	u := uncheckedOf(s, v, UncheckedWindowsPatch)
	u.windows = winPatchWaitOf(in, v)
	u.at = i + 1
	e.unchecked = append(e.unchecked, u)
}

// winPatchWaitOf is what a build-only line's question waits for: the build, the releases it may be, and the exploited list naming v.
func winPatchWaitOf(in swInfo, v Vuln) *WindowsPatchWait {
	w := &WindowsPatchWait{Build: "10.0." + strconv.Itoa(in.winOnly), Releases: []string{}}
	for _, r := range winBuildReleases(in) {
		w.Releases = append(w.Releases, r.Display)
	}
	switch {
	case v.listed() && v.Source == SourceVulnCheck:
		w.List = WindowsListVulnCheck
	case v.listed():
		w.List = WindowsListCISA
	}
	return w
}

// The exploited lists a WindowsPatchWait names (WindowsPatchWait.List).
const (
	WindowsListCISA      = "cisa"
	WindowsListVulnCheck = "vulncheck"
)
