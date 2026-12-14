package findings

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"regexp"
	"strings"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// The day each Ubuntu and Debian release was published, from Debian's distro-info-data (content/catalog/distro-info, an unchanged copy
// of the files Debian and Ubuntu systems ship as /usr/share/distro-info/*.csv). A release is named as the distributions' security data
// names it ("26.04", "13"). Read by the rule of a release published after every fix (releasedAfterFix) and by the rule of a release the
// data never lists a CVE for (distroUnlisted: trackedWhen).

// releaseDays is the release day of each release, by distribution ("ubuntu", "debian"): for a release still in development, the day it
// is planned for (Ubuntu's 27.04 is dated 2027-04-22 while in development); a release whose row gives no release day (Debian's next
// releases before their freeze) is not in it. supportEnds is the day each release's standard
// support ends (the "eol" column: on Ubuntu, after it only Ubuntu Pro (ESM) updates the release).
// trackEnds is the last day each release's security data is kept: the latest of the support columns the distribution's data covers
// (trackColumns); a release with none (in development) has no end.
var releaseDays, supportEnds, trackEnds, releaseDaysErr = loadReleaseDays(map[string][]byte{"ubuntu": catalogdata.UbuntuReleases, "debian": catalogdata.DebianReleases})

// rhelReleaseDays is the general availability day of each release of Red Hat Enterprise Linux the family's data covers, and rhelTrackEnds
// the last day of its maintenance support (Red Hat's life cycle page: RHEL 8 ends on 2029-05-31, RHEL 9 on 2032-05-31). They are not in
// releaseDays and trackEnds, which releasedAfterFix reads for every distribution in them: it holds for a distribution whose data lists
// every CVE it tracks, which Red Hat's does not. Read by rhelUnlisted (and trackedWhen) alone.
var (
	rhelReleaseDays = map[string]time.Time{"8": time.Date(2019, 5, 7, 0, 0, 0, 0, time.UTC), "9": time.Date(2022, 5, 17, 0, 0, 0, 0, time.UTC)}
	rhelTrackEnds   = map[string]time.Time{"8": time.Date(2029, 5, 31, 0, 0, 0, 0, time.UTC), "9": time.Date(2032, 5, 31, 0, 0, 0, 0, time.UTC)}
)

// trackColumns are, per distribution, the support periods its security data keeps tracking a release for: Ubuntu's OSV and VEX files
// cover standard support, Ubuntu Pro's ESM and its Legacy add-on (vexProPockets); Debian's tracker covers security support and Debian
// LTS, not the commercial ELTS.
var trackColumns = map[string][]string{"ubuntu": {"eol", "eol-server", "eol-esm", "eol-legacy"}, "debian": {"eol", "eol-lts"}}

// releaseNameRE is a release as the security data names it: "26.04" (Ubuntu), "13" (Debian), "3.1" (an old Debian release).
var releaseNameRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4})?$`)

// loadReleaseDays reads distro-info-data's CSV files: the columns "version" ("24.04 LTS", "13") and "release" (YYYY-MM-DD) of each row,
// and the end of standard support ("eol") where a row gives one.
// A row without a version (Debian's sid, rc-buggy) or a release day is left out; a malformed file is an error
// (TestDistroReleases_DataIsValid fails on it) and then the table is empty, so the rule decides nothing.
func loadReleaseDays(files map[string][]byte) (days, eols, tracked map[string]map[string]time.Time, _ error) {
	out, eols, tracks := map[string]map[string]time.Time{}, map[string]map[string]time.Time{}, map[string]map[string]time.Time{}
	none := func(e error) (map[string]map[string]time.Time, map[string]map[string]time.Time, map[string]map[string]time.Time, error) {
		return map[string]map[string]time.Time{}, map[string]map[string]time.Time{}, map[string]map[string]time.Time{}, e
	}
	for distro, data := range files {
		r := csv.NewReader(bytes.NewReader(data))
		r.FieldsPerRecord = -1
		rows, err := r.ReadAll()
		if err != nil {
			return none(fmt.Errorf("distro-info %s: %w", distro, err))
		}
		if len(rows) < 2 {
			return none(fmt.Errorf("distro-info %s: no release", distro))
		}
		col := map[string]int{}
		for i, h := range rows[0] {
			col[strings.TrimSpace(h)] = i
		}
		vi, ok1 := col["version"]
		ri, ok2 := col["release"]
		if !ok1 || !ok2 {
			return none(fmt.Errorf("distro-info %s: no version or release column", distro))
		}
		ei, hasEOL := col["eol"]
		days, ends, kept := map[string]time.Time{}, map[string]time.Time{}, map[string]time.Time{}
		for _, row := range rows[1:] {
			if vi >= len(row) || ri >= len(row) {
				continue
			}
			name, _, _ := strings.Cut(strings.TrimSpace(row[vi]), " ") // "24.04 LTS" is release 24.04
			day := strings.TrimSpace(row[ri])
			if name == "" || day == "" {
				continue
			}
			if !releaseNameRE.MatchString(name) {
				return none(fmt.Errorf("distro-info %s: release %q", distro, name))
			}
			t, err := time.Parse(time.DateOnly, day)
			if err != nil {
				return none(fmt.Errorf("distro-info %s: release %s: %w", distro, name, err))
			}
			days[name] = t
			if hasEOL && ei < len(row) {
				if e, err := time.Parse(time.DateOnly, strings.TrimSpace(row[ei])); err == nil {
					ends[name] = e
				}
			}
			for _, c := range trackColumns[distro] {
				if i, ok := col[c]; ok && i < len(row) {
					if e, err := time.Parse(time.DateOnly, strings.TrimSpace(row[i])); err == nil && e.After(kept[name]) {
						kept[name] = e
					}
				}
			}
		}
		out[distro], eols[distro], tracks[distro] = days, ends, kept
	}
	return out, eols, tracks, nil
}

// trackedWhen says distribution distro's security data tracked release rel at time at: at is on or after the day the release was
// published (releaseDay; a release in development, dated by its planned day, is not tracked before it, its data still filling in) and
// before the last day its data is kept (trackEnds; none for a release with no end yet). After it the data lists no new CVE for the
// release (Ubuntu stops tracking an interim release nine months after it), so its silence says nothing.
func trackedWhen(distro, rel string, at time.Time) bool {
	days, ends := releaseDays[distro], trackEnds[distro]
	if distro == "rhel" {
		days, ends = rhelReleaseDays, rhelTrackEnds
	}
	day, ok := days[rel]
	if !ok || at.Before(day) {
		return false
	}
	end, ok := ends[rel]
	return !ok || at.Before(end)
}

// supportClock is the time standardSupportEnded reads the release table at (the time the match runs).
var supportClock = time.Now

// standardSupportEnded says distribution distro's release rel was past its standard support at time at (distro-info's "eol"); false
// for a release the table gives no end for.
func standardSupportEnded(distro, rel string, at time.Time) bool {
	e, ok := supportEnds[distro][rel]
	return ok && !at.Before(e)
}

// releaseDay is the day distribution distro published release rel, or plans to (a release in development); false when the table gives
// none (an unknown release, Debian's next ones before their freeze).
func releaseDay(distro, rel string) (time.Time, bool) {
	t, ok := releaseDays[distro][rel]
	return t, ok
}
