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
// names it ("26.04", "13"). Read only by the rule of a release published after every fix (releasedAfterFix).

// releaseDays is the release day of each release, by distribution ("ubuntu", "debian"); a release still in development, or one whose
// row gives no release day (Debian's next releases before their freeze), is not in it. supportEnds is the day each release's standard
// support ends (the "eol" column: on Ubuntu, after it only Ubuntu Pro (ESM) updates the release).
var releaseDays, supportEnds, releaseDaysErr = loadReleaseDays(map[string][]byte{"ubuntu": catalogdata.UbuntuReleases, "debian": catalogdata.DebianReleases})

// releaseNameRE is a release as the security data names it: "26.04" (Ubuntu), "13" (Debian), "3.1" (an old Debian release).
var releaseNameRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4})?$`)

// loadReleaseDays reads distro-info-data's CSV files: the columns "version" ("24.04 LTS", "13") and "release" (YYYY-MM-DD) of each row,
// and the end of standard support ("eol") where a row gives one.
// A row without a version (Debian's sid, rc-buggy) or a release day is left out; a malformed file is an error
// (TestDistroReleases_DataIsValid fails on it) and then the table is empty, so the rule decides nothing.
func loadReleaseDays(files map[string][]byte) (map[string]map[string]time.Time, map[string]map[string]time.Time, error) {
	out, eols := map[string]map[string]time.Time{}, map[string]map[string]time.Time{}
	none := func(e error) (map[string]map[string]time.Time, map[string]map[string]time.Time, error) {
		return map[string]map[string]time.Time{}, map[string]map[string]time.Time{}, e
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
		days, ends := map[string]time.Time{}, map[string]time.Time{}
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
		}
		out[distro], eols[distro] = days, ends
	}
	return out, eols, nil
}

// supportClock is the time standardSupportEnded reads the release table at (the time the match runs).
var supportClock = time.Now

// standardSupportEnded says distribution distro's release rel was past its standard support at time at (distro-info's "eol"); false
// for a release the table gives no end for.
func standardSupportEnded(distro, rel string, at time.Time) bool {
	e, ok := supportEnds[distro][rel]
	return ok && !at.Before(e)
}

// releaseDay is the day distribution distro published release rel; false when the table gives none (an unknown release, one still in
// development).
func releaseDay(distro, rel string) (time.Time, bool) {
	t, ok := releaseDays[distro][rel]
	return t, ok
}
