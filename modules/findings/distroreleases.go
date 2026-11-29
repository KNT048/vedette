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
// row gives no release day (Debian's next releases before their freeze), is not in it.
var releaseDays, releaseDaysErr = loadReleaseDays(map[string][]byte{"ubuntu": catalogdata.UbuntuReleases, "debian": catalogdata.DebianReleases})

// releaseNameRE is a release as the security data names it: "26.04" (Ubuntu), "13" (Debian), "3.1" (an old Debian release).
var releaseNameRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4})?$`)

// loadReleaseDays reads distro-info-data's CSV files: the columns "version" ("24.04 LTS", "13") and "release" (YYYY-MM-DD) of each row.
// A row without a version (Debian's sid, rc-buggy) or a release day is left out; a malformed file is an error
// (TestDistroReleases_DataIsValid fails on it) and then the table is empty, so the rule decides nothing.
func loadReleaseDays(files map[string][]byte) (map[string]map[string]time.Time, error) {
	out := map[string]map[string]time.Time{}
	for distro, data := range files {
		r := csv.NewReader(bytes.NewReader(data))
		r.FieldsPerRecord = -1
		rows, err := r.ReadAll()
		if err != nil {
			return map[string]map[string]time.Time{}, fmt.Errorf("distro-info %s: %w", distro, err)
		}
		if len(rows) < 2 {
			return map[string]map[string]time.Time{}, fmt.Errorf("distro-info %s: no release", distro)
		}
		col := map[string]int{}
		for i, h := range rows[0] {
			col[strings.TrimSpace(h)] = i
		}
		vi, ok1 := col["version"]
		ri, ok2 := col["release"]
		if !ok1 || !ok2 {
			return map[string]map[string]time.Time{}, fmt.Errorf("distro-info %s: no version or release column", distro)
		}
		days := map[string]time.Time{}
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
				return map[string]map[string]time.Time{}, fmt.Errorf("distro-info %s: release %q", distro, name)
			}
			t, err := time.Parse(time.DateOnly, day)
			if err != nil {
				return map[string]map[string]time.Time{}, fmt.Errorf("distro-info %s: release %s: %w", distro, name, err)
			}
			days[name] = t
		}
		out[distro] = days
	}
	return out, nil
}

// releaseDay is the day distribution distro published release rel; false when the table gives none (an unknown release, one still in
// development).
func releaseDay(distro, rel string) (time.Time, bool) {
	t, ok := releaseDays[distro][rel]
	return t, ok
}
