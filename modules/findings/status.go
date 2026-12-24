package findings

import (
	"fmt"
	"strings"
)

// The status model: one status per finding, computed here and nowhere else. An open finding's status is its urgency layer (the first
// five codes), a handled finding's is its resolution. A device's status (its badge) is the most urgent status of its open findings with
// the count of its open findings at that status (the unit of every list: one CVE on two software lines is two findings), else "needs
// your input" when only questions wait for a person, else none.

// CodePossible is the device status of a device whose only open items are possible findings (CVEs Vedette cannot decide).
const CodePossible = "possible"

// CodeChecking and CodeCannotCheck are the device statuses of a device whose match is still to come, and of one matched with nothing that
// has a version to match (devicecheck.go). They are output only: nothing stores them.
const (
	CodeChecking    = "checking"
	CodeCannotCheck = "cannot_check"
)

// OpenCodes are the open statuses, the status of layer n at index n-1.
var OpenCodes = []string{CodeUnderAttack, CodeExploited, CodePublicExploit, CodeCriticalEdge, CodeUpdateRecommended}

// StatusOf is the one status of a finding: its urgency layer while open, its resolution once handled.
func StatusOf(f Finding) string {
	if f.State == StateOpen {
		return LayerCode(f.Urgency)
	}
	return string(f.Resolution)
}

// Status is the status of a view: the status every place shows for the finding.
func (v View) Status() string { return StatusOf(v.Finding) }

// layerOf is the urgency layer of an open status; false for any other word.
func layerOf(code string) (int, bool) {
	for i, c := range OpenCodes {
		if c == code {
			return i + 1, true
		}
	}
	return 0, false
}

// ErrBadFilter is a list filter with a word the list does not know.
var ErrBadFilter = &APIError{"bad_filter", 400, "The filter has a value the list does not know."}

// parseLayers reads a comma-separated list of open statuses into their layers; "" is no filter.
func parseLayers(s string) ([]int, error) {
	var out []int
	for _, w := range strings.Split(s, ",") {
		if w = strings.TrimSpace(w); w == "" {
			continue
		}
		l, ok := layerOf(w)
		if !ok {
			return nil, fmt.Errorf("findings: status %q: %w", w, ErrBadFilter)
		}
		out = append(out, l)
	}
	return out, nil
}

// parseResolutions reads a comma-separated list of resolutions; "" is no filter.
func parseResolutions(s string) ([]Resolution, error) {
	var out []Resolution
	for _, w := range strings.Split(s, ",") {
		if w = strings.TrimSpace(w); w == "" {
			continue
		}
		if r := Resolution(w); r.Valid() {
			out = append(out, r)
			continue
		}
		return nil, fmt.Errorf("findings: resolution %q: %w", w, ErrBadFilter)
	}
	return out, nil
}

// DeviceStatus is the badge of a device: a status code and its count (open findings at an open status; the possible CVEs for possible).
type DeviceStatus struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
	// OlderBuild is how many of a possible badge's CVEs are reported only for an older build (oldbuild.go); 0 otherwise
	OlderBuild int `json:"older_build,omitempty"`
}

// DeviceCounts is what the status of one device is computed from: its open findings at each layer (index 1..5) and its possible CVEs.
type DeviceCounts struct {
	Findings   [UrgencyUpdate + 1]int
	Possible   int
	OlderBuild int // possible CVEs reported only for an older build, not in Possible
	// VersionWaiting: the device's lines waiting for their version (PossibleItem.VersionWaiting), one item to review each: the badge
	// counts them with the possible CVEs, so a device whose other software was matched is never "clean" while one waits
	VersionWaiting int
	// SupportEnded: the device's programs on a release line out of support (PossibleCounts.SupportEnded), one item each, counted
	// like a line that waits for its version
	SupportEnded int
	// Checking: the device's match is still to come; CannotCheck: it was matched and nothing has a version to match, and a person did
	// not hide that. Set only by the badge of a device a person added (DeviceStatuses).
	Checking, CannotCheck bool
}

// DeviceStatusOf is the one rule of a device's badge, in this order: the most urgent layer of its open findings with the findings at it
// (never hidden: a device that is matched again, or whose match is stuck, keeps it; its check state says checking beside it), checking
// (its match is still to come and it has no finding), possible with its possible CVEs when only those wait, cannot_check (nothing to
// match), else nil: matched, and clean. The Devices list, the device page and Home read it.
func DeviceStatusOf(c DeviceCounts) *DeviceStatus {
	for l := UrgencyUnderAttack; l <= UrgencyUpdate; l++ {
		if c.Findings[l] > 0 {
			return &DeviceStatus{Code: LayerCode(l), Count: c.Findings[l]}
		}
	}
	if c.Checking {
		return &DeviceStatus{Code: CodeChecking}
	}
	if n := c.Possible + c.OlderBuild + c.VersionWaiting + c.SupportEnded; n > 0 { // never hidden: the badge counts them all and says how many are of the group
		return &DeviceStatus{Code: CodePossible, Count: n, OlderBuild: c.OlderBuild}
	}
	if c.CannotCheck {
		return &DeviceStatus{Code: CodeCannotCheck}
	}
	return nil
}

// statusRank orders device statuses most urgent first (an unknown code, and none, last).
func statusRank(s *DeviceStatus) int {
	if s == nil {
		return 9
	}
	if l, ok := layerOf(s.Code); ok {
		return l
	}
	return UrgencyUpdate + 1
}

// SeverityBand is the band of a CVSS base score: FIRST's table for 3.x and 4.0 (critical from 9.0), NVD's table for 2.0 (no critical);
// "none" for a score of 0.
func SeverityBand(c CVSS) string {
	switch {
	case c.Score >= 9 && c.Version != "2.0":
		return "critical"
	case c.Score >= 7:
		return "high"
	case c.Score >= 4:
		return "medium"
	case c.Score > 0:
		return "low"
	}
	return "none"
}

// bandRank orders bands most severe first, no score last.
func bandRank(c *CVSS) int {
	if c == nil {
		return 6
	}
	switch SeverityBand(*c) {
	case "critical":
		return 1
	case "high":
		return 2
	case "medium":
		return 3
	case "low":
		return 4
	}
	return 5
}
