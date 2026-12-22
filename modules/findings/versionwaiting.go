package findings

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// A software line with no version is one item, never one possible CVE per CVE its version would decide (INV-4f, P-1): its version_needed
// question, the every_version questions asked on it and the CVEs asked about on it only for want of its version (undecided no_version: a
// CVE that reaches the line through NVD's rows, not an exploited list's key, which no version_needed question lists) are read as waiting for the version
// (PossibleItem.VersionWaiting). They are
// counted nowhere as possible CVEs (the device badge, Home, Needs review, the audit), and the line is listed once in
// PossibleCounts.VersionWaiting: the CVEs its version would decide, and the exploited ones whose rows list every version. Derived when
// read, nothing stored.

// versionWaitingQuestion says an unanswered question waits for the version of a line that has none: the line's version_needed question,
// an every-version CVE asked about on it, or a CVE asked about on it because the line has no version (undecided no_version).
// A Windows line read with its build alone waits the same way, for its monthly update revision (windowsPatchQuestion): the same
// one entry, reason windows_revision.
func versionWaitingQuestion(q Question) bool {
	if windowsPatchQuestion(q) {
		return true
	}
	if q.Answer != "" || strings.TrimSpace(q.Detail.Version) != "" {
		return false
	}
	u := q.Detail.Undecided
	return q.Kind == QuestionVersionNeeded || u != nil && (u.Reason == UndecidedEveryVersion || u.Reason == UndecidedNoVersion)
}

// windowsPatchQuestion says an unanswered question waits for the update revision of a Windows line read with its build alone
// (undecided windows_patch_level, winBuildOnly).
func windowsPatchQuestion(q Question) bool {
	u := q.Detail.Undecided
	return q.Answer == "" && u != nil && u.Reason == UndecidedWindowsPatch
}

// What a waiting line waits for (VersionWaitingJS.Reason).
const (
	WaitingVersion         = "version"          // the line has no version
	WaitingWindowsRevision = "windows_revision" // a Windows line has its build and no monthly update revision (winBuildOnly)
)

// VersionWaitingJS is contract.ts VersionWaiting: one line of one device that waits for its version.
type VersionWaitingJS struct {
	Device   deviceRefJS    `json:"device"`
	Software *softwareRefJS `json:"software"` // null for a line of the device's own firmware, which its version is set on the device
	Reason   string         `json:"reason"`   // WaitingVersion or WaitingWindowsRevision
	// Build and Releases: windows_revision only, the build the line states ("10.0.26100") and the release it is, or the client and the
	// server release of the build when the read cannot tell them apart; "" and empty otherwise.
	Build    string   `json:"build"`
	Releases []string `json:"releases"`
	// Count is how many CVEs the version would decide on the line (each once); Exploited how many of them are on an exploited list
	Count     int `json:"count"`
	Exploited int `json:"exploited"`
	// EveryVersion are the exploited CVEs whose rows list every version of the product as affected: CISA KEV's first, then VulnCheck
	// KEV's, each by id. For windows_revision every exploited CVE of Count: the update revision decides each of them.
	EveryVersion []string `json:"every_version"`
	// Skipped: a person skipped the prompt (skippedLines); counted nowhere, listed apart so it can be brought back
	Skipped bool `json:"skipped"`
}

// versionWaiting groups the items waiting for their line's version by device and line, the most exploited first.
func (s *Service) versionWaiting(ctx context.Context, items []PossibleItem) ([]VersionWaitingJS, error) {
	type line struct {
		asset, sw, name string
		cves, exploited map[string]bool
		every           []string
		windows         *WindowsPatchWait
	}
	var order []*line
	lines := map[[2]string]*line{}
	var everyCVEs []string
	for _, it := range items {
		if !it.VersionWaiting {
			continue
		}
		q := it.Question
		k := [2]string{q.AssetID, q.SoftwareID}
		l := lines[k]
		if l == nil {
			l = &line{asset: q.AssetID, sw: q.SoftwareID, name: q.Detail.Software, cves: map[string]bool{}, exploited: map[string]bool{}}
			lines[k] = l
			order = append(order, l)
		}
		l.cves[it.CVE] = true
		win := windowsPatchQuestion(q)
		if win && l.windows == nil {
			l.windows = cmp.Or(q.Detail.Windows, &WindowsPatchWait{Build: q.Detail.Version})
		}
		if it.Exploited {
			l.exploited[it.CVE] = true
			if u := q.Detail.Undecided; q.CVE != "" && u != nil && (u.Reason == UndecidedEveryVersion || win) && !slices.Contains(l.every, it.CVE) {
				l.every = append(l.every, it.CVE)
				everyCVEs = append(everyCVEs, it.CVE)
			}
		}
	}
	out := []VersionWaitingJS{}
	if len(order) == 0 {
		return out, nil
	}
	var assets, sws []string
	for _, l := range order {
		assets, sws = append(assets, l.asset), append(sws, l.sw)
	}
	ref, err := s.refs(ctx, uniqueIDs(assets), uniqueIDs(nonEmpty(sws)), nil)
	if err != nil {
		return nil, err
	}
	vulnCheck := map[string]bool{}
	if len(everyCVEs) > 0 {
		info, err := s.cfg.Feeds.KevInfo(ctx, uniqueIDs(everyCVEs))
		if err != nil {
			return nil, err
		}
		for cve, k := range info {
			vulnCheck[cve] = k.Source == SourceVulnCheck
		}
	}
	skipped, err := s.skippedLines(ctx, items)
	if err != nil {
		return nil, err
	}
	for _, l := range order {
		w := VersionWaitingJS{Device: deviceRef(ref.device(l.asset)), Reason: WaitingVersion, Releases: []string{}, Count: len(l.cves),
			Exploited: len(l.exploited), EveryVersion: l.every, Skipped: skipped[versionLine{l.asset, l.sw}]}
		if l.windows != nil {
			w.Reason, w.Build = WaitingWindowsRevision, l.windows.Build
			w.Releases = append(w.Releases, l.windows.Releases...)
		}
		if w.EveryVersion == nil {
			w.EveryVersion = []string{}
		}
		slices.SortFunc(w.EveryVersion, func(a, b string) int { return cmp.Or(cmpBool(vulnCheck[a], vulnCheck[b]), strings.Compare(a, b)) })
		if l.sw != "" {
			name := l.name
			if ln, ok := ref.lines[l.sw]; ok {
				name = cmp.Or(name, ln.Display)
			}
			w.Software = &softwareRefJS{ID: l.sw, Name: name}
		}
		out = append(out, w)
	}
	slices.SortStableFunc(out, func(a, b VersionWaitingJS) int {
		return cmp.Or(cmp.Compare(b.Exploited, a.Exploited), cmp.Compare(b.Count, a.Count), strings.Compare(a.Device.Name, b.Device.Name))
	})
	return out, nil
}

// schemeDecides says the vendor's rows read in the product's version scheme speak for line s (vendorRowsOf: a range of its product, or
// a row of it the scheme could not read that still raises): a version of the line would decide v, as versionDecides says of the
// generic rows. Synology's records state each DSM line's affected builds only in that notation.
func schemeDecides(a Asset, s Software, in swInfo, v Vuln) bool {
	scheme, spans, _, _, _, st := vendorRowsOf(a, s, in, v)
	return scheme != nil && len(spans) > 0 || len(st.raise) > 0
}
