package findings

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// The severity filter of By device and By fix (GET /findings/devices and /fixes, severity=): the findings Home's "By severity"
// counts in one band. A band is a fact of the CVE's score, so the filter is a set of CVEs, resolved once per answer with the
// function Home's counts use (countBand). It selects rows inside the blocks, as the CVE filter does: the blocks are combined as
// without it.

// severityUnscored is Home's "No score": the CVEs with no score shown and those scored 0.0 (band "none").
const severityUnscored = "unscored"

// parseSeverity reads the severity filter; "" is no filter.
func parseSeverity(v string) (string, error) {
	if v != "" && !slices.Contains([]string{"critical", "high", "medium", "low", severityUnscored}, v) {
		return "", ErrBadFilter
	}
	return v, nil
}

// countBand is the band a CVE scored sc is counted in (SeverityCounts): unscored when the API shows no score for it (severityJS).
func countBand(sc *CVSS) string {
	if severityJS(sc) == nil {
		return severityUnscored
	}
	switch b := SeverityBand(*sc); b {
	case "critical", "high", "medium", "low":
		return b
	}
	return "none"
}

// inBand says a CVE of band belongs to the filter's severity: "unscored" holds what Home shows under "No score".
func inBand(band, severity string) bool {
	return band == severity || severity == severityUnscored && band == "none"
}

// withBand fills f's set of CVEs for its severity, among every open finding of the box and of the public targets.
func (s *Service) withBand(ctx context.Context, f ListFilter) (ListFilter, error) {
	if f.Severity == "" {
		return f, nil
	}
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT DISTINCT cve FROM fnd_finding WHERE state = ?`, string(StateOpen))
	if err != nil {
		return f, fmt.Errorf("findings: reading the CVEs of the severity filter: %w", err)
	}
	var cves []string
	for r.Next() {
		var c string
		if err := r.Scan(&c); err != nil {
			_ = r.Close()
			return f, fmt.Errorf("findings: reading the CVEs of the severity filter: %w", err)
		}
		cves = append(cves, c)
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return f, fmt.Errorf("findings: reading the CVEs of the severity filter: %w", err)
	}
	ps, err := s.public(ctx)
	if err != nil {
		return f, err
	}
	for _, u := range ps.open() {
		cves = append(cves, u.f.CVE)
	}
	f.band = map[string]bool{}
	if len(cves) == 0 {
		return f, nil
	}
	cves = uniqueIDs(cves)
	scores, err := s.cfg.Feeds.CVSS(ctx, cves)
	if err != nil {
		return f, fmt.Errorf("findings: reading CVSS scores for the severity filter: %w", err)
	}
	for _, c := range cves {
		var sc *CVSS
		if v, ok := scores[c]; ok {
			sc = &v
		}
		if inBand(countBand(sc), f.Severity) {
			f.band[c] = true
		}
	}
	return f, nil
}
