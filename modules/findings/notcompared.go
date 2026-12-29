package findings

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/api/oas"
)

// The CVEs a device's page names apart: they name a program the device runs, and nothing they state could be compared with its
// version (the coverage's unnamed classes). Nobody can act on one as a finding or a question, so they are in neither and in no count
// of them; the program's row says how many there are, so none is left out in silence.

// answeredElsewhere is the detail of a stored unnamed pair whose CVE the box has decided on another line of the same product.
const answeredElsewhere = "answered_elsewhere"

// unnamed says cause is one of the coverage's unnamed classes (CoverageOther*).
func unnamed(cause string) bool {
	return cause == CoverageOtherDistroSilent || cause == CoverageOtherRecordUnread || cause == CoverageOtherDropped
}

// markAnswered marks the unnamed pairs of state whose CVE is decided on another line of the same product: what the box says of the
// product there is its answer, so the CVE is not listed as unknown here. Two lines are the same product for a CVE when an entry of
// it names both: the same CPE vendor and product of its rows (rowEntries), or its exploited-list key (keyedBy). Only the CVEs with an
// unnamed pair are read, and only on the lines they have a pair on: a device can have thousands of lines and a hundred thousand pairs.
func markAnswered(dm *devMatch, state map[string]pairState) {
	open := map[string]bool{} // the CVEs with an unnamed pair
	for key, st := range state {
		if st.by == "" && unnamed(st.cause) {
			cve, _, _ := strings.Cut(key, pairSep)
			open[cve] = true
		}
	}
	if len(open) == 0 {
		return
	}
	lines := map[string][]string{} // such a CVE -> the lines with a pair of it
	for key := range state {
		if cve, line, _ := strings.Cut(key, pairSep); open[cve] {
			lines[cve] = append(lines[cve], line)
		}
	}
	rows := make(map[string][]int, len(dm.sws)) // a stored line -> its rows
	for i, s := range dm.sws {
		rows[storedLine(s.ID)] = append(rows[storedLine(s.ID)], i)
	}
	for _, v := range dm.vulns {
		if len(lines[v.CVE]) < 2 {
			continue
		}
		ek := keyOf(v)
		products := func(line string) map[string]bool {
			out := map[string]bool{}
			for _, i := range rows[line] {
				for _, af := range rowEntries(dm.sws[i], dm.infos[i], v) {
					if c, err := af.cpe(); err == nil {
						out[c.Vendor.Value+":"+c.Product.Value] = true
					}
				}
				if keyedBy(dm.keys[i], ek) {
					out["listed"] = true
				}
			}
			return out
		}
		theirs := map[string]bool{}
		for _, line := range lines[v.CVE] {
			if state[lineKey(v.CVE, line)].by != "" {
				maps.Copy(theirs, products(line))
			}
		}
		if len(theirs) == 0 {
			continue
		}
		for _, line := range lines[v.CVE] {
			key := lineKey(v.CVE, line)
			st := state[key]
			if st.by != "" || !unnamed(st.cause) {
				continue
			}
			for p := range products(line) {
				if theirs[p] {
					st.detail = answeredElsewhere
					state[key] = st
					break
				}
			}
		}
	}
}

// NotComparedMost is the most CVE ids one line's entry lists; its count says how many there are.
const NotComparedMost = 500

// NotComparedLine is one software line's CVEs that were not compared with it.
type NotComparedLine struct {
	Software string   `json:"software"`
	Count    int      `json:"count"`
	CVEs     []string `json:"cves"` // the newest first
}

// NotCompared is, per software line of the device, the CVEs of the last match that name its program and could not be compared, the
// lines with the most first.
func (s *Service) NotCompared(ctx context.Context, asset string) ([]NotComparedLine, error) {
	// a CVE with a finding on the device, whatever its state, or decided on another line of the product (markAnswered) has its answer
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT v.software_id, v.cve FROM fnd_verdict v
WHERE v.asset_id = ? AND v.decided_by = '' AND v.cause IN (?, ?, ?) AND v.detail <> ?
AND NOT EXISTS (SELECT 1 FROM fnd_finding f WHERE f.asset_id = v.asset_id AND f.cve = v.cve)
ORDER BY v.software_id, substr(v.cve, 5, 4) DESC, CAST(substr(v.cve, 10) AS INTEGER) DESC`,
		asset, CoverageOtherRecordUnread, CoverageOtherDropped, CoverageOtherDistroSilent, answeredElsewhere)
	if err != nil {
		return nil, fmt.Errorf("findings: CVEs not compared: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []NotComparedLine{}
	for rows.Next() {
		var line, cve string
		if err := rows.Scan(&line, &cve); err != nil {
			return nil, fmt.Errorf("findings: CVEs not compared: %w", err)
		}
		if line == "" { // the operating system the device states, as the other answers name its line
			line = "os:" + asset
		}
		if len(out) == 0 || out[len(out)-1].Software != line {
			out = append(out, NotComparedLine{Software: line, CVEs: []string{}})
		}
		l := &out[len(out)-1]
		l.Count++
		if len(l.CVEs) < NotComparedMost {
			l.CVEs = append(l.CVEs, cve)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: CVEs not compared: %w", err)
	}
	slices.SortStableFunc(out, func(a, b NotComparedLine) int { return b.Count - a.Count })
	return out, nil
}

// FindingsGetFindingsDevicesIDNotCompared implements findings_get_findings_devices_id_not_compared (viewer).
func (h *FindingHandlers) FindingsGetFindingsDevicesIDNotCompared(ctx context.Context, params oas.FindingsGetFindingsDevicesIDNotComparedParams) (*oas.FindingsGetFindingsDevicesIDNotComparedOK, error) {
	lines, err := h.svc.NotCompared(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsDevicesIDNotComparedOK](map[string]any{"items": lines})
}
