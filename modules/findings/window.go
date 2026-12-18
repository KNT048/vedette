package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
)

// The reporting window (feeds' window.go, M-15). Feeds marks each catalogue CVE of a match set that is outside it (Vuln.OutsideWindow):
// published before the last 12 months with no evidence of exploitation in the wild and no public exploit in that time, while an
// administrator has not asked for CVEs of every age. The window says which CVEs may raise a new finding or question, never that a
// finding goes: a CVE outside it is read only on a device that holds a finding of it the match must keep judging (windowHolds: one
// open, one still detected, or one an earlier release closed as outside_window only because of the CVE's age), and such a finding
// leaves the way every finding does, through the match and the closing gate (patched when the device moved past the fix or the
// software went, held while nothing proves it gone). On every other device the CVE is set aside: no finding, no question (not
// "undecided": out of scope, counted apart in the coverage). A finding's pin keeps its CVE's data in the catalogue and its rows in
// the distributions' data (feeds Deps.Pins).

// windowed is a match set as the matcher reads it: the entries inside the reporting window and the entries outside it some device's
// finding holds (hold: CVE -> the devices that read it), and how many CVEs it set aside on every device.
type windowed struct {
	vulns []Vuln
	hold  map[string]map[string]bool
	aside int
}

// set is the pass's indexed set of w: an entry outside the window is read only on the devices hold names.
func (w windowed) set() *matchSet {
	m := newMatchSet(w.vulns)
	m.hold = w.hold
	return m
}

// matchSet is Feeds.MatchSet without the entries outside the reporting window that no finding of device assetID ("": any device)
// holds (windowHolds).
func (s *Service) matchSet(ctx context.Context, scope MatchScope, assetID string) (windowed, error) {
	vulns, err := s.cfg.Feeds.MatchSet(ctx, scope)
	if err != nil {
		return windowed{}, err
	}
	outside := map[string]bool{}
	for _, v := range vulns {
		if v.OutsideWindow {
			outside[v.CVE] = true
		}
	}
	if len(outside) == 0 {
		return windowed{vulns: vulns}, nil
	}
	hold, err := s.windowHolds(ctx, assetID, outside)
	if err != nil {
		return windowed{}, err
	}
	in := make([]Vuln, 0, len(vulns))
	for _, v := range vulns {
		if !v.OutsideWindow || hold[v.CVE] != nil {
			in = append(in, v)
		}
	}
	return windowed{vulns: in, hold: hold, aside: len(outside) - len(hold)}, nil
}

// windowHolds is, of the CVEs outside the reporting window, those a finding of device assetID ("": every device) keeps judged, with
// the devices of those findings: a finding that is open or still detected (a person's mark on a flaw the device still has is judged
// as inside the window), and one an earlier release closed as outside_window, which was closed only because its CVE grew older than
// the window and opens again when the match still detects it (transition's detected-again note).
func (s *Service) windowHolds(ctx context.Context, assetID string, outside map[string]bool) (map[string]map[string]bool, error) {
	cves, err := json.Marshal(slices.Sorted(maps.Keys(outside)))
	if err != nil {
		return nil, fmt.Errorf("findings: the reporting window: %w", err)
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT DISTINCT cve, asset_id FROM fnd_finding WHERE `+eqOrAll("asset_id", "?1", assetID)+`
AND cve IN (SELECT value FROM json_each(?2)) AND (state = 'open' OR detected = 1 OR via = ?3)`, assetID, string(cves), string(ViaOutsideWindow))
	if err != nil {
		return nil, fmt.Errorf("findings: the reporting window: %w", err)
	}
	defer func() { _ = rows.Close() }()
	hold := map[string]map[string]bool{}
	for rows.Next() {
		var cve, id string
		if err := rows.Scan(&cve, &id); err != nil {
			return nil, fmt.Errorf("findings: the reporting window: %w", err)
		}
		if hold[cve] == nil {
			hold[cve] = map[string]bool{}
		}
		hold[cve][id] = true
	}
	return hold, rows.Err()
}
