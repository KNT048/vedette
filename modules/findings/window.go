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
// finding goes: a CVE outside it is read only on a software line that holds a finding of it the match must keep judging (windowHolds:
// one open, one still detected, one an earlier release closed as outside_window only because of the CVE's age, or a person's mark that
// close left no longer detected), and such a finding leaves the way every finding does, through the match and the closing gate
// (patched when the device moved past the fix or the software went, held while nothing proves it gone). On every other line, of the
// same device too, the CVE is set aside: no finding, no question (not "undecided": out of scope, counted apart in the coverage). A
// finding's pin keeps its CVE's data in the catalogue and its rows in the distributions' data (feeds Deps.Pins).

// windowHold is, per CVE outside the reporting window, per device, the lines (storedLine: "" for a finding with no line) that hold it.
type windowHold map[string]map[string]map[string]bool

// windowed is a match set as the matcher reads it: the entries inside the reporting window and the entries outside it some finding
// holds (hold), and how many CVEs it set aside on every device.
type windowed struct {
	vulns []Vuln
	hold  windowHold
	aside int
}

// set is the pass's indexed set of w: an entry outside the window reaches only the devices hold names (matchSet.reads), and only their
// lines that hold it (Asset.windowLines, read by devMatch.read).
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
// the device and line of each such finding: a finding that is open or still detected (a person's mark on a flaw the device still has
// is judged as inside the window); one an earlier release closed as outside_window, which was closed only because its CVE grew older
// than the window and opens again when the match still detects it (transition's detected-again note); and a person's mark that close
// left no longer detected (its no_longer_detected event via outside_window), so a "patched" a newer reading contradicts opens again and
// a mitigation is still seen; and a person's close their own "not affected" answer to the pair's question made (answerClosedBy), so the
// question stays with its answer and the close stays reversible (asked again when the line's version changes, read by their reopen).
func (s *Service) windowHolds(ctx context.Context, assetID string, outside map[string]bool) (windowHold, error) {
	cves, err := json.Marshal(slices.Sorted(maps.Keys(outside)))
	if err != nil {
		return nil, fmt.Errorf("findings: the reporting window: %w", err)
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT DISTINCT f.cve, f.asset_id, coalesce(f.software_id, '') FROM fnd_finding f
WHERE `+eqOrAll("f.asset_id", "?1", assetID)+` AND f.cve IN (SELECT value FROM json_each(?2))
AND (f.state = 'open' OR f.detected = 1 OR f.via = ?3 OR EXISTS (SELECT 1 FROM fnd_finding_event e WHERE e.finding_id = f.id
AND e.kind = ?4 AND json_extract(e.detail, '$.via') = ?3)
OR f.via = ?5 AND EXISTS (SELECT 1 FROM fnd_question q WHERE q.asset_id = f.asset_id AND ifnull(q.software_id, '') = ifnull(f.software_id, '')
AND q.cve = f.cve AND q.answer = ?6 AND q.answered_how = ?7 AND q.answered_by = f.resolved_by))`, assetID, string(cves), string(ViaOutsideWindow),
		string(EvNoLongerDetected), string(ViaPerson), AnswerNotAffected, AnsweredByPerson)
	if err != nil {
		return nil, fmt.Errorf("findings: the reporting window: %w", err)
	}
	defer func() { _ = rows.Close() }()
	hold := windowHold{}
	for rows.Next() {
		var cve, id, line string
		if err := rows.Scan(&cve, &id, &line); err != nil {
			return nil, fmt.Errorf("findings: the reporting window: %w", err)
		}
		if hold[cve] == nil {
			hold[cve] = map[string]map[string]bool{}
		}
		if hold[cve][id] == nil {
			hold[cve][id] = map[string]bool{}
		}
		hold[cve][id][line] = true
	}
	return hold, rows.Err()
}

// linesOf is the (CVE, line) pairs of device id that hold a CVE outside the window (lineKey), for Asset.windowLines; nil when none.
func (h windowHold) linesOf(id string) map[string]bool {
	var out map[string]bool
	for cve, devs := range h {
		for line := range devs[id] {
			if out == nil {
				out = map[string]bool{}
			}
			out[lineKey(cve, line)] = true
		}
	}
	return out
}

// windowReads says whether the device's line (storedLine) reads entry v: every entry inside the reporting window, and one outside it
// only on a line that holds a finding of it (windowHolds).
func (a Asset) windowReads(v Vuln, line string) bool {
	return !v.OutsideWindow || a.windowLines[lineKey(v.CVE, line)]
}
