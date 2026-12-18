package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"
)

// The reporting window (feeds' window.go, M-15). Feeds marks each catalogue CVE of a match set that is outside it (Vuln.OutsideWindow):
// published before the last 12 months with no evidence of exploitation in the wild and no public exploit in that time, while an
// administrator has not asked for CVEs of every age. The window says which CVEs may raise a question, never that a finding goes. Every
// device reads a CVE outside it, line by line (windowMode):
//   - a software line that holds a finding of it the match must keep judging (windowHolds: one open, one still detected, one an earlier
//     release closed as outside_window only because of the CVE's age, or a person's mark that close left no longer detected) reads it in
//     full: that finding leaves the way every finding does, through the match and the closing gate (patched when the device moved past
//     the fix or the software went, held while nothing proves it gone), and the pair may be asked about like any other;
//   - every other line, of the same device too, reads it for a sure finding only (sureOld): the line's version compared inside a range
//     of the product, by the evidence any finding needs. It never raises a question, a version item, a product-only finding, a proof
//     or anything else, and a CVE that opens nothing there is counted apart in the coverage (not "undecided": out of scope).
// A finding's pin keeps its CVE's data in the catalogue and its rows in the distributions' data (feeds Deps.Pins).

// windowHold is, per CVE outside the reporting window, per device, the lines (storedLine: "" for a finding with no line) that hold it.
type windowHold map[string]map[string]map[string]bool

// windowed is a match set as the matcher reads it: every entry, the lines that hold a finding of an entry outside the window (hold),
// and how many CVEs outside the window no finding holds (aside: read for a sure finding only).
type windowed struct {
	vulns []Vuln
	hold  windowHold
	aside int
}

// set is the pass's indexed set of w: an entry outside the window is read in full only on the lines hold names (Asset.windowLines, read
// by devMatch.read), for a sure finding on every other line.
func (w windowed) set() *matchSet {
	m := newMatchSet(w.vulns)
	m.hold = w.hold
	return m
}

// matchSet is Feeds.MatchSet with the lines that hold a finding of each entry outside the reporting window, of device assetID ("": any
// device) (windowHolds).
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
	return windowed{vulns: vulns, hold: hold, aside: len(outside) - len(hold)}, nil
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

// windowMode is how a line reads an entry (devMatch.read).
type windowMode uint8

const (
	readFull windowMode = iota // every outcome: an entry inside the window, or one outside it on a line that holds a finding of it
	readSure                   // a sure finding only (sureOld): an entry outside the window on a line that holds no finding of it
)

// windowMode is how the device's line (storedLine) reads entry v: in full inside the reporting window and, outside it, on a line that
// holds a finding of it (windowHolds); for a sure finding only on every other line.
func (a Asset) windowMode(v Vuln, line string) windowMode {
	if !v.OutsideWindow || a.windowLines[lineKey(v.CVE, line)] {
		return readFull
	}
	return readSure
}

// sureOld says match m of entry v outside the reporting window, on row info in at now, is a finding on a line that holds no finding of
// it: the same evidence any finding needs, and nothing weaker.
//   - A version compared inside a range of the product (basis version or scan), or a Windows revision below the fix build NVD names
//     (Match.backed): never the product's name alone, and never a row of every version (NVD's or the CVE record's "every version is
//     affected", Match.every, Match.everyRow), which no version decides.
//   - On a distribution's package (swInfo.pkgBuilt), the distribution's own word on it (Match.byDistro): never an upstream range, which
//     does not see the fixes it backports.
//   - Not through a product chosen for the line that no person confirmed (the AI's or the package metadata's choice, Evidence.Identity):
//     that choice only opens a finding of a CVE the box reports anyway. The AI's and the community's readings of the vendor's statements
//     open findings only through a question, which such a line never has.
//   - Published less than EvidenceAge years before now (INV-14z's floor): an older CVE with no exploitation evidence opens nothing.
func sureOld(m Match, in swInfo, v Vuln, now time.Time) bool {
	switch {
	case m.every || m.everyRow:
		return false
	case m.Basis == BasisProduct && !m.backed:
		return false
	case in.pkgBuilt() && (!m.byDistro || m.upstream):
		return false
	case m.Evidence.Identity != nil && m.Evidence.Identity.ConfirmedBy == "":
		return false
	}
	return !v.Published.IsZero() && !v.Published.Before(now.AddDate(-EvidenceAge, 0, 0))
}

// Reach is what a pass over every device read, for feeds' older CVEs (Service.Reached): the CVEs of the pass's match set, whether a
// range's product is one the devices run (MatchScope.KeepOld) and the products' names (MatchScope.Products).
type Reach struct {
	CVEs     []string
	Keep     func(vendor, product string, record bool) bool
	Products []string
}

// reached hands feeds what a pass that counted every device read.
func (s *Service) reached(sc MatchScope, vulns []Vuln) {
	if s.cfg.Reached == nil {
		return
	}
	cves := make([]string, len(vulns))
	for i := range vulns {
		cves[i] = vulns[i].CVE
	}
	s.cfg.Reached(Reach{CVEs: cves, Keep: sc.KeepOld, Products: sc.Products()})
}
