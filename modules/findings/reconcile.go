package findings

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/winrel"
)

// ReconcileEvery is the pause between two reconcile runs (the job also runs once when the module starts).
const ReconcileEvery = time.Hour

// RecentKEV is how recent a KEV entry must be for a finding that Reconcile creates to be announced. Reconcile can
// create thousands of findings at once when the baseline events of the first CISA pull were lost; an entry CISA added
// within this window is real news a lost new_kev event should still announce, anything older is backlog and, like the baseline,
// silent. An entry with no known date is backlog.
const RecentKEV = 7 * 24 * time.Hour

// pairSep parts the CVE from the software line in a lineKey.
const pairSep = "\x1f"

// lineKey is a finding's identity on its device: the CVE and the software line ("" for none).
func lineKey(cve, softwareID string) string { return cve + pairSep + softwareID }

// storedLine is the software id a match's row is stored under: "" for a row the inventory has no line for (the network OS a device
// states without one).
func storedLine(id string) string {
	if strings.HasPrefix(id, "os:") {
		return ""
	}
	return id
}

// applyMatch writes one match of device a against vulns through Transition, in tx:
//   - every match (and every other line the entry matches, Match.Lines) is detected on its (CVE, software line): created, or
//     detected again;
//   - every finding of the device that was detected until now, whose CVE is in vulns and that this match no longer detects, goes
//     away the way the data says (goneVia) when the closing gate proves it gone or for an exit that is not data, else it is held open
//     (gateGoneOf, M-3a): a safe check's proof or a person's confirmation holds against data alone (Transition); a close Vedette made
//     before the gate decided closes is asked of the gate once (recheck); a close the reporting window made beside a question this match
//     asks of its pair is asked of the gate the same way (undecided: held open unless the gate proves it gone, M-15);
//   - the device's questions become those of qm (the match of the whole list), and a question a person answered of a pair a rule of
//     what the match no longer opens ruled out stays with its answer (answeredSilenced).
//
// shadow: m is a match that recorded the closing gate's shadow; each finding it closes as gone then records the gate's answer too.
func (s *Service) applyMatch(ctx context.Context, tx *sql.Tx, a Asset, vulns []Vuln, judged map[string]bool, m, qm MatchResult, existing []Finding, now time.Time, emit func(string, any), shadow bool) (UpsertResult, error) {
	a.memo = &deviceMemo{} // its rows do not change here: the closing gate reads them once for every gone finding (deviceMemo)
	var res UpsertResult
	stored, err := questionsOf(ctx, tx, a.ID) // the device's questions as stored before this match, with their answers
	if err != nil {
		return res, err
	}
	byKey := make(map[string]Finding, len(existing))
	for _, f := range existing {
		byKey[lineKey(f.CVE, f.SoftwareID)] = f
	}
	lines := deviceLines(a)
	srcOf := sourceLines(a) // the unnamed binaries of a distribution's source package (sourceparts.go)
	detected := map[string]bool{}
	for _, list := range [][]Match{m.New, m.Existing} {
		for _, best := range list {
			for _, x := range append([]Match{best}, best.Lines...) {
				detected[lineKey(x.CVE, storedLine(x.SoftwareID))] = true
			}
		}
	}
	byCVE := make(map[string]Vuln, len(vulns))
	for _, v := range vulns {
		if _, ok := byCVE[v.CVE]; !ok { // the first, as the matcher reads it
			byCVE[v.CVE] = v
		}
	}
	seen := map[string]bool{}
	for _, list := range [][]Match{m.New, m.Existing} {
		for _, best := range list {
			for _, x := range append([]Match{best}, best.Lines...) {
				k := lineKey(x.CVE, storedLine(x.SoftwareID))
				if seen[k] {
					continue
				}
				seen[k] = true
				f, ok := byKey[k]
				if line := storedLine(x.SoftwareID); line != "" {
					// a finding on no line (a safe check's hit, or the OS a device stated without a line) takes the line the CVE is now
					// found on, rather than one closing and another opening for the same flaw; beside a finding of that line, the two fold
					if g, held := byKey[lineKey(x.CVE, "")]; held && !seen[lineKey(x.CVE, "")] {
						seen[lineKey(x.CVE, "")] = true
						delete(byKey, lineKey(x.CVE, ""))
						if !ok {
							f, ok = g, true // Transition gives it the line (TrDetected)
						} else {
							kept, err := s.absorbNoLine(ctx, tx, g, f)
							if err != nil {
								return res, err
							}
							f = kept
						}
					}
					// an open finding of the flaw on another binary of the line's source package that this match no longer finds there (that
					// binary updated alone, its others not) is the same flaw on the same source: the line takes it, rather than it closing as
					// fixed while a new one opens for what the device still has (sourceLines)
					if src := srcOf[line]; !ok && src != "" {
						for _, g := range existing {
							gk := lineKey(g.CVE, g.SoftwareID)
							if g.CVE != x.CVE || g.State != StateOpen || g.SoftwareID == line || srcOf[g.SoftwareID] != src || seen[gk] || detected[gk] {
								continue
							}
							taken, err := s.takeLine(ctx, tx, g, line)
							if err != nil {
								return res, err
							}
							seen[gk] = true
							delete(byKey, gk)
							f, ok = taken, true
							break
						}
					}
				}
				if !ok {
					f = Finding{ID: store.NewID("f"), AssetID: a.ID, CVE: x.CVE}
				}
				d := detectionOf(x, lines)
				if v, known := byCVE[x.CVE]; known {
					resolve(&d, a, lines, v)
				}
				d.Replaced = replacedNote(a, lines[storedLine(x.SoftwareID)].sw) // a newer reading replaced a person's version (INV-6d)
				if ok && s.rates() {
					d.Urgency = 0 // the urgency pass that follows rates and tells an existing finding's rise (Tell), not the match
				}
				g, evs, err := s.step(ctx, tx, f, !ok, Trigger{Kind: TrDetected, At: now, Detection: d, Answered: ok && answerClose(f, stored)}, emit)
				if err != nil {
					return res, fmt.Errorf("findings: %s on %s: %w", x.CVE, a.ID, err)
				}
				switch {
				case !ok:
					res.Created = append(res.Created, g.ID)
					if Announced(g) {
						emit(EventCreated, CreatedEvent{FindingID: g.ID, AssetID: g.AssetID, CVE: g.CVE, Severity: x.Severity, Basis: x.Basis})
					}
				default:
					res.Touched++
					if raised(f, g) { // a more urgent layer (its CVE joined an exploited list): one alert of the rise
						emit(EventUrgencyRaised, raisedEvent(f, g, x.Severity))
					}
					if slices.ContainsFunc(evs, func(e Event) bool { return e.Kind == EvReopened }) {
						res.Reopened++
					}
				}
			}
		}
	}
	// what a check of a question's advisories decided: a finding the vendor's advisory proves, a finding a person confirmed from an AI
	// proposal (checkedDetections); the other questions stay questions
	qs := deviceQuestions(a, qm)
	kept, err := answeredSilenced(ctx, tx, a.ID, qm.Silenced, qs)
	if err != nil {
		return res, err
	}
	qs = append(qs, kept...) // a person's answer to a pair a rule of what the match no longer opens ruled out holds (silence.go)
	keyQuestions(qs, lines, byCVE, a.winList)
	dets, qs, said, err := s.checkedDetections(ctx, tx, a, lines, byCVE, qs, stored, existing, now)
	personSaid := said.person
	if err != nil {
		return res, err
	}
	for _, k := range slices.Sorted(maps.Keys(dets)) {
		if seen[k] {
			continue
		}
		seen[k] = true
		d := dets[k]
		d.Replaced = replacedNote(a, lines[d.SoftwareID].sw)
		f, ok := byKey[k]
		if !ok {
			cve, _, _ := strings.Cut(k, "\x1f")
			f = Finding{ID: store.NewID("f"), AssetID: a.ID, CVE: cve}
		} else if s.rates() {
			d.Urgency = 0
		}
		g, evs, err := s.step(ctx, tx, f, !ok, Trigger{Kind: TrDetected, At: now, Detection: d, Answered: ok && answerClose(f, stored)}, emit)
		if err != nil {
			return res, fmt.Errorf("findings: %s on %s: %w", f.CVE, a.ID, err)
		}
		switch {
		case !ok:
			res.Created = append(res.Created, g.ID)
			if Announced(g) {
				emit(EventCreated, CreatedEvent{FindingID: g.ID, AssetID: g.AssetID, CVE: g.CVE, Severity: SeverityHigh, Basis: BasisVersion})
			}
		default:
			res.Touched++
			if slices.ContainsFunc(evs, func(e Event) bool { return e.Kind == EvReopened }) {
				res.Reopened++
			}
		}
	}
	// each closed finding takes the proof of its own (CVE, software line): a device with two lines of one product for a CVE has a
	// sentence per line, and one line's sentence ("this device has 9.6p1") is never the other line's closing note
	proofs := map[string]Match{}
	for _, p := range m.NotAffected {
		for _, x := range append([]Match{p}, p.each...) {
			proofs[lineKey(x.CVE, storedLine(x.SoftwareID))] = x
		}
	}
	// the readings of the shared research feed of the CVEs of every finding the gate may be asked about below: it names them as a cause,
	// or a block, never a close (communityShadow)
	var askCVEs []string
	for _, f := range existing {
		if !seen[lineKey(f.CVE, f.SoftwareID)] && (f.recheck() || f.Detected || f.State == StateOpen) && !slices.Contains(askCVEs, f.CVE) {
			askCVEs = append(askCVEs, f.CVE)
		}
	}
	sts, err := statementsOf(ctx, tx, askCVEs)
	if err != nil {
		return res, err
	}
	asked, answers := openQuestions(qs, stored), personAnswers(qs, stored)
	for _, f := range existing {
		k := lineKey(f.CVE, f.SoftwareID)
		if seen[k] {
			continue
		}
		if f.recheck() {
			// closed by Vedette on data before the closing gate decided closes (Evidence.Recheck): asked of the gate once
			if err := s.recheck(ctx, tx, a, lines, byCVE, vulns, judged, f, personSaid[k] != "" && aiOpened(f), communityShadow(sts, lines, byCVE, f), now,
				emit); err != nil {
				return res, err
			}
			continue
		}
		// open means detected: an open finding the match no longer detects (one reopened before Transition closed such a reopen) is
		// judged now, also when the pass no longer reads its CVE (it left the catalogue)
		stale := f.State == StateOpen && !f.Detected
		// a close an earlier release made only because the CVE grew older than the reporting window, beside a question this match asks of
		// its pair, is undecided: asked of the gate like a finding that went away, it opens again held unless the gate proves it gone. A
		// window close a person's own answer to the pair's question now speaks for is asked the same way, and closes as their answer
		answer, answered := answers[k]
		undecided := f.windowClosed() && asked[k]
		spoken := f.windowClosed() && answered
		if !f.Detected && !stale && !undecided && !spoken {
			continue
		}
		withdrawn := said.withdrawn[k] || judged[f.CVE] && readingGone(a, lines, byCVE[f.CVE], f)
		how := goneVia(a, lines, f, proofs, withdrawn) // a safe check's proof or a person's confirmation holds against data alone (Transition)
		how.readingOff = how.reading && byCVE[f.CVE].ReadOff
		if !judged[f.CVE] && !stale && (f.held() == "" || how.via != ViaSoftwareRemoved && how.via != ViaNotInstalled) {
			// a CVE this pass does not read decides nothing; a held finding still ends when its software goes from the device
			continue
		}
		// only the closing gate closes on data: a finding that went away for no reason on the device or a person's word closes only
		// when the gate proves the pair not affected; else it is held open with the gate's cause
		saidBy := ""
		if personSaid[k] != "" && aiOpened(f) {
			saidBy = personSaid[k] // the person's answer on the AI's reading (or rejection of it) ended it
		}
		shared := communityShadow(sts, lines, byCVE, f)
		note := proofReason(how.via, proofs[k])
		misnamed := ""
		if l, ok := lines[f.SoftwareID]; ok && judged[f.CVE] && byCVE[f.CVE].CVE != "" && saidBy == "" && !how.rejected {
			if misnamed = misnamedNote(a, l.sw, byCVE[f.CVE]); misnamed != "" { // Vedette's own wrong match, taken back: an exit
				how, note = goneHow{via: ViaDataCorrected}, misnamed
			}
		} else if how.via == ViaSoftwareRemoved {
			if misnamed = goneSiteNote(a, f); misnamed != "" {
				how, note = goneHow{via: ViaDataCorrected}, misnamed
			}
		}
		g := gateGoneOf(a, lines, byCVE, vulns, f, how.via, how.rejected || saidBy != "" || misnamed != "", shared, now)
		if !g.closes() && answered && (f.State == StateOpen || f.windowClosed()) {
			// nothing in the data decides the pair, and a person answered its question "not affected": their word closes it, an exit (a
			// person's own handling of the finding stands as it is)
			how, note = goneHow{via: ViaDataCorrected, by: answer.AnsweredBy, answer: true}, answeredNote(answer, clean(lines[f.SoftwareID].sw.Display))
			g = gateGoneOf(a, lines, byCVE, vulns, f, how.via, true, shared, now)
		}
		_, hasLine := lines[f.SoftwareID]
		if !g.closes() && !answered && storedDecisionGone(f, how, g, judged[f.CVE] && byCVE[f.CVE].CVE != "" && hasLine, asked[k], said.settledNot[k]) {
			// the finding rested on a decision stored by a reading of the advisories (or of the AI) that nothing reads any more, and
			// nothing else here opens it: it is decided again, and the current reading does not support it
			how, note = goneHow{via: ViaDataCorrected}, staleDecisionNote
			g = gateStaleDecision(a.ID, f)
		}
		if how.via == ViaVersionMoved { // the version moved because a newer reading replaced a person's version: the close says so (INV-6d)
			note = withNote(replacedNote(a, lines[f.SoftwareID].sw), note)
		}
		if !g.closes() && g.why == "" && how.via == ViaVersionMoved { // held after an update: say what the device runs now and why
			g.why = movedWhy(clean(lines[f.SoftwareID].sw.Display), how, byCVE[f.CVE], GateCause(cmp.Or(g.cause, string(CauseNoProof))))
		}
		_, evs, err := s.step(ctx, tx, f, false, goneTrigger(g, how, saidBy, note, now), emit)
		if err != nil {
			return res, fmt.Errorf("findings: %s on %s: %w", f.CVE, a.ID, err)
		}
		if slices.ContainsFunc(evs, func(e Event) bool { return e.Kind == EvHandled }) {
			res.Closed++
		}
		if undecided && slices.ContainsFunc(evs, func(e Event) bool { return e.Kind == EvReopened }) {
			res.Reopened++
		}
		if shadow { // the pass's report: what the gate decided for every finding that went away
			s.covers.recordGone(g)
		}
	}
	// a person's mitigation: a network reading of its line after the mark says the service still answers
	if err := s.checkMitigations(ctx, tx, a, existing, now, emit); err != nil {
		return res, err
	}
	// a CVE asked about on a line without a version is never told (INV-4f): the line's one "add its version" item names it
	cleared, _, err := replaceQuestions(ctx, tx, a.ID, qs, now)
	if err != nil {
		return res, err
	}
	// an answer given for a version the line no longer has is asked again: the finding it closed is undecided again, held
	for _, x := range cleared {
		fs, err := queryFindings(ctx, tx, `asset_id = ? AND cve = ? AND ifnull(software_id, '') = ?`, a.ID, x.CVE, x.SoftwareID)
		if err != nil {
			return res, err
		}
		for _, f := range fs {
			if !f.answerClosedBy(x) {
				continue
			}
			note := "reopened: the version changed after " + x.AnsweredBy + " answered not affected; the question is asked again"
			if _, _, err := s.step(ctx, tx, f, false, Trigger{Kind: TrHeld, At: now, Cause: CauseNoProof, Answered: true, Note: note}, emit); err != nil {
				return res, fmt.Errorf("findings: %s on %s: %w", f.CVE, a.ID, err)
			}
			res.Reopened++
		}
	}
	n, err := countQuestions(ctx, tx, a.ID)
	if err != nil {
		return res, err
	}
	res.Questions = n
	return res, nil
}

// openQuestions is the pairs (lineKey) device's questions qs ask about that are not answered, read from the stored rows (stored): a
// question of one CVE, or each CVE a question of a line lists. A row answered as stored (by a person, by Ignore questions, from the AI's
// proposal) is no open question for the CVEs it was answered for, nor is a CVE whose answer under another kind still applies
// (answeredFor); a CVE that joined an answered group since is open (replaceQuestions asks it again).
func openQuestions(qs, stored []Question) map[string]bool {
	byKey := make(map[string]Question, len(stored))
	for _, q := range stored {
		byKey[q.key()] = q
	}
	out := map[string]bool{}
	for _, q := range qs {
		if q.Answer != "" {
			continue
		}
		was := byKey[q.key()]
		if was.Detail.Version != "" && was.Detail.Version != q.Detail.Version {
			was = Question{} // answered for another version: asked again (replaceQuestions), its answer is no word on this one
		}
		for _, cve := range append([]string{q.CVE}, q.Detail.CVEList...) {
			if cve == "" || was.Answer != "" && (q.CVE != "" || slices.Contains(was.Detail.CVEList, cve)) {
				continue
			}
			if _, ok := answeredFor(stored, q.SoftwareID, cve, q.Detail.Version); ok {
				continue
			}
			out[lineKey(cve, q.SoftwareID)] = true
		}
	}
	return out
}

// personAnswers is, by pair (lineKey), a person's own "not affected" answer to the question of exactly that pair that this match
// still asks (qs; the answer as stored: answeredFor): their word on the pair, which closes a finding of it nothing in the data decides
// (M-3a). An answer Ignore questions wrote, one taken from the AI's proposal, or one to a question of several CVEs is no such word.
func personAnswers(qs, stored []Question) map[string]Question {
	out := map[string]Question{}
	for _, q := range qs {
		if q.CVE == "" {
			continue
		}
		if was, ok := answeredFor(stored, q.SoftwareID, q.CVE, q.Detail.Version); ok && was.CVE == q.CVE && was.Answer == AnswerNotAffected &&
			was.AnsweredHow == AnsweredByPerson {
			out[lineKey(q.CVE, q.SoftwareID)] = was
		}
	}
	return out
}

// answeredNote is the closing note of a finding a person's "not affected" answer to its question closed (their handling, via person):
// whose answer, about which CVE on which software line, and when.
func answeredNote(q Question, software string) string {
	return clipBytes("closed: "+q.AnsweredBy+" answered not affected to the question about "+q.CVE+" on "+cmp.Or(software, "this device")+
		" ("+q.AnsweredAt.UTC().Format(time.DateOnly)+"); nothing in the data decides it", 600)
}

// answerClose says f is a person's close their own stored "not affected" answer to its pair's question made (answerClosedBy).
func answerClose(f Finding, stored []Question) bool {
	return slices.ContainsFunc(stored, f.answerClosedBy)
}

// recheck asks the closing gate once about finding f, which Vedette closed as data_corrected before the gate decided closes
// (Evidence.Recheck; recheckTrigger), when this pass reads its CVE. A pass that does not read the CVE leaves the mark for one that
// does. personSaid: a person's word on the AI's reading the finding rested on ended it (an exit); shared: what the line's readings of
// the shared feed state (communityShadow).
func (s *Service) recheck(ctx context.Context, tx *sql.Tx, a Asset, lines map[string]line, byCVE map[string]Vuln, vulns []Vuln, judged map[string]bool,
	f Finding, personSaid bool, shared *gateShadow, now time.Time, emit func(string, any)) error {
	if !judged[f.CVE] {
		return nil
	}
	if _, _, err := s.step(ctx, tx, f, false, recheckTrigger(a, lines, byCVE, vulns, f, personSaid, shared, now), emit); err != nil {
		return fmt.Errorf("findings: %s on %s: %w", f.CVE, a.ID, err)
	}
	return nil
}

// line is a software line of a device as the match reads it now: its effective reading.
type line struct {
	sw      Software
	reading *Reading
}

// readRow is the row of line l the match compared at version ver: a line read twice (an older install beside the newer one) has a row
// per reading under one id, and what decided a finding of the older one, and the release that fixes it, are read at its version, not
// at the line's effective reading (.NET 6.0.16 beside 6.0.25: NVD's range holds 6.0.16 and its fix is 6.0.21, while a vendor's fix at
// 6.0.21 rules 6.0.25 out).
func readRow(a Asset, l line, ver string) Software {
	if ver == "" || SameVersion(ver, l.sw.Version) { // letter case never makes another release (SameVersion)
		return l.sw
	}
	for _, s := range a.Software {
		if s.ID == l.sw.ID && SameVersion(s.Version, ver) {
			return s
		}
	}
	return l.sw
}

// deviceLines is the effective reading of each software line of a, by id (the first row of an id is its effective reading; the
// others are readings the resolver keeps for matching), plus the network OS the device states without a line.
func deviceLines(a Asset) map[string]line {
	out := map[string]line{}
	for _, s := range withStated(a, a.Software) {
		if _, ok := out[s.ID]; ok || s.ID == "" {
			continue
		}
		out[s.ID] = line{sw: s, reading: readingOf(s, swInfoOn(s, a))}
	}
	if os, _, ok := deviceOS(a); ok {
		out[""] = line{sw: os, reading: readingOf(os, newSWInfo(os, ""))}
	}
	return out
}

// detectionOf is the detection of one match.
func detectionOf(x Match, lines map[string]line) Detection {
	ev := x.Evidence
	d := Detection{SoftwareID: storedLine(x.SoftwareID), Evidence: &ev, Urgency: UrgencyUpdate, RangeOrigin: RangeNVD}
	l, ok := lines[d.SoftwareID]
	if ok {
		d.ProductKey = productKey(l.sw)
	}
	src, pkg := "", ""
	if r := ev.Read; r != nil {
		d.MatchedVersion, d.ReadAt, src, pkg = r.Version, r.At, r.Source, r.Pkg
	} else if ok {
		d.MatchedVersion, d.ReadAt, src, pkg = l.reading.Version, l.sw.SeenAt, l.sw.Source, l.reading.Pkg
	}
	if src == "" && ok {
		src = l.sw.Source
	}
	if ok && src == "manual" { // the version compared is a person's entry: the line's own value (an entry is its effective reading)
		d.SetBy = enteredBy(l.sw)
	}
	switch {
	case x.Basis == BasisScan:
		d.Basis, d.Verified, d.RangeOrigin = DetectScan, VerifiedScan, RangeScan
	case pkg != "" && !x.upstream: // the match compared a distribution's package release, whoever read it (not NVD's upstream ranges)
		d.Basis, d.RangeOrigin, d.MatchedVersion = DetectPackage, RangeDistro, pkg
	case src == "manual":
		d.Basis = DetectStatement
	case ownWordSource(src) || ok && ownWordRow(l.sw) && (ev.Read == nil || SameVersion(ev.Read.Version, l.reading.Version)):
		d.Basis = DetectDeviceVersion // the device's own word, whoever recorded it (ownWordSource, ownWordRow)
	default:
		d.Basis = DetectBannerVersion
	}
	if x.byReading {
		d.RangeOrigin, ev.ByReading, ev.OnSystem = RangeReading, true, x.onSystem
	}
	if d.Verified == "" {
		d.Verified = VerifiedNo
		switch {
		case ev.Identity != nil && ev.Identity.ConfirmedBy == "": // a chosen product (the AI's or the package metadata's, aiGuard): the device states its version, not that the CVE is about it
		case ev.deviceStated():
			d.Verified = VerifiedDevice
		case x.byReading: // a person's word on the version says nothing of the versions a model read
		case x.Basis == BasisVersion && d.entryConfirms(): // the version a person entered is inside the range: their word
			d.Verified = VerifiedPerson
		}
	}
	return d
}

// resolve completes a version detection with what the match pass decides from the CVE's data: the origin of the ranges it compared
// and the fix of the line (FixOf, the one resolver). A safe check's detection keeps its own origin; a detection on no line has no fix
// to read (the fix the finding had stays).
func resolve(d *Detection, a Asset, lines map[string]line, v Vuln) {
	d.Urgency = v.StartUrgency()
	byReading := d.RangeOrigin == RangeReading
	if d.Basis != DetectScan && d.Basis != DetectPackage && !byReading {
		d.RangeOrigin = v.rangeOrigin()
	}
	l, ok := lines[d.SoftwareID]
	if !ok {
		return
	}
	sw := readRow(a, l, d.MatchedVersion) // the reading the match compared: a line read twice has a row per reading
	d.Fix = FixOf(a, sw, v)
	if d.Basis != DetectScan && d.Basis != DetectPackage && !byReading {
		in := swInfoOn(sw, a)
		if lr := lineJudge(a, sw, in, v); lr.decides() { // a vendor's release-line statement or a reviewed database decided it (M-13)
			d.RangeOrigin = lr.origin()
		} else if r, ok := schemeJudge(a, sw, in, v); ok && r.origin != "" { // the vendor's rows decided it
			d.RangeOrigin = r.origin
		} else if d.RangeOrigin == RangeNVD {
			if by := recordDecidedBy(in, v); by != "" {
				d.RangeOrigin = by
			}
		}
	}
	if d.ProductKey == "" {
		d.ProductKey = "unknown"
	}
}

// goneVia says how a finding the match no longer detects went away, from what the device reads now:
//   - its software line is gone: software_removed; a person said it is not installed: not_installed (by that person);
//   - the line reads a newer release than the one matched, which the device no longer lists (stillRead: an older install beside the newer
//     one moved nowhere): version_moved (from, to), by the person when the line is their own entry (they updated the software and said
//     so), unless the reading is a person's correction of what a source reads (a wrong version
//     corrected, nothing changed on the device): data_corrected, corrected;
//   - the distribution's fixed package release proves it: distro_fixed;
//   - a person said the software is not the product the AI chose for it ("Not this product"): data_corrected, corrected, by that person,
//     rejected (the one correction that is about the CVE's product, not the version: gateGoneOf takes it as a person's word);
//   - a finding only a reading of the shared research feed opened (range origin ai_read, Evidence.Community) whose reading a later
//     feed withdrew while it still calls the installed version affected (withdrawn: checkedDetections): shared_research_withdrawn, an
//     exit that only undoes what the item did (the CVE is undecided again on the line). Before a version move: the withdrawal, not the
//     move, is why it went;
//   - a finding only a model's reading of the CVE record's text opened (range origin reading) whose reading no longer calls the matched
//     version affected (withdrawn: readingGone): shared_research_withdrawn too, with its own note;
//   - a finding that rested on a shared identification (Evidence.Identity.Shared) whose product the line no longer takes because the
//     loaded identity feed withdrew it and this box's own AI has not answered for the name (a.sharedGone): shared_research_withdrawn
//     too, the same exit, with its own note; the box's own answer is data_corrected, judged by the closing gate;
//   - anything else (range data changed, an answer about the platform): data_corrected.
func goneVia(a Asset, lines map[string]line, f Finding, proofs map[string]Match, withdrawn bool) goneHow {
	l, ok := lines[f.SoftwareID]
	if !ok {
		for _, ni := range a.NotInstalled {
			if ni.ID == f.SoftwareID && f.SoftwareID != "" {
				return goneHow{via: ViaNotInstalled, by: ni.MarkedBy}
			}
		}
		if f.SoftwareID != "" {
			return goneHow{via: ViaSoftwareRemoved}
		}
		return goneHow{via: ViaDataCorrected}
	}
	if by := identityRejectedBy(a, f); by != "" {
		// a person's correction of the AI's identification: theirs, not Vedette's
		return goneHow{via: ViaDataCorrected, by: by, corrected: true, rejected: true}
	}
	if withdrawn && f.RangeOrigin == RangeAIRead && f.Evidence != nil && f.Evidence.Community {
		return goneHow{via: ViaSharedWithdrawn}
	}
	if withdrawn && f.RangeOrigin == RangeReading { // only a model's reading of the record's text opened it (readingGone)
		return goneHow{via: ViaSharedWithdrawn, reading: true}
	}
	if a.sharedGone.gone(l.sw, f) {
		return goneHow{via: ViaSharedWithdrawn, identity: true}
	}
	cur, pkg := l.reading.Version, false
	// a line with a package release is matched on it (detectionOf, scanLine): whatever the basis, except the device's version read
	// against NVD's upstream ranges while the distribution had no word (earlier builds did, and upstreamJudges and triagedAffected
	// still do), which stored the upstream version: comparing
	// that with the package release would call "9.6p1" to "1:9.6p1-3ubuntu13.4" an update the device never made
	if l.reading.Pkg != "" && f.Basis != DetectDeviceVersion {
		cur, pkg = l.reading.Pkg, true
	}
	// a finding a reading opened moves by the order that opened it, too (writtenMoved); readingPast decides whether it ends
	if (moved(f.MatchedVersion, cur, pkg) || f.RangeOrigin == RangeReading && !pkg && writtenMoved(f.MatchedVersion, cur)) && !stillRead(a, f, pkg) {
		if l.sw.Source == "manual" && l.sw.ReportedSource != "" {
			return goneHow{via: ViaDataCorrected, corrected: true} // a person corrected what a source reads
		}
		return goneHow{via: ViaVersionMoved, from: f.MatchedVersion, to: cur, by: enteredBy(l.sw)} // a person's own entry moved: handled by them
	}
	if p, ok := proofs[lineKey(f.CVE, f.SoftwareID)]; ok && p.pkgFixed {
		return goneHow{via: ViaDistroFixed}
	}
	return goneHow{via: ViaDataCorrected}
}

// stillRead says device a still lists finding f's line at the version f was matched on, its package release when pkg: a line read twice,
// an older install beside the newer one (.NET 8.0.14 beside 8.0.19), has a row per reading.
func stillRead(a Asset, f Finding, pkg bool) bool {
	return slices.ContainsFunc(a.Software, func(s Software) bool {
		if s.ID != f.SoftwareID {
			return false
		}
		if pkg {
			return clean(strings.TrimSpace(s.PkgVersion)) == f.MatchedVersion
		}
		return SameVersion(clean(strings.TrimSpace(s.Version)), f.MatchedVersion)
	})
}

// goneHow is how a finding the match no longer detects went away (goneVia): via, the versions of a version_moved, the person it is
// theirs (by), corrected (the line reads a person's correction: Trigger.Corrected) and rejected (a person rejected the product the
// finding rests on: an exit, never asked of the closing gate). A person's correction of the version is a fact about the version, like
// a source's newer reading: the gate decides what it means for the CVE.
type goneHow struct {
	via                 Via
	from, to, by        string
	corrected, rejected bool
	answer              bool // by's own "not affected" answer to the pair's question closes it as their handling (Trigger.Answered)
	identity            bool // shared_research_withdrawn of a shared identification, not of a reading (sharedGone)
	reading             bool // shared_research_withdrawn of a model's reading of the CVE record's text (readingGone)
	readingOff          bool // that reading went because its source was turned off (Vuln.ReadOff)
}

// sharedGone is how a pass tells that a finding resting on a shared identification (Evidence.Identity.Shared) lost it because the feed
// withdrew it: only once the box holds a verified identity feed or receiving is off (loaded: an index left empty by a restart or a
// failed download withdraws nothing), only when nothing identifies the line any more, and only when this box's own AI has not answered
// for the name (for a finding of a placed name: has not named a product, since a placed name stands over "none" and "unsure", and
// its withdrawal is then what ends the finding). Any other change (the box's own answer, another product) is a change of data the closing gate judges.
type sharedGone struct {
	loaded bool
	own    map[nameKey]identityRow
}

func (g sharedGone) gone(sw Software, f Finding) bool {
	if !g.loaded || f.Evidence == nil || f.Evidence.Identity == nil || !f.Evidence.Identity.Shared || sw.AIProduct != nil {
		return false
	}
	n := f.Evidence.Identity
	r, own := g.own[nameKey{n.Publisher, n.Name}]
	return !own || n.Basis == basisListed && r.Choice != ChoiceProduct
}

// enteredBy is the person who entered the version of a line that is a person's entry ("" for a source's reading, or when not known).
func enteredBy(s Software) string {
	if s.Source != "manual" {
		return ""
	}
	return s.SetBy
}

// proofReason is why Vedette closed a finding by itself when the match's proof says it (the distribution's fixed package release, its
// word on the package, the platform): the proof's own sentence without its "Not affected:" head and its "Vedette closed this" tail, kept
// as the closing note so the handled line says the real reason ("Ubuntu 26.04 fixed CVE-… in linux 7.0.0-43.43, and this device has
// 7.0.0-43.43"), not only "the match was corrected". "" for a closure no proof explains, and for one a device change explains.
func proofReason(via Via, p Match) string {
	if via != ViaDataCorrected && via != ViaDistroFixed {
		return ""
	}
	s := strings.TrimSpace(p.Evidence.Summary)
	s = strings.TrimSpace(strings.TrimPrefix(s, "Not affected:"))
	if i := strings.Index(s, " Vedette closed this by itself"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return clipBytes(oneLine(s, 500), 500)
}

// moved reports whether cur is a newer release than was: both known, ordered, and not the same release written more or less
// precisely ("10.2" and "10.2p1"). On a line with a package release (pkg) two releases of one shape (both with a revision, or both
// without) are ordered by the package scheme alone: "1ubuntu2" -> "1ubuntu2.1", "+esm3" or "2.41-5" -> "2.41-5+deb13u1" is an
// update, never "the same release written more precisely".
func moved(was, cur string, pkg bool) bool {
	was, cur = strings.TrimSpace(was), strings.TrimSpace(cur)
	if was == "" || cur == "" || was == cur {
		return false
	}
	if pkg && strings.Contains(was, "-") == strings.Contains(cur, "-") {
		for _, cmp := range []func(a, b string) (int, bool){debCompare, apkCompare} {
			if o, ok := cmp(cur, was); ok {
				return o > 0
			}
		}
	}
	if sameRelease(was, cur) {
		return false
	}
	for _, cmp := range []func(a, b string) (int, bool){debCompare, apkCompare, CompareVersions} {
		if o, ok := cmp(cur, was); ok {
			return o > 0
		}
	}
	return false
}

// sameRelease reports whether one version is the other with more detail after it ("10.2" and "10.2p1 Ubuntu-3").
func sameRelease(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if !strings.HasPrefix(b, a) {
		return false
	}
	next := b[len(a)]
	return next < '0' || next > '9'
}

// deviceQuestions is the device's questions as a match of device a gives them (questionsOfMatch), and nothing_to_check when Vedette knows
// nothing a can be matched by (nothingToCheck).
func deviceQuestions(a Asset, m MatchResult) []Question {
	out := questionsOfMatch(m)
	if nothingToCheck(a) {
		out = append(out, Question{Kind: QuestionNothingToCheck, Cves: 1})
	}
	return out
}

// nothingToCheck says the matcher has nothing to match device a by: no software line (a row a person said is not installed is none),
// no network OS it states as a line (deviceLines), and no OS its agent or SNMP states, it announces on its vendor's card (StatedOS:
// inventory gives no passive family hint there) or a person set. A network scan's
// fingerprint guess (Asset.OS alone) is matched against nothing. Such a device has no finding whatever it runs (a firewall whose SNMP
// read fails and whose scan sees an SSH port only), so its empty list must not read as safe: the queue asks for what runs there.
func nothingToCheck(a Asset) bool {
	return len(deviceLines(a)) == 0 && len(a.StatedOS) == 0 && len(a.AskedOS) == 0 && a.SNMPOS == "" && a.AgentOS == "" && a.ManualOS == ""
}

// questionsOfMatch is the device's questions as a match gives them: one version_needed per software line that has no version Vedette
// can read (its CVEs listed), and one per (line, CVE) Vedette could not check otherwise, an older_line one included (the vendor names
// fixes only on later release lines: each CVE is its own question, answered on its own). Each says why it is undecided (Undecided).
func questionsOfMatch(m MatchResult) []Question {
	var out []Question
	for _, n := range m.NeedVersion {
		if len(n.CVEs) == 0 {
			continue
		}
		out = append(out, Question{SoftwareID: storedLine(n.SoftwareID), Kind: QuestionVersionNeeded, Cves: len(n.CVEs),
			Detail: QuestionDetail{Software: n.Software, Version: n.Version, CVEList: n.CVEs, Undecided: &Undecided{Reason: UndecidedNoVersion}}})
	}
	for _, u := range m.Unchecked {
		kind := QuestionNoRangeData
		switch {
		case u.Line != "":
			kind = QuestionOlderLine
		case u.Reason == UncheckedNotComparable, u.Reason == UncheckedWindowsPatch:
			kind = QuestionNotComparable
		case u.Reason == UncheckedPlatformUnknown:
			kind = QuestionPlatform
		case u.Reason == UncheckedPackageUnknown:
			kind = QuestionPackageRelease
		}
		und := u.undecided
		if und == nil {
			und = undecidedOf(u, nil)
		}
		q := Question{SoftwareID: storedLine(u.SoftwareID), CVE: u.CVE, Kind: kind, Cves: 1,
			Detail: QuestionDetail{Software: u.Software, Version: u.Version, Source: u.Source, Reason: string(u.Reason), NVDPending: u.NVDPending, Choice: u.Answer,
				Listed: u.Listed, Attribute: u.Attribute, Undecided: und, Answers: u.answers, Distro: u.distro, Identity: u.identity, Windows: u.windows}}
		if kind == QuestionOlderLine {
			q.Detail.Line, q.Detail.Fixes = u.Line, newestPerLine(u.fixes)
		}
		out = append(out, q)
	}
	return out
}

func countQuestions(ctx context.Context, q querier, assetID string) (int, error) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM fnd_question WHERE asset_id = ?`, assetID).Scan(&n); err != nil {
		return 0, fmt.Errorf("findings: counting questions: %w", err)
	}
	return n, nil
}

// ReconcileResult says what a reconcile run did.
type ReconcileResult struct {
	Devices   int // devices matched (Unchanged of them were up to date: nothing their match reads had moved since their last match)
	Unchanged int
	Created   int  // findings created that an event had not created
	Closed    int  // findings Vedette handled because the data no longer detects them
	Reopened  int  // findings that opened again
	Orphans   int  // devices whose findings were removed because the device no longer exists
	Expired   int  // accepted risks whose last day passed
	Reviews   int  // mitigations whose review day came (reminded once; they stay mitigated)
	Waiting   int  // new devices left out: they wait for the older CVEs of their software (olderwait.go)
	Held      bool // the first data load had not ended: no device was matched (datawait.go)
}

// Reconcile heals what a lost event left behind (the bus is best-effort, findings owns the catch-up): it lets time pass for every
// accepted risk (TrTick), then does the work of OnMatchChanged for every device (but a device nothing its match reads moved for
// since its last full match, matchstamp.go), and removes what findings keeps for a device the
// inventory no longer has. It reads only through Inventory and Feeds, writes one device per transaction (the writer is never held
// for the run), honours ctx between devices, and is idempotent. Findings it creates are written under ServiceConfig.Backlog unless
// their KEV entry is recent (RecentKEV), so a lost baseline is not announced finding by finding. A device list that cannot be read
// is an error before anything is removed. An error on one device is logged and the run goes on; the errors come back together.
func (s *Service) Reconcile(ctx context.Context) (ReconcileResult, error) {
	var res ReconcileResult
	if err := ctx.Err(); err != nil {
		return res, err
	}
	var failed []error
	n, reviews, err := s.expireAcceptances(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		s.cfg.Log.WarnContext(ctx, "findings reconcile could not reopen expired risk acceptances", "error", err)
		failed = append(failed, err)
	}
	res.Expired, res.Reviews = n, reviews
	ids, err := s.cfg.Inventory.AssetIDs(ctx)
	if err != nil {
		return res, errors.Join(append(failed, fmt.Errorf("findings: reconcile: listing devices: %w", err))...)
	}
	ignored, err := s.cfg.Inventory.IgnoredIDs(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		s.cfg.Log.WarnContext(ctx, "findings reconcile could not read the ignored devices; it matches the watched devices", "error", err)
		failed = append(failed, fmt.Errorf("findings: reconcile: listing ignored devices: %w", err))
	}
	var failedIDs, unchangedIDs []string       // for the devices' check times (devicecheck.go)
	skip := func(id string, err error) error { // a device that failed is logged and skipped; a cancelled run stops
		if ctx.Err() != nil {
			return ctx.Err()
		}
		failedIDs = append(failedIDs, id)
		s.cfg.Log.WarnContext(ctx, "findings reconcile skipped a device", "device", id, "error", err)
		failed = append(failed, fmt.Errorf("device %q: %w", id, err))
		return nil
	}
	live := make(map[string]bool, len(ids)+len(ignored))
	for _, id := range ignored { // an ignored device is not gone: its findings stay as they are
		live[id] = true
	}
	// covered is the inventory the pass's coverage must count: every watched device but one deleted or ignored during the pass. A
	// device that cannot be read stays in it: a pass without its counts (it has none yet after a start) is of part of the inventory.
	covered := make(map[string]bool, len(ids))
	assets := make([]Asset, 0, len(ids))
	readAt := time.Now() // no device was read before
	for _, id := range ids {
		live[id] = true
		if err := ctx.Err(); err != nil {
			return res, err
		}
		a, ok, err := s.cfg.Inventory.MatchInput(ctx, id)
		if err != nil {
			covered[id] = true
			if err := skip(id, fmt.Errorf("reading the device: %w", err)); err != nil {
				return res, err
			}
			continue
		}
		if ok { // else deleted (or ignored) since the list was read
			covered[id] = true
			assets = append(assets, a)
		}
	}
	pinned, err := s.pinnedCVEs(ctx, "")
	if err != nil {
		return res, errors.Join(append(failed, fmt.Errorf("findings: reconcile: %w", err))...)
	}
	// Asked before the catalogue is read: a device the pass matches is matched with a catalogue that has its older CVEs.
	loading := s.dataWaits(ctx)
	var older map[string]bool // the new devices that wait for the older CVEs of their software (olderwait.go)
	if !loading {
		older = s.holdOlderInPass(ctx, assets)
	}
	scope := NewMatchScope(assets, pinned)
	win, err := s.matchSet(ctx, scope, "")
	if err != nil {
		return res, errors.Join(append(failed, fmt.Errorf("findings: reconcile: reading the catalogue: %w", err))...)
	}
	vulns := win.vulns
	// The first data load has not ended: no device is matched (datawait.go), but feeds learns what the devices run, every one read, so
	// the load keeps their older CVEs as it stores them.
	if held := len(vulns) > 0 && s.holdForData(ctx); held || loading && len(vulns) > 0 {
		if !held { // the load ended while this pass read the catalogue: the next pass, right after this one, reads all of it
			s.heldLoad.Store(true)
			s.NoteNews()
		}
		if len(failedIDs) == 0 {
			s.reached(scope, vulns)
		}
		s.cfg.Log.InfoContext(ctx, "findings: the vulnerability data is still loading; the devices are matched once it has loaded", "devices", len(assets))
		res.Held = true
		return res, errors.Join(failed...)
	}
	ctx = s.firstLoadMark(ctx) // the first pass after the first data load: its findings are old news (one first-run summary)
	s.older.note(vulns, true)
	in := passInput{set: win.set(), ok: true, shadow: s.gateShadow.Load()}
	if s.cfg.HaveSince != nil {
		if in.since, err = s.cfg.HaveSince(ctx); err != nil {
			in.ok = false // every device is matched; its write reports the error
		}
	}
	matched := make(map[string]bool, len(assets))
	// writeDevice matches device a, read at at or later, and adds what it changed; it says what the match left for the coverage.
	// read: what a device that changed since the pass read it does (rereadMode).
	writeDevice := func(a Asset, at time.Time, read rereadMode) (passCount, error) {
		// under the device's lock, as every match of it (outcome.go): the pass waits for a person's match of it or the reader's. It
		// records no mark: its device and catalogue were read before the lock, so it never makes another match needless.
		if err := s.matches.acquire(ctx, a.ID); err != nil {
			return countNone, err
		}
		defer s.matches.release(a.ID)
		defer s.olderWait.done(a.ID)
		// A pass reads every device first and may come to this one minutes later. Matched by itself meanwhile (a person's word, a report,
		// a product chosen or taken away), it is read again: an older reading never takes the place of a newer one (sameReading lets a
		// match stand while the chosen products move, so the write alone would not see it).
		if s.matches.endedSince(a.ID, at) {
			fresh, ok, err := s.cfg.Inventory.MatchInput(ctx, a.ID)
			if err != nil {
				return countNone, fmt.Errorf("reading the device: %w", err)
			}
			if !ok { // deleted (or ignored) meanwhile
				delete(covered, a.ID)
				return countLeft, nil
			}
			a = fresh
		}
		s.stamps.drop(a.ID) // kept again only once both its writes are done
		up, how, err := s.upsertSplit(ctx, a, in, read)
		if err != nil {
			return how, err
		}
		res.Created += len(up.Created)
		res.Closed += up.Closed
		res.Reopened += up.Reopened
		if how == countLeft {
			delete(covered, a.ID)
		}
		return how, nil
	}
	var recount []string // devices written but not counted: their reading moved during the pass
	for _, a := range assets {
		if len(vulns) == 0 {
			break // no catalogue loaded yet: nothing can match
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if older[a.ID] { // not counted either: the coverage stands until a pass counts every device
			res.Waiting++
			continue
		}
		matched[a.ID] = true
		if s.unchanged(ctx, a, in) { // nothing it reads moved since its last full match: matching it again would write nothing
			res.Devices++
			res.Unchanged++
			unchangedIDs = append(unchangedIDs, a.ID)
			s.olderWait.done(a.ID)
			continue
		}
		how, err := writeDevice(a, readAt, rereadRetry)
		if err != nil {
			if err := skip(a.ID, err); err != nil {
				return res, err
			}
			continue
		}
		res.Devices++
		if how == countMoved {
			recount = append(recount, a.ID)
		}
	}
	// A device whose reading moved while the pass ran (the first pass after a start matches every device in full, while the box reads
	// its own packages, agents report back and an update identifies the lines again) was not written from the older reading (errDeviceMoved).
	// It is read and matched once more, so the pass writes and counts the whole inventory.
	for _, id := range recount {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		at := time.Now()
		a, ok, err := s.cfg.Inventory.MatchInput(ctx, id)
		switch {
		case err != nil:
			err = fmt.Errorf("reading the device: %w", err)
		case !ok: // deleted (or ignored) meanwhile
			delete(covered, id)
			continue
		default:
			_, err = writeDevice(a, at, rereadInWrite)
		}
		if err != nil {
			if err := skip(id, err); err != nil {
				return res, err
			}
		}
	}
	s.stamps.keepOnly(matched)
	if err := s.noteChecks(ctx, unchangedIDs, failedIDs); err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the check times of the pass's devices were not recorded", "error", err)
	}
	if len(vulns) > 0 {
		// the stored pair states follow the counts: a device the pass no longer covers has none (verdict.go)
		if err := s.pruneVerdicts(ctx, covered); err != nil && ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "findings: the pair states of devices the pass no longer covers were not removed", "error", err)
		}
		// A pass that could not count every device records nothing: the last complete coverage stands until a pass counts them all.
		if missing := s.covers.pass(covered, s.now().UTC(), win.aside, in.shadow); len(missing) > 0 && len(missing) == res.Waiting {
			s.cfg.Log.InfoContext(ctx, "findings: new devices wait for the older CVEs of their software; the last complete coverage stands", "devices", res.Waiting)
		} else if len(missing) > 0 {
			s.cfg.Log.WarnContext(ctx, "findings: the pass could not count every device; the last complete coverage stands", "devices", missing)
		} else {
			s.reached(scope, vulns)                      // every device counted: feeds may keep the older CVEs these devices' software names
			if err := s.storeCoverage(ctx); err != nil { // counts only: the pass's writes stand
				if ctx.Err() != nil {
					return res, ctx.Err()
				}
				failed = append(failed, err)
			}
			s.heldLoad.Store(false) // the first load's findings are written: later ones are news
		}
	}
	orphans, err := s.orphanAssets(ctx, live)
	if err != nil {
		return res, errors.Join(append(failed, err)...)
	}
	for _, id := range orphans {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		known, err := s.cfg.Inventory.Assets(ctx, []string{id}) // a second look: a device created (or ignored) after the lists were read is not an orphan
		if err != nil {
			if err := skip(id, fmt.Errorf("checking the device: %w", err)); err != nil {
				return res, err
			}
			continue
		}
		if _, ok := known[id]; ok {
			continue
		}
		if _, err := s.deleteWithin(ctx, id); err != nil {
			if err := skip(id, err); err != nil {
				return res, err
			}
			continue
		}
		res.Orphans++
	}
	// The layers at once: a CVE that joined a list in this pass is told now, by the one rule (Tell)
	if _, err := s.RateUrgency(ctx, ""); err != nil {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		failed = append(failed, fmt.Errorf("findings: reconcile: rating urgency: %w", err))
	}
	// One line per run, so a box's log shows the pass ran and what it changed (the job's own line is debug).
	s.cfg.Log.InfoContext(ctx, "findings: reconcile pass done", "devices", res.Devices, "unchanged", res.Unchanged, "waiting", res.Waiting, "created", res.Created, "handled_by_vedette", res.Closed,
		"reopened", res.Reopened, "devices_removed", res.Orphans, "risk_acceptances_expired", res.Expired, "mitigation_reviews_due", res.Reviews)
	return res, errors.Join(failed...)
}

// expireAcceptances lets time pass for every accepted risk whose last day is over and every mitigation whose review day came and was
// not told yet (TrTick), in one write: an accepted risk opens again while the data still detects it; a mitigation stays and is
// reminded once (review_due). A finding of a device a person ignored keeps its acceptance, and its reminder waits, until the device is
// watched again: no alert about a device nobody watches. It returns how many acceptances ended and how many reviews came.
func (s *Service) expireAcceptances(ctx context.Context) (expired, reviews int, err error) {
	ctx, cancel := context.WithTimeout(ctx, eventWriteTimeout)
	defer cancel()
	unwatched := map[string]bool{}
	if ids, err := s.cfg.Inventory.IgnoredIDs(ctx); err == nil {
		for _, id := range ids {
			unwatched[id] = true
		}
	}
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		expired, reviews = 0, 0
		if err := healMitigations(ctx, tx, now); err != nil {
			return err
		}
		today := dayOf(now).Format(time.DateOnly)
		fs, err := queryFindings(ctx, tx, `state = 'handled' AND (resolution = 'accepted' AND accepted_until < ?1
			OR resolution = 'mitigated' AND review_told = 0 AND review_at <= ?1)`, today)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if unwatched[f.AssetID] {
				continue
			}
			_, evs, err := s.step(ctx, tx, f, false, Trigger{Kind: TrTick, At: now}, emit)
			if err != nil {
				return err
			}
			switch {
			case len(evs) == 0:
			case f.Resolution == ResolutionMitigated:
				reviews++
			default:
				expired++
			}
		}
		return nil
	})
	return expired, reviews, err
}

// healMitigations writes Finding.healMitigation on the rows an older build wrote after a rollback: a mitigation with no review day, or
// one before its mark, gets one (MitigationReviewDays after its mark, at least a week ahead so an upgrade does not remind of them all at
// once) and is not told yet, any other handling loses the review day and the marks, and a half-written sighting or one before the mark
// is dropped.
func healMitigations(ctx context.Context, tx *sql.Tx, now time.Time) error {
	week := dayOf(now).AddDate(0, 0, 7).Format(time.DateOnly)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		// none, or one before the mark (an older build marked it again over the last mark's review and its reminder)
		{`UPDATE fnd_finding SET review_at = max(date(resolved_at, '+` + strconv.Itoa(MitigationReviewDays) + ` days'), ?), review_told = 0
			WHERE resolution = 'mitigated' AND (review_at IS NULL OR review_at < date(resolved_at))`, []any{week}},
		// a sighting comes after the mark (an older build's mark again kept the last mark's sighting)
		{`UPDATE fnd_finding SET mitigation_seen_at = NULL, mitigation_seen = NULL WHERE resolution = 'mitigated' AND mitigation_seen_at < resolved_at`, nil},
		{`UPDATE fnd_finding SET review_at = NULL, review_told = 0, mitigation_seen_at = NULL, mitigation_seen = NULL, mitigation_ports = NULL,
			mitigation_ports_at = NULL WHERE resolution IS NOT 'mitigated' AND (review_at IS NOT NULL OR review_told <> 0 OR mitigation_seen_at IS NOT NULL
			OR mitigation_seen IS NOT NULL OR mitigation_ports IS NOT NULL OR mitigation_ports_at IS NOT NULL)`, nil},
		// the ports belong to the mark they were taken at, and go with its time (an older build's mark again kept another mark's): not taken
		{`UPDATE fnd_finding SET mitigation_ports = NULL, mitigation_ports_at = NULL WHERE (mitigation_ports IS NOT NULL OR mitigation_ports_at IS NOT NULL)
			AND (mitigation_ports IS NULL OR mitigation_ports_at IS NOT resolved_at)`, nil},
		{`UPDATE fnd_finding SET mitigation_seen_at = NULL, mitigation_seen = NULL WHERE (mitigation_seen_at IS NULL) <> (mitigation_seen IS NULL)`, nil},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("findings: healing the mitigations' review days: %w", err)
		}
	}
	return nil
}

// splitIdx separates the entries whose findings are announced (added to an exploited list within RecentKEV) from the backlog: an
// older entry, and a catalogue CVE on no list, whose findings are written silently (the urgency pass says what is urgent).
// Without a Backlog hook everything is "recent": nothing can be marked, so nothing is held back.
// It returns indexes into vulns, split at now; backlog is nil without a Backlog hook.
func (s *Service) splitIdx(vulns []Vuln, now time.Time) (backlog, recent []int) {
	if s.cfg.Backlog == nil {
		recent = make([]int, len(vulns))
		for i := range vulns {
			recent[i] = i
		}
		return nil, recent
	}
	cut := now.Add(-RecentKEV)
	for i, v := range vulns {
		if v.DateAdded.IsZero() || v.DateAdded.Before(cut) {
			backlog = append(backlog, i)
		} else {
			recent = append(recent, i)
		}
	}
	return backlog, recent
}

// pick is the entries idx of vulns, in order; nil for none.
func pick(vulns []Vuln, idx []int) []Vuln {
	if len(idx) == 0 {
		return nil
	}
	out := make([]Vuln, len(idx))
	for k, i := range idx {
		out[k] = vulns[i]
	}
	return out
}

// judgedParts is, for the whole set of one pass, the CVEs of its backlog and of its recent entries (splitIdx): each write of a
// device judges the findings of its part's CVEs. Read once per pass, not once per device.
func (s *Service) judgedParts(set *matchSet) (backlog, recent map[string]bool) {
	set.splitOnce.Do(func() {
		cves := func(idx []int) map[string]bool {
			out := make(map[string]bool, len(idx))
			for _, i := range idx {
				out[set.vulns[i].CVE] = true
			}
			return out
		}
		set.splitAt = s.now()
		b, r := s.splitIdx(set.vulns, set.splitAt)
		if b != nil {
			set.backlog = cves(b)
		}
		set.recent = cves(r)
	})
	return set.backlog, set.recent
}

// cveSet is the CVEs of vulns.
func cveSet(vulns []Vuln) map[string]bool {
	out := make(map[string]bool, len(vulns))
	for _, v := range vulns {
		out[v.CVE] = true
	}
	return out
}

// upsertSplit matches one device against the entries of set that can concern it, in two writes, the backlog under the Backlog mark.
// Each write judges every finding of the device whose CVE is in its part of the whole set (a CVE the device no longer runs a product
// of is gone), and both store the questions of the whole match (each write replaces them).
// Once both writes ran on the device as it was read and its decision coverage is counted, the device's match stamp is kept
// (matchstamp.go): a device the next pass finds unchanged always has the counts of its last full match. how says what the match left
// for the coverage.
func (s *Service) upsertSplit(ctx context.Context, a Asset, in passInput, read rereadMode) (sum UpsertResult, how passCount, err error) {
	how = countNone
	set := in.set
	idx := set.devIdx(a)
	dev := pick(set.vulns, idx)
	if dev == nil {
		dev = []Vuln{}
	}
	a.winList = dev // A Windows build's month is read from the device's whole list in both writes
	a.windowLines = set.hold.linesOf(a.ID)
	now := s.now()
	gen := winrel.Generation() // before the match: Windows releases or updates learned while it runs make the next pass match again
	// The device's rows are read once and each entry once: the whole match (its questions: which findings exist does not change them)
	// and each write's match of its part are assembled from the same readings (devMatch).
	dm := newDevMatch(a, dev, now)
	dm.shadowGate() // the coverage counts only the closing gate's decisions (coverOf)
	dm.report = in.shadow
	whole := dm.result(nil, nil)
	allBacklog, allRecent := s.judgedParts(set)
	// Split at the time the parts' judged CVEs were split (judgedParts), not at the device's own time.
	backlog, recent := s.splitIdx(dev, set.splitAt)
	var last *partMatch // the last write that ran
	stampable := true   // every write that ran wrote on the device as it was read
	add := func(wctx context.Context, part []int, judged map[string]bool) error {
		if len(judged) == 0 {
			return nil
		}
		wctx, cancel := context.WithTimeout(wctx, eventWriteTimeout)
		defer cancel()
		pre := &partMatch{dm: dm, idx: part}
		r, err := s.upsertPart(wctx, a, pick(dev, part), judged, &whole, read, pre)
		last, stampable = pre, stampable && pre.wrote && !pre.changed
		sum.Created = append(sum.Created, r.Created...)
		sum.Touched += r.Touched
		sum.Closed += r.Closed
		sum.Reopened += r.Reopened
		sum.Questions = r.Questions
		return err
	}
	if len(allBacklog) > 0 {
		err = add(s.cfg.Backlog(ctx), backlog, allBacklog)
	}
	if err == nil {
		err = add(ctx, recent, allRecent)
	}
	if errors.Is(err, errDeviceMoved) { // that write wrote nothing: the caller reads the device and matches it again
		return sum, countMoved, nil
	}
	if err != nil {
		return sum, how, err
	}
	switch {
	case last != nil && !last.wrote:
		return sum, countLeft, nil
	case last != nil && last.changed:
		how = countMoved
	case last != nil: // counted from the readings the writes were made of (coverage.go)
		if ci, err := s.causeInputsOf(ctx, last.rows.questions, in.set.cveSetOnce()); err == nil {
			ci.judge = s.judgeInputsOf(ctx, in.set, ci.rs)
			d, state, err := coverOf(ctx, dm, last.rows, ci)
			if err != nil { // stopped: the device keeps its last counts
				return sum, how, err
			}
			if s.auditPairs || auditAllPairs {
				d.unanswered = unansweredPairs(dm, state)
			}
			s.covers.set(a.ID, d)
			how = countDone
			// the pairs it counted are the device's stored pair states (verdict.go); a device whose rows could not be written is not
			// stamped, so the next pass matches it in full and writes them
			if err := s.storeVerdicts(ctx, a.ID, state); err != nil {
				stampable = false
				if ctx.Err() == nil {
					s.cfg.Log.WarnContext(ctx, "findings: could not store the pair states of a device", "device", a.ID, "error", err)
				}
			}
		} else { // the device keeps its last counts: they change nothing
			s.cfg.Log.WarnContext(ctx, "findings: could not count the decision coverage of a device", "device", a.ID, "error", err)
		}
	}
	if in.ok && stampable && how == countDone {
		a.winList, a.windowLines = nil, nil // the stamp hashes the device as MatchInput gives it (its findings stand for the holds)
		distros := distrosRead(dm.infos)
		if sum, ok := s.matchStamp(a, in, idx, distros, last.rows, now, gen); ok {
			s.stamps.set(a.ID, deviceStamp{sum: sum, distros: distros})
		}
	}
	return sum, how, nil
}

// passCount is what one device's match in a pass left for the decision coverage (upsertSplit).
type passCount uint8

const (
	countNone  passCount = iota // written, but its counts could not be taken: it keeps its last ones, if any
	countDone                   // counted from the readings of this match
	countMoved                  // it changed since its match was computed: not written, or written from the newer reading; not counted
	countLeft                   // ignored or deleted before its write: no longer part of the inventory the pass covers
)

func (s *Service) deleteWithin(ctx context.Context, id string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, eventWriteTimeout)
	defer cancel()
	return s.deleteAsset(ctx, id)
}

// orphanAssets lists the devices that have findings or questions but are not in live, in id order.
func (s *Service) orphanAssets(ctx context.Context, live map[string]bool) ([]string, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT asset_id FROM fnd_finding UNION SELECT asset_id FROM fnd_question ORDER BY asset_id`)
	if err != nil {
		return nil, fmt.Errorf("findings: reconcile: reading the devices with findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reconcile: reading the devices with findings: %w", err)
		}
		if !live[id] {
			out = append(out, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: reconcile: reading the devices with findings: %w", err)
	}
	return out, nil
}

// Jobs returns the jobs of the module (core runs one only while the module is on): reconcile runs when the module
// starts, then every ReconcileEvery, and starts the identification of unidentified software (AutoIdentify) and the automatic reading of
// possible findings after its pass (AutoRead, which wakes the research worker); the research worker (ResearchJob), which runs while
// the module is on and works through the possible CVEs as they become due; urgency (UrgencyJob) when the module starts, then every UrgencyEvery.
func Jobs(svc *Service) []jobs.Job {
	return []jobs.Job{{Module: "findings", Name: "reconcile", Every: ReconcileEvery, Run: func(ctx context.Context) error {
		svc.news.Store(false)      // this run reads what the news changed
		_, err := svc.runPass(ctx) // the hourly pass, or the one a person asked for (rematch.go)
		// a request, or feed news, that came while the pass ran: it runs right after (one waits at most)
		for ctx.Err() == nil && (svc.rematchQueued() || svc.news.Swap(false)) {
			_, qerr := svc.runPass(ctx)
			err = errors.Join(err, qerr)
		}
		return err
	}}, {Module: "findings", Name: UrgencyJob, Every: UrgencyEvery, Run: func(ctx context.Context) error {
		r, err := svc.RateUrgency(ctx, "")
		svc.cfg.Log.InfoContext(ctx, "findings: urgency pass done", "rated", r.Rated, "raised", r.Raised, "lowered", r.Lowered, "announced", r.Announced)
		return err
	}}, {Module: "findings", Name: ResearchJob, Every: time.Minute, Run: svc.ResearchWorker, LongLived: "waits for possible CVEs to research while the module is on"}}
}
