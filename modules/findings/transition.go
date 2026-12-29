package findings

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TriggerKind is what happened to a finding.
type TriggerKind string

// The triggers of Transition.
const (
	// TrDetected: the match pass, or a safe check, detects the flaw on the finding's software line now (Trigger.Detection).
	TrDetected TriggerKind = "detected"
	// TrGone: the data no longer detects it (Trigger.Via says how it went away; FromVersion and ToVersion for version_moved).
	TrGone TriggerKind = "gone"
	// TrHandle: a person marks it handled (Trigger.Resolution, Note, Until for accepted).
	TrHandle TriggerKind = "handle"
	// TrReopen: a person opens a handled finding again (their handling was a mistake).
	TrReopen TriggerKind = "reopen"
	// TrVerify: a person confirms a finding that is not confirmed yet, on their own word (Trigger.Note says what makes them sure).
	TrVerify TriggerKind = "verify"
	// TrUnverify: a person takes back their own confirmation.
	TrUnverify TriggerKind = "unverify"
	// TrTick: time passes (an accepted risk reaches the end of its last day; a mitigation reaches its review day).
	TrTick TriggerKind = "tick"
	// TrUrgency: the urgency pass sets the layer (Trigger.Layer).
	TrUrgency TriggerKind = "urgency"
	// TrHeld: the data no longer detects it, and the closing gate does not prove it gone (Trigger.Cause, the gate's cause): it is
	// held open (Evidence.Held), never closed on data that proves nothing.
	TrHeld TriggerKind = "held"
	// TrRecheck: the one look of the closing gate at a finding Vedette closed on data before closes went through the gate
	// (Evidence.Recheck): with a cause (Trigger.Cause: the gate does not prove it gone) it opens again, held; with none it stays closed.
	TrRecheck TriggerKind = "recheck"
	// TrReached: a network reading of the finding's software line (Trigger.Detection: a banner's reading, its ReadAt and Evidence.Read)
	// that the match does not compare with the CVE (no version, a question): the service still answers. Only a person's mitigation
	// reads it (mitigation_not_seen when it is newer than the mark); it changes nothing else.
	TrReached TriggerKind = "reached"
)

// TriggerKinds lists every trigger.
var TriggerKinds = []TriggerKind{TrDetected, TrGone, TrHandle, TrReopen, TrVerify, TrUnverify, TrTick, TrUrgency, TrHeld, TrRecheck, TrReached}

// Trigger is one input of Transition.
type Trigger struct {
	Kind TriggerKind
	At   time.Time // when it happened (the pass, the person's action, the clock)
	// Actor is the person of handle, reopen, verify and unverify, of gone via not_installed (who said the software is not
	// installed), of gone via version_moved on a person's entry (who changed the version) and of gone via data_corrected, corrected,
	// on a person's "Not this product" or their answer to (or rejection of) the AI's reading a finding rests on (who said it); ""
	// means SystemUser.
	Actor string

	Detection Detection // TrDetected; TrReached: the network reading

	// Via, FromVersion, ToVersion: TrGone, how it went away; TrReopen, how the data last said it went away (the newest
	// no_longer_detected event, or Vedette's own close), for a finding the latest match no longer detects.
	Via                    Via
	FromVersion, ToVersion string
	// Corrected (TrGone, data_corrected): what the line reads now is a person's correction of what a source reads. It closes a finding
	// a person confirmed (a person's newer word about the device, like "not installed"); a safe check's proof still holds against it.
	Corrected bool

	Resolution Resolution // TrHandle
	Note       string     // TrHandle (mitigated: the measure), TrReopen, TrVerify; TrGone: Vedette's reason from the match's proof (shown as the closing note); TrHeld: what the cause rests on (the products others_named names)
	// Until is, on TrHandle accepted, the last day; on TrHandle mitigated, the review day (zero: MitigationReviewDays ahead).
	Until time.Time
	// Ports and PortsRead: TrHandle mitigated, the TCP ports a network scan read the finding's line on at the mark (linePorts), when
	// the device was read (PortsRead); not read, the mark knows no port and any network reading after it counts (checkMitigations).
	// PortsChosen: the person chose the ports (handle's ports), so a choice other than the mark's is a new mark even on the same day
	// with the same measure; not set when the request names none (a scan that changed the line's ports is no new word of theirs).
	Ports       []int
	PortsRead   bool
	PortsChosen bool

	Layer int // TrUrgency
	// Tell (TrUrgency, a rise): how the rise is told, TellingNames of Tell ("news": an alert of its own); kept in the event's detail so
	// that a rise told as news can be checked against the notices (the selfcheck).
	Tell string

	Cause GateCause // TrHeld: why the closing gate does not close it; TrRecheck: the same, "" when it proves the finding gone
	// Answered: TrGone, the person's own "not affected" answer to the pair's question (Actor, Note) closes it as their handling (via
	// person, not detected); TrDetected and TrReopen, the person's close being opened is such an answer's (answerClosedBy), which a
	// detection or their reopen undoes (a person's own mark holds while detected); TrHeld, such an answer is no longer given (the line
	// moved to another version, so its question is asked again): the close opens again held, Note saying why
	Answered bool
	// Hardware: TrHeld of cause hardware_unproved, the finding's hardware note (Evidence.Hardware: what the vendor lists, the model);
	// nil otherwise
	Hardware *HardwareNote
}

// Detection is what the match pass, or a safe check, found for one (device, CVE, software line).
type Detection struct {
	SoftwareID     string // "" only for a safe-check hit on a device with no line for the product
	Basis          DetectionBasis
	Verified       Verified // what the data proves now: no, device or scan; person only for a version a person entered (entryConfirms)
	RangeOrigin    string
	MatchedVersion string
	ProductKey     string // the software line's product, for the fix key
	Fix            Fix
	Evidence       *Evidence
	// ReadAt is when the source read the version the match compared (zero: unknown). A finding a person marked patched reopens only
	// on a reading known to be newer than their mark.
	ReadAt time.Time
	// Urgency is the layer a new finding starts with until the urgency pass sets it (0: 5, update recommended).
	Urgency int
	// SetBy is the person whose version entry the match compared ("" for a source's reading): a finding a version move closed that
	// this detection opens on another version says who set the version back.
	SetBy string
	// Ports are, on TrReached, the ports of a mitigation's mark that all answered a network scan after it (checkMitigations); nil
	// otherwise.
	Ports []int
	// Replaced is the history note of a detection on a line whose person's value a newer reading replaced since the device's last match
	// (replacedNote, INV-6d): a finding it creates or opens again says why; "" otherwise.
	Replaced string
}

// Transition is the one function that changes the handling of a finding. It is total: every finding (new: State
// "") and every trigger has a defined outcome, which is the finding after the trigger, the events to append (oldest first) and an
// error for a person's action that does not apply (the finding is then returned unchanged). The rules:
//
//   - detected on a new pair: created, open; confirmed too when the data proves it.
//   - detected on an existing finding: the detection columns follow the data, the basis is the newest detection's (a safe check's or a
//     person's confirmation stays as the proof, never taken back by a weaker one; a finding on no line takes the line it is found
//     on); a finding Vedette had closed opens again (detected_again), except that a banner or a person's statement does not overrule a
//     clear safe check; a finding a person marked patched opens again when a reading newer than their mark still detects it
//     (still_detected); mitigated, accepted, false positive and not relevant hold. A network reading of the flaw (a banner, a safe
//     check) newer than a person's mitigation marks it "mitigation not seen" (mitigation_not_seen, once until the person marks it
//     again): the service the measure should have closed still answers; it stays mitigated. The device's own list is no such sign.
//   - gone (an edge: only a finding detected until now): an open finding is handled by Vedette, patched when something changed on
//     the device (version_moved, software_removed, distro_fixed, scan_clear), not relevant when only the data changed
//     (data_corrected) or a person said the software is not installed (not_installed). A mitigation or an accepted risk gives way to
//     patch credit (the flaw is gone), except that silence on the network (a clear safe check, a banner line gone) is what a
//     mitigation itself makes: a mitigation stays. A person's patched, false positive and not relevant hold. A safe check's proof or a person's
//     confirmation is not undone by range data (data_corrected, distro_fixed, also a question the match asks instead), only by a
//     newer reading of the device or a person's "not installed" (a person's version correction also undoes a person's confirmation); a
//     clear safe check does not credit a flaw the device's own reading
//     still shows.
//   - handle, reopen, verify, unverify: a person's word, checked like the API reports it. Marking a finding the way Vedette already
//     closed it takes it over with the person's note, except Vedette's patch credit, which stays (the person's note is an event).
//     A mitigation needs its measure and has a review day; marking it again with another measure or day, or after its review came
//     or a network reading still reached it, is the person's renewed word (its marks clear).
//     A finding is open only while the latest match detects it: a person who reopens one the device no longer has is recorded, and
//     Vedette closes it again at once on the data's word, saying why (closeUndetected); gone also closes an open finding that is not
//     detected (one reopened before this rule). A close of Vedette's the closing gate has not looked at yet (Evidence.Recheck) rested
//     on no proof: reopened, it stays open, held, for the next match to ask the gate; so does a mitigation the data no longer detects
//     (its silence proves nothing gone).
//   - tick: an accepted risk whose last day is over opens again: detected, or held (no_proof) when the data no longer detects it, so
//     the next match asks the closing gate, which alone closes on data. A mitigation whose review day came is reminded once
//     (review_due) and stays mitigated: nothing reopens or closes it.
//   - urgency: the layer, with an event when it changes.
//   - held: an open finding the data no longer detects while the closing gate proves nothing stays open and detected, with the gate's
//     cause (Evidence.Held) and an event when the cause first shows or changes, or, after an update (the trigger's to-version), when
//     what it says of the version the device runs now changes (Evidence.HeldWhy: a newer move); a detection clears the cause (redetected). A safe
//     check's or a person's confirmation already holds it (no cause recorded), and a handled finding is unchanged.
//   - reached: a network reading of the line the match does not compare: a person's mitigation is marked "not seen" as on a detection;
//     nothing else changes.
//   - recheck: a finding Vedette closed as data_corrected before closes went through the closing gate (Evidence.Recheck) opens again,
//     held, when the gate does not prove it gone (a cause); the mark goes either way, so the gate looks once.
func Transition(f Finding, t Trigger) (Finding, []Event, error) {
	if t.At.IsZero() {
		return f, nil, fmt.Errorf("findings: transition %s without a time", t.Kind)
	}
	now := t.At.UTC().Truncate(time.Millisecond)
	tr := transition{before: f, f: f, now: now, actor: t.Actor}
	if tr.actor == "" {
		tr.actor = SystemUser
	}
	var err error
	switch t.Kind {
	case TrDetected:
		err = tr.detected(t.Detection, t.Answered)
	case TrGone:
		err = tr.gone(t)
	case TrHandle:
		err = tr.handle(t)
	case TrReopen:
		err = tr.reopen(t)
	case TrVerify:
		err = tr.verify(t)
	case TrUnverify:
		err = tr.unverify()
	case TrTick:
		tr.tick()
	case TrUrgency:
		err = tr.urgency(t.Layer, t.Tell)
	case TrHeld:
		if t.Answered {
			tr.answerUndone(t.Cause, t.Note)
			break
		}
		err = tr.held(t.Cause, t.Note, t.Hardware, t.FromVersion, t.ToVersion)
	case TrRecheck:
		tr.recheck(t.Cause)
	case TrReached:
		if was := tr.before; was.State == StateHandled && was.Via == ViaPerson && was.Resolution == ResolutionMitigated {
			tr.mitigationSeen(t.Detection, t.Detection.ReadAt.UTC().Truncate(time.Millisecond))
		}
	default:
		err = fmt.Errorf("findings: unknown trigger %q", t.Kind)
	}
	if err != nil {
		return f, nil, err
	}
	if tr.f.State == "" { // nothing happened to a pair that has no row
		return f, nil, nil
	}
	if !sameFinding(f, tr.f) {
		tr.f.UpdatedAt = now
	}
	if err := tr.f.Validate(); err != nil {
		return f, nil, err
	}
	return tr.f, tr.events, nil
}

type transition struct {
	before, f Finding
	now       time.Time
	actor     string
	events    []Event
}

func (t *transition) emit(actor string, kind EventKind, d EventDetail) {
	t.events = append(t.events, Event{FindingID: t.f.ID, TS: t.now, Actor: actor, Kind: kind, Detail: d})
}

// open clears the handling, and the gate's one look at an older close (Evidence.Recheck): an open finding is judged at every match.
func (t *transition) open() {
	f := &t.f
	f.State, f.Resolution, f.Via, f.ResolvedBy, f.ResolvedAt, f.Note, f.AcceptedUntil, f.FromVersion, f.ToVersion =
		StateOpen, "", "", "", time.Time{}, "", time.Time{}, "", ""
	f.clearMitigation()
	if f.recheck() {
		ev := *f.Evidence
		ev.Recheck = false
		f.Evidence = &ev
	}
}

// holdOpen marks an open finding held by the closing gate's cause, detected (open means detected), with its event.
func (t *transition) holdOpen(cause GateCause, note string, hw *HardwareNote, from, to string) {
	f := &t.f
	ev := Evidence{}
	if f.Evidence != nil {
		ev = *f.Evidence
	}
	ev.Held, ev.Hardware, ev.HeldWhy = cause, hw, note
	f.Evidence, f.Detected = &ev, true
	// from, to: the version found affected and the one the device runs now, when it moved (the page offers to confirm it patched)
	t.emit(SystemUser, EvHeld, EventDetail{Why: string(cause), Note: note, FromVersion: from, ToVersion: to})
}

// close sets the handling; until is an accepted risk's last day or a mitigation's review day.
func (t *transition) close(res Resolution, via Via, by, note string, until time.Time, from, to string) {
	f := &t.f
	f.State, f.Resolution, f.Via, f.ResolvedBy, f.ResolvedAt, f.Note, f.AcceptedUntil, f.FromVersion, f.ToVersion =
		StateHandled, res, via, by, t.now, note, time.Time{}, from, to
	f.clearMitigation()
	switch res {
	case ResolutionAccepted:
		f.AcceptedUntil = until
	case ResolutionMitigated:
		f.ReviewAt = until
	}
	if f.held() != "" { // a handled finding is not held: the cause belongs to the open finding it was
		ev := *f.Evidence
		ev.Held, ev.HeldWhy = "", ""
		f.Evidence = &ev
	}
	d := EventDetail{Resolution: res, Via: via, Note: note, FromVersion: from, ToVersion: to}
	if !until.IsZero() {
		d.AcceptedUntil = until.Format(time.DateOnly)
	}
	t.emit(by, EvHandled, d)
}

func (t *transition) detected(d Detection, answered bool) error {
	if !d.Basis.Valid() || !d.Verified.Valid() || d.Verified == VerifiedPerson && !d.entryConfirms() {
		return fmt.Errorf("findings: detection with basis %q and verification %q", d.Basis, d.Verified)
	}
	if d.RangeOrigin == "" {
		d.RangeOrigin = RangeNVD
	}
	if d.Fix.Kind == "" {
		d.Fix.Kind = FixUnknown
	}
	read := d.ReadAt.UTC().Truncate(time.Millisecond) // zero: not known, so never newer than a person's mark
	f := &t.f
	if f.State == "" { // a new pair
		f.SoftwareID = d.SoftwareID
		f.Detected, f.Basis, f.Verified, f.RangeOrigin, f.MatchedVersion, f.Fix, f.FixKey, f.Evidence =
			true, d.Basis, d.Verified, d.RangeOrigin, d.MatchedVersion, d.Fix, FixKey(d.ProductKey, d.Fix), d.Evidence
		f.Urgency, f.UrgencyAt = d.Urgency, t.now
		if f.Urgency < 1 || f.Urgency > 5 {
			f.Urgency = 5
		}
		f.FirstSeen, f.LastSeen = t.now, t.now
		t.open()
		t.emit(SystemUser, EvCreated, EventDetail{Note: d.Replaced})
		if f.Confirmed() {
			t.emit(SystemUser, EvConfirmed, EventDetail{From: string(VerifiedNo), To: string(f.Verified), Note: entryNote(d), By: confirmer(d)})
			f.byEntry = f.Verified == VerifiedPerson
		}
		return nil
	}
	was := t.before
	if f.SoftwareID == "" && d.SoftwareID != "" {
		f.SoftwareID = d.SoftwareID // a finding on no line takes the line the flaw is now found on
	}
	// A safe check's or a person's confirmation is never taken back by weaker data; a stronger proof replaces it.
	// The basis is what the newest detection rests on; a safe check's or a person's confirmation stays as the proof, never as the
	// basis: it is evidence of the version it saw, and a newer reading of the device decides what follows.
	f.Basis = d.Basis
	if !was.proofHolds() || was.Verified.rank() <= d.Verified.rank() {
		f.Verified = d.Verified
	}
	if f.Verified != VerifiedPerson {
		f.byEntry = false
	}
	// a finding another source opened stays that source's while a model's reading is what still calls it affected: the reading's
	// withdrawal is no exit for it (reading.go)
	if d.RangeOrigin != RangeReading || was.RangeOrigin == RangeReading {
		f.RangeOrigin = d.RangeOrigin
	}
	daily := t.now.Sub(was.LastSeen) >= lastSeenStep
	if daily || !sameEvidence(f.Evidence, d.Evidence) { // the times of the reading and of the check move with the daily step
		f.Evidence = d.Evidence
	}
	if d.MatchedVersion != "" || d.Basis != DetectScan { // a safe check that saw no version keeps the version matched before
		f.MatchedVersion = d.MatchedVersion
	}
	switch key := FixKey(d.ProductKey, d.Fix); {
	case d.ProductKey == "" && d.Fix == Fix{Kind: FixUnknown}: // the detection brings no fix data (a safe check): the fix stays
	case key != was.FixKey:
		t.emit(SystemUser, EvFixChanged, EventDetail{From: was.FixKey, To: key})
		f.Fix, f.FixKey = d.Fix, key
	default:
		f.Fix = d.Fix
	}
	// A detection never lowers the urgency (the urgency pass owns it); one that rates the flaw more urgent than stored raises it: a
	// CVE that joined an exploited list after its finding was made.
	if d.Urgency >= 1 && d.Urgency < f.Urgency {
		f.Urgency, f.UrgencyAt = d.Urgency, t.now
		t.emit(SystemUser, EvUrgencyChanged, EventDetail{Layer: d.Urgency})
	}
	f.Detected = true
	if daily || !sameFinding(*f, was) && t.now.After(f.LastSeen) {
		f.LastSeen = t.now // a pass that changes nothing writes nothing: last seen moves once a day, or with a change
	}
	switch {
	case f.Verified.rank() > was.Verified.rank(): // confirmed, or confirmed by a stronger proof
		t.emit(SystemUser, EvConfirmed, EventDetail{From: string(was.Verified), To: string(f.Verified), Note: entryNote(d), By: confirmer(d)})
		f.byEntry = f.Verified == VerifiedPerson // Vedette confirms at a person's level only on the version a person entered
	case was.Confirmed() && !f.Confirmed():
		t.emit(SystemUser, EvUnconfirmed, EventDetail{From: string(was.Verified), To: string(f.Verified)})
	}
	switch {
	case was.State == StateOpen:
		if !was.Detected || was.held() != "" { // detected again, or the data confirms a held finding again
			t.emit(SystemUser, EvRedetected, EventDetail{})
		}
	case was.Via == ViaPerson && was.Resolution == ResolutionPatched:
		if read.After(was.ResolvedAt) { // a reading taken after the person's mark still shows the flaw
			t.open()
			ev := EventDetail{Why: WhyStillDetected, ReadingAt: read.Format(tsLayout), Note: d.Replaced}
			if f.Fix.Chan() == ChannelUbuntuPro { // the mark keeps failing for one reason: the fixed package is not in the public archive
				ev.Note = withNote(d.Replaced, "Only Ubuntu Pro (ESM) has the fixed package: without Ubuntu Pro the device keeps the affected one.")
			}
			t.emit(SystemUser, EvReopened, ev)
		}
	case was.Via == ViaPerson && answered: // closed on their "not affected" answer, which nothing in the data had decided: the data now does
		t.open()
		t.emit(SystemUser, EvReopened, EventDetail{Why: WhyDetectedAgain, Note: d.Replaced})
	case was.Via == ViaPerson && was.Resolution == ResolutionMitigated: // it holds; a network reading after the mark says the service still answers
		t.mitigationSeen(d, read)
	case was.Via == ViaPerson: // accepted, false positive and not relevant hold while detected
	case was.Via == ViaScanClear && (d.Basis == DetectBannerVersion || d.Basis == DetectStatement):
		// a banner or a person's statement does not overrule a clear safe check; the device's own reading or another check does
	default: // Vedette closed it, a person's version change closed it, or a person said the software is not installed: detected again
		by := ""                                                                         // a person is named only when their entry took the version back from the one it had moved to
		if was.Via == ViaVersionMoved && !SameVersion(d.MatchedVersion, was.ToVersion) { // a spelling of the same release took nothing back
			by = d.SetBy
		}
		note := "" // a close the reporting window made, which no longer closes anything (M-15), is undone with its reason
		if was.Via == ViaOutsideWindow {
			note = windowReopenNote
		}
		t.open()
		t.emit(SystemUser, EvReopened, EventDetail{Why: WhyDetectedAgain, By: by, Note: withNote(d.Replaced, note)})
	}
	return nil
}

// windowUndecidedNote is the reopen note of an earlier release's outside_window close the match finds undecided (WhyUndecided): beside
// a question the match asks of the pair that the closing gate does not prove gone (the one case the match sends TrHeld for such a
// close: applyMatch's undecided).
const windowUndecidedNote = "It was closed only because the CVE grew older than the reporting window; a question about this device's " +
	"software is open, so it is open again, held, until that question is answered."

// windowReopenNote is the reopen note of a finding an earlier release closed as outside_window while the device was still affected.
const windowReopenNote = "It was closed only because the CVE grew older than the reporting window; the device is still affected, so it is open again."

// mitigationSeen marks a person's mitigation "not seen" when a network reading newer than their mark (and than the last sighting) still
// reaches the flaw: a safe check that still finds it (on whatever port: it tries the flaw itself); when the mark knows the ports the
// line answered on then, none of them gone quiet and one answering again (TrReached from checkMitigations, which reads them by port:
// a banner the match compares is one reading of one port, so it decides nothing then); when it knows none, any scan's banner of the
// line. The event is said once, at the first sighting after the mark; a later one only moves the time. The device's own list (its
// agent, SNMP, a package release) is no sign: a mitigation leaves the software installed.
func (t *transition) mitigationSeen(d Detection, read time.Time) {
	was, f := t.before, &t.f
	if !d.overNetwork() || !read.After(was.ResolvedAt) || !read.After(was.MitigationSeenAt) {
		return
	}
	var ports []int
	if mark := portsOfMark(was); d.Basis != DetectScan && len(mark) > 0 {
		if ports = commonPorts(d.Ports, mark); len(ports) == 0 {
			return
		}
	}
	f.MitigationSeenAt, f.MitigationSeen = read, sightingOf(d, ports)
	if was.MitigationSeenAt.IsZero() {
		t.emit(SystemUser, EvMitigationNotSeen, EventDetail{ReadingAt: read.Format(tsLayout), Note: f.MitigationSeen})
	}
}

// overNetwork says a detection reached a service of the device over the network: a safe check, or a scan's banner of the service
// (a reading of a networkSources source). A banner basis read from anything else (what the device announces by itself: LLDP, SSDP,
// mDNS; a source not known) is not: it states the system whatever service is turned off.
func (d Detection) overNetwork() bool {
	switch d.Basis {
	case DetectScan:
		return true
	case DetectBannerVersion:
		return d.Evidence != nil && d.Evidence.Read != nil && networkSources[d.Evidence.Read.Source]
	}
	return false
}

// commonPorts are the ports in both lists, in a's order.
func commonPorts(a, b []int) []int {
	var out []int
	for _, p := range a {
		if slices.Contains(b, p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// sightingOf says, for display, what network reading still reached a mitigated flaw: the ports of the mark that still answer, with the
// software read on them, or the safe check.
func sightingOf(d Detection, ports []int) string {
	e := d.Evidence
	if d.Basis == DetectScan {
		if e != nil && e.Template != "" {
			return "a safe check (" + oneLine(e.Template, 100) + ") still found the flaw"
		}
		return "a safe check still found the flaw"
	}
	what := strings.TrimSpace(oneLine(d.MatchedVersion, 100))
	if e != nil && e.Read != nil && e.Read.Software != "" {
		what = strings.TrimSpace(oneLine(e.Read.Software, 100) + " " + oneLine(e.Read.Version, 100))
	}
	if len(ports) == 0 {
		if what == "" {
			what = "the affected version"
		}
		return "a network scan still saw " + what + " answering"
	}
	out := "port " + strconv.Itoa(ports[0]) + " still answers"
	if n := len(ports); n > 1 {
		shown := ports
		if n > maxPortsSaid {
			shown = ports[:maxPortsSaid-1]
		}
		words := make([]string, len(shown))
		for i, p := range shown {
			words[i] = strconv.Itoa(p)
		}
		last := strconv.Itoa(ports[n-1])
		if n > maxPortsSaid {
			last = strconv.Itoa(n-len(shown)) + " more"
		} else {
			words = words[:n-1]
		}
		out = "ports " + strings.Join(words, ", ") + " and " + last + " still answer"
	}
	if what != "" {
		out += " with " + what
	}
	return out
}

// maxPortsSaid is how many ports a sighting names one by one; more are counted ("ports 22, 80 and 9 more still answer").
const maxPortsSaid = 3

func (t *transition) held(cause GateCause, note string, hw *HardwareNote, from, to string) error {
	if cause == "" {
		return fmt.Errorf("findings: held without a cause")
	}
	f := &t.f
	if f.State == StateHandled && f.silenced() {
		// a handling the gate holds on its line's absence after the network went quiet (gateGoneOf): it stands, not detected now
		f.Detected = false
		return nil
	}
	if f.windowClosed() {
		// closed only because the CVE grew older than the reporting window, and the closing gate does not prove it gone (a question of
		// the pair waits): open again, held, until the data or a person decides it (M-15). The reopen says why in the history and the
		// audit log; it is no news (no status change goes out: legacyEvent)
		t.open()
		t.emit(SystemUser, EvReopened, EventDetail{Why: WhyUndecided, Note: windowUndecidedNote})
		t.holdOpen(cause, note, hw, from, to)
		return nil
	}
	if f.State != StateOpen || f.proofHolds() { // a person's handling stands; a safe check's or a person's confirmation holds it
		return nil
	}
	// the same hold is told once; after an update, a note that changed is told again (the device moved on: another version). Any other
	// note of the same cause (the products a record names, the hardware a vendor lists) is no new event
	if f.Detected && f.held() == cause && (to == "" || f.Evidence.HeldWhy == note) {
		if !reflect.DeepEqual(f.Evidence.Hardware, hw) { // the same cause, another hardware note: no event
			ev := *f.Evidence
			ev.Hardware = hw
			f.Evidence = &ev
		}
		return nil
	}
	t.holdOpen(cause, note, hw, from, to) // open means detected: an open row an older build left not detected is listed again
	return nil
}

// answerUndone opens again, held by cause, a person's close their "not affected" answer made (the caller checked answerClosedBy) once
// that answer is no longer given: the reopen says why (note) and is no news, like the undecided reopen (WhyUndecided: legacyEvent).
func (t *transition) answerUndone(cause GateCause, note string) {
	f := &t.f
	if f.State != StateHandled || f.Via != ViaPerson || f.Detected {
		return
	}
	t.open()
	t.emit(SystemUser, EvReopened, EventDetail{Why: WhyUndecided, Note: note})
	if cause == "" {
		cause = CauseNoProof
	}
	t.holdOpen(cause, "", nil, "", "")
}

// recheck is the closing gate's one look at a close Vedette made on data alone before the gate decided closes (Evidence.Recheck):
// a finding still closed that way (data_corrected by Vedette, not detected) opens again, held by cause, when the gate does not prove
// it gone ("" when it does: it stays closed). The mark goes either way.
func (t *transition) recheck(cause GateCause) {
	f := &t.f
	if !f.recheck() {
		return
	}
	ev := *f.Evidence
	ev.Recheck = false
	f.Evidence = &ev
	if cause == "" || f.State != StateHandled || f.Via != ViaDataCorrected || f.ResolvedBy != SystemUser || f.Detected {
		return
	}
	t.open()
	t.holdOpen(cause, "", nil, "", "")
}

func (t *transition) gone(tr Trigger) error {
	via, from, to := tr.Via, tr.FromVersion, tr.ToVersion
	if !via.Valid() || via == ViaPerson {
		return fmt.Errorf("findings: no longer detected via %q", via)
	}
	f := &t.f
	if tr.Answered {
		// the person's own "not affected" answer to the pair's question, while nothing in the data decides it: their handling (an open
		// finding, or an earlier release's window close the answer now speaks for); any other close stands
		if err := ValidUser(t.actor); err != nil {
			return err
		}
		if f.State == StateOpen || f.windowClosed() {
			f.Detected = false
			t.close(ResolutionNotRelevant, ViaPerson, t.actor, tr.Note, time.Time{}, "", "")
			t.clearSilence()
		}
		return nil
	}
	if f.State == "" || !f.Detected && f.State != StateOpen { // no row, or already not detected: only the edge changes anything (an open
		// finding that is not detected closes: open means detected)
		return nil
	}
	if f.State == StateOpen && f.silenced() && silenceVia(via, f.Basis) {
		// the network went quiet on it while a mitigation held it: that silence proves nothing gone, so it stays open (held), whoever
		// says otherwise (the closing gate never does: gateGoneOf)
		return nil
	}
	if via == ViaVersionMoved && (from == "" || to == "" || from == to) {
		via = ViaDataCorrected // no version change to credit
	}
	if f.proofHolds() && (via == ViaDataCorrected || via == ViaDistroFixed || via == ViaSharedWithdrawn) &&
		(f.Verified != VerifiedPerson || !tr.Corrected) {
		// range data (or a question the match asks instead) does not undo what a safe check proved or a person confirmed, nor does the
		// shared feed withdrawing the research that found it; a newer reading of the device does
		// (version_moved, removed), and a person's "not installed" or version correction
		return nil
	}
	if via == ViaScanClear && (f.Basis == DetectDeviceVersion || f.Basis == DetectPackage) {
		return nil // a clear safe check does not credit a flaw the device's own reading still shows
	}
	if via != ViaVersionMoved {
		from, to = "", ""
	}
	by := SystemUser
	if via == ViaNotInstalled || (via == ViaVersionMoved || via == ViaDataCorrected && tr.Corrected) && t.actor != SystemUser {
		// a person said the software is not installed, changed the version they had entered, or said it is not the product the AI
		// chose: theirs, not Vedette's
		by = t.actor
	}
	f.Detected = false
	res := ResolutionNotRelevant
	if via.Credit() {
		res = ResolutionPatched
	}
	note := "" // Vedette's own reason, when the match's proof gives one (the distribution's fixed release); never for a person's close
	if by == SystemUser {
		note = tr.Note
	}
	switch was := t.before; {
	case was.State == StateOpen:
		t.close(res, via, by, note, time.Time{}, from, to)
		t.clearSilence() // closed on the data's word (the gate let it out on no silence): a later reopen reads that word
	case was.Via == ViaPerson && (was.Resolution == ResolutionMitigated || was.silenced()) && silenceVia(via, was.Basis):
		// silence on the network is what the mitigation itself makes (the service it closed no longer answers, a safe check no longer
		// gets through): no proof the flaw is gone, so the mitigation (or a person's handling made since that silence) stays, marked
		// silent so that no later path reads the silence as a close (a reopen, the end of another handling, the next match: gateGoneOf)
		// (WhyMitigationSilence, no way: a later reopen never reads it as how the flaw went away)
		t.markSilence()
		t.emit(SystemUser, EvNoLongerDetected, EventDetail{Why: WhyMitigationSilence})
	case was.Via == ViaPerson && (was.Resolution == ResolutionMitigated || was.Resolution == ResolutionAccepted) && via.Credit():
		t.close(res, via, by, note, time.Time{}, from, to) // the flaw is gone: the workaround or the accepted risk no longer matters
		t.clearSilence()
	default:
		t.emit(SystemUser, EvNoLongerDetected, EventDetail{Via: via, FromVersion: from, ToVersion: to})
	}
	return nil
}

func (t *transition) handle(tr Trigger) error {
	if t.f.State == "" {
		return fmt.Errorf("findings: handling a finding: %w", ErrNotFound)
	}
	if !tr.Resolution.Valid() {
		return fmt.Errorf("findings: handling as %q: %w", tr.Resolution, ErrBadAction)
	}
	if err := ValidUser(t.actor); err != nil {
		return err
	}
	note, err := personNote(tr.Note, tr.Resolution == ResolutionFalsePositive || tr.Resolution == ResolutionNotRelevant ||
		tr.Resolution == ResolutionAccepted || tr.Resolution == ResolutionMitigated)
	if errors.Is(err, ErrNoteRequired) && tr.Resolution == ResolutionMitigated {
		err = ErrMeasureRequired // a mitigation is its measure: what blocks the attack
	}
	if err != nil {
		return fmt.Errorf("findings: handling as %s: %w", tr.Resolution, err)
	}
	var until time.Time
	switch {
	case tr.Resolution == ResolutionAccepted:
		if err := validUntil(tr.Until, t.now); err != nil {
			return err
		}
		until = dayOf(tr.Until)
	case tr.Resolution == ResolutionMitigated:
		review := tr.Until
		if review.IsZero() {
			review = dayOf(t.now).AddDate(0, 0, MitigationReviewDays)
		}
		if err := validReview(review, t.now); err != nil {
			return err
		}
		until = dayOf(review)
	case !tr.Until.IsZero():
		return fmt.Errorf("findings: handling as %s with a date: %w", tr.Resolution, ErrBadUntil)
	}
	was := t.before
	if was.State == StateHandled && was.Resolution == tr.Resolution && was.handlingDay().Equal(until) {
		switch {
		case was.Via == ViaPerson && (tr.Resolution != ResolutionMitigated || note == was.Note && !was.ReviewTold && was.MitigationSeenAt.IsZero() &&
			(!tr.PortsChosen || slices.Equal(markPorts(t.now, tr.Ports).Ports, portsOfMark(was)))):
			return nil // already handled this way
		case was.Via == ViaPerson:
			// a mitigation marked again: another measure or other chosen ports, or after its review came or a network reading still
			// reached it: the person's renewed word, its marks clear
		case was.Via.Credit():
			// Vedette already credited the patch: the credit stays, and a note the person wrote is kept in the history
			if note != "" {
				t.emit(t.actor, EvHandled, EventDetail{Resolution: tr.Resolution, Via: ViaPerson, Note: note})
			}
			return nil
		}
		// Vedette closed it the same way without credit: the person's handling takes it over, with their note
	}
	t.close(tr.Resolution, ViaPerson, t.actor, note, until, "", "")
	if tr.Resolution == ResolutionMitigated && tr.PortsRead { // the services the measure is about: what the line answered on now
		t.f.MitigationPorts = markPorts(t.f.ResolvedAt, slices.Clone(tr.Ports))
	}
	return nil
}

func (t *transition) reopen(tr Trigger) error {
	if t.f.State == "" {
		return fmt.Errorf("findings: reopening a finding: %w", ErrNotFound)
	}
	if err := ValidUser(t.actor); err != nil {
		return err
	}
	note, err := personNote(tr.Note, false)
	if err != nil {
		return fmt.Errorf("findings: reopening: %w", err)
	}
	if t.f.State == StateOpen {
		return fmt.Errorf("findings: reopening: %w", ErrAlreadyOpen)
	}
	t.open()
	t.emit(t.actor, EvReopened, EventDetail{Why: WhyPerson, Note: note})
	switch {
	case !t.f.Detected && t.before.recheck(): // Vedette's close rested on no proof: open, held, until the next match asks the gate
		t.holdOpen(CauseNoProof, "", nil, "", "")
	case !t.f.Detected && (t.before.windowClosed() || tr.Via == ViaOutsideWindow || tr.Answered):
		// what the earlier releases' window close left (M-15: the window closes nothing now) is no proof it went away, nor is a close on
		// a person's answer they reopen (the reopen takes the answer back: Service.Reopen): open, held, until the next match asks the
		// gate, never closed as outside_window or on the answer again
		t.holdOpen(CauseNoProof, "", nil, "", "")
	case !t.f.Detected && t.before.silenced():
		// the network went quiet on it while a mitigation held it, whatever handling it has now: that silence proves nothing gone, so it
		// opens held and only the closing gate's proof closes it (gateGoneOf never lets the silence out)
		t.holdOpen(CauseNoProof, silenceNote, nil, "", "")
	case !t.f.Detected && t.before.Via == ViaPerson && t.before.Resolution == ResolutionMitigated:
		// a mitigation the data stopped seeing proves nothing gone: open, held, and only the closing gate closes it at the next match
		t.holdOpen(CauseNoProof, "", nil, "", "")
	case !t.f.Detected:
		t.closeUndetected(tr.Via, tr.FromVersion, tr.ToVersion)
	}
	return nil
}

// closeUndetected closes again a finding a person reopened that the latest match no longer detects, the way the data last said it went
// away (data_corrected when that is not known), with Vedette's reason as the note: the person's reopen stays in the history, and the
// finding never shows the advice of a reading the device has moved past.
func (t *transition) closeUndetected(via Via, from, to string) {
	was := t.before
	if via == "" && was.Via != ViaPerson { // the caller did not say: Vedette's own close of the row
		via, from, to = was.Via, was.FromVersion, was.ToVersion
	}
	by := SystemUser
	switch {
	case via == ViaNotInstalled && was.Via == ViaNotInstalled: // the person's "not installed" still holds on the line
		by = was.ResolvedBy
	case !via.Valid() || via == ViaPerson || via == ViaNotInstalled || via == ViaVersionMoved && (from == "" || to == "" || from == to):
		via = ViaDataCorrected
	}
	if via != ViaVersionMoved {
		from, to = "", ""
	}
	res := ResolutionNotRelevant
	if via.Credit() {
		res = ResolutionPatched
	}
	note := ""
	if by == SystemUser {
		note = undetectedNote(via, to)
	}
	t.close(res, via, by, note, time.Time{}, from, to)
}

// undetectedNote is why Vedette closed again a finding a person reopened: what the device's data shows now.
func undetectedNote(via Via, to string) string {
	const tail = " Vedette closed it again; it opens by itself if a later reading shows the flaw."
	switch via {
	case ViaVersionMoved:
		return "The device no longer has this flaw: it now runs " + oneLine(to, 100) + ", which has the fix." + tail
	case ViaSoftwareRemoved:
		return "The device no longer has this software." + tail
	case ViaDistroFixed:
		return "The distribution's data shows the installed package has the fix." + tail
	case ViaScanClear:
		return "A safe check found the fix in place on the device." + tail
	}
	return "The latest check of the device no longer finds this flaw." + tail
}

func (t *transition) verify(tr Trigger) error {
	if t.f.State == "" {
		return fmt.Errorf("findings: confirming a finding: %w", ErrNotFound)
	}
	if err := ValidUser(t.actor); err != nil {
		return err
	}
	if t.f.State != StateOpen || t.f.Confirmed() {
		return fmt.Errorf("findings: confirming a %s finding verified %s: %w", t.f.State, t.f.Verified, ErrNotSuspected)
	}
	note := jsTrim(tr.Note)
	switch n := jsLen(note); {
	case n > MaxNote:
		return fmt.Errorf("findings: confirming: %w", ErrNoteTooLong)
	case n < MinReasonNote:
		return fmt.Errorf("findings: confirming: %w", ErrConfirmNoteRequired)
	}
	t.f.Verified, t.f.byEntry = VerifiedPerson, false
	t.emit(t.actor, EvConfirmed, EventDetail{From: string(VerifiedNo), To: string(VerifiedPerson), Note: note})
	return nil
}

// confirmer is, for a detection confirmed by the version a person entered, that person (EventDetail.By of Vedette's confirmation:
// Vedette made it on their word, so the audit names no action of theirs and the finding page names them); "" for any other.
func confirmer(d Detection) string {
	if d.Verified == VerifiedPerson && d.entryConfirms() {
		return d.SetBy
	}
	return ""
}

// entryNote is the history note of a confirmation that rests on the version a person entered ("" for any other).
func entryNote(d Detection) string {
	if d.Verified == VerifiedPerson && d.entryConfirms() {
		return "Version " + jsTrim(d.MatchedVersion) + ", entered by a person, is inside the affected versions."
	}
	return ""
}

func (t *transition) unverify() error {
	if t.f.State == "" {
		return fmt.Errorf("findings: undoing a confirmation: %w", ErrNotFound)
	}
	if err := ValidUser(t.actor); err != nil {
		return err
	}
	if t.f.Verified != VerifiedPerson || !t.f.proofHolds() { // the version a person entered confirms it: the next match would again
		return fmt.Errorf("findings: undoing a confirmation of a finding verified %s on %s: %w", t.f.Verified, t.f.Basis, ErrNotConfirmedByHand)
	}
	t.f.Verified, t.f.byEntry = VerifiedNo, false
	t.emit(t.actor, EvUnconfirmed, EventDetail{From: string(VerifiedPerson), To: string(VerifiedNo)})
	return nil
}

func (t *transition) tick() {
	was := t.before
	if was.State == StateHandled && was.Resolution == ResolutionMitigated {
		if !was.ReviewTold && !was.ReviewAt.IsZero() && !t.now.Before(was.ReviewAt) { // its review day came: said once, it stays mitigated
			t.f.ReviewTold = true
			t.emit(SystemUser, EvReviewDue, EventDetail{AcceptedUntil: was.ReviewAt.Format(time.DateOnly), From: was.ResolvedBy})
		}
		return
	}
	if was.State != StateHandled || was.Resolution != ResolutionAccepted || t.now.Before(AcceptanceEnds(was.AcceptedUntil)) {
		return
	}
	d := EventDetail{AcceptedUntil: was.AcceptedUntil.Format(time.DateOnly), From: was.ResolvedBy}
	if was.Detected {
		t.open()
		t.emit(SystemUser, EvAcceptanceExpire, d)
		return
	}
	t.emit(SystemUser, EvAcceptanceExpire, d)
	// nothing detects it now, and only the closing gate closes on data: open, held, until the next match asks the gate
	t.open()
	note := ""
	if was.silenced() {
		note = silenceNote
	}
	t.holdOpen(CauseNoProof, note, nil, "", "")
}

func (t *transition) urgency(layer int, tell string) error {
	if layer < 1 || layer > 5 {
		return fmt.Errorf("findings: urgency layer %d outside 1..5", layer)
	}
	if t.f.State == "" || t.f.Urgency == layer {
		return nil
	}
	t.f.Urgency, t.f.UrgencyAt = layer, t.now
	t.emit(SystemUser, EvUrgencyChanged, EventDetail{Layer: layer, Tell: tell})
	return nil
}

// personNote trims and measures a person's note like the GUI does (JavaScript trim and UTF-16 length).
func personNote(note string, required bool) (string, error) {
	note = jsTrim(note)
	n := jsLen(note)
	switch {
	case n > MaxNote:
		return "", ErrNoteTooLong
	case required && n < MinReasonNote:
		return "", ErrNoteRequired
	}
	return note, nil
}

// lastSeenStep is how far last_seen may lag behind the pass that detected a finding again when nothing else changed: the hourly pass
// rewrites no row that did not change.
const lastSeenStep = 24 * time.Hour

// sameEvidence reports whether two evidences say the same, the times of the reading and of the comparison aside (a source that
// reads the same version again changes nothing the finding says).
func sameEvidence(a, b *Evidence) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := *a, *b
	x.CheckedAt, y.CheckedAt = time.Time{}, time.Time{}
	if x.Read != nil && y.Read != nil {
		rx, ry := *x.Read, *y.Read
		rx.At, ry.At = time.Time{}, time.Time{}
		x.Read, y.Read = &rx, &ry
	}
	return reflect.DeepEqual(x, y)
}

// sameFinding reports whether two rows are equal but for UpdatedAt.
func sameFinding(a, b Finding) bool {
	a.UpdatedAt, b.UpdatedAt = time.Time{}, time.Time{}
	return reflect.DeepEqual(a, b)
}

// healMitigation makes a row an older build wrote after a rollback (migration 0015's columns unknown to it) read as this build writes it:
// a mitigation with no review day is due MitigationReviewDays after its mark, any other handling has no review day or marks, and a
// sighting has both its time and its words. healMitigations writes the same on the rows (Reconcile), so the selfcheck holds again.
func (f *Finding) healMitigation() {
	switch {
	case f.Resolution != ResolutionMitigated:
		f.clearMitigation()
	case f.ReviewAt.IsZero(), f.ReviewAt.Before(dayOf(f.ResolvedAt)):
		// none, or one before the mark: an older build marked it again over the last mark's review (and its reminder)
		f.ReviewAt, f.ReviewTold = dayOf(f.ResolvedAt).AddDate(0, 0, MitigationReviewDays), false
	}
	// a sighting has its time and its words, and comes after the mark (an older build's mark again keeps the last mark's sighting)
	if f.MitigationSeenAt.IsZero() != (f.MitigationSeen == "") || f.MitigationSeenAt.Before(f.ResolvedAt) {
		f.MitigationSeenAt, f.MitigationSeen = time.Time{}, ""
	}
	// the ports belong to the mark they were taken at: an older build's mark again reads as one that knows no port (the older rule)
	if f.MitigationPorts != nil && !f.MitigationPorts.At.Equal(f.ResolvedAt) {
		f.MitigationPorts = nil
	}
}

// clearMitigation clears what goes with a person's mitigation only: its review day, its marks and its ports.
func (f *Finding) clearMitigation() {
	f.ReviewAt, f.ReviewTold, f.MitigationSeenAt, f.MitigationSeen, f.MitigationPorts = time.Time{}, false, time.Time{}, "", nil
}

// handlingDay is the day of the finding's handling: an accepted risk's last day, a mitigation's review day; zero otherwise.
func (f Finding) handlingDay() time.Time {
	if f.Resolution == ResolutionMitigated {
		return f.ReviewAt
	}
	return f.AcceptedUntil
}

// overNetwork says a basis is a reading over the network: a service's banner, or a safe check.
func overNetwork(b DetectionBasis) bool { return b == DetectBannerVersion || b == DetectScan }

// silenceVia says a finding detected on basis b going away through via is silence on the network, which a mitigation itself makes: a
// safe check comes back clear, or a line only the network read (a service's banner, a safe check's hit) is gone.
func silenceVia(via Via, b DetectionBasis) bool {
	return via == ViaScanClear || via == ViaSoftwareRemoved && overNetwork(b)
}

// silenceNote is the held event's note of a finding the network went quiet on while a mitigation held it.
const silenceNote = "The network stopped seeing this service after a mitigation was put in place: that silence is the mitigation's own " +
	"effect, not proof the flaw is gone."

// markSilence marks the finding silenced (Evidence.MitigationSilence).
func (t *transition) markSilence() {
	f := &t.f
	ev := Evidence{}
	if f.Evidence != nil {
		ev = *f.Evidence
	}
	ev.MitigationSilence = true
	f.Evidence = &ev
}

// clearSilence takes the silence mark off a finding Vedette closed on the data's word.
func (t *transition) clearSilence() {
	f := &t.f
	if !f.silenced() {
		return
	}
	ev := *f.Evidence
	ev.MitigationSilence = false
	f.Evidence = &ev
}
