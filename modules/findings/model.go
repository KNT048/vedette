package findings

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The findings model: one row of fnd_finding per (device, CVE, software line) that was affected at some time, with three separate
// facts. Detection (Detected .. Evidence) says whether and how the current data shows the device affected; only the match pass and
// the safe checks write it. Handling (State .. ToVersion) says what was done about it, by whom and how; only Transition changes it.
// Urgency (Urgency, UrgencyAt) says why it matters now; only the urgency pass writes it.

// State is the structural state of a finding: open (it needs attention) or handled (a person or Vedette settled it).
type State string

// The states of a finding.
const (
	StateOpen    State = "open"
	StateHandled State = "handled"
)

// Resolution is how a handled finding was settled.
type Resolution string

// The resolutions of a handled finding.
const (
	ResolutionPatched       Resolution = "patched"        // the fixed version is installed, or the software is gone
	ResolutionMitigated     Resolution = "mitigated"      // a workaround is in place; the flaw is still in the software
	ResolutionAccepted      Resolution = "accepted"       // a person lives with it until AcceptedUntil
	ResolutionFalsePositive Resolution = "false_positive" // the match was wrong
	ResolutionNotRelevant   Resolution = "not_relevant"   // it does not apply to this device
)

// Resolutions lists every resolution, in the order the handle dialog offers them.
var Resolutions = []Resolution{ResolutionPatched, ResolutionMitigated, ResolutionAccepted, ResolutionNotRelevant, ResolutionFalsePositive}

// Valid reports whether r is one of the resolutions.
func (r Resolution) Valid() bool {
	switch r {
	case ResolutionPatched, ResolutionMitigated, ResolutionAccepted, ResolutionFalsePositive, ResolutionNotRelevant:
		return true
	}
	return false
}

// Via is how a finding was handled: by a person, or the way the flaw went away on its own. An open vocabulary (stored as text).
type Via string

// The ways a finding is handled.
const (
	ViaPerson Via = "person" // a person marked it
	// ViaVersionMoved: the software line moved past the affected version (FromVersion, ToVersion). Patch credit.
	ViaVersionMoved Via = "version_moved"
	// ViaSoftwareRemoved: the software line is gone from the device. Patch credit.
	ViaSoftwareRemoved Via = "software_removed"
	// ViaDistroFixed: the distribution now says the installed package release is fixed. Patch credit.
	ViaDistroFixed Via = "distro_fixed"
	// ViaScanClear: a safe check that had matched came back clear. Patch credit.
	ViaScanClear Via = "scan_clear"
	// ViaDataCorrected: no longer detected while nothing on the device changed (range data changed, a person corrected a wrong
	// version, a platform answer): Vedette corrected its match. Never patch credit.
	ViaDataCorrected Via = "data_corrected"
	// ViaNotInstalled: a person said the software is not installed on the device.
	ViaNotInstalled Via = "not_installed"
	// ViaOutsideWindow: an earlier release closed the finding because its CVE left the reporting window (feeds: published before the
	// last 12 months, no evidence of exploitation in the wild, no public exploit in that time). Nothing closes this way any more (M-15):
	// the match keeps judging such a finding, and it opens again while the device is still affected. Never patch credit.
	ViaOutsideWindow Via = "outside_window"
	// ViaSharedWithdrawn: a finding only a reading of the shared research feed opened (range origin ai_read, Evidence.Community) went
	// away because a later feed corrected or removed that item, or the feed was switched off: the CVE is undecided again on the line and
	// researched here. An exit, never a claim that the version is not affected. Never patch credit.
	ViaSharedWithdrawn Via = "shared_research_withdrawn"
)

// Vias lists every way a finding is handled (the stored vocabulary; a test lists every value Transition writes).
var Vias = []Via{ViaPerson, ViaVersionMoved, ViaSoftwareRemoved, ViaDistroFixed, ViaScanClear, ViaDataCorrected, ViaNotInstalled, ViaOutsideWindow,
	ViaSharedWithdrawn}

// Valid reports whether v is one of the ways.
func (v Via) Valid() bool { return validWord(string(v)) && containsVia(v) }

func containsVia(v Via) bool {
	for _, x := range Vias {
		if x == v {
			return true
		}
	}
	return false
}

// Credit reports whether the way is patch credit: the flaw went away because something changed on the device.
func (v Via) Credit() bool {
	switch v {
	case ViaVersionMoved, ViaSoftwareRemoved, ViaDistroFixed, ViaScanClear:
		return true
	}
	return false
}

// Verified is how sure Vedette is that the device is affected.
type Verified string

// The verification levels, weakest first.
const (
	VerifiedNo     Verified = "no"     // not confirmed yet: a version read from a banner, a person's statement, a package list read by name
	VerifiedPerson Verified = "person" // a person confirmed it on their own word, or the version compared is one a person entered
	VerifiedDevice Verified = "device" // the device itself reports the affected version (its agent, its SNMP answer)
	VerifiedScan   Verified = "scan"   // a safe check confirmed it
)

func (v Verified) rank() int {
	switch v {
	case VerifiedPerson:
		return 1
	case VerifiedDevice:
		return 2
	case VerifiedScan:
		return 3
	}
	return 0
}

// Valid reports whether v is a verification level.
func (v Verified) Valid() bool { return v == VerifiedNo || v.rank() > 0 }

// sticky reports whether the level is a proof the match pass never takes back: a safe check's or a person's word. A device's own
// report is judged again at every match.
func (v Verified) sticky() bool { return v == VerifiedScan || v == VerifiedPerson }

// held is the closing gate's cause an open finding is held by (Evidence.Held, TrHeld); "" when it is not held.
func (f Finding) held() GateCause {
	if f.Evidence == nil {
		return ""
	}
	return f.Evidence.Held
}

// recheck says the closing gate still has to look once at this close Vedette made on data alone (Evidence.Recheck).
func (f Finding) recheck() bool { return f.Evidence != nil && f.Evidence.Recheck }

// answerClosedBy says f is a person's "not relevant" close that their own "not affected" answer to its pair's question made (the
// answer stored, answered by the person who closed it, before the close): the match closes on such an answer as the person's handling
// (via person), and a reading that detects the flaw, their reopen and taking the answer back open it again (M-3a).
func (f Finding) answerClosedBy(q Question) bool {
	return f.State == StateHandled && f.Via == ViaPerson && f.Resolution == ResolutionNotRelevant && q.CVE == f.CVE && q.SoftwareID == f.SoftwareID &&
		q.Answer == AnswerNotAffected && q.AnsweredHow == AnsweredByPerson && q.AnsweredBy == f.ResolvedBy && !q.AnsweredAt.After(f.ResolvedAt)
}

// windowClosed says f is a close an earlier release made only because its CVE grew older than the reporting window (M-15): Vedette's
// outside_window close, not detected since.
func (f Finding) windowClosed() bool {
	return f.State == StateHandled && f.Via == ViaOutsideWindow && f.ResolvedBy == SystemUser && !f.Detected
}

// silenced says the network went quiet on f while a person's mitigation held it (Evidence.MitigationSilence): its line's absence or a
// clear safe check is the measure's effect, never proof the flaw is gone.
func (f Finding) silenced() bool { return f.Evidence != nil && f.Evidence.MitigationSilence }

// proofHolds reports whether f's confirmation is one the match pass never takes back (Verified.sticky): a safe check's, or a person's
// own Confirm or answer, whatever the finding rests on. Vedette's confirmation on the version a person entered (byEntry) is judged
// again at every match, like the device's own report: the person stated the version, the ranges decide the flaw, so a correction of
// the ranges closes it.
func (f Finding) proofHolds() bool {
	return f.Verified.sticky() && (f.Verified != VerifiedPerson || !f.byEntry)
}

// entryConfirms says a detection rests on the version a person entered (basis statement, with the person who entered it), or on the
// distribution package release a person gave (basis package, the distribution's data deciding on that release): the person's word,
// so the match records it as confirmed by them (VerifiedPerson), never queued for their confirmation.
func (d Detection) entryConfirms() bool {
	return (d.Basis == DetectStatement || d.Basis == DetectPackage) && d.SetBy != ""
}

// ownWordSource says a row's source is the device telling its own version: its agent (osquery, wazuh and the box's own reader included),
// its SNMP answer, its answer to the box's question (an IPP or other ask), or an announcement it makes about itself (passive). A scan
// or nmap reading is a banner. One rule for every detection (a match, a check): the basis says where the version came from.
func ownWordSource(src string) bool {
	switch src {
	case "agent", "osquery", "wazuh", "box", SourceSNMP, "ask", "passive":
		return true
	}
	return false
}

// ownWordRow says a row holds the device's own word whatever source recorded it: the release it states (statedRow), the network OS it
// states (an os: row), or the firmware it states on its management interface (SelfStated, never a guess).
func ownWordRow(s Software) bool {
	return s.stated || strings.HasPrefix(s.ID, "os:") || s.SelfStated && !s.Guess
}

// DetectionBasis is what a detection rests on (fnd_finding.basis). An open vocabulary.
type DetectionBasis string

// The bases of a detection.
const (
	DetectScan          DetectionBasis = "scan"           // a safe check
	DetectDeviceVersion DetectionBasis = "device_version" // a version the device itself reports (its agent, its SNMP answer)
	DetectPackage       DetectionBasis = "package"        // a distribution package release
	DetectBannerVersion DetectionBasis = "banner_version" // a version read from a network banner
	DetectStatement     DetectionBasis = "statement"      // a version a person typed for the device
	DetectPerson        DetectionBasis = "person"         // a person said it is affected
)

// DetectionBases lists every basis.
var DetectionBases = []DetectionBasis{DetectScan, DetectDeviceVersion, DetectPackage, DetectBannerVersion, DetectStatement, DetectPerson}

// Valid reports whether b is one of the bases.
func (b DetectionBasis) Valid() bool {
	for _, x := range DetectionBases {
		if x == b {
			return true
		}
	}
	return false
}

// The origins of the affected range a detection used (fnd_finding.range_origin). An open vocabulary.
const (
	RangeNVD    = "nvd"
	RangeCNA    = "cna"
	RangeADP    = "adp"
	RangeDistro = "distro"
	RangeScan   = "scan"
	RangePerson = "person" // a person said the device is affected (an answered question): no range decided it
)

// FixKind is the kind of the fix of a finding. An open vocabulary.
type FixKind string

// The kinds of fix.
const (
	FixUpdate        FixKind = "update"         // install FixVersion of the software or later
	FixDistroUpdate  FixKind = "distro_update"  // install the distribution's package release FixVersion or later
	FixOSUpdate      FixKind = "os_update"      // install the operating system update FixRef (a KB) or build FixVersion
	FixFeatureUpdate FixKind = "feature_update" // no update of this release fixes it: move to release FixVersion
	FixRestart       FixKind = "restart"        // the fixed kernel (package release FixVersion) is installed: restart the device to run it
	FixNoneYet       FixKind = "none_yet"       // the vendor has no fix yet (FixRef: the advisory)
	FixEndOfLife     FixKind = "end_of_life"    // the product is end of life (endOfLife): no fix will come, replace it
	FixUnknown       FixKind = "unknown"        // no fix data
)

// Announced is the one rule of what findings tells the alert path about: only a finding at an urgency above "update recommended" (a
// CVE on an exploited list until the urgency pass rates it). A finding of a CVE on no list is never announced, whatever creates or
// changes it: the match pass, a safe check, a person.
func Announced(f Finding) bool { return f.Urgency >= 1 && f.Urgency < UrgencyUpdate }

// FixChannel is where a fix is published (fnd_finding.fix_channel). A closed vocabulary (the column's CHECK).
type FixChannel string

// The channels of a fix.
const (
	ChannelPublic    FixChannel = "public"     // the vendor's or the distribution's ordinary updates
	ChannelUbuntuPro FixChannel = "ubuntu_pro" // only Ubuntu Pro (ESM) carries the fixed package
	ChannelESU       FixChannel = "esu"        // only Windows Extended Security Updates carry the fixed build
)

// FixChannels lists every channel.
var FixChannels = []FixChannel{ChannelPublic, ChannelUbuntuPro, ChannelESU}

// Fix is the fix of a finding as the match pass stores it.
type Fix struct {
	Kind    FixKind
	Version string     // "" = none
	Ref     string     // "" = none
	Channel FixChannel // "" reads ChannelPublic
}

// Chan is the fix's channel, ChannelPublic when not set.
func (f Fix) Chan() FixChannel {
	if f.Channel == "" {
		return ChannelPublic
	}
	return f.Channel
}

// FixKey is the "By fix" group of a fix of product productKey: the same key on every device the same fix applies to; never empty. A
// fix only a subscription carries (Ubuntu Pro, Windows ESU) is its own group: the key ends in "|<channel>". The version is in the key
// with its letters folded (SameVersion): letter case never names another release, so "20.4R3-S10" and CISA's "20.4r3-s10" are one
// group; the finding keeps its fix as written for display (the group shows the vendor's spelling, lineGroups).
func FixKey(productKey string, f Fix) string {
	k := f.Kind
	if k == "" {
		k = FixUnknown
	}
	if productKey == "" {
		productKey = "unknown"
	}
	key := productKey + "|" + string(k) + "|" + foldCase(f.Version)
	if c := f.Chan(); c != ChannelPublic {
		key += "|" + string(c)
	}
	return clipBytes(key, 400)
}

// Finding is one row of fnd_finding.
type Finding struct {
	ID, AssetID, CVE string
	SoftwareID       string // "" = NULL: a safe-check hit on a device with no line for the product

	// A. detection
	Detected       bool
	Basis          DetectionBasis
	Verified       Verified
	RangeOrigin    string
	MatchedVersion string // the version (or package release) the match compared; "" = none
	Fix            Fix
	FixKey         string
	Evidence       *Evidence // display only

	// B. handling
	State         State
	Resolution    Resolution // "" while open
	Via           Via        // "" while open
	ResolvedBy    string     // a person, or SystemUser
	ResolvedAt    time.Time
	Note          string
	AcceptedUntil time.Time // the last day (00:00 UTC) of an acceptance; zero otherwise
	FromVersion   string    // via version_moved
	ToVersion     string    // via version_moved
	// ReviewAt is the day (00:00 UTC) a person's mitigation is due for review: set exactly while the finding is handled as mitigated.
	// When the day comes the finding stays mitigated and a person is reminded once (ReviewTold, EvReviewDue); nothing reopens it.
	ReviewAt   time.Time
	ReviewTold bool
	// MitigationSeenAt is, on a mitigated finding, the time of the newest network reading after the mark that still reached the flaw
	// (a scan banner or a safe check: the service the measure should have closed still answers); zero when none has.
	// MitigationSeen says what saw it, for display. The finding stays mitigated: a person decides (EvMitigationNotSeen).
	MitigationSeenAt time.Time
	MitigationSeen   string
	// MitigationPorts are, on a mitigated finding, the TCP ports a network scan read its line on when the person marked it: the
	// services the measure is about, which the check reads (checkMitigations). nil (an older build's mark, or the device could not be
	// read then), or no port in it (the line was read on no port): any network reading of the line after the mark counts.
	MitigationPorts *MarkPorts

	// C. urgency
	Urgency   int // 1..5
	UrgencyAt time.Time

	FirstSeen, LastSeen, UpdatedAt time.Time

	// byEntry says the confirmation that holds is Vedette's on the version a person entered (Detection.entryConfirms), not a person's
	// own Confirm: the newest confirmed event is Vedette's while the finding is confirmed by a person. Read from the history when the
	// row is loaded (findingSelect), kept up to date by Transition; no column of its own.
	byEntry bool
}

// Open reports whether the finding needs attention.
func (f Finding) Open() bool { return f.State == StateOpen }

// Confirmed reports whether the finding is confirmed (by the device, a safe check or a person).
func (f Finding) Confirmed() bool { return f.Verified != VerifiedNo && f.Verified != "" }

// Validate checks the invariants of one row (and the vocabularies): open exactly when no resolution; a handled
// row has a resolution, a way, who and when; accepted exactly with a last day; version_moved exactly with two different versions.
func (f Finding) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("findings: finding %s: "+format, append([]any{f.ID}, args...)...)
	}
	switch {
	case !f.Basis.Valid():
		return bad("unknown basis %q", f.Basis)
	case !f.Verified.Valid():
		return bad("unknown verification %q", f.Verified)
	case !validWord(f.RangeOrigin):
		return bad("bad range origin %q", f.RangeOrigin)
	case !validWord(string(f.Fix.Kind)):
		return bad("bad fix kind %q", f.Fix.Kind)
	case !slices.Contains(FixChannels, f.Fix.Chan()):
		return bad("bad fix channel %q", f.Fix.Channel)
	case f.FixKey == "":
		return bad("no fix key")
	case f.Urgency < 1 || f.Urgency > 5:
		return bad("urgency %d outside 1..5", f.Urgency)
	}
	switch f.State {
	case StateOpen:
		if f.Resolution != "" || f.Via != "" || f.ResolvedBy != "" || !f.ResolvedAt.IsZero() {
			return bad("open with a handling")
		}
	case StateHandled:
		if !f.Resolution.Valid() || !f.Via.Valid() || f.ResolvedBy == "" || f.ResolvedAt.IsZero() {
			return bad("handled without resolution, way, who or when")
		}
	default:
		return bad("unknown state %q", f.State)
	}
	if (f.Resolution == ResolutionAccepted) == f.AcceptedUntil.IsZero() {
		return bad("a last day goes with accepted and only with it")
	}
	if mitigated := f.Resolution == ResolutionMitigated; mitigated == f.ReviewAt.IsZero() ||
		!mitigated && (f.ReviewTold || !f.MitigationSeenAt.IsZero() || f.MitigationSeen != "" || f.MitigationPorts != nil) ||
		f.MitigationSeenAt.IsZero() != (f.MitigationSeen == "") {
		return bad("a review day and the mitigation's marks go with mitigated and only with it")
	}
	if moved := f.Via == ViaVersionMoved; moved != (f.FromVersion != "" && f.ToVersion != "" && f.FromVersion != f.ToVersion) ||
		!moved && (f.FromVersion != "" || f.ToVersion != "") {
		return bad("versions go with version_moved and only with it, and they differ")
	}
	return nil
}

// EventKind is the kind of a fnd_finding_event row. An open vocabulary.
type EventKind string

// The kinds of finding event.
const (
	EvCreated          EventKind = "created"
	EvConfirmed        EventKind = "confirmed"
	EvUnconfirmed      EventKind = "unconfirmed"
	EvHandled          EventKind = "handled"
	EvReopened         EventKind = "reopened"
	EvUrgencyChanged   EventKind = "urgency_changed"
	EvFixChanged       EventKind = "fix_changed"
	EvRedetected       EventKind = "redetected"
	EvNoLongerDetected EventKind = "no_longer_detected"
	EvAcceptanceExpire EventKind = "acceptance_expired"
	// EvHeld: the data no longer detects an open finding and nothing proves it gone; it stays open (Detail.Why: the gate's cause).
	EvHeld EventKind = "held"
	// EvMitigationNotSeen: a network reading newer than a person's mitigation still reaches the flaw (Detail.ReadingAt, Detail.Note:
	// what saw it). The finding stays mitigated; told once until the person marks it again or reopens it.
	EvMitigationNotSeen EventKind = "mitigation_not_seen"
	// EvReviewDue: the review day of a person's mitigation came (Detail.AcceptedUntil: that day). The finding stays mitigated.
	EvReviewDue EventKind = "review_due"
)

// EventKinds lists every kind.
var EventKinds = []EventKind{EvCreated, EvConfirmed, EvUnconfirmed, EvHandled, EvReopened, EvUrgencyChanged, EvFixChanged, EvRedetected,
	EvNoLongerDetected, EvAcceptanceExpire, EvHeld, EvMitigationNotSeen, EvReviewDue}

// Why a finding is open again (EventDetail.Why of a reopened event).
const (
	WhyStillDetected     = "still_detected"     // a person marked it patched and a newer reading still shows the affected version
	WhyDetectedAgain     = "detected_again"     // it came back after Vedette closed it
	WhyAcceptanceExpired = "acceptance_expired" // the accepted risk reached its last day
	WhyPerson            = "person"             // a person reopened it
	// WhyUndecided: an earlier release's outside_window close that the match now asks a question of its pair about, opened again held
	// until the question is answered (M-15); no status change goes out for it (legacyEvent)
	WhyUndecided = "undecided"
	// WhyMitigationSilence (no_longer_detected): a mitigated finding the network no longer reaches (a clear safe check, a banner line gone),
	// which is what the mitigation makes: it stays mitigated, and the event is never read as how the flaw went away (lastGone)
	WhyMitigationSilence = "mitigation_silence"
)

// Event is one row of fnd_finding_event.
type Event struct {
	ID        int64
	FindingID string
	TS        time.Time
	Actor     string // SystemUser or the person
	Kind      EventKind
	Detail    EventDetail
}

// EventDetail is the JSON of fnd_finding_event.detail: the structured facts of the change, for display.
type EventDetail struct {
	Resolution    Resolution `json:"resolution,omitempty"`
	Via           Via        `json:"via,omitempty"`
	Note          string     `json:"note,omitempty"`
	AcceptedUntil string     `json:"accepted_until,omitempty"` // YYYY-MM-DD; handled mitigated and review_due: the review day
	FromVersion   string     `json:"from_version,omitempty"`
	ToVersion     string     `json:"to_version,omitempty"`
	Why           string     `json:"why,omitempty"`        // reopened: WhyStillDetected, WhyDetectedAgain, WhyAcceptanceExpired, WhyPerson; held: the gate's cause
	ReadingAt     string     `json:"reading_at,omitempty"` // reopened still_detected: the time of the reading that still detects it
	Layer         int        `json:"layer,omitempty"`      // urgency_changed: the new layer
	Tell          string     `json:"tell,omitempty"`       // urgency_changed by the urgency pass, a rise: news, first_run or backlog (Trigger.Tell)
	From          string     `json:"from,omitempty"`       // confirmed, unconfirmed: the verification before; fix_changed: the fix key before
	To            string     `json:"to,omitempty"`         // confirmed, unconfirmed: the verification after; fix_changed: the fix key after
	By            string     `json:"by,omitempty"`         // reopened detected_again, or confirmed by Vedette: the person whose version entry made it so
	// ToFix: fix_changed, the fix's release as written (the key folds its letter case, FixKey); set when the event is stored (writeFinding)
	ToFix string `json:"to_fix,omitempty"`
}

// QuestionKind is the kind of a fnd_question row. An open vocabulary.
type QuestionKind string

// The kinds of question.
const (
	QuestionVersionNeeded  QuestionKind = "version_needed"  // the software line has no version Vedette can read
	QuestionPlatform       QuestionKind = "platform"        // the CVE affects only some platforms and nothing says which this is
	QuestionPackageRelease QuestionKind = "package_release" // the distribution's package release decides
	QuestionNotComparable  QuestionKind = "not_comparable"  // the version cannot be compared with the affected ranges
	QuestionNoRangeData    QuestionKind = "no_range_data"   // the CVE names the product but gives no versions that decide this one
	// QuestionOlderLine: the vendor names fixes for these CVEs only on later release lines and says nothing about the line's own (one
	// question per software line, Detail.CVEList, Line, Fixes).
	QuestionOlderLine QuestionKind = "older_line"
	// QuestionNothingToCheck: Vedette knows no software, firmware or OS the device runs, so nothing can match it (no software line,
	// SoftwareID and CVE ""). The Needs your input queue shows it as a device_unchecked item; it is answered by saying what runs there.
	QuestionNothingToCheck QuestionKind = "nothing_to_check"
)

// QuestionKinds lists every kind.
var QuestionKinds = []QuestionKind{QuestionVersionNeeded, QuestionPlatform, QuestionPackageRelease, QuestionNotComparable, QuestionNoRangeData,
	QuestionOlderLine, QuestionNothingToCheck}

// Question is one row of fnd_question.
type Question struct {
	ID, AssetID string
	SoftwareID  string // "" = none
	CVE         string // "" = it decides several CVEs (Cves of them)
	Kind        QuestionKind
	Detail      QuestionDetail
	Cves        int
	AskedAt     time.Time
	Answer      string // "" = not answered
	AnsweredBy  string
	AnsweredAt  time.Time
	AnsweredHow string // how it was answered (AnsweredByPerson…); "" when not answered, or answered before it was kept
	// CheckKey is the identity of the evidence the question rests on (checkKey): a check of the CVE's advisories for it is stored under
	// it (fnd_possible_check). "" when no such check can decide it.
	CheckKey string
}

// How a question was answered (fnd_question.answered_how): only a person's own answer to the question is their word on its pair.
const (
	AnsweredByPerson = "person"   // the person answered the question itself (AnswerQuestion)
	AnsweredIgnored  = "ignored"  // Ignore questions answered every question of a line: no word on any pair
	AnsweredProposal = "proposal" // a person took the AI's proposal (ConfirmProposal): the AI's reading, not the person's own answer
	AnsweredAccepted = "accepted" // a person accepted the risk of the question's finding (AcceptRisk)
)

// QuestionDetail is the JSON of fnd_question.detail, for display.
type QuestionDetail struct {
	Software   string `json:"software,omitempty"`    // the software line's name as the device page shows it
	Version    string `json:"version,omitempty"`     // the version read, when there is one
	Source     string `json:"source,omitempty"`      // who read it
	Reason     string `json:"reason,omitempty"`      // the matcher's reason (UncheckedReason)
	NVDPending bool   `json:"nvd_pending,omitempty"` // no range data while NVD has not answered yet
	// Review: an older AI reading of the line keeps its finding open while a newer one says not affected; the question waits only in
	// Review AI answers (P-12), never in Needs your input or the possible list, until a person confirms it.
	Review  bool     `json:"review,omitempty"`
	Choice  string   `json:"choice,omitempty"`   // a package release a person gave that is no release of the distribution
	CVEList []string `json:"cve_list,omitempty"` // version_needed: the CVEs that wait, worst first; older_line: the CVEs, by id
	// Listed: no_range_data, the CVE lists versions of the software, just none that decides this one (Unchecked.Listed)
	Listed bool     `json:"listed,omitempty"`
	Line   string   `json:"line,omitempty"`  // older_line: the device's release line ("7.2.1")
	Fixes  []string `json:"fixes,omitempty"` // older_line: the newest fixed release the vendor names on each later line
	// Attribute: not_comparable, the build attribute NVD pins that decides the CVE and the box could not derive (Unchecked.Attribute)
	Attribute string `json:"attribute,omitempty"`
	// Undecided says, machine-readable, why the box could not decide the CVE and what blocked it (an audit groups the undecided cases by
	// reason and by the rows or text that blocked them, to grow what the box decides by itself).
	Undecided *Undecided `json:"undecided,omitempty"`
	// Check is what Question.CheckKey is made of: the product, release line, version and evidence a check of the CVE's advisories is for.
	Check *CheckID `json:"check,omitempty"`
	// Answers: platform, and not_comparable of attribute platform, the answers with what each decides, computed by the match that asked
	// (platformAnswersFor); nil otherwise.
	Answers []UncheckedAnswer `json:"answers,omitempty"`
	// Distro: a question that waits for the distribution's word on its own package (cause distro_silent), the distribution, the
	// device's release and the source package as its data names them: the possible counts group what the distribution has not
	// assessed by them (PossibleCounts.DistroWaiting). nil otherwise, and on a question stored before it was kept.
	Distro *DistroWait `json:"distro,omitempty"`
	// Identity: every_version, the product the AI or the package's metadata chose for the line (no person confirmed it), whose rows list
	// every version (Unchecked.identity): the question rests on that choice. nil otherwise.
	Identity *IdentityNote `json:"identity,omitempty"`
	// Windows: windows_patch_level, the Windows build the line states without its update revision and the releases it may be
	// (winBuildOnly): the line's one waiting entry names them (PossibleCounts.VersionWaiting, reason windows_revision). nil otherwise.
	Windows *WindowsPatchWait `json:"windows,omitempty"`
}

// WindowsPatchWait is the Windows build a question waits for the update revision of (QuestionDetail.Windows).
type WindowsPatchWait struct {
	Build    string   `json:"build"`    // the version the line states, "10.0.26100"
	Releases []string `json:"releases"` // the release it is ("Windows 11 24H2"), or the client and the server release of the build
}

// DistroWait is the distribution's build a question waits for the distribution's word on (QuestionDetail.Distro).
type DistroWait struct {
	Distribution string `json:"distribution"` // as the evidence names it ("Ubuntu", "Debian")
	Release      string `json:"release"`      // the device's release as the distribution's data names it ("26.04", "12")
	Package      string `json:"package"`      // the source package as the distribution's data names it ("linux", "openssl")
}

// CheckID is the identity of the evidence one question rests on (checkKey): no device data, so devices with the same software share it.
type CheckID struct {
	Product  string `json:"product"`          // the core/productid key
	Line     string `json:"line"`             // the release line as the product's scheme names it ("15.1"), else the version
	Version  string `json:"version"`          // the exact version the line runs
	Build    string `json:"build,omitempty"`  // the build the device states with it (ESXi), which the version alone does not say
	Evidence string `json:"evidence"`         // sha256 hex of the version and the CVE record's stamp
	Record   string `json:"record,omitempty"` // sha256 hex of the CVE record's stamp alone: what an AI reading of the line is keyed by
}

// Undecided is why a CVE stays possible: one reason of UndecidedReasons, the range rows that were read and did not decide it, and the
// part of an advisory the box could not read as ranges, with its address.
type Undecided struct {
	Reason string   `json:"reason"`
	Ranges []string `json:"ranges,omitempty"` // the rows read, as "origin cpe-or-product [start, end)" (at most undecidedRows)
	Text   string   `json:"text,omitempty"`   // at most undecidedText bytes of advisory text that was not read as ranges
	URL    string   `json:"url,omitempty"`    // the page Text comes from
}

// The undecided reasons (Undecided.Reason). A closed list: a test checks every possible CVE carries one of them.
const (
	UndecidedNoVersion        = "no_version"                  // the line has no version the box can read
	UndecidedEveryVersion     = "every_version"               // the line has no version the box can read and the rows list every version as affected
	UndecidedNetworkVersion   = "version_from_network"        // only a version read from the network, which a CVE on no exploited list is not compared with
	UndecidedPlatform         = "platform_unknown"            // the CVE affects some platforms only and nothing says which this device runs
	UndecidedPackage          = "package_unknown"             // the distribution's package release decides and is not known
	UndecidedAttribute        = "attribute_unknown"           // an edition, architecture or platform of the build decides it
	UndecidedSchemeMismatch   = "version_scheme_mismatch"     // the version does not compare with the rows' notation
	UndecidedNVDPending       = "nvd_pending"                 // NVD has not answered for the CVE yet
	UndecidedNoRanges         = "no_ranges"                   // the CVE names the product with no affected versions at all
	UndecidedNotNamed         = "product_not_named"           // the CVE's rows name other products than this line's
	UndecidedPlatformOnly     = "named_as_platform_only"      // the CVE names this operating system only as the system the affected software runs on
	UndecidedExactOnly        = "exact_releases_only"         // the rows list exact releases only, which alone do not decide this one
	UndecidedListedNoFix      = "listed_release_no_fix"       // a row lists this very release as affected and no fix on its train is known
	UndecidedRangesDoNotCover = "ranges_do_not_decide"        // ranges are listed, none decides this version
	UndecidedOtherCVEsRanges  = "ranges_of_other_cves"        // the page states ranges only under other CVEs, none in what it says of this one
	UndecidedBranchOnly       = "ranges_start_at_branch_only" // the vendor's ranges start at later branches and say nothing about this one
	UndecidedEOLUnlisted      = "eol_line_unlisted"           // the rows list releases of later lines only; this older line is not listed
	UndecidedThirdPartyBuild  = "third_party_tested_build"    // a third party lists the exact build it tested; this later release is not one
	UndecidedNoReference      = "no_reference_page"           // the CVE has no reference page the box may read
	UndecidedFetchFailed      = "fetch_failed"                // no reference page could be read
	UndecidedUnparsedVendor   = "unparsed_vendor_text"        // the advisory was read, its ranges were not
	UndecidedAIUnsure         = "ai_unsure"                   // the AI read the pages and could not tell
	UndecidedWindowsPatch     = "windows_patch_level"         // a Windows build read without its update revision, which every Windows fix is stated by
	// The distribution's package is judged by its distribution's word alone and its data has no word on it (distroSilence, cause
	// distro_silent): DistroNotListed, DistroTriaging, DistroOtherPackages, DistroOtherReleases, DistroOtherBuild, DistroNoData
	// (distroSilentReasons).
)

// distroSilentReasons are the undecided reasons of a distribution's silence on its own package (DistroSilences less the version, which
// an agent's package row without its release takes as UndecidedPackage).
var distroSilentReasons = []string{DistroNotListed, DistroTriaging, DistroOtherPackages, DistroOtherReleases, DistroOtherBuild, DistroNoData}

// UndecidedReasons lists every reason.
var UndecidedReasons = []string{UndecidedNoVersion, UndecidedEveryVersion, UndecidedPlatform, UndecidedPackage, UndecidedAttribute, UndecidedSchemeMismatch, UndecidedNVDPending,
	UndecidedNoRanges, UndecidedNotNamed, UndecidedPlatformOnly, UndecidedExactOnly, UndecidedListedNoFix, UndecidedRangesDoNotCover, UndecidedOtherCVEsRanges, UndecidedBranchOnly, UndecidedEOLUnlisted, UndecidedThirdPartyBuild, UndecidedNoReference, UndecidedFetchFailed,
	UndecidedUnparsedVendor, UndecidedAIUnsure, UndecidedNetworkVersion, UndecidedWindowsPatch, DistroNotListed, DistroOtherPackages, DistroOtherReleases, DistroOtherBuild,
	DistroNoData, DistroTriaging}

// The most range rows and advisory bytes an Undecided keeps.
const (
	undecidedRows = 20
	undecidedText = 500
)

// key is the question's identity on its device (the unique index).
func (q Question) key() string {
	return q.SoftwareID + "\x1f" + q.CVE + "\x1f" + string(q.Kind)
}

var wordRE = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// validWord is the shape check of the open vocabularies.
func validWord(s string) bool { return wordRE.MatchString(s) }

// clipBytes cuts s to at most n bytes, on a character boundary.
func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
