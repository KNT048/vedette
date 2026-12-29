package findings

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The one closing gate (CONTRACT M-3b, "One closing gate"). This file is the only place that decides a pair is not affected or that a
// finding the match no longer detects closes: Gate builds every Decision and is the only code that gives one the state not_affected;
// gateGoneOf reads a finding's close from Gate's decision (or from an exit that is not data); goneTrigger and recheckTrigger build
// the only triggers that close such a finding (TrGone) or keep a close made before the gate (TrRecheck); checkVerdictOf is the only
// way a check of a vendor's document is settled "not affected". Everything else produces evidence (Proof, Blocker) and reads
// decisions. TestClosingGate_OneCloser (package closinggate) type-checks every source file of the module and fails when any other
// file gives a Decision or a gate answer the state not_affected, gives a trigger the kind gone or recheck (the state machine's list
// of kinds apart), settles a check "not affected", or returns the matcher's "not affected"
// without the proofs the gate reads (Match.gate).

// GateState is the gate's decision on one (installation, CVE) pair.
type GateState uint8

// The decisions of the gate. The zero value is undecided: nothing closes by default.
const (
	GateUndecided GateState = iota
	GateAffected
	GateNotAffected
)

var gateStateNames = [...]string{"undecided", "affected", "not_affected"}

func (s GateState) String() string {
	if int(s) < len(gateStateNames) {
		return gateStateNames[s]
	}
	return "unknown"
}

// Decision is the gate's answer: its state, the proof it rests on (affected or not affected), the cause of an undecided answer, and
// the evidence it weighed (in a fixed order, whatever order it was given in).
type Decision struct {
	State      GateState
	By         *Proof
	Cause      GateCause
	Considered []Proof
	Blockers   []Blocker
}

// Gate decides CVE cve on installation in from the statements ev and the blockers bl (exploited: the CVE is on an exploited list).
// In order: (1) an affected statement whose scope contains the installation decides affected, and one that may contain it (Unknown)
// leaves the pair undecided; (2) a blocker leaves it undecided; (3) a not-affected statement closes only when its scope contains the
// installation (Scope.Contains is Yes), its kind is one its format can state for this CVE (allowedProof) and, for an exploited CVE,
// the installation is not below where the affected statements about it say the flaw came in (belowIntroduced); (4) anything else is
// undecided with a named cause. The answer does not depend on the order of ev or bl.
//
// Research other boxes shared (FormatCommunity) never decides, alone or beside anything else: its "not affected" is only a cause
// (community_only when its scope contains the installation), and its "affected" is no statement here at all (not an affected proof,
// not a conflict, no introduction point), so a feed can neither close a pair nor overrule a vendor's own statement. Opening stays on
// the reading path (checkedDetections); the vendor contradicting itself on its own site is a Blocker its producer builds
// (communityClash).
func Gate(cve string, in Installation, ev []Proof, bl []Blocker, exploited bool) Decision {
	if slices.ContainsFunc(bl, func(b Blocker) bool { return b.CVE != "" && b.CVE != cve }) {
		bl = slices.DeleteFunc(slices.Clone(bl), func(b Blocker) bool { return b.CVE != "" && b.CVE != cve })
	}
	d := Decision{Considered: sortedProofs(ev), Blockers: sortedBlockers(bl)}
	var affected, closing []*Proof
	var causes []GateCause
	conflict := false
	before := exploited && belowIntroduced(cve, in, d.Considered)
	for i := range d.Considered {
		p := &d.Considered[i]
		if p.CVE != "" && p.CVE != cve {
			continue
		}
		t, c := p.Scope.Contains(in)
		if p.Src.Format == FormatCommunity {
			switch {
			case p.Says != SaysNotAffected:
			case t == Yes:
				causes = append(causes, CauseCommunityOnly)
			default:
				causes = append(causes, c)
			}
			continue
		}
		switch p.Says {
		case SaysAffected:
			switch t {
			case Yes:
				affected = append(affected, p)
			case Unknown:
				conflict = true
			}
		case SaysNotAffected:
			if t != Yes {
				causes = append(causes, c)
				continue
			}
			if ok, c := allowedProof(*p, exploited); !ok {
				causes = append(causes, c)
				continue
			}
			// a pre-release channel's build: a statement about versions (a fix, a release after it, the versions before the flaw or the
			// ones a source lists) never places it, whichever producer read it
			if in.Channel != "" && versionProof(p.Kind) {
				causes = append(causes, CausePreReleaseChannel)
				continue
			}
			// below where the flaw came in is an inference of the data, refused for an exploited CVE whatever kind states it; a person's own
			// answer is no inference: they name themselves for it (an AI's word has no format at all, so it never reaches here)
			if before && p.Kind != ProofPersonNotAffected {
				causes = append(causes, CauseExploitedKind)
				continue
			}
			closing = append(closing, p)
		}
	}
	switch {
	case len(affected) > 0:
		d.State, d.By = GateAffected, affected[0]
	case conflict:
		d.Cause = CauseConflict
	case len(d.Blockers) > 0:
		cs := make([]GateCause, len(d.Blockers))
		for i, b := range d.Blockers {
			cs[i] = b.Cause
		}
		d.Cause = cmp.Or(firstCause(cs), CauseRecordClash)
	case len(closing) > 0:
		d.State, d.By = GateNotAffected, closing[0]
	default:
		d.Cause = cmp.Or(firstCause(causes), CauseNoProof)
	}
	return d
}

// versionProof says a not-affected proof of kind k is read from the installation's version: every kind but another platform, other
// hardware, parts the build does not ship and a person's answer.
func versionProof(k ProofKind) bool {
	return k != ProofOtherPlatform && k != ProofOtherHardware && k != ProofNotShipped && k != ProofPersonNotAffected
}

// belowIntroduced says the installation's version is below the lowest release that the affected statements about it (every part of
// their scope but the versions holds for it: its installation, product, build and platform) start at. Such a version is not
// affected only because the flaw had not come in yet: an inference, which closes no exploited CVE, whatever kind of proof of the data
// would say it (a list of the affected releases says it of every unlisted one, a fix past the last row of an older line too); only a
// person's answer still closes it. An affected
// statement from the first release, or none, states no such point; nor does research other boxes shared (a feed never moves it).
func belowIntroduced(cve string, in Installation, ev []Proof) bool {
	lowest := ""
	for _, p := range ev {
		if p.Says != SaysAffected || p.Src.Format == FormatCommunity || p.CVE != "" && p.CVE != cve || p.Scope.Versions.Scheme != in.Version.Scheme {
			continue
		}
		rest := p.Scope
		rest.Versions = VersionSet{Every: true}
		if t, _ := rest.Contains(in); t == No {
			continue // about another installation, product, build or platform
		}
		vs := p.Scope.Versions
		if vs.Every || vs.AllExceptListed {
			return false
		}
		starts := slices.Clone(vs.Exact)
		for _, r := range vs.Ranges {
			if r.From == "" {
				return false // affected from the first release
			}
			starts = append(starts, r.From)
		}
		for _, x := range starts {
			if c, ok := compareIn(vs.Scheme, x, lowest); lowest == "" || ok && c < 0 {
				lowest = x
			}
		}
	}
	if lowest == "" {
		return false
	}
	c, ok := compareIn(in.Version.Scheme, in.Version.Raw, lowest)
	return ok && c < 0
}

// kindFormats is which formats can state each kind of not-affected proof (the allowed-kind table). A kind a format is not listed for
// never closes: an NVD CPE configuration never states "unaffected" (vulnerable=false is the environment), a range start proves an
// introduction only where the standard says so (OSV's introduced), and only a person's answer is a person's proof.
//
// NVD's configurations state another platform only by what their rows pin: when every row of the product pins a target_sw or target_hw
// (an Android or iOS build, an x86 build) and none is the platform the device's agent reports, NVD names the flaw on those platforms
// alone (rangeProofs). That is a reading of what NVD left out, so it is scoped to every platform but the pinned ones (Except) and
// never closes an exploited CVE (allowedProof). A CVE record's platforms on its affected entries are the same kind of reading (the
// record names the systems the product is affected on, not the ones it is not): they never close an exploited CVE either.
var kindFormats = map[ProofKind][]Format{
	ProofFixedAt:           {FormatCVE5, FormatNVDCPE, FormatOSV, FormatCSAF, FormatOpenVEX, FormatDistroTracker, FormatMSRelease, FormatLineSource, FormatNVDText},
	ProofStatedUnaffected:  {FormatCVE5, FormatCSAF, FormatOpenVEX, FormatDistroTracker, FormatLineSource},
	ProofBeforeIntroduced:  {FormatOSV, FormatCVE5},
	ProofOtherPlatform:     {FormatCVE5, FormatNVDCPE, FormatCSAF, FormatOpenVEX, FormatDistroTracker, FormatLineSource},
	ProofOtherHardware:     {FormatCVE5, FormatCSAF, FormatOpenVEX, FormatLineSource},
	ProofPersonNotAffected: {FormatPerson},
	// parts of the product the build does not ship: a line source names the parts a CVE is in (Oracle's CSAF component), the catalogue
	// the builds known to ship none of them, each with its page
	ProofNotShipped: {FormatLineSource},
	// a distribution's tracker lists every release it tracks a CVE for, with each release's word; NVD's configurations and a CVE
	// record state the fixes a release line first released after them contains (the line's release day is the other fact); Microsoft's
	// release data dates the fix builds NVD states and a Windows release's first public build (windows.go winShipped)
	ProofReleasedAfterFix: {FormatCVE5, FormatNVDCPE, FormatDistroTracker, FormatMSRelease},
}

// allowedProof says whether not-affected proof p may close a pair: its format is a declared one that can state its kind, its version
// set has the shape the kind needs, and the kind is not an inference for an exploited CVE.
func allowedProof(p Proof, exploited bool) (bool, GateCause) {
	f, vs := p.Src.Format, p.Scope.Versions
	if !f.known() || !slices.Contains(kindFormats[p.Kind], f) {
		return false, CauseKindNotAllowed
	}
	// an exact or range list says what is not listed only where the source says unlisted versions are not affected
	if vs.AllExceptListed && f != FormatOSV && (f != FormatCVE5 || !p.Src.DefaultUnaffected) {
		return false, CauseKindNotAllowed
	}
	// and only when it lists something: every version but none is not a statement about any version
	if vs.AllExceptListed && !vs.Every && len(vs.Ranges)+len(vs.Exact) == 0 {
		return false, CauseKindNotAllowed
	}
	switch p.Kind {
	case ProofFixedAt, ProofReleasedAfterFix: // a fix: spans that start at the fixed release (released after: the highest the data names)
		if vs.Every || vs.AllExceptListed || len(vs.Exact) > 0 || len(vs.Ranges) == 0 {
			return false, CauseKindNotAllowed
		}
		for _, r := range vs.Ranges {
			if r.From == "" || f == FormatNVDCPE && r.FromExcl { // NVD: only a range's excluded end is a fixed release
				return false, CauseKindNotAllowed
			}
		}
		// a release line first released after the fix NVD's configurations or a CVE record state is the vendor's own build: a
		// distribution's build of it is the distribution tracker's word
		if o := p.Scope.Origin; p.Kind == ProofReleasedAfterFix && f != FormatDistroTracker && (o.Any || !o.Upstream || len(o.Builds) > 0) {
			return false, CauseKindNotAllowed
		}
	case ProofBeforeIntroduced: // versions below the first affected release, stated by the format's own semantics
		if f == FormatCVE5 && !p.Src.DefaultUnaffected || vs.Every || vs.AllExceptListed || len(vs.Exact) > 0 || len(vs.Ranges) == 0 {
			return false, CauseKindNotAllowed
		}
		for _, r := range vs.Ranges {
			if r.From != "" || r.To == "" {
				return false, CauseKindNotAllowed
			}
		}
	case ProofOtherPlatform:
		if pl := p.Scope.Platform; pl.Any || len(pl.OS)+len(pl.Arch) == 0 || f == FormatNVDCPE && !pl.Except {
			return false, CauseKindNotAllowed // NVD's rows name the platforms affected, never a platform that is not
		}
	case ProofOtherHardware:
		if pl := p.Scope.Platform; pl.Any || len(pl.Hardware) == 0 {
			return false, CauseKindNotAllowed
		}
	case ProofNotShipped: // every version of the one installation whose name names the build (a sibling line may be another build)
		if !vs.Every || vs.AllExceptListed || strings.TrimSpace(p.Scope.Install) == "" {
			return false, CauseKindNotAllowed
		}
	}
	if exploited && (p.Kind == ProofBeforeIntroduced || p.Kind == ProofOtherHardware || p.Kind == ProofOtherPlatform && (f == FormatNVDCPE || f == FormatCVE5)) {
		return false, CauseExploitedKind
	}
	return true, ""
}

// sortedProofs is a copy of ev in a fixed order (by kind, direction, format, producer, reference, quote), so that the decision and the
// proof it names do not depend on the order the producers ran in.
func sortedProofs(ev []Proof) []Proof {
	if len(ev) == 0 {
		return nil
	}
	out := slices.Clone(ev)
	slices.SortStableFunc(out, func(a, b Proof) int {
		return cmp.Or(cmp.Compare(a.Says, b.Says), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Src.Format, b.Src.Format),
			strings.Compare(a.Producer, b.Producer), strings.Compare(a.Src.Ref, b.Src.Ref), strings.Compare(a.Quote, b.Quote),
			strings.Compare(a.Note, b.Note))
	})
	return out
}

func sortedBlockers(bl []Blocker) []Blocker {
	if len(bl) == 0 {
		return nil
	}
	out := slices.Clone(bl)
	slices.SortStableFunc(out, func(a, b Blocker) int {
		return cmp.Or(strings.Compare(string(a.Cause), string(b.Cause)), strings.Compare(a.Producer, b.Producer), strings.Compare(a.CVE, b.CVE))
	})
	return out
}

// HeldCauses are the closing gate's causes a finding can be held open by, as the API names them (contract.ts HeldCause; each has a
// label in web/src/locales/en/common.json held.cause). heldCause maps any other to no_proof.
var HeldCauses = []GateCause{CauseOtherInstallation, CauseConflict, CauseLostRow, CauseRowUnread, CauseDistroTriage, CauseRecordClash,
	CauseProductUnproved, CauseOriginOtherBuild, CausePreReleaseChannel, CauseLineNotStated, CauseSchemeMismatch, CausePlatformUnknown, CauseVersionUnreadable,
	CauseHardwareUnproved, CauseKindNotAllowed, CauseExploitedKind, CauseNoProof, CauseIdentityRule, CauseOthersNamed, CauseCommunityOnly,
	CauseDistroUnlisted, CauseLineAfterFix, CauseEvidenceAged}

// heldCause is c as the API names it: one of HeldCauses.
func heldCause(c GateCause) GateCause {
	if slices.Contains(HeldCauses, c) {
		return c
	}
	return CauseNoProof
}

// HeldWords says why a finding the match no longer detects is held open (TrHeld): nothing in the data proves it gone, and what the
// closing gate found instead, as the finding's history says it.
func HeldWords(c GateCause) string {
	if personCause(c) {
		// a rule of what the match no longer opens: no data will decide it later, a person does
		return "Vedette no longer matches this, and nothing proves it gone: " + heldReason(c) + ". It stays open until you handle it."
	}
	return "The data no longer confirms this, and nothing proves it gone: " + heldReason(c) + ". It stays open until the data decides or you handle it."
}

// heldReason is what the closing gate found instead of a proof, for cause c (HeldWords, movedWhy).
func heldReason(c GateCause) string {
	why := "no source states that this installation is not affected"
	switch c {
	case CauseOtherInstallation:
		why = "the only statement is about another installation of the product"
	case CauseConflict:
		why = "a statement still says this version may be affected"
	case CauseProductUnproved:
		why = "the statement names a product this software is not identified as"
	case CauseOriginOtherBuild:
		why = "the statement is about another build of the software (the vendor's or a distribution's)"
	case CausePreReleaseChannel:
		why = "this is a pre-release channel's build, which no stated version places in a fixed release"
	case CauseLineNotStated:
		why = "the statement does not name this release line"
	case CauseSchemeMismatch:
		why = "the statement numbers versions differently from this software"
	case CausePlatformUnknown:
		why = "the statement is limited to platforms this device does not state"
	case CauseHardwareUnproved:
		why = "the vendor lists it only on other hardware than the model this device states, which Vedette does not take as proof"
	case CauseVersionUnreadable:
		why = "the installed version cannot be compared with the statement"
	case CauseKindNotAllowed, CauseExploitedKind:
		why = "the source cannot state this kind of proof for this CVE"
	case CauseLostRow, CauseRowUnread, CauseRecordClash:
		why = "a statement about the product could not be read, or two records disagree"
	case CauseDistroTriage:
		why = "the distribution is still assessing the CVE for this package"
	case CauseIdentityRule:
		why = "only a naming rule says the CVE is about another product"
	case CauseOthersNamed:
		why = "the CVE's affected list names only other products of the vendor, which does not prove this one is not affected"
	case CauseCommunityOnly:
		why = "only research other Vedette boxes shared says this version is not affected, and shared research never closes a finding by itself"
	case CauseDistroUnlisted:
		why = "the distribution's security data lists the CVE for no build of this release, which is no statement that this build is not affected"
	case CauseLineAfterFix:
		why = "this version is later than every version the CVE lists as affected, which is no statement that it is not affected"
	case CauseEvidenceAged:
		why = "the latest evidence that the CVE is exploited is more than ten years old, which says nothing about this version"
	}
	return why
}

// movedWhy is the note of a hold after the device's version moved (goneHow, version_moved): the version it runs now beside the one
// found affected, and what the data states of it. At or past the fix the CVE record's range for one release line names on its own train
// (branchFixPast), it says so, and that such a record lists one range per line rather than every affected release, so it is no proof
// (#1775: the CVE record says it, whoever wrote it: never "the vendor"); a cause other than no_proof is said too. Else that nothing
// proves the newer release not affected, and why (heldReason). The page then offers to confirm the finding patched.
func movedWhy(display string, how goneHow, v Vuln, c GateCause) string {
	if fix, train, ok := branchFixPast(how.to, v); ok {
		at := ""
		if o, _ := compareBound(how.to, fix); o > 0 {
			at = fmt.Sprintf(", past %s", clean(fix))
		}
		also := ""
		if c != CauseNoProof && c != "" {
			also = " It also stays open because " + heldReason(c) + "."
		}
		return fmt.Sprintf("The device now runs %s %s%s, the release the CVE record states fixes the %s line (Vedette found %s affected). "+
			"The record lists one range per release line, not every affected release, so Vedette does not take it as proof and keeps the "+
			"finding open until you confirm it is patched.%s", display, clean(how.to), at, clean(train), clean(how.from), also)
	}
	until := "until you confirm it is patched, or the data decides"
	if personCause(c) { // no later data decides it (silence.go)
		until = "until you confirm it is patched"
	}
	return fmt.Sprintf("The device now runs %s %s (Vedette found %s affected), and nothing proves %s not affected: %s. "+
		"Vedette keeps the finding open %s.", display, clean(how.to), clean(how.from), clean(how.to), heldReason(c), until)
}

// The closing gate's answers for a finding the match no longer detects (gateGone.would).
const (
	gateWouldExit        = "exit"         // a finding that went away for a reason other than data (removed, not installed)
	gateWouldHeld        = "held"         // a finding the gate would keep: still listed, with its cause
	gateWouldNotAffected = "not_affected" // the gate proves the pair not affected
)

// gateGone is the closing gate's answer for a finding the match no longer detects: via is how it went away (goneVia); would is exit
// (a change on the device or a person's word: removed, not installed, a person's "Not this product", a person's answer or rejection of
// the AI's reading a finding of the AI's rests on, the shared feed's withdrawal of the only reading that opened it, or a version moved
// to one the gate proves not affected), not_affected (the gate
// proves the pair not affected) or held (nothing proves it gone: the finding stays open, with cause).
type gateGone struct {
	device, line, cve, via, would, cause, producer string
	exploited                                      bool
	// why: held by others_named, the sentence that names the products the rows name (othersNamedWhy); held by hardware_unproved or by
	// the record of other hardware's step (exploited_kind), what the vendor lists and the model (hardwareWhy): the held event's note; ""
	// otherwise
	why string
	// hardware: held, the finding's hardware note when it has one (Evidence.Hardware, hardwareNoteOf); nil otherwise
	hardware *HardwareNote
}

// closes says the finding closes: an exit, or the gate's proof that the pair is not affected. Anything else holds it.
func (g gateGone) closes() bool {
	return g.would == gateWouldExit || g.would == gateWouldNotAffected
}

// gateGoneOf is the gate's answer for finding f of device a that the match no longer detects and goneVia says went away through via
// (personSaid: a person's word about the pair, not the version, made it go: their "Not this product", or their answer or rejection of
// the AI's reading the finding rests on), from what the steps of its pair state (gateStepsOf; winList: the device's whole list of
// entries, from which a Windows build's month is read). A person's correction of the version is not such a word: the gate decides what
// the corrected version means, as for a source's newer reading. A finding the AI's reading opened that went another way (the version
// moved past the AI's bounds, the check settled, the matcher decides the pair) is asked of the gate too: the AI never closes. An
// identity rule is not a proof about this product: held. Rows that name only other products (othersNamed) are held too, why naming
// them. shared is what the line's readings of the shared research feed state (communityShadow; nil when none): asked beside the
// steps, it can only name a cause or block (Gate). Only Gate's decision not_affected (gateAsk) closes on data. A finding the
// distribution's word opened (RangeDistro) on a package release the line still runs, now read as another party's build, is held
// (origin_other_build), never closed by a statement about the upstream build.
func gateGoneOf(a Asset, lines map[string]line, vulns map[string]Vuln, winList []Vuln, f Finding, via Via, personSaid bool, shared *gateShadow,
	now time.Time) gateGone {
	a = a.atNow(now)
	v, ok := vulns[f.CVE]
	if !ok {
		v = Vuln{CVE: f.CVE}
	}
	g := gateGone{device: a.ID, line: f.SoftwareID, cve: f.CVE, via: string(via), exploited: v.exploited()}
	if f.silenced() && silenceVia(via, f.Basis) {
		// the network went quiet on it while a person's mitigation held it: the line's absence (or a clear safe check) is the measure's
		// own effect, never proof the flaw is gone, whatever the finding's handling is now (reopened, accepted since)
		g.would, g.cause, g.why = gateWouldHeld, string(CauseNoProof), silenceNote
		return g
	}
	if via == ViaNotInstalled || via == ViaSoftwareRemoved || via == ViaSharedWithdrawn || personSaid {
		// the shared feed withdrew the only reading that opened it: an exit that undoes the item, no claim about the version
		g.would = gateWouldExit
		return g
	}
	if via == ViaVersionMoved && readingPast(a, lines, v, f) {
		// only a reading opened it, and the line now reads a release past the affected versions: a version move, no claim of the data
		g.would = gateWouldExit
		return g
	}
	l, found := lines[f.SoftwareID]
	if !found || !ok {
		g.would, g.cause, g.producer = gateWouldHeld, string(CauseNoProof), prodGoneNoLine
		return g
	}
	gs := gateStepsOf(a, v, winList, f.SoftwareID, now)
	in := rowInfo(l.sw, a)
	d, _, producer := gateAsk(a, l.sw, in, v, gs, shared)
	g.producer, g.cause = producer, string(d.Cause)
	if d.State == GateNotAffected && f.RangeOrigin == RangeDistro && in.build().Kind == OriginUpstream && f.MatchedVersion != "" &&
		clean(strings.TrimSpace(l.sw.PkgVersion)) == f.MatchedVersion {
		// the distribution's word opened it on this very package release (MatchedVersion), and the line now reads as another party's
		// build (upstreamPackage: its maintainer, its archive): a statement about the upstream build never closes what the
		// distribution's word opened, a person decides. Another release installed since (a vendor's newer build in place of the
		// distribution's) is decided by what is stated of it.
		g.would, g.cause = gateWouldHeld, string(CauseOriginOtherBuild)
		return g
	}
	switch {
	case d.State == GateNotAffected && via == ViaVersionMoved:
		g.would = gateWouldExit
	case d.State == GateNotAffected:
		g.would = gateWouldNotAffected
	default:
		g.would, g.cause = gateWouldHeld, string(cmp.Or(d.Cause, CauseNoProof))
		// a finding of a record of other hardware keeps its note whatever holds it (an exploited CVE's other_hardware proof is
		// refused: exploited_kind), and the held event says it unless the cause names its own reason
		g.hardware = hardwareNoteOf(a, l.sw, in, v)
		switch {
		case d.Cause == CauseOthersNamed:
			g.why = othersNamedWhy(v, gs[0].named, clean(l.sw.Display))
		case g.hardware != nil && (d.Cause == CauseHardwareUnproved || producer == prodSchemeElsewhere):
			g.why = hardwareWhy(g.hardware, v, clean(l.sw.Display))
		}
	}
	return g
}

// goneTrigger is the one trigger that closes a finding the match no longer detects: TrGone the way how says it went away (goneVia),
// with Vedette's reason note, only when the gate's answer g closes it; else TrHeld with the gate's cause (the held event says which
// products the rows name, others_named). saidBy is the person whose answer on the AI's reading (or rejection of it) ended the finding
// ("" when none): a data_corrected close no person made is then theirs, like their "Not this product", not Vedette's.
func goneTrigger(g gateGone, how goneHow, saidBy, note string, now time.Time) Trigger {
	if !g.closes() {
		tr := Trigger{Kind: TrHeld, At: now, Cause: GateCause(cmp.Or(g.cause, string(CauseNoProof))), Note: clipBytes(oneLine(g.why, 500), 500), Hardware: g.hardware}
		if how.via == ViaVersionMoved { // the version found affected and the one the device runs now: the page offers to confirm it patched
			tr.FromVersion, tr.ToVersion = how.from, how.to
		}
		return tr
	}
	if how.via == ViaSharedWithdrawn {
		note = sharedWithdrawnNote
		if how.identity {
			note = sharedIdentityWithdrawnNote
		}
		if how.reading {
			note = readingWithdrawnNote
			if how.readingOff {
				note = readingOffNote
			}
		}
	}
	tr := Trigger{Kind: TrGone, At: now, Via: how.via, FromVersion: how.from, ToVersion: how.to, Actor: how.by, Corrected: how.corrected, Note: note,
		Answered: how.answer}
	if saidBy != "" && how.via == ViaDataCorrected && how.by == "" {
		tr.Actor, tr.Corrected = saidBy, true
	}
	return tr
}

// sharedWithdrawnNote is the closing note of a finding that went away as shared_research_withdrawn: the history says why.
const sharedWithdrawnNote = "The research other Vedette boxes shared was corrected or removed from the shared feed, and nothing else on this box " +
	"says this version is affected. The CVE is undecided again on this line and is researched here."

// readingWithdrawnNote is the closing note of a finding only a model's reading of the record's text opened, when the publisher took that
// reading back or changed it and nothing else calls the matched version affected (reading.go); readingOffNote the same, when the source
// of the readings was turned off.
const (
	readingWithdrawnNote = "The affected versions read by AI from the CVE's own text were corrected or removed by their publisher, and nothing " +
		"else on this box says this version is affected."
	readingOffNote = "The source of the affected versions read by AI (CVE texts read by AI) was turned off, and nothing else on this box says " +
		"this version is affected."
)

// sharedIdentityWithdrawnNote is the closing note of a finding that went away as shared_research_withdrawn because the shared
// identification it rested on no longer applies (sharedGone).
const sharedIdentityWithdrawnNote = "The identification another Vedette box shared for this software was withdrawn from the shared feed, " +
	"and nothing else on this box names its product. The CVE no longer applies to this line through it."

// recheckTrigger is the closing gate's one look at finding f, which Vedette closed as data_corrected before the gate decided closes
// (Evidence.Recheck), in a pass that reads its CVE: a pair still on a line of the device that the gate does not prove not affected
// opens again, held by the gate's cause; one the gate proves, or whose line is gone, stays closed (TrRecheck with no cause). The network
// OS a device states with no software line is the line "" (deviceLines), asked like any other; a finding on no line the device still
// has (a safe check's hit on a device that states no OS) has nothing left to ask about and stays closed. personSaid: a person's word on
// the AI's reading the finding rested on ended it (an exit); shared: what the line's readings of the shared feed state (gateGoneOf).
func recheckTrigger(a Asset, lines map[string]line, vulns map[string]Vuln, winList []Vuln, f Finding, personSaid bool, shared *gateShadow,
	now time.Time) Trigger {
	var cause GateCause
	if _, ok := lines[f.SoftwareID]; ok {
		if g := gateGoneOf(a, lines, vulns, winList, f, ViaDataCorrected, personSaid, shared, now); !g.closes() {
			cause = GateCause(cmp.Or(g.cause, string(CauseNoProof)))
		}
	}
	return Trigger{Kind: TrRecheck, At: now, Cause: cause}
}

// checkVerdictOf is a check's verdict from Gate's decision d on the statuses of a vendor's document read at url (csafvex.go): affected
// or not affected with the statement it rests on; ok is false when the gate decides nothing. The only way a check of the box's own is
// settled "not affected" (Check.Settled).
func checkVerdictOf(d Decision, url string) (v advisoryVerdict, ok bool) {
	switch d.State {
	case GateAffected:
		return advisoryVerdict{verdict: VerdictAffected, quote: d.By.Quote, url: url}, true
	case GateNotAffected:
		return advisoryVerdict{verdict: VerdictNotAffected, quote: d.By.Quote, url: url}, true
	}
	return advisoryVerdict{}, false
}

// gateStaleDecision is the gate's answer for a finding that rested only on a decision a reading stored and that no reading supports
// now (storedDecisionGone, staledecision.go): the pair is not affected, through the data (data_corrected).
func gateStaleDecision(device string, f Finding) gateGone {
	return gateGone{device: device, line: f.SoftwareID, cve: f.CVE, via: string(ViaDataCorrected), would: gateWouldNotAffected}
}
