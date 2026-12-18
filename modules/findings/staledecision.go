package findings

// staleDecisionNote is the closing note of a finding that rested on a decision stored by a reading of the advisories that no longer
// stands (storedDecisionGone).
const staleDecisionNote = "The advisory reading it rested on was made by an older reader and no longer says this version is affected. " +
	"Nothing else here lists this version as affected, so the CVE no longer applies to this line."

// storedDecisionGone says finding f, which the match no longer detects, rested only on a decision a reading stored (a check of the
// CVE's advisories decided by the box, range origin advisory, or the AI's reading of the vendor's statement, range origin ai_read),
// that no reading supports now, and that the current data positively says does not apply. The decision is read again at each pass
// (checkedDetections): a reader that changed (a migration drops the checks an older reader made) or a reading that no longer exists
// leaves the finding with nothing under it, and the closing gate, which only closes on a statement that the version is not affected,
// would hold it for ever. It is decided again here, on positive evidence only, never on a nothing that may be transient (a feed that
// dropped the CVE for a pass, an AI reading in flight, an empty queue of checks):
//   - the pass reads the CVE and the line (readable: the CVE is in the catalogue this pass and the device shows the line), and the
//     gate's step is not the absence of a line (prodGoneNoLine);
//   - either the distribution's fresh data lists the CVE for no build of the device's release (the gate's cause distro_unlisted:
//     rows of the release are read and none lists it, so the match opens no question), or the box's own reading of the advisories
//     settles the pair "not affected" now (settledNot; the gate then has no proof of its own, no_proof). A bare no_proof, a blocker
//     (a dropped row, a record conflict, others_named, community_only, an identity rule) and the rules that wait for a person
//     (line_after_fix, evidence_aged) keep it held;
//   - no question waits for a reading (pending) unless the settled reading above ended it;
//   - nobody vouched for it: not a person's confirmation of the AI's proposal, not a finding a person verified (their own entry
//     of the version included, "I have this"); and it went away through the data (data_corrected), not through an update, a removal or a person's correction.
func storedDecisionGone(f Finding, how goneHow, g gateGone, readable, pending, settledNot bool) bool {
	if f.State != StateOpen || f.RangeOrigin != RangeAdvisory && f.RangeOrigin != RangeAIRead || !readable || g.producer == prodGoneNoLine {
		return false
	}
	if f.Verified == VerifiedPerson || f.proofHolds() {
		return false
	}
	if how.via != ViaDataCorrected || how.corrected || how.rejected || how.answer || how.by != "" {
		return false
	}
	if g.would != gateWouldHeld {
		return false
	}
	switch g.cause {
	case string(CauseDistroUnlisted):
		return !pending || settledNot
	case string(CauseNoProof):
		return settledNot
	}
	return false
}
