package findings

// staleDecisionNote is the closing note of a finding that rested on a decision stored by a reading of the advisories that no longer
// stands (storedDecisionGone).
const staleDecisionNote = "The advisory reading it rested on was made by an older reader and no longer says this version is affected. " +
	"Nothing else here lists this version as affected, so the CVE no longer applies to this line."

// storedDecisionGone says finding f, which the match no longer detects, rested only on a decision a reading stored (a check of the
// CVE's advisories decided by the box, range origin advisory, or the AI's reading of the vendor's statement, range origin ai_read),
// that no reading supports now, and that the match opens nothing else for it. The decision is read again at each pass (checkedDetections):
// a reader that changed (a migration drops the checks an older reader made, then the pair is read again) or a reading that no longer
// exists leaves the finding with nothing under it, and the closing gate, which only closes on a statement that the version is not
// affected, would hold it forever. It is decided again here:
//   - the pair has no question waiting for a reading (pending), or the box's own reading now settles it "not affected" (settledNot);
//   - the gate holds it for no more than that nothing says it is affected or not (no_proof) or the distribution's data lists the CVE for
//     no build of the release (distro_unlisted): a blocker (a dropped row, a record conflict, others_named, community_only, an identity
//     rule) and the rules that wait for a person (line_after_fix, evidence_aged) keep it held;
//   - nobody vouched for it: not a person's confirmation of the AI's proposal, not a finding a person verified (their own entry
//     of the version included, "I have this"); and it went away through the data (data_corrected), not through an update, a removal or a person's correction.
func storedDecisionGone(f Finding, how goneHow, g gateGone, pending, settledNot bool) bool {
	if f.State != StateOpen || f.RangeOrigin != RangeAdvisory && f.RangeOrigin != RangeAIRead {
		return false
	}
	if f.Verified == VerifiedPerson || f.proofHolds() {
		return false
	}
	if how.via != ViaDataCorrected || how.corrected || how.rejected || how.answer || how.by != "" {
		return false
	}
	if g.would != gateWouldHeld || g.cause != string(CauseNoProof) && g.cause != string(CauseDistroUnlisted) {
		return false
	}
	return !pending || settledNot
}
