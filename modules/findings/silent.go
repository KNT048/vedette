package findings

import "slices"

// Why a related pair has no outcome (M-14s). Every pair the data relates to a line (relatedPair) ends a match pass with a stored state:
// decided, or undecided with a cause. A pair the matcher read and left with nothing (no finding, question, proof or ruling) is stored
// with the cause the matcher gives where it drops the pair (Match.silent), read again for that one pair by whySilent. The causes are a
// closed list (silentCauses); a stored undecided pair has one of them, or the cause of its question (PossibleCauses) or of its
// distribution's silence (DistroSilences).

// The causes of a related pair the matcher leaves with no outcome.
const (
	// SilentReadingUntrusted: the CVE is on no exploited list and the line's version was read from the network (a banner, a scan, the
	// passive sensor): such a reading is compared with listed CVEs only (offListReading).
	SilentReadingUntrusted = "reading_untrusted"
	// SilentListIncomplete: the rows are a list a third party wrote or one that does not say every version's status (a CNA's partial
	// list, a release line the rows do not list, a record row that says "affected" alone): outside it proves nothing.
	SilentListIncomplete = "list_incomplete"
	// SilentOtherRelease: the rows name other releases of the line's product than its own (another Windows release, another release
	// of an operating system).
	SilentOtherRelease = "rows_name_other_release"
	// SilentOtherHardware: the rows name the product on other hardware models only.
	SilentOtherHardware = "rows_name_other_hardware"
	// SilentOtherProduct: the rows name other products than the line's of the same key (NVD's list names only others).
	SilentOtherProduct = "rows_name_other_product"
	// SilentEveryVersion: the row that names the line holds every version (no bound: a version-less row, a range with no end), so no
	// version decides it.
	SilentEveryVersion = "every_version_row"
	// SilentVendorElsewhere: the vendor's own rows, read in the product's version scheme, place no release of the line's (a line
	// without a version whose vendor's rows decide only other trains).
	SilentVendorElsewhere = "vendor_rows_elsewhere"
	// SilentVersionMissing: the line has no version and only a version would decide the CVE.
	SilentVersionMissing = "version_missing"
	// SilentWindowsRevision: a Windows build without its update revision (winBuildOnly): no reading decides it until the revision is
	// known.
	SilentWindowsRevision = "windows_revision_missing"
	// SilentExactVersion: the data lists exactly the line's version as affected, and no fixed release is known (an exact version row
	// says nothing on its own on this path, #913).
	SilentExactVersion = "exact_version_row"
	// SilentNotComparable: the line's version cannot be compared with the versions the rows list.
	SilentNotComparable = "version_not_comparable"
	// SilentPlatformUnknown: the CVE affects the product on some operating systems only and nothing tells which one the line runs on.
	SilentPlatformUnknown = "platform_unknown"
	// SilentNoProof: the matcher read the version outside the rows, with nothing that proves it not affected.
	SilentNoProof = "no_proof"
	// SilentGuess: the line is a sensor's guess, which is never matched (observe.Software.Guess).
	SilentGuess = "guess"
)

// silentCauses is the closed list of causes of a related pair with no outcome: the ones above, the classes the coverage named before
// them, the distribution's "affected, no fix yet" (decided) and the reporting window (counted apart).
var silentCauses = map[string]bool{
	CoverageOutsideWindow: true, CoverageOtherRecordUnread: true, CoverageOtherDistroSilent: true, CoverageDistroNoFix: true,
	SilentGuess: true, SilentReadingUntrusted: true, SilentListIncomplete: true, SilentOtherRelease: true, SilentOtherHardware: true,
	SilentOtherProduct: true, SilentEveryVersion: true, SilentVendorElsewhere: true, SilentVersionMissing: true,
	SilentWindowsRevision: true, SilentNotComparable: true, SilentExactVersion: true, SilentPlatformUnknown: true, SilentNoProof: true,
}

// silentSaid is whySilent's answer for a pair a person's answer about the line's system settles (outSaid that viaNVD drops): no cause,
// the pair is decided by a person (pairStates).
const silentSaid = "\x00said"

// storedCauseKnown says an undecided stored pair's cause is one of the closed lists: a cause of a related pair with no outcome, of a
// question, or of a distribution's silence on its own package.
func storedCauseKnown(cause string) bool {
	return silentCauses[cause] || slices.Contains(PossibleCauses, cause) || slices.Contains(DistroSilences, cause)
}

// whySilent is why row i of device dm has no outcome for entry vi: the one place a related pair with nothing to show is given its
// cause. A Windows build without its revision first (no reading reaches the pair before it is known); else the pair is read again as
// the match reads it (matchOne) and the cause is the one the matcher gave where it dropped the pair, or, for an outcome the row's
// reading set aside (a release line the rows do not list that nothing asks about), the cause of that outcome. silentSaid for a
// person's answer; "" when the matcher gives none, which the package's tests report (checkVerdicts). Never asked of a pair outside the
// reporting window (pairStates stores those as such).
func whySilent(dm *devMatch, i, vi int) string {
	s, in, v := dm.sws[i], dm.infos[i], dm.vulns[vi]
	if in.winOnly != 0 {
		return SilentWindowsRevision
	}
	keyed := keyedBy(dm.keys[i], keyOf(v))
	var key []identity
	if keyed {
		key = keyIDs(v)
	}
	m, out := matchOne(dm.a, s, in, v, keyed, key, dm.named[i][vi], dm.now)
	if out == outNone && !m.lineUnlisted {
		if m.silent == "" && schemeDecides(dm.a, s, in, v) {
			// viaNVD reads a line with a version only where the vendor's rows decide it (schemeNames) or NVD's list names it: rows of the
			// vendor that place no release of the line's
			return SilentVendorElsewhere
		}
		return m.silent
	}
	return silentOf(m, out)
}

// silentOf is the cause of judge's outcome out (with its match m) for a pair that ends with none: viaNVD keeps only a bounded match, a
// proof or a bounded question, and a row's reading sets aside a release line the rows do not list.
func silentOf(m Match, out outcome) string {
	switch {
	case m.lineUnlisted:
		return SilentListIncomplete
	case out == outNone:
		return m.silent
	case out == outSaid:
		return silentSaid
	case out == outNeedVersion:
		return SilentVersionMissing
	case out == outQuestion && m.ask == askPackage: // the package release only a person states
		return CauseVersionNeeded
	case out == outQuestion:
		return SilentPlatformUnknown
	case out == outMatch && (m.every || m.everyRow):
		return SilentEveryVersion
	case out == outMatch && m.others != "":
		return SilentOtherProduct
	case m.silent != "": // the branch of judgeRanges that gave the outcome named it
		return m.silent
	case out == outMatch:
		return SilentNotComparable
	}
	return SilentNoProof
}
