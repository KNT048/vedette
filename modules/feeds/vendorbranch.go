package feeds

import (
	"regexp"
	"strings"
)

// vendorSemverType is the version_type of a range a CNA states in semantic-version notation as the vendor writes it.
const vendorSemverType = VendorNotation + "semver"

// plainSemverRE is a version of digits and dots only, with an optional leading "v" and at least a major and a minor part: no letters,
// no pre-release or build tags, no distribution revision.
var plainSemverRE = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)+$`)

// branchLine is the "major.minor" of a plain semver; ok is false for any other text.
func branchLine(v string) (line string, ok bool) {
	if !plainSemverRE.MatchString(v) {
		return "", false
	}
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	return parts[0] + "." + parts[1], true
}

// OpensOnly says a CVE record row kept in the vendor's notation may still say "affected" to the generic comparison: a range the
// CNA wrote as "semver" for one release line, [10.5.0, 10.5.6) of FRR, where the vendor lists one range per line. It is read
// only ever as "affected", never to say a version is not (matchRows marks it AffectedOnly and VendorBranch): a bound written
// any other way, a range across lines, a product with a version scheme of its own, a vendor whose versions findings compares with
// rules of its own and a row that holds only on some models or systems stay display-only, as every other vendor row does.
// The installed version is checked where the row is compared (VersionRange.VendorBranch).
func (r Range) OpensOnly() bool {
	if r.Origin != OriginCNA || r.VersionType != vendorSemverType || r.Vendor == "" || r.Product == "" || len(r.Platforms) > 0 ||
		r.StartIncl == "" || r.EndExcl == "" || r.StartExcl != "" || r.EndIncl != "" || r.Lost() || recordSkipped(r) || SchemeProduct(r) {
		return false
	}
	from, ok := branchLine(r.StartIncl)
	if !ok {
		return false
	}
	to, ok := branchLine(r.EndExcl)
	return ok && from == to
}

// asOpening is the row as a match reads it when it only opens: affected-only, saying nothing of what an unlisted version is and
// naming no fixed release of its own.
func (r Range) asOpening() Range {
	r.AffectedOnly, r.VendorList, r.VendorBranch = true, false, true
	r.VendorCNA, r.DefaultStatus, r.Fixed = false, DefaultUnknown, ""
	return r
}
