package findings

import (
	"regexp"
	"slices"
	"strings"
)

// plainNumericRE is a version of digits and dots only with a major and a minor part, and an optional leading "v".
var plainNumericRE = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)+$`)

// plainNumeric says v is written as plain numbers: no letters, pre-release or build tag, nor a distribution's revision. A range the
// vendor states in its own notation (VersionRange.VendorBranch) is compared with such a version only.
func plainNumeric(v string) bool { return plainNumericRE.MatchString(v) }

// branchTrain is the leading numbers a vendor's range for one release line shares between its start and its end: "10.5" for
// [10.5.0, 10.5.6), "7.2.3" for [7.2.3.1, 7.2.3.15). Empty when a bound is not plain numbers.
func branchTrain(r VersionRange) []string {
	if !plainNumeric(r.StartIncl) || !plainNumeric(r.EndExcl) {
		return nil
	}
	a, b := strings.Split(strings.TrimPrefix(r.StartIncl, "v"), "."), strings.Split(strings.TrimPrefix(r.EndExcl, "v"), ".")
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return a[:n]
}

// onBranchTrain says ver is a release of the train a vendor's range names (branchTrain): its leading numbers are the train's.
func onBranchTrain(ver string, r VersionRange) bool {
	t := branchTrain(r)
	if len(t) == 0 || !plainNumeric(ver) {
		return false
	}
	v := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	return len(v) >= len(t) && slices.Equal(v[:len(t)], t)
}
