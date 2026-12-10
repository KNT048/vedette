package findings

import (
	"cmp"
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
func onBranchTrain(ver string, r VersionRange) bool { return onTrain(ver, branchTrain(r)) }

// onTrain says ver is written as plain numbers whose leading ones are train t ("10.5").
func onTrain(ver string, t []string) bool {
	if len(t) == 0 || !plainNumeric(ver) {
		return false
	}
	v := strings.Split(strings.TrimPrefix(ver, "v"), ".")
	return len(v) >= len(t) && slices.Equal(v[:len(t)], t)
}

// branchFixPast is, for version ver, the fix of a CVE record's range for one release line (VersionRange.VendorBranch) on whose train
// ver is and at or past whose end it is: the release the record states fixes that line, and the train ("10.5"). ok is false when there
// is none, and, as fixTrainReadings reads a fix on its train, when a range of the train starts above ver (the flaw came back: a later
// release of the line is affected again) or a release of the train at or after the fix is listed affected (the fix did not hold).
func branchFixPast(ver string, v Vuln) (fix, train string, ok bool) {
	var t []string
	for _, af := range v.Affected {
		r := af.Range
		if !r.VendorBranch || r.EndExcl == "" || !onBranchTrain(ver, r) {
			continue
		}
		if o, cmpOK := compareBound(ver, r.EndExcl); cmpOK && o >= 0 && (fix == "" || compareOr(r.EndExcl, fix) > 0) {
			fix, t = r.EndExcl, branchTrain(r)
		}
	}
	if fix == "" {
		return "", "", false
	}
	for _, af := range v.Affected {
		r := af.Range
		if start := cmp.Or(r.StartIncl, r.StartExcl); onTrain(start, t) {
			if o, cmpOK := compareBound(ver, start); !cmpOK || o < 0 {
				return "", "", false
			}
		}
		if onTrain(r.EndIncl, t) && compareOr(r.EndIncl, fix) >= 0 {
			return "", "", false
		}
	}
	return fix, strings.Join(t, "."), true
}
