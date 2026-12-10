package findings

import "regexp"

// plainNumericRE is a version of digits and dots only with a major and a minor part, and an optional leading "v".
var plainNumericRE = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)+$`)

// plainNumeric says v is written as plain numbers: no letters, pre-release or build tag, nor a distribution's revision. A range the
// vendor states in its own notation (VersionRange.VendorBranch) is compared with such a version only.
func plainNumeric(v string) bool { return plainNumericRE.MatchString(v) }
