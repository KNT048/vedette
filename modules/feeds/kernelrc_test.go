package feeds

import "testing"

// A kernel record whose mainline fix is a pre-release ("5.19 lessThan 7.4-rc2", fixed 7.4-rc2): the brief names the line's final
// release as the fix, never the pre-release, which is no release to move a device to.
func TestBrief_KernelPreReleaseFixIsTheFinalRelease(t *testing.T) {
	t.Parallel()
	rows := []Range{{CVE: "CVE-2026-60001", Origin: OriginCNA, Vendor: "linux", Product: "linux", StartIncl: "5.19", EndExcl: "7.4-rc2", Fixed: "7.4-rc2",
		VersionType: VendorNotation + "semver", DefaultStatus: DefaultAffected}}
	br, _, _ := briefRanges(rows)
	if len(br) != 1 || br[0].FixedRelease != "7.4" || br[0].Train != "7.4" {
		t.Fatalf("fixed release %q train %q, want 7.4 for both: %+v", br[0].FixedRelease, br[0].Train, br)
	}
}
