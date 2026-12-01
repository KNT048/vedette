package feeds

import "testing"

// A record row tells the matcher whether its entry states every unlisted version unaffected (defaultStatus "unaffected" as read: a
// third party's is unknown after trustRow), so the closing gate reads the systems of a complete vendor list only. NVD's rows and a
// lost row never do.
func TestAffectedRow_DefaultUnaffected(t *testing.T) {
	t.Parallel()
	own := Range{Origin: OriginCNA, Vendor: "larkspur", Product: "quillstack", EndExcl: "6.0.0", VersionType: "semver",
		DefaultStatus: DefaultUnaffected, VendorCNA: true}
	third := own
	trustRow(&third, "examplelab", "")
	lost := own
	lost.VersionType = LostNotation
	nvd := Range{Origin: OriginNVD, CPE: "cpe:2.3:a:larkspur:quillstack:*:*:*:*:*:*:*:*", EndExcl: "6.0.0"}
	none := own
	none.DefaultStatus = DefaultUnknown
	for _, c := range []struct {
		name string
		r    Range
		want bool
	}{{"the vendor's own entry", own, true}, {"a third party's entry", third, false}, {"a lost row", lost, false},
		{"NVD's row", nvd, false}, {"no defaultStatus", none, false}} {
		row, ok := c.r.MatchRow()
		if !ok {
			t.Fatalf("%s: not read", c.name)
		}
		if row.DefaultUnaffected != c.want {
			t.Errorf("%s: DefaultUnaffected %v, want %v", c.name, row.DefaultUnaffected, c.want)
		}
	}
}
