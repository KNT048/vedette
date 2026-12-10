package feeds

import "testing"

func branchRow(vendor, product, start, end string) Range {
	return Range{CVE: "CVE-2026-91001", Origin: OriginCNA, Vendor: vendor, Product: product, StartIncl: start, EndExcl: end, Fixed: end,
		VersionType: "vendor:semver", DefaultStatus: DefaultUnaffected, VendorCNA: true}
}

// A vendor's semver range opens only when it is one release line's, written as plain numbers, of a product with no version scheme
// of its own; every guard has a row that breaks only it.
func TestOpensOnly_Guards(t *testing.T) {
	t.Parallel()
	frr := func(mod func(*Range)) Range {
		r := branchRow("frrouting", "frrouting", "10.5.0", "10.5.6")
		if mod != nil {
			mod(&r)
		}
		return r
	}
	for _, tc := range []struct {
		name string
		r    Range
		want bool
	}{
		{"one release line", frr(nil), true},
		{"a leading v", frr(func(r *Range) { r.StartIncl, r.EndExcl = "v10.5.0", "v10.5.6" }), true},
		{"another notation", frr(func(r *Range) { r.VersionType = "vendor:custom" }), false},
		{"the generic type", frr(func(r *Range) { r.VersionType = "semver" }), false},
		{"no start", frr(func(r *Range) { r.StartIncl = "" }), false},
		{"no end", frr(func(r *Range) { r.EndExcl = "" }), false},
		{"an included end", frr(func(r *Range) { r.EndExcl, r.EndIncl = "", "10.5.6" }), false},
		{"an excluded start", frr(func(r *Range) { r.StartIncl, r.StartExcl = "", "10.5.0" }), false},
		{"across minor lines", frr(func(r *Range) { r.StartIncl = "10.4.0" }), false},
		{"across major lines", frr(func(r *Range) { r.StartIncl, r.EndExcl = "9.5.0", "10.5.6" }), false},
		{"a pre-release start", frr(func(r *Range) { r.StartIncl = "10.5.0-rc1" }), false},
		{"a letter in the end", frr(func(r *Range) { r.EndExcl = "10.5.6a" }), false},
		{"a revision in the end", frr(func(r *Range) { r.EndExcl = "10.5.6-r0" }), false},
		{"a train notation", frr(func(r *Range) { r.StartIncl, r.EndExcl = "23.4", "23.4R2-S7" }), false},
		{"one number only", frr(func(r *Range) { r.StartIncl, r.EndExcl = "10", "10" }), false},
		{"a vendor findings compares itself", branchRow("juniper", "junos", "23.4.0", "23.4.7"), false},
		{"a product with a scheme of its own", branchRow("vmware", "esxi", "8.0.0", "8.0.3"), false},
		{"another publisher's row", frr(func(r *Range) { r.Origin = OriginADP }), false},
		{"a row for some models", frr(func(r *Range) { r.Platforms = []string{"EX4000"} }), false},
		{"a row of a product an entry lost", frr(func(r *Range) { r.VersionType = LostNotation }), false},
		{"no product", frr(func(r *Range) { r.Product = "" }), false},
	} {
		if got := tc.r.OpensOnly(); got != tc.want {
			t.Errorf("%s: OpensOnly = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// matchRows hands the match a qualifying vendor row as a row that only says "affected", names no fixed release and says nothing of
// unlisted versions; the others stay out, and the rows beside it read as before.
func TestMatchRows_VendorBranchOnlyOpens(t *testing.T) {
	t.Parallel()
	open := branchRow("frrouting", "frrouting", "10.5.0", "10.5.6")
	lines := branchRow("frrouting", "frrouting", "10.1.0", "10.4.6")
	letters := branchRow("frrouting", "frrouting", "10.5.0", "10.5.6-rc1")
	got := matchRows([]Range{open, lines, letters})
	if len(got) != 1 {
		t.Fatalf("matchRows kept %d rows, want only the one release line's: %+v", len(got), got)
	}
	r := got[0]
	if !r.AffectedOnly || !r.VendorBranch || r.VendorList || r.VendorCNA || r.Fixed != "" || r.DefaultStatus != DefaultUnknown || r.LineFix() != "" {
		t.Errorf("the opening row says more than affected: %+v", r)
	}
	row, ok := r.MatchRow()
	if !ok || !row.VendorBranch || !row.AffectedOnly || row.VendorList || row.DefaultUnaffected || row.StartIncl != "10.5.0" || row.EndExcl != "10.5.6" {
		t.Errorf("MatchRow = %+v, %v", row, ok)
	}

	// beside a CNA's generic list, the list's completeness is its own: the opening row neither completes nor breaks it
	generic := Range{CVE: open.CVE, Origin: OriginCNA, Vendor: "frrouting", Product: "frrouting", StartIncl: "10.0.0", EndExcl: "10.0.9", VersionType: "semver",
		DefaultStatus: DefaultUnaffected, VendorCNA: true}
	got = matchRows([]Range{generic, open})
	if len(got) != 2 || !got[0].VendorList || got[0].AffectedOnly || got[1].VendorList {
		t.Errorf("beside a complete list: %+v", got)
	}
}
