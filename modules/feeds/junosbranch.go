package feeds

import (
	"strings"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// junosFixLists reads, in a CVE's scheme rows (schemeRows), a Junos row whose end lists the fixed release of each maintenance branch
// ("18.4" lessThan "18.4R1-S7, 18.4R3-S2") as one row per branch (versionscheme Scheme.Branches: [18.4, 18.4R1-S7) and [18.4R2,
// 18.4R3-S2), the branch between two fixes staying affected). The reader keeps such a list as one bound no scheme reads when the record
// states changes beside it (CVE-2020-1631's 18.4 and 19.1) or a list it does not split (branchFixes); reading it here, at the match, needs
// no new reading of the stored records. A list the notation does not read (an X-D list, an item of another line, a trailing comma) stays
// one row as written. Only the vendor's record rows of a product with the Junos scheme; each row keeps the row's identity, its fixed
// release being the branch's own fix when the row stated one.
func junosFixLists(rows []Range) []Range {
	var out []Range
	for i, r := range rows {
		parts := junosBranchRows(r)
		if parts == nil {
			if out != nil {
				out = append(out, r)
			}
			continue
		}
		if out == nil {
			out = append(make([]Range, 0, len(rows)+len(parts)), rows[:i]...)
		}
		out = append(out, parts...)
	}
	if out == nil {
		return rows
	}
	return out
}

// junosBranchRows is the rows of one branch list (nil when r is not a list the notation reads).
func junosBranchRows(r Range) []Range {
	if r.Origin == OriginNVD || r.StartExcl != "" || r.EndIncl != "" || !strings.Contains(r.EndExcl, ",") || r.Fixed != "" && r.Fixed != r.EndExcl {
		return nil
	}
	p, ok := productid.ByRangeName(r.Part, r.Vendor, r.Product)
	if !ok || p.Scheme != versionscheme.Junos.Name {
		return nil
	}
	br, ok := versionscheme.Junos.Branches(r.StartIncl, r.EndExcl)
	if !ok {
		return nil
	}
	out := make([]Range, len(br))
	for i, b := range br {
		out[i] = r
		out[i].StartIncl, out[i].EndExcl = b.Start, b.End
		if r.Fixed != "" {
			out[i].Fixed = b.End
		}
	}
	return out
}
