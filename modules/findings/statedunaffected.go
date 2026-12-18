package findings

import (
	"fmt"
)

// Ranges a vendor states unaffected. CVE JSON 5 lets a CNA state versions of status "unaffected" in a range ("149.0.2"
// lessThanOrEqual "*": Mozilla's word that Firefox from 149.0.2 on does not have the flaw), also where it says nothing of the other
// versions. feeds keeps such ranges of the product's own CNA (Vuln.StatedUnaffected; a product with a version scheme reads them in its
// scheme, schemeJudge). The matcher reads them after every other reading left the line undecided or decided it without a proof: a
// version inside one is not affected, unless a row that names the line (NVD's, the record's, by the line's names or the exploited
// list's) may say it is affected, or one cannot tell which product it is about. The affected side wins: a backport the vendor
// states in another entry ([6.18.40, 6.18.64) beside "0" lessThan "7.2" unaffected) keeps the version affected.

// statedUnaffected is the range of v.StatedUnaffected that names the line (its own names) and holds its version, when no row of v
// that names the line may say the version is affected (in.eval is not No: inside a range, or a version it cannot place) and no row
// may be about it unread (a CPE it cannot read, a name it cannot tell from the line's). A row of the other Mozilla edition than the
// line's that says nothing of the line's own (unspoken) is about another build: it does not say this one is affected.
func statedUnaffected(in swInfo, v Vuln, key []identity) (Affected, bool) {
	if len(v.StatedUnaffected) == 0 || !versionKnown(in.ver) {
		return Affected{}, false
	}
	held := -1
	for i, u := range v.StatedUnaffected {
		c, err := u.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if own, _, _ := entryFor(c, u, in, key); own && u.Range.Contains(in.ver) == Yes {
			held = i
			break
		}
	}
	if held < 0 {
		return Affected{}, false
	}
	sib := siblingsOf(&v)
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			return Affected{}, false // a row of a product it cannot tell: it may be this one
		}
		own, byKey, known := entryFor(c, af, in, key)
		if !own && !byKey {
			if !known {
				return Affected{}, false
			}
			continue
		}
		if in.install.unspoken(c, af.Range, in.cpe, in.hasCPE, sib) {
			continue
		}
		if t, _ := in.eval(c, af, in.ver, sib); t != No {
			return Affected{}, false
		}
	}
	return v.StatedUnaffected[held], true
}

// statedUnaffectedNote is the evidence of a pair the vendor's stated range decided: what the vendor states and what the device runs.
func statedUnaffectedNote(a Asset, s Software, in swInfo, v Vuln, u Affected) string {
	who := "The vendor"
	if c, err := u.cpe(); err == nil {
		if vn, ok := c.Vendor.Literal(); ok && vn != "" {
			who = vn
		}
	}
	return fmt.Sprintf("Not affected: %s's own CVE record states %s of %s not affected by %s, and %s runs %s. Vedette closed this by itself and reopens it if a later match says the device is affected.",
		clean(who), clean(statedWords(u.Range)), clean(s.Display), v.CVE, clean(a.Name), clean(in.ver))
}

// statedWords says a stated range the way a person reads it: "versions from 149.0.2 on", "versions before 6.19", "6.9 up to before 7.1".
func statedWords(r VersionRange) string {
	if r.EndExcl == "" && r.EndIncl == "" {
		switch {
		case r.StartIncl != "" && r.StartIncl != "0":
			return "versions from " + r.StartIncl + " on"
		case r.StartExcl != "":
			return "versions after " + r.StartExcl
		}
		return "every version"
	}
	if r.StartIncl == "0" {
		r.StartIncl = ""
	}
	return rangeWords(r)
}

// shadowStatedUnaffected is the closing gate's reading of a pair the vendor's stated range decided: the rows that name the line, each an
// affected statement over its versions, beside the vendor's stated ranges (rangeProofs reads both).
func shadowStatedUnaffected(in swInfo, v Vuln, key []identity) *gateShadow {
	if !in.shadow {
		return nil
	}
	return rangeProofs(in, v, key)
}
