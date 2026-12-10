package findings

import (
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// namesPatchLevel says row af is one patch level of a release: no range, a version and an update NVD pins that reads as a post-release
// qualifier with nothing after it ("1.9.17:p2", "9.8:p1", "10.2.9:h1", "8.0:update_3"). "-" is the release with no update, and a word
// that is no patch level ("16.0:qpr2", "2.0:beta1", "cumulative_update_23") names a quarterly release, a pre-release or a build:
// Android's fixes come by security patch level, not by such a release (#913). NVD states the exact patch level the row is about, where
// a bare exact version may be the build that fixed the flaw (Edge's 117.0.2045.47); so a version such a row decides is a match.
func namesPatchLevel(c CPE, af Affected) bool {
	if !af.Range.IsZero() || af.AffectedOnly || af.Lost {
		return false
	}
	_, okV := c.Version.Literal()
	u, okU := c.Update.Literal()
	if !okV || !okU {
		return false
	}
	if vn, ok := c.Vendor.Literal(); ok && productid.Norm(vn) == "microsoft" {
		return false // a service pack names a release of Windows, Office or SQL Server, whose fixes come by monthly update, not by patch level
	}
	q, tail, ok := parseQual(strings.ToLower(u))
	return ok && tail == "" && q.class > 0
}

// patchLevelDecided says the exact release within, which decide found the version inside, was stated by a row that names its patch
// level (namesPatchLevel) the version's own text carries: the finding rests on NVD's row for this very release, not on a range with an
// end. Not a Yes that came from the update the line's CPE states (evalUpdate reads it when the version has none), not a patch level
// written with another word ("1.4u2" is not "1.4:p2": the qualifier classes alone do not tell them apart), and not when the vendor's
// own complete list for the product (VendorList, defaultStatus unaffected) leaves the version out: that word outweighs NVD's row.
func patchLevelDecided(in swInfo, v Vuln, key []identity, within VersionRange) bool {
	if within.StartIncl == "" || within.StartIncl != within.EndIncl || within.StartExcl != "" || within.EndExcl != "" {
		return false
	}
	if pv, ok := parseVersion(in.ver); !ok || pv.q.class <= 0 || pv.tail != "" {
		return false
	}
	sib := siblingsOf(&v)
	found, vendorSpeaks, vendorListsIt := false, false, false
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		if own, _, _ := entryFor(c, in, key); !own {
			continue
		}
		if recordSpeaksApart(af) {
			vendorSpeaks = true
			if t, _ := in.eval(c, af.Range, in.ver, sib); t == Yes {
				vendorListsIt = true
			}
			continue
		}
		if !namesPatchLevel(c, af) {
			continue
		}
		if lit, _ := c.Version.Literal(); !strings.EqualFold(lit, within.StartIncl) {
			continue
		}
		if u, _ := c.Update.Literal(); !carriesUpdate(in.ver, u) {
			continue
		}
		if t, _ := in.eval(c, af.Range, in.ver, sib); t == Yes {
			found = true
		}
	}
	return found && (!vendorSpeaks || vendorListsIt)
}

// carriesUpdate says version ver ends with the update upd as written, separators aside ("1.9.17p2" and "p2", "8.0 update 3" and
// "update_3"): the same word, not only the same kind of qualifier.
func carriesUpdate(ver, upd string) bool {
	squeeze := func(s string) string {
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune(".-_ ", r) {
				return -1
			}
			return r
		}, strings.ToLower(s))
	}
	u := squeeze(upd)
	return u != "" && strings.HasSuffix(squeeze(ver), u)
}
