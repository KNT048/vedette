package findings

import "strings"

// namesPatchLevel says row af is one patch level of a release: no range, a version and an update NVD pins ("1.9.17:p2", "9.8:p1"; "-"
// is the release with no update, which is not a patch level). NVD states the exact patch level the row is about, where a bare
// exact version may be the build that fixed the flaw (#913: Edge's 117.0.2045.47); so a version such a row decides is a match.
func namesPatchLevel(c CPE, af Affected) bool {
	if !af.Range.IsZero() || af.AffectedOnly || af.Lost {
		return false
	}
	_, okV := c.Version.Literal()
	_, okU := c.Update.Literal()
	return okV && okU
}

// patchLevelDecided says the exact release within, which decide found the version inside, was stated by a row that names its patch
// level (namesPatchLevel) the version carries: the finding rests on NVD's row for this very release, not on a range with an end.
func patchLevelDecided(in swInfo, v Vuln, key []identity, within VersionRange) bool {
	if within.StartIncl == "" || within.StartIncl != within.EndIncl || within.StartExcl != "" || within.EndExcl != "" {
		return false
	}
	sib := siblingsOf(&v)
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || !namesPatchLevel(c, af) {
			continue
		}
		if lit, _ := c.Version.Literal(); !strings.EqualFold(lit, within.StartIncl) {
			continue
		}
		if own, _, _ := entryFor(c, in, key); !own {
			continue
		}
		if t, _ := in.eval(c, af.Range, in.ver, sib); t == Yes {
			return true
		}
	}
	return false
}
