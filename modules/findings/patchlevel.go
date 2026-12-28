package findings

import (
	"cmp"
	"regexp"
	"strings"
)

// namedReleaseUpdateRE is an update that names a release, whatever the vendor: a service pack ("sp1", "sp3", "service_pack_2") or a numbered
// release ("r2", "r11": Junos' R releases, Windows Server 2008 R2).
var namedReleaseUpdateRE = regexp.MustCompile(`^(sp|service[_ .-]?pack|r)[_ .-]?[0-9]*$`)

// namesPatchLevel says row af is one patch level of a release: no range, a version and an update NVD pins that reads as a post-release
// qualifier with nothing after it ("1.9.17:p2", "9.8:p1", "10.2.9:h1", "8.0:update_3"), or one early build of an application's release
// ("11.0.0:preview7", "5.2:beta1"). A service pack ("sp1") and an R release ("r2") name a release, so they are no patch level. "-" is the
// release with no update, and a word that is no patch level ("16.0:qpr2", "cumulative_update_23") names a quarterly release or a build, as an
// early build of an operating system does: Android's fixes come by security patch level, not by such a release (#913). NVD states the exact
// build the row is about, where a bare exact version may be the one that fixed the flaw (Edge's 117.0.2045.47); so a version such a row
// decides is a match.
func namesPatchLevel(c CPE, af Affected) bool {
	if !af.Range.IsZero() || af.AffectedOnly || af.Lost {
		return false
	}
	_, okV := c.Version.Literal()
	u, okU := c.Update.Literal()
	if !okV || !okU {
		return false
	}
	if namedReleaseUpdateRE.MatchString(strings.ToLower(u)) {
		return false // a service pack or an R release names a release, not a level of patching: its fixes come by updates after it
	}
	q, tail, ok := parseQual(strings.ToLower(u))
	early := q.class < 0 && c.Part.Kind == Value && c.Part.Value == "a"
	return ok && tail == "" && (q.class > 0 || early)
}

// patchLevelDecided says the exact release within, which decide found the version inside, was stated by a row that names its patch
// level (namesPatchLevel) the version's own text carries, or its name for an early build (swInfo.early): the finding rests on NVD's row for
// this very release, not on a range with an end. Not a Yes that came from the update the line's CPE states (evalUpdate reads it when the
// version has none), not a patch level written with another word ("1.4u2" is not "1.4:p2": the qualifier classes alone do not tell them
// apart), and not when the vendor's own complete list for the product (VendorList, defaultStatus unaffected) leaves the version out: that
// word outweighs NVD's row.
func patchLevelDecided(in swInfo, v Vuln, key []identity, within VersionRange) bool {
	if within.StartIncl == "" || within.StartIncl != within.EndIncl || within.StartExcl != "" || within.EndExcl != "" {
		return false
	}
	ver := cmp.Or(in.early, in.ver)
	if pv, ok := parseVersion(ver); !ok || pv.q.class == 0 || pv.tail != "" {
		return false
	}
	sib := siblingsOf(&v)
	found, vendorSpeaks, vendorListsIt := false, false, false
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		if own, _, _ := entryFor(c, af, in, key); !own {
			continue
		}
		if recordSpeaksApart(af) {
			vendorSpeaks = true
			if t, _ := in.eval(c, af, in.ver, sib); t == Yes {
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
		if u, _ := c.Update.Literal(); !carriesUpdate(ver, u) {
			continue
		}
		if t, _ := in.eval(c, af, in.ver, sib); t == Yes {
			found = true
		}
	}
	return found && (!vendorSpeaks || vendorListsIt)
}

// earlyFixOf is the update a finding names that the row of an early build opened (patchLevelDecided): the release that build came before, unless
// a row that applies calls the release affected as well. NVD lists the early builds one by one up to the last without the fix.
func earlyFixOf(in swInfo, v Vuln, key []identity) (string, bool) {
	if pv, ok := parseVersion(cmp.Or(in.early, in.ver)); !ok || pv.q.class >= 0 {
		return "", false
	}
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || !namesPatchLevel(c, af) {
			continue
		}
		rel, _ := c.Version.Literal()
		if patchLevelDecided(in, v, key, VersionRange{StartIncl: rel, EndIncl: rel}) && fixedPartsOf(in, v, key).outside(rel) {
			return clean(rel), true
		}
	}
	return "", false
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
