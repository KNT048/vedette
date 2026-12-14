package findings

import "github.com/knt048/vedette/core/productid"

// cnaExactDecided says the exact release within, which decide found the version at, is one the CVE record's CNA lists as affected,
// with a numbered fix stated above it on the version's own release train: the finding rests on the record's word for this very release
// (the vendor's own, or the build a third party such as a researcher's CNA tested and found affected), and names an update the device
// can take. Every condition must hold:
//
//   - the row is the record's CNA container's (CNARow; never NVD's row, which may list the build that fixed a flaw as affected, Edge's
//     117.0.2045.47 (#913), nor an ADP's row or a lost row);
//   - the version is the listed release by compareBound, its build included ("7.0.0 build 1234" is not "7.0.0");
//   - the line is an upstream build (not a distribution's package, whose own data decides) of a product with no version scheme of its own
//     (a scheme's exact row may be the newest affected release of a train) and no network OS's row;
//   - the CNA's or NVD's rows of the line state a fix above the version on its train (the same major.minor): the record's fix above its
//     rows (LineFix) or a range's excluded end. A product patched without a new version (a security patch level, a cumulative patch)
//     states no such fix, and the fix is how the finding closes once the device runs it (exactListProves, pastRecordFix).
//
// origin is whose rows v holds (Vuln.rangeOrigin) as v came to judge, before its texts named the record. It only ever lets an affected
// answer stand (judge's bounded); it never says a version is not affected.
func cnaExactDecided(s Software, in swInfo, v Vuln, origin string, key []identity, within VersionRange) bool {
	_, ok := cnaExactFix(s, in, v, origin, key, within)
	return ok
}

// cnaExactFix is cnaExactDecided with the update the finding names (FixOf): the highest numbered fix the rows state above the version on
// its train, so no row of the train calls the update affected (a fix of one stretch may lie inside another row's range).
func cnaExactFix(s Software, in swInfo, v Vuln, origin string, key []identity, within VersionRange) (string, bool) {
	lit := within.StartIncl
	if lit == "" || lit != within.EndIncl || within.StartExcl != "" || within.EndExcl != "" {
		return "", false
	}
	if in.pkgBuilt() || distroBuilt(in) || pkgReleaseText(in.ver) {
		return "", false
	}
	if o, ok := compareBound(in.ver, lit); !ok || o != 0 {
		return "", false
	}
	train := majorMinor(in.ver)
	if train == nil {
		return "", false
	}
	sib := siblingsOf(&v)
	listed, highest := false, ""
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || af.Lost || af.Range.VendorBranch {
			continue
		}
		if own, _, _ := entryFor(c, in, key); !own || otherSystemRow(in, af, c, &v) {
			continue
		}
		cnaRow := recordCNARow(origin, af)
		if cnaRow && !listed && exactRowAt(c, af, lit) {
			if t, _ := in.eval(c, af, in.ver, sib); t == Yes {
				listed = true
			}
		}
		if !cnaRow && !nvdOwnRow(origin, af) {
			continue // an ADP's row, or one whose source the caller did not say, states no fix
		}
		for _, fix := range []string{af.LineFix, af.Range.EndExcl} {
			if f := majorMinor(fix); f != nil && *f == *train {
				if o, ok := compareBound(fix, in.ver); ok && o > 0 {
					if b, ok := compareBound(fix, highest); highest == "" || ok && b > 0 {
						highest = fix
					}
				}
			}
		}
	}
	if !listed || highest == "" {
		return "", false
	}
	if p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE); ok && p.Scheme != "" {
		return "", false
	}
	return highest, true
}

// cnaExactFixOf is the fix a finding cnaExactDecided opened names: the release of the line a CNA container row lists exactly (the
// within decide found the version at) and cnaExactFix's fix of it; ok is false for any other pair.
func cnaExactFixOf(s Software, in swInfo, v Vuln, key []identity) (string, bool) {
	origin := v.rangeOrigin()
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || !af.CNARow {
			continue
		}
		lit := af.Range.StartIncl
		if af.Range.IsZero() {
			lit, _ = c.Version.Literal()
		}
		if lit == "" || !exactRowAt(c, af, lit) {
			continue
		}
		if fix, ok := cnaExactFix(s, in, v, origin, key, VersionRange{StartIncl: lit, EndIncl: lit}); ok {
			return fix, true
		}
	}
	return "", false
}

// recordCNARow says row af of a CVE whose rows are origin's (Vuln.rangeOrigin) is the CVE record's CNA container's (CNARow) and is read
// as the record's: the record's rows decide the CVE (origin is the CNA's), or the row is read beside NVD's (AffectedOnly, VendorList).
func recordCNARow(origin string, af Affected) bool {
	return af.CNARow && !af.Lost && (origin == RangeCNA || af.AffectedOnly || af.VendorList)
}

// nvdOwnRow says row af of a CVE whose rows are origin's is NVD's own: NVD's rows decide it and the row is not a CVE record row read
// beside them.
func nvdOwnRow(origin string, af Affected) bool {
	return origin == RangeNVD && !af.CNARow && !af.AffectedOnly && !af.VendorList && !af.Lost
}

// exactRowAt says row af (parsed c) is one release, lit, with no update pinned and no network OS's notation: a CPE of that version and
// no range, or a range from the release to itself.
func exactRowAt(c CPE, af Affected, lit string) bool {
	if c.Update.Kind != Any || osScheme(c) != "" {
		return false
	}
	r := af.Range
	if r.IsZero() {
		v, ok := c.Version.Literal()
		return ok && c.Version.Kind == Value && v == lit
	}
	return c.Version.Kind == Any && r.StartIncl == lit && r.EndIncl == lit && r.StartExcl == "" && r.EndExcl == ""
}
