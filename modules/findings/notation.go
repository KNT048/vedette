package findings

import (
	"math"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Makers' notations (core/versionscheme notations.go, content/catalog/notations.json): a row's maker writes its releases in a notation the
// generic comparison reads wrongly or not at all (D-Link's build "1.14B06", which it would read as a beta and order before 1.14; Check
// Point's Take; SonicWall's "-24sv"; Tenda's region). When the line's version or one of the row's bounds is written in a notation of the
// row's maker, the pair is ordered only in it, by every reader that orders it: the matcher (evalAffected, before the generic order;
// firmwareRow leaves such a row to it), the closing gate (rangeProofs states the row's versions in the notation's scheme, which compareIn
// reads) and the choice of the fix to name (fixedin). A text the notation does not read, two regions, and a version without its build
// against a build of its release are not ordered: unknown, never "not affected".

// notedScheme is the notation of row c's maker that claims the line's version ver or one of the row's versions (bounds of r, the one
// version c names); ok is false when none does, and the generic comparison orders them.
func notedScheme(c CPE, r VersionRange, ver string) (*versionscheme.Scheme, bool) {
	vn, ok := c.Vendor.Literal()
	if !ok {
		return nil, false
	}
	texts := []string{ver, r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl}
	if lit, ok := c.Version.Literal(); ok {
		texts = append(texts, lit)
	}
	return versionscheme.NotationFor(productid.NormVendor(vn), texts...)
}

// notedReads says the notation of row c's maker that claims the line's version ver or one of the row's versions (notedScheme) reads ver
// and every bound of r (a start of 0 aside), or the one version c names when r is empty: the row is written in the line's notation though
// the two texts' shapes differ (a Brother printer's "1.20" and its CVE record's "1.20(L)"), so it is read, not set aside as another notation's.
func notedReads(c CPE, r VersionRange, ver string) bool {
	sc, ok := notedScheme(c, r, ver)
	if !ok {
		return false
	}
	if _, ok := sc.Parse(ver); !ok {
		return false
	}
	if r.IsZero() {
		lit, ok := c.Version.Literal()
		if c.Version.Kind != Value || !ok {
			return false
		}
		_, ok = sc.Parse(lit)
		return ok
	}
	for i, b := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if b == "" || i < 2 && zeroStart(b) {
			continue
		}
		if _, ok := sc.Bound(b); !ok {
			return false
		}
	}
	return true
}

// notedEval decides row c (range r) for version ver in the notation that claims them (notedScheme): Yes inside, No outside, Unknown when
// a version is not ordered against the other (a region, a missing build). A text the notation does not read ("1.14 B06", a bound
// "9.0.0") leaves the generic comparison's Yes standing, never its No: the notation exists because the generic reading misorders its
// texts, so only a match the generic reading finds is kept (offGrammar). ok is false when no notation claims them.
func notedEval(c CPE, r VersionRange, ver string) (t Tri, within VersionRange, ok bool) {
	sc, ok := notedScheme(c, r, ver)
	if !ok {
		return Unknown, r, false
	}
	v, okV := sc.Parse(ver)
	if !okV {
		return offGrammar(c, r, ver), r, true
	}
	if r.IsZero() {
		if c.Update.Kind != Any && c.Update.Kind != NA {
			return Unknown, r, true // a release pinned to an update the notation does not write
		}
		switch c.Version.Kind {
		case Any:
			return Yes, r, true
		case Value:
		default:
			return Unknown, r, true
		}
		lit, _ := c.Version.Literal()
		b, okB := sc.Parse(lit)
		if !okB {
			return offGrammar(c, r, ver), r, true
		}
		o, known := sc.Order(v, b)
		switch {
		case !known:
			return Unknown, r, true
		case o == 0:
			return Yes, VersionRange{StartIncl: lit, EndIncl: lit}, true
		}
		return No, r, true
	}
	if c.Version.Kind != Any {
		return Unknown, r, true // a range next to a concrete version: contradictory data
	}
	unknown, unread := false, false
	inside := func(bound string, start, incl bool, holds func(int) bool) bool {
		if bound == "" || start && zeroStart(bound) {
			return true
		}
		b, okB := sc.Parse(bound)
		if !okB {
			unknown, unread = true, true
			return true
		}
		switch { // a bound written without its build: an included start is the release's first build, an included end its last
		case !b.Partial || v.Partial || !incl:
		case start:
			b.Build, b.Partial = []int{-1}, false
		default:
			b.Build, b.Partial = []int{math.MaxInt}, false
		}
		o, known := sc.Order(v, b)
		if !known {
			unknown = true
			return true
		}
		return holds(o)
	}
	if !inside(r.StartIncl, true, true, func(o int) bool { return o >= 0 }) || !inside(r.StartExcl, true, false, func(o int) bool { return o > 0 }) ||
		!inside(r.EndIncl, false, true, func(o int) bool { return o <= 0 }) || !inside(r.EndExcl, false, false, func(o int) bool { return o < 0 }) {
		return No, r, true
	}
	switch {
	case unread:
		return offGrammar(c, r, ver), r, true
	case unknown:
		return Unknown, r, true
	}
	return Yes, r, true
}

// offGrammar decides row c (range r) for ver when its maker's notation does not read one of their texts: the generic comparison's Yes
// (evalAffected's reading of a range, or the one version the row names), else Unknown.
func offGrammar(c CPE, r VersionRange, ver string) Tri {
	if c.Update.Kind != Any || !versionKnown(ver) {
		return Unknown
	}
	if r.IsZero() {
		if c.Version.Kind == Any {
			return Yes
		}
		lit, ok := c.Version.Literal()
		if c.Version.Kind != Value || !ok {
			return Unknown
		}
		if sameVersionText(lit, ver) {
			return Yes
		}
		r = VersionRange{StartIncl: lit, EndIncl: lit}
	} else if c.Version.Kind != Any {
		return Unknown
	}
	if schemeClash(r, ver) || r.Contains(ver) != Yes {
		return Unknown
	}
	return Yes
}

// notedOrder orders a and b in the notation of vendor that claims one of them; claimed is false when none does (the generic order then
// applies), ok false when they are not ordered in it.
func notedOrder(vendor, a, b string) (c int, ok, claimed bool) {
	sc, claimed := versionscheme.NotationFor(productid.NormVendor(vendor), a, b)
	if !claimed {
		return 0, false, false
	}
	c, ok = sc.OrderTexts(a, b)
	return c, ok, true
}

// notedRowOrder orders a and b, versions of row c's product: in the notation of c's maker that claims one of them, else as the generic
// comparison does (compareBound).
func notedRowOrder(c CPE, a, b string) (int, bool) {
	if vn, ok := c.Vendor.Literal(); ok {
		if o, known, claimed := notedOrder(vn, a, b); claimed {
			return o, known
		}
	}
	return compareBound(a, b)
}
