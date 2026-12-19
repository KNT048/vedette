package findings

import (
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

// notedEval decides row c (range r) for version ver in the notation that claims them (notedScheme): Yes inside, No outside, Unknown when
// the version or a bound is not read in it or is not ordered against the other (a region, a missing build). ok is false when no notation
// claims them.
func notedEval(c CPE, r VersionRange, ver string) (t Tri, within VersionRange, ok bool) {
	sc, ok := notedScheme(c, r, ver)
	if !ok {
		return Unknown, r, false
	}
	v, okV := sc.Parse(ver)
	if !okV {
		return Unknown, r, true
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
			return Unknown, r, true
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
	unknown := false
	inside := func(bound string, start bool, holds func(int) bool) bool {
		if bound == "" || start && zeroStart(bound) {
			return true
		}
		b, okB := sc.Parse(bound)
		if !okB {
			unknown = true
			return true
		}
		if start && b.Partial && !v.Partial { // a start written without its build is the release's first build: every build is from it
			b.Build, b.Partial = []int{-1}, false
		}
		o, known := sc.Order(v, b)
		if !known {
			unknown = true
			return true
		}
		return holds(o)
	}
	if !inside(r.StartIncl, true, func(o int) bool { return o >= 0 }) || !inside(r.StartExcl, true, func(o int) bool { return o > 0 }) ||
		!inside(r.EndIncl, false, func(o int) bool { return o <= 0 }) || !inside(r.EndExcl, false, func(o int) bool { return o < 0 }) {
		return No, r, true
	}
	if unknown {
		return Unknown, r, true
	}
	return Yes, r, true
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
