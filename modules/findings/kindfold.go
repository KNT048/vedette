package findings

import (
	"fmt"
	"slices"

	"github.com/knt048/vedette/core/productid"
)

// A kind word does not split one product. NVD writes many products both with and without a trailing "firmware", "hardware" or "software"
// (HPE's iLO 4 firmware is "integrated_lights-out_4_firmware" until 2019 and "integrated_lights-out_4" from 2020 on), and a device's
// line carries whichever spelling its source wrote. Every line is also known by each of its names without the kind word (identity.fold),
// for every maker alike: the match scope keeps a catalogue row under either spelling (MatchScope.keep), and the matcher reads a row
// that only such a name reaches as the line's own (owns, entryFor), with three guards: a hardware row is never the line's (NVD's
// "firmware o: vulnerable, hardware h: not" pairs, and its older style with a vulnerable h row); a row that states every version says
// nothing (no finding from a name alone); and a row whose bounds are in another notation than the line's version is not read
// (otherNotation), which also keeps the closing gate from proving anything beside it (rangeProofs). A row read is read exactly like a
// row of the line's own name, so what opened a finding also closes it once the version leaves the range.

// withFold adds the kind fold of vendor and product (normalised) to ids, once: it names the product's other spellings, never the product
// itself (a CPE's own name is read with its part, CPE.SameProduct).
func withFold(ids []identity, vendor, product string) []identity {
	f := identity{vendor: vendor, product: productid.WithoutKind(product), fold: true, from: product}
	if !f.ok() || slices.Contains(ids, f) {
		return ids
	}
	return append(ids, f)
}

// foldRead is how a row that only a kind fold of the line's names reaches is read.
type foldRead uint8

const (
	foldNone   foldRead = iota // no kind fold reaches the row, or another name of the line does
	foldApart                  // a hardware row, or one that names every version: not the line's (it says nothing)
	foldUnread                 // a bound in another notation than the line's version: it may be about the line, nothing more is known
	foldOwn                    // read as a row of the line's own name
)

// ownsNamed is appliesTo of row af (parsed c) for the line's own names, and a row only a kind fold names as foldReach reads it.
func (in swInfo) ownsNamed(c CPE, af Affected) (own, known bool) {
	own, known = appliesTo(c, in.cpe, in.hasCPE, in.ids)
	if own {
		return own, known
	}
	switch in.foldReach(c, af) {
	case foldOwn:
		return true, true
	case foldUnread:
		return false, false
	}
	return own, known
}

// foldRow is foldReach of a row no other name of the line reaches (foldNone when one does): the closing gate's check for a row it cannot read.
func (in swInfo) foldRow(c CPE, af Affected) foldRead {
	if own, _ := appliesTo(c, in.cpe, in.hasCPE, in.ids); own {
		return foldNone
	}
	return in.foldReach(c, af)
}

// foldReach reads row af (parsed c) when a kind fold of the line's names reaches it, for a row no other name of the line reaches.
func (in swInfo) foldReach(c CPE, af Affected) foldRead {
	cv, cp, ok := c.normNames()
	if !ok || !slices.ContainsFunc(in.ids, func(i identity) bool { return i.fold && i.matches(cv, cp) }) {
		return foldNone
	}
	if partIs(c.Part, "h") || in.hasCPE && partIs(in.cpe.Part, "h") || !boundedRow(c, af) {
		return foldApart
	}
	if otherNotation(c, af, in.ver) {
		return foldUnread
	}
	return foldOwn
}

// partIs says a CPE's part is the literal p ("h", "o", "a").
func partIs(a Attr, p string) bool {
	v, ok := a.Literal()
	return ok && v == p
}

// boundedRow says row af (parsed c) states a bound or one exact version: a start of 0 (zeroStart) bounds nothing.
func boundedRow(c CPE, af Affected) bool {
	r := af.Range
	if r.IsZero() {
		_, ok := c.Version.Literal()
		return c.Version.Kind == Value && ok
	}
	for i, b := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if b != "" && (i >= 2 || !zeroStart(b)) {
			return true
		}
	}
	return false
}

// foldNote is the sentence a finding adds when only a kind fold of the line's names reaches v's rows (no row names the line's own
// product): how NVD writes the product, so the reader sees why the line and the CVE meet. "" otherwise.
func foldNote(in swInfo, v Vuln) string {
	named := ""
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		if own, _ := appliesTo(c, in.cpe, in.hasCPE, in.ids); own {
			return ""
		}
		if named == "" && in.foldReach(c, af) == foldOwn {
			vn, _ := c.Vendor.Literal()
			pn, _ := c.Product.Literal()
			named = vn + ":" + pn
		}
	}
	if named == "" {
		return ""
	}
	return fmt.Sprintf("NVD writes this product as %s; Vedette reads a product name with or without a trailing \"firmware\", \"hardware\" or \"software\" as one product.", clean(named))
}
