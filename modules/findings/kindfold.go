package findings

import (
	"fmt"
	"slices"

	"github.com/knt048/vedette/core/productid"
)

// Spelling does not split one product (the loose name, withFold): a maker's legal-form words, a version written after a program's
// name and a kind word are spelling. A kind word does not split one product. NVD writes many products both with and without a trailing "firmware", "hardware" or "software"
// (HPE's iLO 4 firmware is "integrated_lights-out_4_firmware" until 2019 and "integrated_lights-out_4" from 2020 on), and a device's
// line carries whichever spelling its source wrote. Every line is also known by each of its names without the kind word (identity.fold),
// for every maker alike: the match scope keeps a catalogue row under either spelling (MatchScope.keep), and the matcher reads a row
// that only such a name reaches as the line's own (owns, entryFor), with these guards: a hardware row is never the line's (NVD's
// "firmware o: vulnerable, hardware h: not" pairs, and its older style with a vulnerable h row); an installed program never reads a
// firmware or hardware row and a firmware line never reads an application row built for a platform (one stem of one vendor may name an app
// and a device: amazon:kindle and kindle_firmware); a row that states every version says
// nothing (no finding from a name alone); and, except for a program its maker built, a row whose bounds are in another notation than the
// line's version is not read (otherNotation), which also keeps the closing gate from proving anything beside it (rangeProofs). A row read is read exactly like a
// row of the line's own name, so what opened a finding also closes it once the version leaves the range.

// withFold adds the loose name of vendor and product to ids, once: the maker as any list spells it (productid.MakerKey: "Fortinet, Inc."
// and NVD's fortinet are one) and the product's stem (productid.ProductStem: without a version or bitness note written after it, the
// maker's name in front and a trailing kind word). It names the product's other spellings, never the product itself (a CPE's own name
// is read with its part, CPE.SameProduct). Raw names give the best maker key (word boundaries); normalised ones work too.
func withFold(ids []identity, vendor, product string) []identity {
	f := identity{vendor: productid.MakerKey(vendor), product: productid.ProductStem(product, vendor), fold: true, from: productid.NormKey(vendor, product)}
	if !f.ok() || slices.Contains(ids, f) {
		return ids
	}
	return append(ids, f)
}

// foldMatches is identity.matches of a loose name (withFold): the row's vendor and product are another spelling of it.
func (i identity) foldMatches(l *productid.ListedName) bool {
	return l.Maker == i.vendor && l.Stem == i.product && productid.NormKey(l.Vendor, l.Product) != i.from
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

// foldReach reads row af (parsed c) when a kind fold of the line's names, or a further one of them (nameforms.go), reaches it, for a row
// no other name of the line reaches.
func (in swInfo) foldReach(c CPE, af Affected) foldRead {
	l := c.listName()
	if l == nil {
		return foldNone
	}
	folds := slices.ContainsFunc(in.ids, func(i identity) bool { return i.fold && i.foldMatches(l) }) && !in.reviewed.Another(l)
	if !folds && !in.further.reaches(l) {
		return foldNone
	}
	if partIs(c.Part, "h") || in.hasCPE && partIs(in.cpe.Part, "h") || !boundedRow(c, af) {
		return foldApart
	}
	// one vendor's stem may name two products, an app and a device's firmware (amazon:kindle and kindle_firmware, westerndigital:my_cloud
	// and my_cloud_firmware): an installed program never reads a firmware or hardware row, and a firmware line never reads an application
	// row built for a platform (target_sw one system or "-")
	if k := kindOf(l.Product); in.program && (k == "firmware" || k == "hardware") {
		return foldApart
	}
	if in.firmwareLine && partIs(c.Part, "a") && (c.TargetSW.Kind == Value || c.TargetSW.Kind == NA) {
		return foldApart
	}
	// a program has one numbering, whichever way a list writes its name: its versions compare as those of a row of its own name do
	if (!in.program || in.packaged || !in.given) && !in.further.reaches(l) && otherNotation(c, af, in.ver) {
		return foldUnread
	}
	return foldOwn
}

// kindOf is the kind word a normalised product ends in (productid.WithoutKind), "" for none.
func kindOf(p string) string {
	if w := productid.WithoutKind(p); w != p {
		return p[len(w):]
	}
	return ""
}

// programLine says line s (read as in) is a program installed on a computer: the agent read it (or a person corrected the agent's row),
// or its CPE is an application.
func programLine(s Software, in swInfo) bool {
	return s.builtBy() == "agent" || in.hasCPE && partIs(in.cpe.Part, "a")
}

// firmwareLine says line s (read as in) is a device's firmware: its CPE is an operating system, or its name ends in "firmware".
func firmwareLine(s Software, in swInfo) bool {
	if in.hasCPE && partIs(in.cpe.Part, "o") || kindOf(productid.Norm(s.Product)) == "firmware" {
		return true
	}
	if in.hasCPE {
		if _, p, ok := in.cpe.normNames(); ok {
			return kindOf(p) == "firmware"
		}
	}
	return false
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
// product): how NVD writes the product, so the reader sees why the line and the CVE meet. "" otherwise. in is the reading the match
// took: it holds further names only when they opened the finding (readNames).
func foldNote(in swInfo, v Vuln) string {
	if in.further != nil {
		if n := foldNote(in.exact(), v); n != "" {
			return n
		}
	}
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
	if in.further != nil {
		return fmt.Sprintf("The vulnerability data writes this product as %s; Vedette reads both names as one product.", clean(named))
	}
	return fmt.Sprintf("NVD writes this product as %s; Vedette reads one maker's product as one however each list spells it: "+
		"the maker's legal-form words, a version or note after the name, and a trailing \"firmware\", \"hardware\" or \"software\" aside.", clean(named))
}
