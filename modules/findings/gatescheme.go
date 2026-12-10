package findings

import (
	"slices"

	"github.com/knt048/vedette/core/versionscheme"
)

// shadowScheme is a "not affected" of the vendor's rows read in the product's version scheme (schemeJudge, sr) as the closing gate
// reads it: in the vendor's notation (its core/versionscheme name), with the version on the release train the scheme places it in.
//   - Each affected span the verdict weighed is an affected statement: the spans that end in the version's own train, else every span
//     (versionscheme.Judge), and each model-limited span alone.
//   - A span of the version's train that ends at or before it states the train's fix (an excluded end; an included end is the last
//     affected release, which only a CVE record may state as a fix), on that train, up to the next span's start in the train.
//   - When every row is the vendor's own record stating every version it does not list unaffected, the record states every other
//     version unaffected, and so the releases older than where its ranges start.
//   - A range the vendor's own record states unaffected states those releases.
//
// A fix or an unaffected release is read from NVD's rows and the vendor's own record only: a third party's rows (an ADP's, another
// CNA's) state the versions it looked at. A verdict that the product is affected only on other hardware rests on the shape of the
// device's model name: nothing is proved (hardware_unproved) unless the model is one the device stated in Vedette's own SNMP answer for
// Junos OS (schemeRead.hardware): then the vendor's record of other hardware is an other_hardware proof, which the gate refuses for an
// exploited CVE. A version or a bound the notation
// does not write back as the same release is no statement (version_unreadable).
// A row of the vendor's the reader could not keep (an affected entry or version feeds left out of the record, or a bound the scheme
// does not read: statements.unread) blocks: the rows read are not the vendor's whole word (row_unread), unless every such row is about
// another release line than the version's (unreadMayCover).
func shadowScheme(v Vuln, in swInfo, sr schemeRead) *gateShadow {
	g := &gateShadow{producer: prodSchemeFixed}
	switch {
	case len(sr.elsewhere) > 0:
		g.producer = prodSchemeElsewhere
		product := ownProduct(in)
		if sr.hardware == "" || product.zero() { // a model no source the gate takes states (only the device's own SNMP answer does)
			g.stop = CauseHardwareUnproved
			return g
		}
		// the vendor's own record states the product affected on that hardware only, every other version unaffected: not affected on
		// any other hardware (the device's model is placed against it by its shape: PlatformSet.contains)
		g.products = []ProductRef{product}
		g.proofs = []Proof{{Kind: ProofOtherHardware, CVE: v.CVE, Says: SaysNotAffected, Producer: prodSchemeElsewhere,
			Src:   ProofSource{Format: FormatCVE5, Publisher: cmpOr(sr.origin, RangeCNA), OwnCNA: true, DefaultUnaffected: true},
			Scope: Scope{Product: product, Origin: OriginSet{Upstream: true}, Versions: VersionSet{Every: true}, Platform: PlatformSet{Hardware: sr.elsewhere, Except: true}},
			Note:  "The vendor's own CVE record lists the product as affected only on other hardware than the model the device states to Vedette's SNMP read."}}
		return g
	case sr.before != nil:
		g.producer = prodSchemeBefore
	case sr.stated:
		g.producer = prodSchemeStated
	}
	if unreadMayCover(sr.st.unreadLines, sr.installed) { // a row the reader could not keep may cover the version
		g.blockers = []Blocker{{CVE: v.CVE, Cause: CauseRowUnread, Producer: g.producer}}
	}
	product := ownProduct(in)
	if !product.zero() {
		g.products = []ProductRef{product}
	}
	sc, installed := sr.scheme, sr.installed
	if sc == nil {
		g.stop = CauseVersionUnreadable
		return g
	}
	ver, ok := vendorText(sc, installed)
	if !ok {
		g.stop = CauseVersionUnreadable
		return g
	}
	g.ver, g.scheme, g.line = ver, sc.Name, installed.Train
	proofs, ok := schemeProofs(v, sr, product, sc, g.producer)
	if !ok {
		g.stop = CauseVersionUnreadable
		return g
	}
	g.proofs = proofs
	return g
}

// schemeProofs are the statements shadowScheme reads from the rows of sr (see there); false when a bound it needs does not write back
// in the notation.
func schemeProofs(v Vuln, sr schemeRead, product ProductRef, sc *versionscheme.Scheme, producer string) ([]Proof, bool) {
	installed, st := sr.installed, sr.st
	scheme := sc.Name
	unreadable := false
	text := func(x *versionscheme.Version) string {
		if x == nil {
			return ""
		}
		t, ok := vendorText(sc, *x)
		unreadable = unreadable || !ok
		return t
	}
	spanOf := func(sp versionscheme.Span) Span {
		return Span{From: text(sp.Start), To: text(sp.End), ToIncl: sp.End != nil && sp.EndIncl}
	}
	base := Scope{Product: product, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true}}
	statement := func(k ProofKind, says Says, src ProofSource, vs VersionSet) Proof {
		sc := base
		sc.Versions = vs
		return Proof{Kind: k, CVE: v.CVE, Says: says, Src: src, Scope: sc, Producer: producer}
	}
	inTrain := func(x *versionscheme.Version) bool {
		return x != nil && !x.LineStart && x.Variant == installed.Variant && x.Train == installed.Train
	}
	// the affected spans the verdict weighed: those ending in the version's train decide it alone (Judge), and each model-limited one
	trained := slices.ContainsFunc(sr.spans, func(sp versionscheme.Span) bool { return inTrain(sp.End) })
	var out []Proof
	for i, sp := range sr.spans {
		if trained && !inTrain(sp.End) || i >= len(sr.spanRows) {
			continue
		}
		out = append(out, statement(ProofFixedAt, SaysAffected, rowSource(sr.spanRows[i]), VersionSet{Scheme: scheme, Ranges: []Span{spanOf(sp)}}))
	}
	for i, sp := range st.models {
		out = append(out, statement(ProofFixedAt, SaysAffected, rowSource(st.modelRows[i]), VersionSet{Scheme: scheme, Ranges: []Span{spanOf(sp)}}))
	}
	// the fixes of the version's train, each up to the next start in the train
	all := slices.Concat(sr.spans, st.models)
	allRows := slices.Concat(sr.spanRows, st.modelRows)
	for i, sp := range all {
		if !inTrain(sp.End) || oneRelease(sp) || i >= len(allRows) {
			continue
		}
		if c, ok := versionscheme.Compare(*sp.End, installed); !ok || c > 0 {
			continue
		}
		src, ok := fixSource(allRows[i])
		if !ok {
			continue
		}
		var next *versionscheme.Version
		for _, o := range all {
			if !inTrain(o.Start) {
				continue
			}
			if c, ok := versionscheme.Compare(*o.Start, *sp.End); !ok || c < 0 || c == 0 && sp.EndIncl {
				continue
			}
			if c, ok := versionscheme.Compare(*o.Start, cmpPtr(next, *o.Start)); next == nil || ok && c < 0 {
				next = o.Start
			}
		}
		fix := statement(ProofFixedAt, SaysNotAffected, src, VersionSet{Scheme: scheme, Lines: []string{installed.Train},
			Ranges: []Span{{From: text(sp.End), FromExcl: sp.EndIncl, To: text(next)}}})
		out = append(out, fix)
	}
	// the vendor's own whole list: every row of the product, the hardware-limited ones included, states the rest unaffected
	every := slices.Concat(sr.spanRows, st.modelRows, st.elsewhereRows)
	told := len(every) > 0 && !st.unread && !st.dropped && !st.listedOnly && !slices.ContainsFunc(every, func(r SchemedRange) bool { return !r.Complete })
	if told {
		src := ProofSource{Format: FormatCVE5, Publisher: RangeCNA, OwnCNA: true, DefaultUnaffected: true}
		listed := VersionSet{Scheme: scheme, AllExceptListed: true}
		for _, r := range every {
			listed.Ranges = append(listed.Ranges, spanOf(r.Span))
		}
		out = append(out, statement(ProofStatedUnaffected, SaysNotAffected, src, listed))
	}
	if sr.before != nil { // older than where every range starts: the format's word only where the record states the rest unaffected
		src := rowSource(SchemedRange{Origin: sr.origin})
		if told {
			src = ProofSource{Format: FormatCVE5, Publisher: RangeCNA, OwnCNA: true, DefaultUnaffected: true}
		}
		out = append(out, statement(ProofBeforeIntroduced, SaysNotAffected, src, VersionSet{Scheme: scheme, Ranges: []Span{{To: text(sr.before)}}}))
	}
	for _, r := range st.unaffectedRows { // the ranges the vendor's own record states unaffected
		if r.Origin != RangeCNA || !r.VendorCNA {
			continue
		}
		out = append(out, statement(ProofStatedUnaffected, SaysNotAffected, rowSource(r), VersionSet{Scheme: scheme, Ranges: []Span{spanOf(r.Span)}}))
	}
	if unreadable {
		return nil, false
	}
	return out, true
}

// unreadMayCover says an unread row of the vendor's may cover installed: one whose line is not known, or one about installed's own
// release line (same numbers, same variant).
func unreadMayCover(lines []*versionscheme.Version, installed versionscheme.Version) bool {
	return slices.ContainsFunc(lines, func(l *versionscheme.Version) bool {
		return l == nil || l.Variant == installed.Variant && slices.Equal(l.Line, installed.Line)
	})
}

// rowSource is the source of a vendor's row as the gate reads it: NVD's configurations, or a CVE record (the vendor's own when its CNA
// wrote it).
func rowSource(r SchemedRange) ProofSource {
	if r.Origin == RangeNVD || r.Origin == "" {
		return ProofSource{Format: FormatNVDCPE, Publisher: RangeNVD}
	}
	return ProofSource{Format: FormatCVE5, Publisher: r.Origin, OwnCNA: r.Origin == RangeCNA && r.VendorCNA}
}

// fixSource is the source of a row's fix: NVD's rows or the vendor's own record; false for a third party's record.
func fixSource(r SchemedRange) (ProofSource, bool) {
	src := rowSource(r)
	return src, src.Format == FormatNVDCPE || src.OwnCNA
}

func cmpPtr(p *versionscheme.Version, v versionscheme.Version) versionscheme.Version {
	if p == nil {
		return v
	}
	return *p
}
