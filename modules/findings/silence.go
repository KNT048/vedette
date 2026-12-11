package findings

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
)

// What the matcher no longer opens (INV-14 for a distribution's build, INV-14y, INV-14z). Three rules take a pair whose reading would
// open something (a finding, a version item, a question: opens) off the device's lists, as the top scanners report only what an
// authoritative source places in the affected range:
//   - a distribution's own build whose data, fresh and holding rows of the device's release, lists the CVE for no build of that
//     release (distroUnlisted);
//   - an upstream product whose version is later than every version the CVE's rows state affected, a fix of it known to exist
//     (pastAffected);
//   - an exploited CVE whose latest evidence of exploitation is older than EvidenceAge (evidenceAged).
// None of them is a proof. The pair is ruled out with a sentence (Evidence.Summary) and a gate step that states nothing (its stop
// cause names the rule): no question and no finding opens, the coverage counts it undecided under unproved with that cause (M-14), and
// an open finding of the pair is held open by the closing gate with that cause, never closed (M-3a: only gate.go closes on data). A
// person's answer to a question of such a pair still holds: the pair is listed (MatchResult.Silenced) and the match pass keeps the
// answered question (answeredSilenced).

// The gate's producers of the rules (stopShadows): steps that state no proof, each naming its cause.
const (
	prodDistroUnlisted = "distro_unlisted" // the distribution's data lists the CVE for no build of the device's release
	prodPastAffected   = "past_affected"   // the version is later than every version the rows state affected, a fix known
	prodEvidenceAged   = "evidence_aged"   // the latest evidence of exploitation is older than EvidenceAge
)

// silenceCauses are the gate causes of the rules, by producer.
var silenceCauses = map[string]GateCause{prodDistroUnlisted: CauseDistroUnlisted, prodPastAffected: CauseLineAfterFix,
	prodEvidenceAged: CauseEvidenceAged}

// silenceCause says c is the cause of one of the rules: a finding held by it waits for a person, never for later data.
func silenceCause(c GateCause) bool {
	for _, x := range silenceCauses {
		if x == c {
			return true
		}
	}
	return false
}

// silenceStep says g is the gate step of one of the rules: it states nothing, and an open finding of its pair is held with its cause.
func silenceStep(g *gateShadow) bool {
	return g != nil && silenceCauses[g.producer] != ""
}

// EvidenceAge is how old the latest evidence of exploitation of a CVE may be for the matcher to compare it (INV-14z): ten years from
// the evidence's own date (Vuln.EvidenceAt). A CVE on no exploited list and with no public exploit keeps the reporting window's 12
// months (feeds INV-34, M-15).
const EvidenceAge = 10

// evidenceAged says the latest evidence that v is exploited (or exploitable: a public exploit), by its own date, is older than
// EvidenceAge years at now. A CVE with no dated evidence is never aged.
func evidenceAged(v Vuln, now time.Time) bool {
	return !v.EvidenceAt.IsZero() && v.EvidenceAt.Before(now.AddDate(-EvidenceAge, 0, 0))
}

// quieted is m, out ruled out by the first rule that applies to the reading (s, in) of v on device a, when that reading would open
// something; ok is false when no rule applies or the reading opens nothing. keyed: the exploited list's key reaches the row; named:
// NVD's list may name it; held: the chosen product's range holds a version of another numbering (aiGuard). The rules' own facts are
// read first (most pairs fail them at once); whether the reading opens something only for a pair a rule takes.
func quieted(a Asset, s Software, in swInfo, v Vuln, keyed, named, held bool, m Match, out outcome, now time.Time) (Match, bool) {
	if s.Guess || out == outNotAffected || out == outSaid {
		return m, false // a proof or a person's word decides: a proof still closes
	}
	var producer, note string
	if evidenceAged(v, now) {
		producer = prodEvidenceAged
		note = fmt.Sprintf("The latest evidence that %s is exploited dates from %s, more than %d years ago, so Vedette no longer opens a "+
			"finding or a question for it on %s.", v.CVE, orgtime.CalendarDay(v.EvidenceAt), EvidenceAge, withVersion(s.Display, in.ver))
	} else if n, ok := distroUnlisted(a, s, in, v); ok {
		producer, note = prodDistroUnlisted, n
	} else if n, ok := pastAffected(a, s, in, v, keyed, m, out); ok {
		producer, note = prodPastAffected, n
	} else {
		return m, false
	}
	if !opens(a, s, in, v, keyed, named, held, m, out) {
		return m, false
	}
	return silencedMatch(s, in, v, producer, note, now), true
}

// silencedMatch is the ruled-out reading of a rule: its sentence, and the gate step that states nothing but names the rule's cause.
func silencedMatch(s Software, in swInfo, v Vuln, producer, note string, now time.Time) Match {
	return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now},
		silenced: producer, gate: shadowStop(in, producer)}
}

// opens says the reading m, out of v on the row would open something on the device's lists: a finding (any match, the product-only ones
// the name-only and age rules list as could-not-be-checked included), a version item, a question (a platform question, a row
// uncheckedRow or askRow lists, a release line the rows do not list, the chosen product's numbering). A proof, a person's word, a
// reading that waits for the distribution's data and one already ruled out with a sentence open nothing.
func opens(a Asset, s Software, in swInfo, v Vuln, keyed, named, held bool, m Match, out outcome) bool {
	switch out {
	case outMatch, outQuestion, outNeedVersion:
		return true
	case outNotAffected, outSaid:
		return false
	case outRuledOut:
		if m.waits || m.Evidence.Summary != "" || m.gate != nil && m.gate.named != "" {
			return false
		}
		_, ok := uncheckedRow(a, s, in, v, named, m, out)
		return ok
	}
	if held && !m.lineUnlisted {
		return true
	}
	if !named && !keyed && !m.lineUnlisted {
		return false
	}
	if _, ok := uncheckedRow(a, s, in, v, named, m, out); ok || m.lineUnlisted {
		return ok
	}
	_, _, ok := askRow(a, s, in, v, keyed, named)
	return ok
}

// distroUnlisted is the sentence that rules out a distribution's own build whose data never lists the CVE for the device's release
// (INV-14), ok false when the rule does not apply. Ubuntu and Debian track a CVE for every release it affects (Ubuntu closes a CVE
// before a later release exists and never adds it), and Grype and Trivy report a distribution's package by its data alone. It applies
// to a package Ubuntu or Debian built for the device's release (distroDecides, not a build left from another release:
// otherReleaseBuild), whose data on the box is not waiting (distroWaits), when that
// distribution's data is fresh and holds rows of the release (Vuln.DistroFresh), and its rows of the CVE are about no build of the
// package in that release: none at all (distro_not_listed), the package in other releases only (distro_other_releases), or other
// packages in the release while this package is listed in another release (OpenSSH, listed in 14.04 to 24.04, beside libssh2 only in
// 26.04). Other packages alone (a binary or flavour named apart, a vendored copy) and a triage keep the pair asked (distroSilence).
func distroUnlisted(a Asset, s Software, in swInfo, v Vuln) (string, bool) {
	d := in.pkgDistro
	if d == nil || d.fixedOnly || d.silenceAsks || d.anyRelease || in.pkgRel == "" || !distroDecides(in, v) ||
		otherReleaseBuild(d.id, in.pkgRel, in.pkgVer) {
		return "", false
	}
	rels, fresh := v.DistroFresh[d.id]
	if _, held := slices.BinarySearch(rels, in.pkgRel); !fresh || !held {
		return "", false
	}
	if _, wait := distroWaits(in, v); wait {
		return "", false
	}
	pkg := d.source(in.pkgSrc)
	var listed, sameRelease, samePkg bool
	for _, f := range v.Distro {
		if f.Distro != d.id {
			continue
		}
		listed = true
		switch {
		case f.Release == in.pkgRel && f.Package == pkg:
			return "", false // a row of the package in the release (being triaged, about another build): it decides or waits
		case f.Release == in.pkgRel:
			sameRelease = true
		case f.Package == pkg:
			samePkg = true
		}
	}
	also := ""
	switch {
	case samePkg:
		also = fmt.Sprintf(" (it lists %s in other releases only)", pkg)
	case sameRelease, listed:
		return "", false // other packages only: this package may be listed under another name
	}
	return fmt.Sprintf("The %s security data Vedette keeps has no entry for %s on %s %s%s; %s tracks a CVE for every release it "+
		"affects, so its build of %s %s on %s is not matched.", d.name, v.CVE, d.name, in.pkgRel, also, d.name, pkg, clean(in.pkgVer),
		clean(a.Name)), true
}

// pastAffected is the sentence that rules out an upstream product's version later than every version the CVE states affected, a fix of
// it known to exist (INV-14y), ok false when the rule does not apply. Once a vendor has shipped a fix, a release past every affected
// version it states is not one the CVE names (a release line first released after the fix contains it), whatever the CVE: Java 8
// Update 491 past rows of Java 1.4.2, 5 and 6; ESXi 8.0.3 past 6.0, 6.5 and 6.7. Not for a distribution's build (distroUnlisted and
// the distribution's data decide those), a pre-release channel's build or a version that is not a plain release (notPlainRelease), a
// version the match does not compare with the CVE (read from the network, for a CVE on no exploited list: offListReading), a Windows
// release (its monthly builds are Microsoft's release data's to judge: windowsDecide), a reading the vendor's rows in its notation
// judge (schemeNames), an entry with a row that does not read, nor a match with version evidence or a question about the platform.
func pastAffected(a Asset, s Software, in swInfo, v Vuln, keyed bool, m Match, out outcome) (string, bool) {
	switch {
	case out == outMatch && versionBacked(m), out == outQuestion, out == outNeedVersion:
		return "", false
	case in.pkgBuilt() || distroBuilt(in) || in.channel != "" || !in.given || !versionKnown(in.ver) || notPlainRelease(in.ver):
		return "", false
	case !v.listed() && !trustedReading(s):
		return "", false
	}
	if _, win := winDevice(in); win {
		return "", false
	}
	if slices.ContainsFunc(v.Affected, unreadRow) {
		return "", false // a row that does not read may be this product's: the matcher caps its answer at unknown too
	}
	own := rowEntries(s, in, v)
	bounds, ok := pastEveryAffected(own, in.ver)
	if !ok {
		return "", false
	}
	how, ok := fixKnown(v, own, keyed)
	if !ok || schemeNames(a, s, in, v) {
		return "", false
	}
	return fmt.Sprintf("%s is later than every version %s lists as affected (%s), and %s, so it is not matched.",
		withVersion(s.Display, in.ver), v.CVE, strings.Join(bounds, ", "), how), true
}

// unreadRow says a row of an entry does not read as a product: its CPE does not parse, or its vendor or product is no literal name (any
// vendor, a wildcard).
func unreadRow(af Affected) bool {
	c, err := af.cpe()
	if err != nil {
		return true
	}
	_, okV := c.Vendor.Literal()
	_, okP := c.Product.Literal()
	return !okV || !okP
}

// pastEveryAffected says ver is later than every version own (the rows that name the line, rowEntries) states affected, in the
// product's version scheme (laterThan: Java's "1.6.0 update 18" is line 6, a SQL Server release name its major, every other product
// its leading release numbers, never a raw string), and the bounds it is past, as the rows write them. Every row must have an upper
// bound: the fix a partial record states above it (LineFix: it bounds the row, since nothing says what lies between the row's end and
// the fix), one exact version, or an end (excluded, a fix, or included). A row with
// every version or none ("*", "-"), a range with no end, a row that does not read or one the record reader lost (Affected.Lost) decides
// nothing, and neither does a version on or before a listed bound (between two listed lines, inside a listed train). A row limited to
// an edition, a language, a platform or hardware (an ESR edition, x64 only) is about part of the product only: its bound says nothing of
// the rest, so it decides nothing either.
func pastEveryAffected(own []Affected, ver string) ([]string, bool) {
	if len(own) == 0 {
		return nil, false
	}
	var bounds []string
	for _, af := range own {
		c, err := af.cpe()
		if err != nil || af.Lost || slices.ContainsFunc([]Attr{c.Edition, c.Language, c.SWEdition, c.TargetSW, c.TargetHW, c.Other},
			func(x Attr) bool { _, lit := x.Literal(); return lit }) {
			return nil, false
		}
		var bound string
		switch r := af.Range; {
		case af.LineFix != "": // the record states the fix above the row: nothing says what is between its end and the fix
			bound = "fixed in " + af.LineFix
			if !laterThan(c, af.LineFix, ver) && !atFix(af.LineFix, ver) {
				return nil, false
			}
		case r.IsZero():
			lit, ok := c.Version.Literal()
			if !ok || isPlaceholder(lit) {
				return nil, false
			}
			bound = lit
			if u, ok := c.Update.Literal(); ok && u != "" && u != "*" && u != "-" {
				bound += " " + u
			}
			if !laterThan(c, lit, ver) {
				return nil, false
			}
		case r.EndExcl != "":
			bound = "before " + r.EndExcl
			if !laterThan(c, r.EndExcl, ver) && !atFix(r.EndExcl, ver) {
				return nil, false
			}
		case r.EndIncl != "":
			bound = "up to " + r.EndIncl
			if !laterThan(c, r.EndIncl, ver) {
				return nil, false
			}
		default:
			return nil, false
		}
		if !slices.Contains(bounds, bound) {
			bounds = append(bounds, bound)
		}
	}
	return bounds, true
}

// atFix says ver is the fixed release fix itself as both write their release numbers ("2.4.59" and "2.4.59"): at a fix is past
// every version before it. Only plain release numbers on both sides.
func atFix(fix, ver string) bool {
	f, okF := leadingRelease(fix)
	r, okR := leadingRelease(ver)
	return okF && okR && plainNumeric(fix) && plainNumeric(ver) && slices.Equal(f, r)
}

// rangeFix says the rows own state a fix above every version they state affected: an excluded end, or the fix a record states above a
// row (LineFix), above every last affected release another row names (an included end, one exact version). A fix below a later
// affected release did not hold, and the rows state none after it (4.8.0 fixed, 4.8.2 to 4.8.4 affected again).
func rangeFix(own []Affected) bool {
	var fixes, last []string
	for _, af := range own {
		switch r := af.Range; {
		case af.LineFix != "":
			fixes = append(fixes, af.LineFix)
		case r.EndExcl != "":
			fixes = append(fixes, r.EndExcl)
		case r.EndIncl != "":
			last = append(last, r.EndIncl)
		case r.IsZero():
			if c, err := af.cpe(); err == nil {
				if lit, ok := c.Version.Literal(); ok {
					last = append(last, lit)
				}
			}
		}
	}
	if len(fixes) == 0 {
		return false
	}
	for _, b := range last {
		if !slices.ContainsFunc(fixes, func(f string) bool { o, ok := compareBound(b, f); return ok && o < 0 }) {
			return false
		}
	}
	return true
}

// applyUpdatesRE is the exploited lists' required action that tells to apply the vendor's updates (CISA's "Apply updates per vendor
// instructions."): the vendor shipped a fix.
var applyUpdatesRE = regexp.MustCompile(`(?i)^\s*apply updates per vendor instructions`)

// fixKnown says some source states that a fix of the line's product exists for v, and how, for the sentence: the rows of the product (own:
// the rows that name the line) state a fix above every version they state affected (rangeFix), the product's own complete list states
// every other version unaffected (VendorList of the vendor's own record), the feeds' fix bounds name the product (Vuln.FixBounds), a
// reference of a record the product's own vendor assigned is tagged patch, vendor advisory or release notes (Vuln.FixRefs with
// Affected.VendorCNA), or the exploited list's entry whose key reaches the row tells to apply the vendor's updates
// (Vuln.RequiredAction, keyed). Every such statement reads here, so a new source of fixes (a GitHub or OSV advisory's patched
// release, a vendor's CSAF) is one more case. A third party's record with no fix (MITRE's "up to (including) 8.0.1", references to
// an exploit and a third party's advisory) states none.
func fixKnown(v Vuln, own []Affected, keyed bool) (string, bool) {
	if rangeFix(own) {
		return "the CVE's data names the release that fixes it", true
	}
	if slices.ContainsFunc(own, func(af Affected) bool { return af.VendorList && af.VendorCNA }) {
		return "the vendor's own record states every version it does not list unaffected", true
	}
	for _, b := range v.FixBounds {
		for _, af := range own {
			if c, err := af.cpe(); err == nil {
				vn, _ := c.Vendor.Literal()
				pn, _ := c.Product.Literal()
				if b.Product.same(ProductRef{Vendor: vn, Product: pn}) {
					return "the CVE's data names the release that fixes it", true
				}
			}
		}
	}
	if v.FixRefs && slices.ContainsFunc(own, func(af Affected) bool { return af.VendorCNA }) {
		return "the vendor's own CVE record links its fix (a patch, an advisory or release notes)", true
	}
	if keyed && applyUpdatesRE.MatchString(v.RequiredAction) {
		return fmt.Sprintf("%s tells to apply the vendor's updates", v.listName()), true
	}
	return "", false
}

// answeredSilenced is the stored questions of device assetID that a person answered for a pair of silenced (MatchResult.Silenced: the
// rules of what the match no longer opens ruled it out) at its version (answeredFor), that qs does not ask about already: the match
// pass keeps each as it is stored, so replaceQuestions keeps the row, its answer and its note, and checkedDetections reads the answer
// as for any question (a "not affected" ends the finding a reading of the line opened, as that person's). Read only when a pair was ruled out.
func answeredSilenced(ctx context.Context, tx *sql.Tx, assetID string, silenced []Unchecked, qs []Question) ([]Question, error) {
	if len(silenced) == 0 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+questionColumns+` FROM fnd_question WHERE asset_id = ? AND answer IS NOT NULL`, assetID)
	if err != nil {
		return nil, fmt.Errorf("findings: reading answered questions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var old []Question
	for rows.Next() {
		q, _, err := scanQuestionRaw(rows)
		if err != nil {
			return nil, fmt.Errorf("findings: reading answered questions: %w", err)
		}
		old = append(old, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: reading answered questions: %w", err)
	}
	if len(old) == 0 {
		return nil, nil
	}
	asked := map[string]bool{}
	for _, q := range qs {
		asked[lineKey(q.CVE, q.SoftwareID)] = true
	}
	var out []Question
	for _, u := range silenced {
		k := lineKey(u.CVE, storedLine(u.SoftwareID))
		if asked[k] {
			continue
		}
		if was, ok := answeredFor(old, storedLine(u.SoftwareID), u.CVE, u.Version); ok {
			asked[k] = true
			out = append(out, was)
		}
	}
	return out, nil
}

// distroWaitOf is the distribution's build a distro_silent question of row in waits for: the distribution, the device's release and
// the source package as its data names it; nil for a row of no distribution's data, or without its release or source.
func distroWaitOf(in swInfo) *DistroWait {
	d := in.pkgDistro
	if d == nil || in.pkgSrc == "" || in.pkgRel == "" && !d.anyRelease {
		return nil
	}
	return &DistroWait{Distribution: cmpNonEmpty(distroName(in), d.name), Release: in.pkgRel, Package: d.source(in.pkgSrc)}
}
