package findings

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/rpmver"
)

// What the matcher no longer opens (INV-14 for a distribution's build, INV-14e, INV-14y, INV-14z). These rules take a pair whose reading would
// open something (a finding, a version item, a question: opens) off the device's lists, as the top scanners report only what an
// authoritative source places in the affected range:
//   - a distribution's own build whose data, fresh and holding rows of the device's release, lists the CVE for no build of that
//     release (distroUnlisted);
//   - an upstream product whose version is later than every version the CVE's rows state affected, a fix of it known to exist
//     (pastAffected);
//   - an exploited CVE whose latest evidence of exploitation is older than EvidenceAge (evidenceAged);
//   - an ESR build of Firefox or Thunderbird whose line the maker's own record names no fix of, though it still released it (esrUnnamed).
// None of them is a proof. The pair is ruled out with a sentence (Evidence.Summary) and a gate step that states nothing (its stop
// cause names the rule): no question and no finding opens, the coverage counts it undecided under unproved with that cause (M-14), and
// an open finding of the pair is held open by the closing gate with that cause, never closed (M-3a: only gate.go closes on data). A
// person's answer to a question of such a pair still holds: the pair is listed (MatchResult.Silenced) and the match pass keeps the
// answered question (answeredSilenced).

// The gate's producers of the rules (stopShadows): steps that state no proof, each naming its cause.
const (
	prodDistroUnlisted = "distro_unlisted" // the distribution's data lists the CVE for no build of the device's release
	prodPastAffected   = "past_affected"   // the version is later than every version the rows state affected, a fix known
	prodLineCameLater  = "line_came_later" // the version is later than every one listed, its release line out long after the CVE
	prodEvidenceAged   = "evidence_aged"   // the latest evidence of exploitation is older than EvidenceAge
	prodESRUnnamed     = "esr_unnamed"     // the maker's record names no fix of an ESR line it still released
)

// silenceCauses are the gate causes of the rules, by producer.
var silenceCauses = map[string]GateCause{prodDistroUnlisted: CauseDistroUnlisted, prodPastAffected: CauseLineAfterFix,
	prodLineCameLater: CauseLineAfterFix, prodEvidenceAged: CauseEvidenceAged, prodESRUnnamed: CauseLineNotStated}

// personCause says c is the cause of a rule no later data lifts (INV-14y, INV-14z): a finding held by it waits for a person. A
// distribution's later statement is read by the gate and may close what INV-14's rule holds, so its words are those of any hold.
func personCause(c GateCause) bool {
	return c == CauseLineAfterFix || c == CauseEvidenceAged
}

// silenceStep says g is the gate step of one of the rules: it states nothing, and an open finding of its pair is held with its cause.
func silenceStep(g *gateShadow) bool {
	return g != nil && silenceCauses[g.producer] != ""
}

// EvidenceAge is how old an exploited CVE may be for the matcher to compare it (INV-14z): ten years from the later of its publication
// and its latest evidence's own date (Vuln.Published, Vuln.EvidenceAt). A CVE on no exploited list and with no public exploit keeps the
// reporting window's 12 months (feeds INV-34, M-15).
const EvidenceAge = 10

// evidenceAged says v is exploited or has a public exploit, and both its publication and its latest evidence of that, by the evidence's
// own date, are older than EvidenceAge years at now: the publication is the floor, since a list may name an old exploit under a new CVE
// (AnyDesk 9.7.6's CVE-2016-20094, published in 2026 from an Exploit-DB entry of 2016). A CVE with no dated evidence, or no known
// publication day, is never aged.
func evidenceAged(v Vuln, now time.Time) bool {
	cut := now.AddDate(-EvidenceAge, 0, 0)
	return !v.EvidenceAt.IsZero() && v.EvidenceAt.Before(cut) && !v.Published.IsZero() && v.Published.Before(cut)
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
		note = fmt.Sprintf("%s was published on %s, and the latest evidence that it is exploited or has a public exploit dates from %s, "+
			"both more than %d years ago, so Vedette no longer opens a finding or a question for it on %s.", v.CVE, orgtime.CalendarDay(v.Published),
			orgtime.CalendarDay(v.EvidenceAt), EvidenceAge, withVersion(s.Display, in.ver))
	} else if n, ok := distroUnlisted(a, s, in, v); ok {
		producer, note = prodDistroUnlisted, n
	} else if n, ok := rhelUnlisted(a, in, v); ok {
		producer, note = prodDistroUnlisted, n
	} else if n, ok := esrUnnamed(s, in, v); ok {
		producer, note = prodESRUnnamed, n
	} else if p, n, ok := pastAffected(a, s, in, v, keyed, m, out); ok {
		producer, note = p, n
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

// DistroTriageGrace is how long before the content of a distribution's files a CVE must have been published for their silence about it
// to decide anything: Debian's tracker leaves a new CVE unchecked, with no package, for days, and Ubuntu triages within days too, so a CVE
// published since may simply not be in the files yet (an exploited one most of all).
const DistroTriageGrace = 14 * 24 * time.Hour

// distroUnlisted is the sentence that rules out a distribution's own build whose data never lists the CVE for the device's release
// (INV-14), ok false when the rule does not apply. Ubuntu and Debian track a CVE for every release it affects (Ubuntu closes a CVE before
// a later release exists and never adds it), and Grype and Trivy report a distribution's package by its data alone. It applies to a
// package Ubuntu or Debian built for the device's release (distroDecides, not a build left from another release: otherReleaseBuild), whose
// data on the box is not waiting (distroWaits), when that distribution's data is fresh and every file of it that states rows lists the
// release (Vuln.DistroFresh), the data tracks the release at the files' content time (trackedWhen: on or after its release day, and
// before its data's end: after an interim release's end Ubuntu deletes almost all of its data, yet the files still name it), the CVE's
// id is one a listing can hold (core/cveset: CVE-1999 or later, at most 12 digits), the CVE was published at least DistroTriageGrace before the oldest
// of those files' content (a CVE published later may not be triaged in them yet; no publication day known, nothing is ruled out), no row
// of the box names the release for the CVE in any package, and no file lists the CVE for the release at all, in any package
// and any status (DistroFresh.Listed: the whole files, read at their last parse, not the rows kept for the devices' packages). A CVE a
// file lists for the release in another package keeps the pair asked (distroSilence: other packages; the package may be named otherwise
// there). When the package is listed in other releases, the installed build is at or above every fixed release they name (as INV-14r reads
// them): a build left from an older release without its release's mark (kernel 6.8.0-49 of 24.04 on 26.04) is that release's, below its
// fix.
func distroUnlisted(a Asset, _ Software, in swInfo, v Vuln) (string, bool) {
	d := in.pkgDistro
	if d == nil || d.fixedOnly || d.silenceAsks || d.anyRelease || in.pkgRel == "" || !distroDecides(in, v) ||
		otherReleaseBuild(d.id, in.pkgRel, in.buildVer()) {
		return "", false
	}
	fresh, ok := v.DistroFresh[d.id]
	if _, coded := cveset.Key(v.CVE); !coded { // an id no listing can hold (core/cveset): its absence from them says nothing
		return "", false
	}
	if _, held := slices.BinarySearch(fresh.Releases, in.pkgRel); !ok || !held || v.Published.IsZero() ||
		!v.Published.Before(fresh.ContentAt.Add(-DistroTriageGrace)) || !trackedWhen(d.id, in.pkgRel, fresh.ContentAt) || v.listedHere(d.id, in.pkgRel) {
		return "", false
	}
	if _, wait := distroWaits(in, v); wait {
		return "", false
	}
	pkg := d.source(in.pkgSrc)
	samePkg := false
	for _, f := range v.Distro {
		switch {
		case f.Distro != d.id:
		case f.Release == in.pkgRel:
			return "", false // a row of the release, any package: the data lists it there, whatever its listing says
		case f.Package == pkg:
			samePkg = true
		}
	}
	also := ""
	switch {
	case samePkg:
		also = fmt.Sprintf(" (it lists %s in other releases only)", pkg)
		ver := d.release(in.pkgVer)
		for _, f := range v.Distro {
			if f.Distro != d.id || f.Package != pkg || f.Status != "fixed" || f.Fixed == "" {
				continue // another release's affected or triaged word says nothing of this release's build
			}
			if c, ok := d.compare(ver, f.Fixed); !ok || c < 0 {
				return "", false // below another release's fix: it may be that release's build
			}
		}
	}
	return fmt.Sprintf("The %s security data Vedette keeps has no entry for %s on %s %s%s; %s tracks a CVE for every release it "+
		"affects, so its build of %s %s on %s is not matched.", d.name, v.CVE, d.name, in.pkgRel, also, d.name, pkg, clean(in.pkgVer),
		clean(a.Name)), true
}

// rhelUnlisted is the sentence that rules out a Red Hat family build (Red Hat Enterprise Linux, Rocky Linux, AlmaLinux 8 or 9, built by
// the distribution) for a CVE whose Red Hat document names releases of Red Hat Enterprise Linux but not the device's (INV-14 for Red
// Hat's data, ok false when the rule does not apply). Red Hat's data lists the fixes of its builds only, so its silence about a CVE says
// nothing by itself (silenceAsks: distroUnlisted never applies); its VEX document of a CVE does: Red Hat lists every release of Red Hat
// Enterprise Linux a CVE affects or not, in any product family, once it has assessed the product, and a document that names no release
// of it at all is a container or layered product's (assessed first), saying nothing of the distribution's packages. All of these hold:
//   - the redhat-vex feed is fresh and holds the CVE's document at the copy its list names, read with the releases it names
//     (DistroFresh.Docs; feeds' vexMemory.Named), and the device's release is one it answers for (DistroFresh.Releases);
//   - the document names some release of Red Hat Enterprise Linux (DistroFresh.NamesAny) and not the device's (Listed: any package, any
//     status, any product family; a release's extended support stream names it as well);
//   - the CVE was published before the device's release came out (rhelReleaseDays), so Red Hat's assessment of it, which names the
//     releases that existed, could not name it; and at least DistroTriageGrace before the content time of the documents held (DistroFresh.ContentAt: a CVE published later may not be assessed
//     yet), the release still tracked then (trackedWhen);
//   - the package is the distribution's own build of the device's release (the el mark names it, the package manager says the family
//     built it), its data is not waiting (distroWaits), the CVE's id is one a listing can hold, and no row the box keeps names the
//     release for the CVE in any package;
//   - when the package, or another binary of the source rpm the row stands for, is listed in other releases, the installed build is at
//     or above every fixed release they name (as distroUnlisted).
func rhelUnlisted(a Asset, in swInfo, v Vuln) (string, bool) {
	d := in.pkgDistro
	if d != rhelData || in.pkgRel == "" || in.pkgOrigin != PkgOriginDistribution || !distroDecides(in, v) {
		return "", false
	}
	if e, ok := rpmver.Parse(in.pkgVer); !ok || rpmElRE.FindStringSubmatch(e.Release) == nil || rpmElRE.FindStringSubmatch(e.Release)[1] != in.pkgRel {
		return "", false // a build left from another release
	}
	fresh, ok := v.DistroFresh[d.id]
	if _, coded := cveset.Key(v.CVE); !coded || !ok { // an id no listing can hold (core/cveset): its absence from them says nothing
		return "", false
	}
	day, known := rhelReleaseDays[in.pkgRel]
	if _, held := slices.BinarySearch(fresh.Releases, in.pkgRel); !held || !known || !fresh.Docs.Has(v.CVE) || !fresh.NamesAny.Has(v.CVE) || v.listedHere(d.id, in.pkgRel) ||
		v.Published.IsZero() || !v.Published.Before(day) || !v.Published.Before(fresh.ContentAt.Add(-DistroTriageGrace)) || !trackedWhen(d.id, in.pkgRel, fresh.ContentAt) {
		return "", false
	}
	if _, wait := distroWaits(in, v); wait {
		return "", false
	}
	pkg := d.source(in.pkgSrc)
	names := map[string]bool{} // every binary of the source rpm the row stands for (sourcenames.go): a fix listed under a part counts
	for _, n := range in.pkgNames() {
		names[d.source(n)] = true
	}
	ver := d.release(in.pkgVer)
	for _, f := range v.Distro {
		switch {
		case f.Distro != d.id:
		case f.Release == in.pkgRel:
			return "", false // a row of the release, any package, any status (a triage too): Red Hat speaks of it
		case names[f.Package] && f.Status == "fixed" && f.Fixed != "":
			if c, ok := d.compare(ver, f.Fixed); !ok || c < 0 {
				return "", false // below another release's fix: it may be that release's build
			}
		}
	}
	whose := "the"
	if name := rhelName(in.osName); name != "Red Hat Enterprise Linux" {
		whose = clean(name) + "'s"
	}
	return fmt.Sprintf("Red Hat's statement on %s names releases of Red Hat Enterprise Linux but not release %s, and Red Hat lists every release a CVE affects, "+
		"so %s %s build %s on %s is not matched.", v.CVE, in.pkgRel, whose, clean(pkg), clean(in.pkgVer), clean(a.Name)), true
}

// pastAffected is the sentence that rules out a version later than every version the CVE states affected (INV-14y), with the gate's
// producer of the rule, ok false when it does not apply. Once a vendor has shipped a fix, a release past every affected version it
// states is not one the CVE names (a release line first released after the fix contains it), whatever the CVE: Java 8 Update 491 past
// rows of Java 1.4.2, 5 and 6; ESXi 8.0.3 past 6.0, 6.5 and 6.7. With no fix named, the version's release line first released
// lineAfterPublication or more after the CVE's publication says the same where every row of the product, of every origin, ends before
// the version (lineCameLater). The matcher reads the line as its upstream release (judgedUpstream: a program, a vendor's or a PPA's
// package), or a package its distribution built whose data says nothing of the CVE for it, by the upstream release it carries
// (builtRelease: a distribution carries fixes back into its packages, never out of a newer release). Never a package release a person
// gave, a pre-release channel's build or a version that is not a plain release (notPlainRelease), a version the match does not compare
// with the CVE (read from the network, for a CVE on no exploited list: offListReading), a Windows release (its monthly builds are
// Microsoft's release data's to judge: windowsDecide), an entry with a row that does not read or a row naming the line the record
// reader lost (lostRow: the record's rows are not its whole word), nor a match some reading puts the version inside: a finding with
// version evidence (a vendor's scheme, a release line, NVD's description, a range), or the question of a platform-limited CVE, which
// the matcher asks only then. A verdict of the vendor's own rows in its scheme is such a finding or a proof. Nor where a source above
// NVD names a fix above the version on its own release line (laterFixStated: Microsoft's .NET releases fix 8.0 at 8.0.34 while NVD's
// rows end at 8.0.2).
func pastAffected(a Asset, s Software, in swInfo, v Vuln, keyed bool, m Match, out outcome) (string, string, bool) {
	switch {
	case out == outMatch && versionBacked(m), out == outQuestion, out == outNeedVersion:
		return "", "", false
	}
	if in.personPkg != "" || in.channel != "" || !in.given {
		return "", "", false
	}
	built := ""
	if !judgedUpstream(in, v) {
		rel, ok := builtRelease(in, v)
		if !ok {
			return "", "", false
		}
		built, in.ver = fmt.Sprintf(" %s's data has no entry of %s for this package, and %s carries fixes back into its packages, never "+
			"out of a newer release: its build %s holds release %s.", in.pkgDistro.name, v.CVE, in.pkgDistro.name, clean(in.pkgVer), clean(rel)), rel
	}
	if !versionKnown(in.ver) || notPlainRelease(in.ver) && built == "" || !recordGuards(s, in, v, keyed) {
		return "", "", false
	}
	own := rowEntries(s, in, v)
	past, ok := pastEveryAffected(in, siblingsOf(&v), own, in.ver, javaNumberedApart(in.ver) && oracleBuilt(s))
	if !ok {
		return "", "", false
	}
	name := withVersion(s.Display, in.ver)
	how, ok := fixKnown(v, own, keyed, past.ownRelease)
	if !ok {
		how, ok = lineFixStated(a, s, in, v) // a line source's fix of the product: a reviewed database's, a vendor's
	}
	if !ok {
		line, released, later := lineCameLater(v, own, in.ver)
		if !later {
			return "", "", false
		}
		return prodLineCameLater, fmt.Sprintf("%s is later than every version %s lists as affected (%s), and release line %s first came out on "+
			"%s, long after %s was published on %s, so it is not matched.%s", name, v.CVE, strings.Join(past.bounds, ", "), line,
			orgtime.CalendarDay(released), v.CVE, orgtime.CalendarDay(v.Published), built), true
	}
	if len(past.later) > 0 { // releases of later lines, each about its own line: the version is not later than those
		return prodPastAffected, fmt.Sprintf("%s is later than every version %s lists as affected on its own and older release lines (%s; "+
			"%s are releases of later release lines, each about its own line), and %s, so it is not matched.%s", name, v.CVE,
			strings.Join(past.bounds, ", "), strings.Join(past.later, ", "), how, built), true
	}
	return prodPastAffected, fmt.Sprintf("%s is later than every version %s lists as affected (%s), and %s, so it is not matched.%s",
		name, v.CVE, strings.Join(past.bounds, ", "), how, built), true
}

// packageSuffixRE is a packager's patch level written after a release ("10.2p1", "10.2_p1"): the release is the one before it.
var packageSuffixRE = regexp.MustCompile(`_?p\d{1,6}$`)

// packageReleaseRE is a plain upstream release as a package version carries it, a trailing letter included ("1.1.1w").
var packageReleaseRE = regexp.MustCompile(`^\d{1,9}(\.\d{1,9}){0,7}[a-z]?$`)

// packageRelease is the upstream release of the distribution's package version v: without the epoch and the package's revision, a
// repack's mark ("+dfsg", "~ds") and a patch level (packageSuffixRE); what follows "+really" where the packager says so. ok is false
// for a version with no revision (a distribution's own numbering), a pre-release ("~rc1") and anything else that is no plain release.
func packageRelease(v string) (string, bool) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	i := strings.LastIndexByte(v, '-')
	if i <= 0 {
		return "", false
	}
	v = v[:i]
	if _, stated, ok := strings.Cut(v, "+really"); ok {
		v = stated
	}
	v, _, _ = strings.Cut(v, "+")
	v, _, _ = strings.Cut(v, "~ds")
	v, _, _ = strings.Cut(v, "~dfsg")
	v = packageSuffixRE.ReplaceAllString(v, "")
	return v, packageReleaseRE.MatchString(v)
}

// builtRelease is the upstream release a package its distribution built is read at for the rule of INV-14y, ok false when the rule
// may not read it so: the distribution's data is fresh and lists the device's release, the box's rows were kept for the package, its
// data is not waiting, and it says nothing of the CVE for this package (other packages only, other releases only, or not listed; never
// a triage, never another build of this release). Another release's fix of the same package on the same upstream release, above the
// installed build, says the distribution had to patch that release itself: the pair stays asked. Never where the data lists fixes
// only, so its silence says nothing (silenceAsks: the Red Hat family).
func builtRelease(in swInfo, v Vuln) (string, bool) {
	d := in.pkgDistro
	if d == nil || !in.packaged || d.fixedOnly || d.anyRelease || d.silenceAsks || in.pkgRel == "" || in.pkgSrc == "" || !distroDecides(in, v) {
		return "", false
	}
	fresh, ok := v.DistroFresh[d.id]
	if _, held := slices.BinarySearch(fresh.Releases, in.pkgRel); !ok || !held {
		return "", false
	}
	pkg := d.source(in.pkgSrc)
	if kept, narrowed := v.DistroKept[d.id]; narrowed {
		if _, has := slices.BinarySearch(kept, pkg); !has {
			return "", false
		}
	}
	if _, wait := distroWaits(in, v); wait {
		return "", false
	}
	switch distroSilence(in, v) {
	case DistroOtherPackages, DistroOtherReleases, DistroNotListed:
	default:
		return "", false
	}
	rel, ok := packageRelease(in.pkgVer)
	if !ok {
		return "", false
	}
	ver := d.release(in.pkgVer)
	for _, f := range v.Distro {
		if f.Distro != d.id || f.Package != pkg || f.Status != "fixed" || f.Fixed == "" {
			continue
		}
		if up, ok := packageRelease(f.Fixed); ok && up == rel {
			if c, ok := d.compare(ver, f.Fixed); !ok || c < 0 {
				return "", false
			}
		}
	}
	return rel, true
}

// lineAfterPublication is how long after a CVE's publication a release line must first have come out for a version of it, past every
// listed one, to be ruled out with no fix named.
const lineAfterPublication = 180 * 24 * time.Hour

// mozillaMail takes its numbers from mozillaBrowser, a line of it no earlier than the browser's: the release-date source lists the browser's alone.
var mozillaMail, mozillaBrowser = ProductRef{Vendor: "mozilla", Product: "thunderbird"}, ProductRef{Vendor: "mozilla", Product: "firefox"}

// lineCameLater says the release line of ver was first released lineAfterPublication or more after v was published, and that no row
// of the product, whatever its source (Vuln.Ends: the rows of every origin, the ones the match does not read included), may reach ver:
// none open-ended, for every version, unread, lost or without a version, and ver past each row's end. own are the rows the match
// reads. ok is false when the ends were not read.
func lineCameLater(v Vuln, own []Affected, ver string) (line string, released time.Time, ok bool) {
	if v.Published.IsZero() {
		return "", time.Time{}, false
	}
	for _, af := range own {
		c, err := af.cpe()
		if err != nil {
			return "", time.Time{}, false
		}
		ref := cpeProduct(c)
		l, found := releaseLineOf(v.Releases, ref, ver)
		if !found && ref.same(mozillaMail) {
			l, found = releaseLineOf(v.Releases, mozillaBrowser, ver)
		}
		if found {
			if l.Released.Before(v.Published.Add(lineAfterPublication)) {
				return "", time.Time{}, false
			}
			line, released, ok = l.Line, l.Released, true
		}
		read, whole := false, c
		whole.Update = Attr{Kind: Any} // an end names a whole release (feeds ProductEnds), not the update the row c names
		for _, e := range v.Ends {
			if !e.Product.same(ref) {
				continue
			}
			read = true
			if e.Open || slices.ContainsFunc(e.Before, func(b string) bool { return !laterThan(whole, b, ver) && !atFix(b, ver) }) ||
				slices.ContainsFunc(e.UpTo, func(b string) bool { return !laterThan(whole, b, ver) }) {
				return "", time.Time{}, false
			}
		}
		if !read {
			return "", time.Time{}, false
		}
	}
	return line, released, ok
}

// laterFixStated says a line source states, on the version's own release line of the product, a release that fixes v above the version
// (or one it cannot compare): a source above NVD in the source precedence then says the version may still be affected, whatever NVD's
// rows end at (the source precedence, M-13a: a lower source never closes what a higher one leaves open). A one-way fixed release (ListedFixedRelease) states
// no verdict below its fix, so only this keeps the rule off such a pair.
func laterFixStated(s Software, in swInfo, v Vuln) bool {
	if len(v.Lines) == 0 {
		return false
	}
	p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE)
	if !ok {
		return false
	}
	ver := p.Canonical(in.ver)
	line := p.Line(ver)
	if line == "" {
		return false
	}
	return slices.ContainsFunc(v.Lines, func(r LineRow) bool {
		if r.Product != p.Key || r.Line != line || r.Fixed == "" || r.Status != "fixed" && r.Status != "affected" {
			return false
		}
		c, ok := compareBound(ver, r.Fixed)
		return !ok || c < 0
	})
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

// pastRead is what pastEveryAffected read past: the bounds, as the rows write them; the releases of later lines it skipped, each about
// its own line (later); ownRelease: an exact release of the version's own line, from a record the product's own vendor assigned
// (Affected.VendorCNA), is listed and the version is past it (a vendor's advisory alone then states a fix: fixKnown).
type pastRead struct {
	bounds, later []string
	ownRelease    bool
}

// pastEveryAffected says ver is later than every version own (the rows that name the line, rowEntries) states affected for the line's
// build, in the product's version scheme (laterThan: Java's "1.6.0 update 18" is line 6, a SQL Server release name its major, every
// other product its leading release numbers, never a raw string), and the bounds it is past, as the rows write them. Every row must have
// an upper bound: the fix a partial record states above it (LineFix: it bounds the row, since nothing says what lies between the row's
// end and the fix), one exact version, or an end (excluded, a fix, or included). A row with every version or none ("*", "-"), a range
// with no end, a row that does not read or a distribution's release (distroRelease: decide reads none as the version of the package
// the release shipped) decides nothing (a row the record reader lost keeps the whole entry asked: pastAffected's lostRow), and neither
// does a version on or
// before a listed bound (between two listed lines, inside a listed train). A row limited to an edition, a platform or hardware the
// line's build is known not to have (the installation's attributes, installAttrs.judge with sib, the rows of the product) is about
// another build and is not read; one whose limit the line may have must be past like any other (an ESR row past which the version lies
// counts, one the version may be inside keeps the pair asked). A row of the other Mozilla edition where no row speaks for the line's
// own (installAttrs.unspoken) is past only by the fix the line's release carries (esrFixCarried: Firefox 160 past ESR 140.9.0, not
// 145.0). At least one row must speak for the build.
//
// Where the rows' notation tells release lines (affectedLine: Oracle's Java SE, Junos), a vendor that lists one release per line it
// patches (Oracle's 8u503, 11.0.32.1, 17.0.20.1, 21.0.12.1) states, with an exact release of a later line, the last affected release of
// that line only: such a row is skipped (returned apart, pastRead.later, for the sentence) when an exact release of the version's own line is
// listed too and the version is past it. With none of its own line the pair stays undecided: a line the CVE does not list is not ruled
// out by the releases of the others. Rows of older lines are read as above. In any other notation a range that starts above the version
// is one of later releases, skipped the same way (Asterisk 22.12.0 past the fix 22.10.1 of its line, beside a range from 23.0.0), when the
// highest bound the version is past still holds at it (fixReaches): on that bound's own line of two numbers, or of one where the rows name
// the lines by their major (namesMajors). Oracle numbers its Java 8 (and older)
// updates apart from OpenJDK's builds (8u503 beside OpenJDK's 8u504 of the same quarter), so an Oracle JRE or JDK row of the version's
// own line 8 or older bounds only Oracle's own build (oracleBuild: the catalogue reads it so) and any other build of a later quarter
// (javaQuarterPast); for another build of about that quarter such a row decides nothing.
func pastEveryAffected(in swInfo, sib *siblings, own []Affected, ver string, oracleBuild bool) (pastRead, bool) {
	var bounds, later []string
	ownLine, ownRelease := false, false
	above, passed, fixed := false, "", false // a range from above the version was skipped; the highest end the version is past, and whether it is a fix
	var spans []VersionRange
	for _, af := range own {
		c, err := af.cpe()
		if err != nil || distroRelease(c) {
			return pastRead{}, false // distroRelease: a distribution's release is not the version of the package it shipped (decide)
		}
		if in.install.unspoken(c, af.Range, in.cpe, in.hasCPE, sib) {
			// a row of the other Mozilla edition alone, which says nothing of the line's own (eval reads it as unknown): past it only
			// where the line's release carries its fix
			bound, ok := esrFixCarried(in.install, af.Range, ver)
			if !ok {
				return pastRead{}, false
			}
			if !slices.Contains(bounds, bound) {
				bounds = append(bounds, bound)
			}
			continue
		}
		if _, applies := in.install.judge(c, af.Range, in.cpe, in.hasCPE, sib); !applies {
			continue // about another edition, platform or hardware than the line's build
		}
		if o, exact, known := affectedLine(c, af, ver); known {
			switch {
			case o == 0 && oracleJava(c) && javaNumberedApart(ver) && !oracleBuild && !javaQuarterPast(c, af, ver):
				return pastRead{}, false // Oracle's Java 8 update numbers are not another build's
			case o < 0 && exact: // the last affected release of a later line: about that line only
				lit, _, _ := exactRow(af)
				if !slices.Contains(later, lit) {
					later = append(later, lit)
				}
				continue
			case o == 0 && exact:
				ownLine = true // passed below, or the pair is not ruled out
				ownRelease = ownRelease || af.VendorCNA
			}
		} else if r := af.Range; !r.IsZero() && numberedPlainly(c, r, ver) {
			spans = append(spans, r)
			if st := rangeStarts(r); len(st) == 1 {
				if o, ok := compareBound(ver, st[0]); ok && o < 0 {
					above, later = true, append(later, st[0]+" and later")
					continue
				}
			}
			end := cmp.Or(r.EndExcl, r.EndIncl)
			if o, ok := compareBound(end, passed); passed == "" || ok && o > 0 {
				_, _, exact := exactRow(af)
				passed, fixed = end, r.EndExcl != "" || af.VendorCNA && !exact // a vendor's own "up to" ends where its fix begins
			}
		}
		var bound string
		switch r := af.Range; {
		case af.LineFix != "": // the record states the fix above the row: nothing says what is between its end and the fix
			bound = "fixed in " + af.LineFix
			if !laterThan(c, af.LineFix, ver) && !atFix(af.LineFix, ver) {
				return pastRead{}, false
			}
		case r.IsZero():
			lit, ok := c.Version.Literal()
			if !ok || isPlaceholder(lit) {
				return pastRead{}, false
			}
			bound = lit
			if u, ok := c.Update.Literal(); ok && u != "" && u != "*" && u != "-" {
				bound += " " + u
			}
			if !laterThan(c, lit, ver) {
				return pastRead{}, false
			}
		case r.EndExcl != "":
			bound = "before " + r.EndExcl
			if !laterThan(c, r.EndExcl, ver) && !atFix(r.EndExcl, ver) {
				return pastRead{}, false
			}
		case r.EndIncl != "":
			bound = "up to " + r.EndIncl
			if !laterThan(c, r.EndIncl, ver) {
				return pastRead{}, false
			}
		default:
			return pastRead{}, false
		}
		if !slices.Contains(bounds, bound) {
			bounds = append(bounds, bound)
		}
	}
	switch {
	case above:
		if !fixed || !fixReaches(ver, passed, own, spans) {
			return pastRead{}, false // the version may be of a line between two listed ones, or its line's fix is not known
		}
	case len(later) > 0 && !ownLine:
		return pastRead{}, false // no release of the version's own line listed: the later lines' releases do not rule it out
	}
	return pastRead{bounds: bounds, later: later, ownRelease: ownRelease}, len(bounds) > 0
}

// numberedPlainly says row c with range r and ver compare as plain release numbers: no scheme of the product's own reads them.
func numberedPlainly(c CPE, r VersionRange, ver string) bool {
	if _, own := releaseRule(c, r, false, ver); own || osScheme(c) != "" || isJunos(c) || schemeClash(r, ver) {
		return false
	}
	_, noted := notedScheme(c, r, ver)
	return !noted
}

// fixReaches says a fix at end holds at ver, a version below the next start of the rows own (spans: their ranges): both are of one line, and
// no row starts on that line above the fix (4.8.0 fixed, 4.8.2 affected again: 4.8.1 may be of either side).
func fixReaches(ver, end string, own []Affected, spans []VersionRange) bool {
	width := 2
	if namesMajors(spans) {
		width = 1
	}
	line := leadingNumbers(end, width)
	if len(line) == 0 || !slices.Equal(line, leadingNumbers(ver, width)) {
		return false
	}
	for _, af := range own {
		starts := rangeStarts(af.Range)
		if lit, _, ok := exactRow(af); ok {
			starts = []string{lit}
		}
		for _, st := range starts {
			if o, ok := compareBound(st, ver); !ok || o > 0 && slices.Equal(line, leadingNumbers(st, width)) {
				return false
			}
		}
	}
	return true
}

// esrFixCarried says a normal Mozilla release ver carries the fix a row of the ESR edition states (its excluded end M.k): Mozilla
// ships ESR M.k beside the normal release M+k (115.9.0 beside 124.0, 140.9.0 beside 149.0), so a normal release of a later major has
// every fix of ESR M.k.x, and a numerically later one between them (145.0 beside an ESR fix 140.9.0) may not. An ESR line read
// against a normal-release row (installAttrs.unspoken reads the fixes its major carries), an included end or one exact build (no fix
// named) carries nothing that is known.
func esrFixCarried(at installAttrs, r VersionRange, ver string) (string, bool) {
	if at.edition != mozillaPlain || r.EndExcl == "" {
		return "", false
	}
	f, n := leadingNumbers(r.EndExcl, 2), leadingNumbers(ver, 1)
	if len(f) != 2 || len(n) != 1 || n[0] <= f[0]+f[1] {
		return "", false
	}
	return "ESR before " + r.EndExcl, true
}

// judgedUpstream says row in is its upstream release as far as v goes: no distribution's package (pkgBuilt: a program, a vendor's or a
// PPA's .deb, an RPM without the family's mark; newSWInfo makes those upstream builds), or a package of a distribution whose data lists
// fixed releases only and names no fix of it (upstreamJudges: Alpine's), its data not still to come (distroWaits). Any other package
// is the distribution's question, as askRow asks it (distro_silent: its own build, a build of unknown origin with its marks, one of a
// distribution whose feeds are off or whose data Vedette does not read), and no upstream statement speaks for its build (the gate's
// origin, swInfo.build).
func judgedUpstream(in swInfo, v Vuln) bool {
	if _, wait := distroWaits(in, v); wait {
		return false
	}
	return !in.pkgBuilt() || upstreamJudges(in, v)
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

// applyUpdatesRE is the exploited lists' required action that tells to apply the vendor's updates and nothing else (CISA's "Apply
// updates per vendor instructions."): the vendor shipped a fix. An action that goes on ("… or discontinue use of the product if updates
// are unavailable") does not say an update exists.
var applyUpdatesRE = regexp.MustCompile(`(?i)^\s*apply updates per vendor instructions\.?\s*$`)

// fixKnown says some source states that a fix of the line's product exists for v, and how, for the sentence: the rows of the product (own:
// the rows that name the line) state a fix above every version they state affected (rangeFix), the product's own complete list states
// every other version unaffected (VendorList of the vendor's own record), the feeds' fix bounds name the product (Vuln.FixBounds), a
// reference of a record the product's own vendor assigned is tagged patch or release notes by that record's CNA (Vuln.FixRefs with
// Affected.VendorCNA; feeds keeps the CNA's tag once NVD has analysed the CVE too), or tagged vendor advisory only (Vuln.FixAdvisory)
// where that record lists the last affected release of the version's own line and the version is past it (ownRelease, pastRead: Oracle
// lists one release per line it patches, and its advisory is the Critical Patch Update that ships the next one; an advisory alone may
// give a workaround only, beside "affected up to 4.2.1" with no fix), or the exploited list's entry whose key reaches the row tells to
// apply the vendor's updates (Vuln.RequiredAction, keyed). Every such statement reads here, so a new source of fixes (a GitHub or OSV
// advisory's patched release, a vendor's CSAF) is one more case. A third party's record with no fix (MITRE's "up to (including) 8.0.1",
// references to an exploit and a third party's advisory) states none.
func fixKnown(v Vuln, own []Affected, keyed, ownRelease bool) (string, bool) {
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
	if v.FixAdvisory && ownRelease {
		return "the vendor's own CVE record links its advisory and lists an older release of the same line as the last affected one", true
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

// pastGuards are the facts about the reading and the record that every reading of "past every affected version" needs (INV-14y), the
// fix blocks' choice of a release (pastAllowed): the package is judged upstream, and recordGuards.
func pastGuards(s Software, in swInfo, v Vuln, keyed bool) bool {
	return judgedUpstream(in, v) && recordGuards(s, in, v, keyed)
}

// recordGuards are pastGuards without who built the package, which pastAffected decides itself: the reading may make a finding, no
// line source above NVD names a fix above the version on its own release line, and no row of the record is unread or lost. What is
// about the version's own notation stays with pastAffected: a vendor's release name (Junos 23.2R2-S7.7) is no plain release.
func recordGuards(s Software, in swInfo, v Vuln, keyed bool) bool {
	switch {
	case !v.listed() && !trustedReading(s):
		return false
	}
	if _, win := winDevice(in); win {
		return false
	}
	if laterFixStated(s, in, v) {
		return false // a source above NVD names a fix above the version on its own release line
	}
	var key []identity
	if keyed {
		key = keyIDs(v)
	}
	if slices.ContainsFunc(v.Affected, unreadRow) || lostRow(in, v, key) {
		return false // a row that does not read may be this product's: the matcher caps its answer at unknown too
	}
	return true
}
