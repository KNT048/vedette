package findings

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Platform questions and their answers. A CVE limited to some systems is asked about on a software line when nothing the box reads says
// which system the line runs on. Its scope is the systems the CVE affects on the line, from one of two sources, never both: the hand
// list (platform-limits.json `only`, reviewed, so it comes first) or, for a CVE not on it, the systems the rows of NVD and the CVE record
// pin (target_sw) that the line's version is inside of, all sources together (the broadest: a feed never narrows an exploited CVE). A
// scope naming every system (everyOS) is no limit: the version decides and nothing is asked.
//
// The answers are the systems of the scope (each branch of the distribution's fixed list) and "Another system", each with what Vedette
// decides once it is given (platformAnswersFor: the row matched again as if the person had said it), so the consequence is shown before
// the click. An answer is a correction of the line (inventory INV-60, PATCH …/software/{sid} {platform}), never of the device's OS. What
// the box trusts about the line's system (the device's own OS as its agent or SNMP states it, a Junos switch's statement, the package
// database an agent read) chooses one answer beforehand, with what it read; only a person's click gives it.

// PlatformSaid is a person's answer about the system one software line runs on (inventory's line correction, MatchSoftware.Platform),
// while the evidence it was given against holds. Zero: none.
type PlatformSaid struct {
	// Is is the system the person said the line runs on, as they chose it ("Alpine Linux 3.23"); "" when none.
	Is string
	// Not are the systems (platformWords ids) the person said the line does not run on (their answers "Another system").
	Not []string
	By  string // who said it, "" when not known
	On  string // the day they said it, in the organization's zone (inventory writes it: orgtime.Day); "" when not known
}

// rulesOut says the person said the line runs on none of the systems of scope: each is, or is a build of, one they named.
func (p PlatformSaid) rulesOut(scope []string) bool {
	return p.Is == "" && len(p.Not) > 0 && len(scope) > 0 && !slices.ContainsFunc(scope, func(o string) bool {
		return !slices.ContainsFunc(p.Not, func(n string) bool { return platformWithin(o, n) })
	})
}

// sentence is the note of a pair a person's answer settles: who said what of the line, and that the CVE does not affect it.
func (p PlatformSaid) sentence(cve, what string) string {
	who := cmp.Or(p.By, "A person")
	if p.On != "" {
		who += " on " + p.On
	}
	return fmt.Sprintf("%s said this software runs on %s, which %s does not affect. Vedette asks again if what it reads of the software changes.", who, what, cve)
}

// platformNames names systems in a sentence: "Alpine Linux", "Windows or Linux".
func platformNames(ids []string) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, cmp.Or(platformName(id), id))
	}
	switch len(names) {
	case 0:
		return "no system"
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// What an answer to a platform question decides (UncheckedAnswer.Outcome).
const (
	AnswerOutcomeAffected    = "affected"     // a finding opens
	AnswerOutcomeNotAffected = "not_affected" // the CVE does not affect the line: the question closes, no finding
	AnswerOutcomePackage     = "package"      // Vedette then asks for the distribution's package release
	AnswerOutcomeVersion     = "version"      // Vedette then asks for the version
	AnswerOutcomeUnknown     = "unknown"      // Vedette still cannot tell; the question stays
)

// AnswerOutcomes lists every outcome.
var AnswerOutcomes = []string{AnswerOutcomeAffected, AnswerOutcomeNotAffected, AnswerOutcomePackage, AnswerOutcomeVersion, AnswerOutcomeUnknown}

// PlatformAnswer is what an answer says of the line's system: the body of PATCH /inventory/devices/{asset_id}/software/{software_id}
// {platform}.
type PlatformAnswer struct {
	Is  string   `json:"is,omitempty"`  // the system it runs on
	Not []string `json:"not,omitempty"` // the systems it does not run on ("Another system")
}

// nvdPlatformScope is the systems NVD's rows and the CVE record's (target_sw) pin for the line's own product, among the rows whose range
// holds the line's version once the pins are set aside (every row of the product when the version says nothing): their families, each
// once. every is true when one such row pins no system (nothing pinned, "-", or a host application's word) or the families cover
// everyOS: then the CVE is no platform-limited one for the line. No such row at all: nil, false.
func nvdPlatformScope(in swInfo, v Vuln, key []identity) (ids []string, every bool) {
	return osScope(v.Affected, func(c CPE, af Affected) bool { own, _, _ := entryFor(c, af, in, key); return own }, in.ver, in.cpe, in.hasCPE)
}

// osScope is the one reading of the systems rows pin (target_sw) for a version, shared by the question's scope (nvdPlatformScope) and
// the "every system" rule of judge: among rows (of the product: own), those whose range does not leave ver out once the pins are set
// aside (Yes or Unknown: a range Vedette cannot compare with the version still may hold it, so it narrows nothing; every row when ver
// says nothing), their families, each once, sorted. every is true when one such row pins no system (nothing pinned, "-", or a host
// application's word) or the families cover everyOS.
func osScope(rows []Affected, own func(CPE, Affected) bool, ver string, sw CPE, hasSW bool) (ids []string, every bool) {
	known := versionKnown(ver)
	for _, af := range rows {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA || !own(c, af) {
			continue
		}
		if known {
			if t, _ := evalAffected(stripPins(c), af.Range, ver, sw, hasSW); t == No {
				continue
			}
		}
		a := *c.fields()[attrTargetSW]
		lit, _ := a.Literal()
		f := osFamilies[strings.ToLower(lit)]
		if a.Kind != Value || f == "" {
			return nil, true
		}
		if !slices.Contains(ids, f) {
			ids = append(ids, f)
		}
	}
	slices.Sort(ids)
	return ids, len(ids) > 0 && !slices.ContainsFunc(everyOS, func(f string) bool { return !slices.Contains(ids, f) })
}

// everyFamily says systems cover every system of everyOS (each is, or is a build of, one of them): a hand list limited to Windows,
// macOS and Linux limits nothing.
func everyFamily(systems []string) bool {
	return !slices.ContainsFunc(everyOS, func(f string) bool {
		return !slices.ContainsFunc(systems, func(o string) bool { return platformWithin(f, o) })
	})
}

// deviceStated is the OS the device itself states (a person's OS, its agent's report, its answer to Vedette's SNMP read, a network
// device's own statement: networkStated) when it names a system of scope or a build of one; "" otherwise.
func deviceStated(a Asset, scope []string) string {
	for _, os := range []string{a.ManualOS, a.AgentOS, a.SNMPOS, networkStated(a)} {
		if os != "" && slices.ContainsFunc(specific(platformsIn(os)), func(id string) bool {
			return slices.ContainsFunc(scope, func(o string) bool { return platformWithin(id, o) })
		}) {
			return os
		}
	}
	return ""
}

// heldSaid is a person's answer about line s as it stands for a CVE of scope: a "not" answer the device's own OS contradicts (it states
// a system of the scope: deviceStated) is set aside, and stale is the sentence that says so. A device that runs an affected system is
// never settled by an answer that it does not (the device is asked again, or the version decides).
func heldSaid(a Asset, s Software, scope []string) (p PlatformSaid, stale string) {
	p = s.Platform
	if !p.rulesOut(scope) {
		return p, ""
	}
	if os := deviceStated(a, scope); os != "" {
		return PlatformSaid{}, fmt.Sprintf(" %s said this software runs on another system than %s, but the device now states %s, so Vedette does not rely on that answer.",
			cmp.Or(p.By, "A person"), platformNames(scope), clean(os))
	}
	return p, ""
}

// trustedPlatform is what the box trusts about the system row s runs on, with the clause that says it: the device's OS as its own agent
// reports it for an agent's row, as the device states it over SNMP for an SNMP row, the OS a person set on the device for either, a
// network device's own statement of its OS for any row (networkStated), and the package database an agent read the row from. The
// version or banner a service sends is not: any service can send any text. ids are the systems it names (specific), debRPM for a deb or
// rpm database; nil when nothing trusted names one.
func trustedPlatform(a Asset, s Software, in swInfo) (ids []string, says string) {
	os, how := "", ""
	switch b := s.builtBy(); {
	case b == "agent" && a.ManualOS != "", b == "snmp" && a.ManualOS != "":
		os, how = a.ManualOS, "a person set the device's OS to %s"
	case b == "agent" && a.AgentOS != "":
		os, how = a.AgentOS, "its agent reports %s"
	case b == "snmp" && a.SNMPOS != "":
		os, how = a.SNMPOS, "the device states %s over SNMP"
	case networkStated(a) != "":
		os, how = networkStated(a), "the device states %s over SNMP"
		if a.ManualOS != "" {
			how = "a person set the device's OS to %s"
		}
	}
	if ids = specific(platformsIn(os)); len(ids) > 0 {
		return ids, fmt.Sprintf(how, clean(os))
	}
	if in.packaged || in.upstreamBuild {
		if _, t := apkRelease(in.pkgVer); t != "" {
			return []string{"alpine"}, "an agent read it from the device's Alpine apk database"
		}
		return []string{debRPM}, "an agent read it from the device's deb or rpm package database, not Alpine's apk"
	}
	return nil, ""
}

// apartFrom says system id (or debRPM) is none of scope's systems, no build of one and no system one of them is a build of.
func apartFrom(id string, scope []string) bool {
	near := func(x string) bool {
		return slices.ContainsFunc(scope, func(o string) bool { return platformWithin(x, o) || platformWithin(o, x) })
	}
	if id == debRPM {
		return !slices.ContainsFunc(debRPMFamilies, near)
	}
	return !near(id)
}

// platformAnswersFor is the answers to the platform question of CVE v on row s of device a whose scope is scope (platform ids): one per
// system of the scope (per branch of the distribution's fixed list, f, for that distribution), then "Another system", each with what it
// decides: the row is judged again as if the person had given it (judge with Software.Platform set). The answer the box's trusted
// evidence names (trustedPlatform) is chosen, with that evidence. A row that already carries a person's answer gets none (it is not
// asked about the platform again from the same answer).
func platformAnswersFor(a Asset, s Software, in swInfo, v Vuln, key []identity, scope []string, f *platformFix, now time.Time) []UncheckedAnswer {
	held, stale := heldSaid(a, s, scope)
	if len(scope) == 0 || held.Is != "" || held.rulesOut(scope) {
		return nil
	}
	s.Platform = held
	try := func(p PlatformSaid) (string, string) {
		s2 := s
		s2.Platform = p
		in2 := in
		in2.install = installFor(s2, a, in.ver)
		m, out := judge(a, s2, in2, v, key, now)
		if out != outMatch && out != outQuestion && in2.hasShort() { // a further stem never tells that a system is not affected
			m, out = judge(a, s2, in2.exact(), v, key, now)
		}
		switch {
		case out == outMatch && (aged(v, now) && !confirmedMatch(m) || !versionBacked(m)) && !v.scanDecides():
			// the product name alone (or an old CVE without version evidence): no finding, the CVE stays "could not be checked"
			return AnswerOutcomeUnknown, fmt.Sprintf("Vedette has no version evidence to decide %s there; it stays under \"Could not be checked\".", v.CVE)
		case out == outMatch:
			return AnswerOutcomeAffected, fmt.Sprintf("Affected: Vedette opens a finding of %s on %s.", v.CVE, clean(s.Display))
		case out == outNotAffected, out == outRuledOut, out == outSaid:
			return AnswerOutcomeNotAffected, fmt.Sprintf("Not affected: %s does not affect %s there, and the question closes.", v.CVE, clean(s.Display))
		case out == outNeedVersion:
			return AnswerOutcomeVersion, fmt.Sprintf("Vedette then asks for the version of %s.", clean(s.Display))
		case out == outQuestion:
			if m.ask == askPackage && m.fix != nil {
				return AnswerOutcomePackage, fmt.Sprintf("Vedette then asks for the %s package release (%s prints it).", m.fix.Package, m.fix.Command)
			}
			if m.ask == askPackage {
				return AnswerOutcomePackage, "Vedette then asks for the package release."
			}
		}
		return AnswerOutcomeUnknown, fmt.Sprintf("Vedette still cannot tell whether %s affects it; the question stays.", v.CVE)
	}
	var out []UncheckedAnswer
	for _, id := range scope {
		labels := []string{platformName(id)}
		if f != nil && f.Distro == id {
			labels = labels[:0]
			for _, b := range f.branches() {
				labels = append(labels, platformName(id)+" "+b)
			}
		}
		for _, l := range labels {
			o, says := try(PlatformSaid{Is: l})
			out = append(out, UncheckedAnswer{Label: l, Platform: &PlatformAnswer{Is: l}, Outcome: o, Says: says})
		}
	}
	other := slices.Clone(scope)
	o, says := try(PlatformSaid{Not: other})
	if o == AnswerOutcomeNotAffected {
		says = fmt.Sprintf("Not affected: %s affects only %s, and the question closes. Vedette asks again if what it reads of %s changes (another port, another source).",
			v.CVE, platformNames(scope), clean(s.Display))
	}
	switch said := s.Platform.Not; {
	case stale != "": // asked again: the device's own OS now states a system of the scope
		says = "Asked again:" + stale + " " + says
	case len(said) > 0: // asked again: the CVE's systems moved past what the person said (the scope changed)
		var added []string
		for _, id := range scope {
			if !slices.ContainsFunc(said, func(n string) bool { return platformWithin(id, n) }) {
				added = append(added, id)
			}
		}
		says = fmt.Sprintf("Asked again: %s said it runs on none of %s, and %s now also affects %s. %s",
			cmp.Or(s.Platform.By, "a person"), platformNames(said), v.CVE, platformNames(added), says)
	}
	another := UncheckedAnswer{Label: "Another system", Platform: &PlatformAnswer{Not: other}, Outcome: o, Says: says}
	if ids, why := trustedPlatform(a, s, in); len(ids) > 0 && !slices.ContainsFunc(ids, func(id string) bool { return !apartFrom(id, scope) }) {
		another.Chosen, another.Evidence = true, upperFirst(why)+"."
	}
	return append(out, another)
}

// upperFirst is s with its first letter in upper case.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
