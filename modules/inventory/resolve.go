package inventory

import (
	"cmp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/pkgrel"
)

// The software line resolver: one pure function from what the sources read of one software of one device (its readings) to what
// the device runs (the effective reading). Every write path that changes a reading (a list replaced, a person's entry set or
// cleared, a "not installed" mark) runs it in the same transaction and stores its result on inv_software (settleLine); the
// selfcheck and the tests recompute it and compare.
//
// The rules, in order:
//  1. A person's entry (source manual) is the line until a reading first seen after the entry was set reads a newer release, or an
//     agent reports a newer release after it (the agent reads the package database: what it reports now is installed now, as the
//     version dialog promises); then the entry lapses: it is deleted and the history says so. A reading that is older, the same
//     release, or another source's that was already there when the person set the entry never lapses it (a banner the person
//     corrected says the same again at every scan), nor does a pair of versions that cannot be ordered.
//  2. While the entry holds, an agent that reads the very release the person gave (with more or less detail, core/pkgrel) confirms
//     it: the agent's reading is the line's value, with the package release and the packaged flag the agent read. Any other source
//     that agrees leaves the person's value as it is.
//  3. Without an entry, the strongest source is the line: an agent (osquery, Wazuh, the box's own list) over what the device states
//     (SNMP, the OS it announces) over a scan's banner over traffic; nmap's OS fingerprint guess only when nothing else reads it.
//     Of several readings of the strongest source (two installs), the newest release.
//  4. Every other reading of another release still feeds matching (an older second install, another port), unless the person's
//     entry holds and the reading was already there when the person set it: the person looked at it and said otherwise. Such a
//     reading sets differs.
//     A person's entry without a version names the product, never its release: it holds no version against a source. When a
//     source other than nmap's guess reads a release of the line, rules 1 to 4 run as if there were no entry (the strongest source
//     with a release is the line, under the person's name for it); the entry stays a reading, so the line stays the person's when
//     no source reads it any more, and a version-less entry never leaves the line without the release a source read.
//     4a. A device's NTLM answer (instance ntlm: a Windows build without its monthly update revision, "10.0.26100") never feeds
//     matching beside an agent's reading or a person's entry with a version: those read the full build ("10.0.26100.9711"), which
//     the NTLM build only repeats with less, or a newer build the machine moved to since (a stale 26100 after an upgrade to 26200).
//  5. A "not installed" mark holds until a reading first seen after the mark (a new install, or the source reading a new release),
//     also across a removal. A line with no reading and no entry is removed; one that gets a reading again is present.

// The instances a source gives that mean something to the resolver.
const (
	instanceOSGuess = "os_guess" // nmap's OS fingerprint: a guess, never matched
	instanceOS      = "os"       // the operating system a network device states (SNMP, LLDP)
	// instanceNTLM is the Windows build a device names in its NTLM answer (observe.InstanceNTLM), without the update revision (rule 4a)
	instanceNTLM = observe.InstanceNTLM
)

// The states of a software line.
const (
	statePresent      = "present"
	stateNotInstalled = "not_installed"
	stateRemoved      = "removed"
)

// sourceManual is the source of a person's entry.
const sourceManual = "manual"

// Reading is what one source reads now of one software line (inv_software_reading).
type Reading struct {
	Source, Instance             string
	Display, Version, PkgVersion string
	PkgSource, CPE, SetBy        string
	Packaged                     bool
	Confidence                   float64
	FirstSeen, SeenAt            string // fixed-width UTC times: text order is time order
	// Addr is the address a network scan read it at: "" for the device's main address and for every source that reads the whole
	// machine, else the id of one of the device's other addresses (INV-57). Two interfaces of one device read by one scan are two
	// readings.
	Addr string
	// pkgMeta is who built and who made the package (pkg_meta, metaOf; its Origin: observe.OriginDistribution, observe.OriginVendor,
	// "" when not known), read only for the matcher (matchSoftware); zero on every other read.
	pkgMeta observe.PkgMeta
}

// readView is what findings reads of one reading: the reading fields of MatchInput's row (MatchSoftware: display, versions, source
// package, CPE, packaged, who set it, who built the package — its whole pkg_meta). Which reading of a line wins (Resolve) reads the
// source, the time and the release, never the confidence, which a scan's score moves at every scan: it is not in the view. A list that
// changes any of it changes the device's software for findings, whatever its version did, so the device is matched again
// (ReplaceSoftware); TestReadViewCoversTheMatchInput keeps it in step with MatchSoftware.
type readView struct {
	display, version, pkgVersion, pkgSource, cpe, setBy string
	packaged                                            bool
	meta                                                observe.PkgMeta
}

// view is r as findings reads it, with meta its kept pkg_meta (metaOf), the display cut as the store keeps it.
func (r Reading) view(meta observe.PkgMeta) readView {
	return readView{display: clip(r.Display, maxSwField), version: r.Version, pkgVersion: r.PkgVersion, pkgSource: r.PkgSource, cpe: r.CPE,
		setBy: r.SetBy, packaged: r.Packaged, meta: meta}
}

// entry says whether the reading is a person's entry.
func (r Reading) entry() bool { return r.Source == sourceManual }

// guess says whether the reading is nmap's OS fingerprint guess.
func (r Reading) guess() bool { return r.Instance == instanceOSGuess }

// selfStated says whether the reading is a scan's reading of what the device states about its own firmware (the stated mark the scan
// sets, observe.StatedInstance), never a guess.
func (r Reading) selfStated() bool {
	return r.Source == string(observe.Nmap) && r.Instance == observe.StatedInstance && !r.guess()
}

// LineState is what a line holds besides its readings: its state and when a person marked it not installed.
type LineState struct {
	State          string
	NotInstalledAt string
}

// Resolution is the resolver's answer for one line.
type Resolution struct {
	// Effective is the line's value; meaningful only when Live (a line without readings keeps the value it had).
	Effective Reading
	Live      bool
	// Lapsed is the person's entry a newer reading outgrew (the caller deletes it), By that reading; nil when none lapsed.
	Lapsed, LapsedBy *Reading
	// Matched are the other readings that feed matching besides Effective (rule 4); Differs is len(Matched) > 0.
	Matched []Reading
	Differs bool
	// State is the line's state after the readings; Unmarked says a "not installed" mark ended (rule 5).
	State    string
	Unmarked bool
	// ReadName is the effective reading's own name: the same as Effective.Display, except when rule 3 shows the person's name for the
	// line instead. Facts the device states in its name (an ESXi build) are read from it by the matcher.
	ReadName string
}

// readingRank is the place of a reading in rule 3, highest first.
func readingRank(r Reading) int {
	switch {
	case r.guess():
		return 1
	case r.entry():
		return 7
	}
	switch r.Source {
	case "osquery", "wazuh", "box", "agent":
		return 6
	case "snmp":
		return 5
	case "passive":
		if statedInstance(r.Instance) {
			return 5 // the OS a device announces on its own vendor's card (LLDP, CDP, MNDP)
		}
		return 2
	case "nmap", "scan":
		return 3
	}
	return 0
}

// agentSources are the reading sources of the agents (they rank as one class, observe.ClassOf).
var agentSources = []string{"osquery", "wazuh", "box", "agent"}

// agentSource says whether a reading source is one of the agents.
func agentSource(source string) bool { return slices.Contains(agentSources, source) }

// sourceClass is the class a reading source is shown and matched as: "agent" for the agents, the source otherwise.
func sourceClass(source string) string {
	if agentSource(source) {
		return "agent"
	}
	return source
}

// Resolve applies the rules above to the readings of one line.
func Resolve(line LineState, readings []Reading) Resolution {
	rs := slices.Clone(readings)
	// a stable order first, so the result never depends on the order the database returned
	slices.SortFunc(rs, func(a, b Reading) int {
		return cmp.Or(readingRank(b)-readingRank(a), strings.Compare(b.SeenAt, a.SeenAt), strings.Compare(a.Source, b.Source), strings.Compare(a.Instance, b.Instance),
			strings.Compare(a.Addr, b.Addr))
	})
	res := Resolution{State: line.State}
	var entry *Reading
	for i := range rs {
		if rs[i].entry() {
			entry = &rs[i]
			break
		}
	}
	var named *Reading // a version-less entry a source's release fills (rule 3): it names the line, the source gives its value
	if entry != nil && !hasRelease(*entry) && slices.ContainsFunc(rs, func(r Reading) bool { return !r.entry() && !r.guess() && hasRelease(r) }) {
		named, entry = entry, nil
	}
	// rule 1: the newest release among the readings first seen after the entry that read a newer release than it
	if entry != nil {
		var by *Reading
		for i := range rs {
			r := &rs[i]
			after := r.FirstSeen > entry.FirstSeen || agentSource(r.Source) && r.SeenAt > entry.FirstSeen
			if r.entry() || r.guess() || !after || !newerRelease(r.Version, r.PkgVersion, entry.Version, entry.PkgVersion) {
				continue
			}
			if by == nil || newerRelease(r.Version, r.PkgVersion, by.Version, by.PkgVersion) {
				by = r
			}
		}
		if by != nil {
			e, b := *entry, *by
			res.Lapsed, res.LapsedBy = &e, &b
			rs = slices.DeleteFunc(rs, Reading.entry)
			entry = nil
		}
	}
	// rule 5
	switch {
	case len(rs) == 0:
		res.State = stateRemoved
		return res
	case line.State == stateNotInstalled || line.State == stateRemoved && line.NotInstalledAt != "": // a removed line keeps the mark
		res.State = stateNotInstalled
		for _, r := range rs {
			if !r.entry() && r.FirstSeen > line.NotInstalledAt {
				res.State, res.Unmarked = statePresent, true
				break
			}
		}
	default:
		res.State = statePresent
	}
	res.Live = true
	// rules 2 and 3
	if entry != nil {
		res.Effective = *entry
		for _, r := range rs { // an agent's reading of the person's very release confirms it: it is the line
			if agentSource(r.Source) && r.Version != "" && pkgrel.Same(entry.Version, entry.PkgVersion, r.Version, r.PkgVersion) {
				res.Effective = r
				break
			}
		}
	} else {
		var best *Reading
		for i := range rs {
			r := &rs[i]
			if named != nil && (r.entry() || r.guess() || !hasRelease(*r)) {
				continue
			}
			if best == nil || readingRank(*r) == readingRank(*best) && newerRelease(r.Version, r.PkgVersion, best.Version, best.PkgVersion) {
				best = r
			}
		}
		res.Effective = *best
		res.ReadName = best.Display
		if named != nil && named.Display != "" {
			res.Effective.Display = named.Display // what the person called it ("FortiGate"), at the release a source read
		}
	}
	// rule 4
	eff := res.Effective
	fullBuild := slices.ContainsFunc(rs, func(r Reading) bool { return (agentSource(r.Source) || r.entry()) && hasRelease(r) })
	for _, r := range rs {
		if r.entry() || r.guess() || r.Source == eff.Source && r.Instance == eff.Instance && r.Addr == eff.Addr {
			continue
		}
		if r.Instance == instanceNTLM && fullBuild { // rule 4a
			continue
		}
		if pkgrel.Same(eff.Version, eff.PkgVersion, r.Version, r.PkgVersion) || !hasRelease(r) && !hasRelease(eff) {
			continue // the same release, or no release on either side: nothing differs
		}
		if entry != nil && r.FirstSeen <= entry.FirstSeen {
			continue // the person saw it when they set their version
		}
		res.Matched = append(res.Matched, r)
	}
	res.Differs = len(res.Matched) > 0
	return res
}

// hasRelease says whether a reading reads a release (a version or a package release).
func hasRelease(r Reading) bool {
	return strings.TrimSpace(r.Version) != "" || strings.TrimSpace(r.PkgVersion) != ""
}
