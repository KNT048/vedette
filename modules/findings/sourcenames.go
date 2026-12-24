package findings

// The names of a group. On the Red Hat family the row that stands for the binaries of one source rpm (sourceGroups) is read under
// every binary's name: the family's data lists each binary on its own (a fix may be listed under rpm-libs and python3-rpm and not under
// rpm), and the parts are never matched on their own. Each rule that reads the row's package in the distribution's data reads one
// binary at a time, as it reads any row (withPkg: the binary's name alone), and the group takes one word from those (the group*
// functions below, which distroVerdict, distroSpeaks, distroWaits and distroSilence hand a row with pkgAlso to). A rule that only
// labels the row (distroWaitOf, the update a line's evidence names) keeps the row's own name: one wait or one label per group.
// TestDistroPackageReadsKnowTheGroup lists every function that reads the row's package.

// pkgNames is the package names the distribution's data is read under for row in: its own (pkgSrc), then the other binaries of the
// source rpm it stands for (pkgAlso); nil for a row without a package.
func (in swInfo) pkgNames() []string {
	if in.pkgSrc == "" {
		return nil
	}
	if len(in.pkgAlso) == 0 {
		return []string{in.pkgSrc}
	}
	return append([]string{in.pkgSrc}, in.pkgAlso...)
}

// withPkg is row in read as the one binary name: what each rule reads of one binary of the group.
func (in swInfo) withPkg(name string) swInfo {
	in.pkgSrc, in.pkgAlso = name, nil
	return in
}

// groupVerdict is distroVerdict of a row that stands for a group (pkgAlso): each binary's word, then one word for the group:
//  1. a binary the data states affected (distroNeeded) makes the group affected: "affected, no fix yet" outranks a fix (the cautious
//     word, as disagreeing), else the highest fix (the update that fixes every binary); on a tie, the first name (the row's own);
//  2. else a binary the data states it is still triaging for the release leaves the group without a word (distroSilence: Triaging),
//     whatever another binary's fix says;
//  3. else fixed here (or released after every fix), else not affected, of the first name that says so;
//  4. else no word.
//
// The answer names the binary whose word decided (distroAnswer.pkg), so its evidence names the package the data lists.
func groupVerdict(in swInfo, v Vuln) (distroAnswer, bool) {
	var need, calm distroAnswer
	var needOK, calmOK, triage bool
	for _, n := range in.pkgNames() {
		one := in.withPkg(n)
		a, ok := distroVerdict(one, v)
		switch {
		case !ok:
			triage = triage || distroSilence(one, v) == DistroTriaging
		case a.kind == distroNeeded:
			if !needOK || needsMore(in.pkgDistro, a, need) {
				need, needOK = a, true
			}
		case !calmOK || calmRank(a) > calmRank(calm):
			calm, calmOK = a, true
		}
	}
	switch {
	case needOK:
		return need, true
	case triage:
		return distroAnswer{}, false
	}
	return calm, calmOK
}

// needsMore says the affected word a asks more of the group than b: "affected, no fix yet" over a fix, else a higher fix.
func needsMore(d *distroData, a, b distroAnswer) bool {
	if a.noFix() != b.noFix() {
		return a.noFix()
	}
	if a.noFix() {
		return false
	}
	c, ok := d.compare(a.fixed, b.fixed)
	return ok && c > 0
}

// calmRank orders the words that decide a group not affected: a fix it has over a statement that the package is not affected.
func calmRank(a distroAnswer) int {
	if a.kind == distroNotAffected {
		return 1
	}
	return 2
}

// groupSpeaks is distroSpeaks of a row that stands for a group: the data states something of one of its binaries.
func groupSpeaks(in swInfo, v Vuln) bool {
	for _, n := range in.pkgNames() {
		if distroSpeaks(in.withPkg(n), v) {
			return true
		}
	}
	return false
}

// groupWaits is distroWaitsOn of a row that stands for a group: the data of one of its binaries is not on the box yet (nothing opens or
// closes from the others' alone).
func groupWaits(in swInfo, v Vuln) (string, []string, bool) {
	for _, n := range in.pkgNames() {
		if why, feeds, wait := distroWaitsOn(in.withPkg(n), v); wait {
			return why, feeds, true
		}
	}
	return "", nil, false
}

// silenceRank orders the causes of a group's silence, the one that says most of why its data decides nothing first: a binary being
// triaged, then a binary's word about another build, then a binary's rows of other releases (the group's own package there), then
// the CVE listed for other packages (a binary the data has no row of falls back to it), not listed.
var silenceRank = []string{DistroTriaging, DistroOtherBuild, DistroOtherReleases, DistroOtherPackages, DistroNotListed}

// groupSilence is distroSilence of a row that stands for a group: the group's word (groupVerdict) as for any row, else the cause the
// silence of its binaries gives (silenceRank); a cause of the row itself (no data, no release known) is the same for every binary.
func groupSilence(in swInfo, v Vuln) string {
	if a, ok := groupVerdict(in, v); ok {
		if a.noFix() && !v.exploited() {
			return DistroNoFixYet
		}
		return ""
	}
	best, rank := "", len(silenceRank)
	for _, n := range in.pkgNames() {
		c := distroSilence(in.withPkg(n), v)
		if c == "" {
			continue // a binary whose own word decides: another binary's silence is the group's
		}
		i := len(silenceRank)
		for j, r := range silenceRank {
			if r == c {
				i = j
			}
		}
		if i == len(silenceRank) {
			return c // no data, no release known, its data not loaded: about the row, not one binary
		}
		if i < rank {
			best, rank = c, i
		}
	}
	return best
}
