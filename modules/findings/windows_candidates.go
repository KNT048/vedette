package findings

import (
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/winrel"
)

// A Windows line with its full build ("10.0.26100.1000") and no CPE naming its release: a network read named the build alone (NTLM:
// "Windows (build 26100)", a build both Windows 11 24H2 and Windows Server 2025 are) and a person then typed the full build winver
// shows, or a person entered Windows with its build. Without a release, no Windows rule reads it (winDevice needs the release's CPE) and
// an exploited Windows CVE would only reach it by name. So it is read as every release core/winrel says its build is
// (winrel.ByBuildBoth): one row per release, each with that release's CPE and the line's ID, so a CVE is a finding when it affects any
// of them (the finding's best match, its evidence saying which release it was read as), a proof only when every release proves it
// (one row left undecided keeps the pair unproved), and a question when none decides. The client and the server release of a build
// take the same monthly update revisions, so a fix is one build for both.

// withWindowsCandidates replaces each such line by one row per release of its build (winCandidateRows); every other row stays.
func withWindowsCandidates(sws []Software) []Software {
	if !slices.ContainsFunc(sws, func(s Software) bool { return len(winCandidateRows(s)) > 0 }) {
		return sws
	}
	out := make([]Software, 0, len(sws)+1)
	for _, s := range sws {
		if rows := winCandidateRows(s); len(rows) > 0 {
			out = append(out, rows...)
			continue
		}
		out = append(out, s)
	}
	return out
}

// winCandidateRows is s read as each release of its build, the client first, with that release's operating-system CPE at the line's
// version; nil when s is not a Microsoft Windows line with a full build and no release CPE, or when core/winrel knows no release of
// the build (an Insider build: winUnknownBuild reads it).
func winCandidateRows(s Software) []Software {
	in := newSWInfo(s, "")
	if _, ok := windowsProduct(in.cpe); in.hasCPE && ok || !windowsLine(s, in) {
		return nil
	}
	v := strings.TrimSpace(s.Version)
	m := winVersionRE.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	b, _ := strconv.Atoi(m[1])
	rels := winrel.ByBuildBoth(b)
	if len(rels) == 0 {
		return nil
	}
	var names []string
	if len(rels) > 1 {
		for _, r := range rels {
			names = append(names, r.Display)
		}
	}
	out := make([]Software, 0, len(rels))
	for _, r := range rels {
		c := s
		c.CPE = "cpe:2.3:o:microsoft:" + r.Product + ":" + v + ":*:*:*:*:*:*:*"
		c.winAs = names
		out = append(out, c)
	}
	return out
}

// winAsNote is the sentence a finding of a row read as one release of its build adds to its evidence: which releases the build may
// be and which one the CVE affects; "" for every other row.
func winAsNote(s Software, in swInfo) string {
	if len(s.winAs) < 2 {
		return ""
	}
	d, ok := winDevice(in)
	if !ok {
		return ""
	}
	return " Vedette does not know whether this machine runs " + strings.Join(s.winAs, " or ") + " (both are build " +
		strconv.Itoa(d.rel.Build) + "): it is checked as each, and this CVE affects it as " + d.rel.Display + "."
}
