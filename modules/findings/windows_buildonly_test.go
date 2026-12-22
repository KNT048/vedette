package findings

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// winBuildOnly is a device whose Windows line comes from a network read that gives the build and no update revision (NTLM's version
// field): version "10.0.<build>", the release's CPE when the build names one release, "Windows (build N)" without a CPE when it names a
// client and a server release.
func winBuildOnly(build int, product, cpeProduct string) Asset {
	v := "10.0." + strconv.Itoa(build)
	s := Software{ID: "s-win", Display: product, Vendor: "microsoft", Product: product, Version: v, Source: "nmap",
		KevKeys: []string{"microsoft|windows"}}
	if cpeProduct != "" {
		s.CPE = "cpe:2.3:o:microsoft:" + cpeProduct + ":" + v + ":*:*:*:*:*:*:*"
	}
	return Asset{ID: "a-pc", Name: "pc-01", OS: "Microsoft Windows", Software: []Software{s}}
}

// A build without its update revision is never inside a range whose bound is a revision of that build: "10.0.26100" is not below
// "10.0.26100.7092" (it may be any monthly update of 26100), so the line opens no finding from it, for a release the build names and
// for a build that names a client and a server release alike.
func TestWindowsBuildOnlyLineNeverYesFromARevisionBound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		a    Asset
	}{
		{"one release", winBuildOnly(26100, "Windows 11 24H2", "windows_11_24h2")},
		{"client or server", winBuildOnly(26100, "Windows (build 26100)", "")},
	} {
		for _, v := range []Vuln{cve62215, cve29824, cve33073} {
			if where, m := oneMatch(t, tc.a, v, false); where == "new" || where == "existing" {
				t.Errorf("%s: %s is a finding (%s, %q) from a bound the build cannot be compared with", tc.name, v.CVE, m.Basis, m.Evidence.Summary)
			}
		}
	}
}

// winOneRelease and winClientOrServer are the two shapes of a build-only line the network read gives.
var (
	winOneRelease     = winBuildOnly(26100, "Windows 11 24H2", "windows_11_24h2")
	winClientOrServer = winBuildOnly(26100, "Windows (build 26100)", "")
)

// askedPatch is the windows_patch_level question of cve on the Windows line (s-win), explained as the match pass stores it; false when
// there is none.
func askedPatch(res MatchResult, cve string) (Question, bool) {
	for _, q := range questionsOfMatch(res) {
		if q.CVE == cve && q.SoftwareID == "s-win" && q.Detail.Undecided != nil && q.Detail.Undecided.Reason == UndecidedWindowsPatch {
			return q, true
		}
	}
	return Question{}, false
}

// decided says the matcher said something of cve beyond a question: a finding, a proof, a ruled-out reading, a name-only or aged match,
// an "add the version" item, a platform or not-comparable listing.
func decided(res MatchResult, cve string) string {
	for name, ms := range map[string][]Match{"new": res.New, "existing": res.Existing, "not affected": res.NotAffected, "unlisted": res.Unlisted,
		"name only": res.NameOnly, "aged": res.Aged, "other platform": res.OtherPlatform, "asked": res.Asked} {
		if slices.ContainsFunc(ms, func(m Match) bool { return m.CVE == cve }) {
			return name
		}
	}
	for _, n := range res.NeedVersion {
		if slices.Contains(n.CVEs, cve) {
			return "needs a version"
		}
	}
	return ""
}

// Every CVE that reaches a build-only line is one windows_patch_level question and nothing else, whatever path would have read it:
// NVD's revision bounds, Microsoft's CVE.org ranges NVD has not analysed (one starts above the bare build, so a comparison would read
// it "outside"), an entry with a scan template and no rows yet (a product match that a template keeps as a finding), the release's
// ended-and-bracketed rule, an entry naming only other releases, and a finding the line already has (never proved gone).
func TestWindowsBuildOnly_EveryPathIsOneQuestion(t *testing.T) {
	t.Parallel()
	cveOrg := Vuln{CVE: "CVE-2026-21001", Vendor: "Microsoft", Product: "Windows", DateAdded: winDay("2026-10-14"), Published: winDay("2026-10-14"),
		NVDAnswered: true, RangesFrom: RangesCVEOrg, Origin: RangeCNA, Affected: []Affected{
			{CPE: "cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "10.0.26100.1742", EndExcl: "10.0.26100.6899"}, VendorList: true},
			{CPE: "cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "10.0.26100.1742", EndExcl: "10.0.26100.6899"}, VendorList: true}}}
	template := Vuln{CVE: "CVE-2026-21002", Vendor: "Microsoft", Product: "Windows", DateAdded: winDay("2026-11-01"), Published: winDay("2026-10-30"), HasTemplate: true}
	clfs := nvdWindows("CVE-2025-29824", "2025-04-08", nvdRow{"windows_10_21h2", "*", "x64", "10.0.19044.5737"}, nvdRow{"windows_11_22h2", "*", "x64", "10.0.22621.5189"},
		nvdRow{"windows_11_24h2", "*", "x64", "10.0.26100.3775"}, nvdRow{"windows_server_2025", "*", "x64", "10.0.26100.3775"})
	clfs.Published = winDay("2025-04-08")
	ended := winBuildOnly(22000, "Windows 11 21H2", "windows_11_21h2")
	for _, tc := range []struct {
		name string
		a    Asset
		v    Vuln
		have bool
	}{
		{"revision bound, one release", winOneRelease, cve62215, false},
		{"revision bound, client or server", winClientOrServer, cve62215, false},
		{"CVE.org ranges only", winOneRelease, cveOrg, true},
		{"CVE.org ranges only, client or server", winClientOrServer, cveOrg, true},
		{"scan template, no rows", winOneRelease, template, false},
		{"scan template, no rows, client or server", winClientOrServer, template, false},
		{"ended release bracketed", ended, clfs, false},
		{"other releases only", winOneRelease, cve36884, false},
		{"an open finding of it", winOneRelease, cve33073, true},
	} {
		res := MatchAsset(tc.a, []Vuln{tc.v}, map[string]bool{tc.v.CVE: tc.have}, winNow)
		if got := decided(res, tc.v.CVE); got != "" {
			t.Errorf("%s: %s is %s, want only a question", tc.name, tc.v.CVE, got)
		}
		q, ok := askedPatch(res, tc.v.CVE)
		if !ok {
			t.Errorf("%s: no windows_patch_level question: %+v", tc.name, res.Unchecked)
			continue
		}
		if w := q.Detail.Windows; w == nil || w.Build != "10.0."+strconv.Itoa(winOnlyBuild(tc.a)) || len(w.Releases) == 0 {
			t.Errorf("%s: the question's Windows detail %+v", tc.name, q.Detail.Windows)
		}
		if tc.have {
			if gs := gateStepsOf(tc.a, tc.v, nil, "s-win", winNow); len(gs) != 0 {
				t.Errorf("%s: the closing gate reads %d steps from the line, want none", tc.name, len(gs))
			}
		}
	}
	// the ambiguous build names both releases; the release's CPE names its own
	res := MatchAsset(winClientOrServer, []Vuln{cve62215}, nil, winNow)
	if q, _ := askedPatch(res, cve62215.CVE); q.Detail.Windows == nil || !slices.Equal(q.Detail.Windows.Releases, []string{"Windows 11 24H2", "Windows Server 2025"}) {
		t.Errorf("client or server: %+v, want both releases of 26100", q.Detail.Windows)
	}
	res = MatchAsset(winOneRelease, []Vuln{cve62215}, nil, winNow)
	if q, _ := askedPatch(res, cve62215.CVE); q.Detail.Windows == nil || !slices.Equal(q.Detail.Windows.Releases, []string{"Windows 11 24H2"}) {
		t.Errorf("one release: %+v", q.Detail.Windows)
	}
}

func winOnlyBuild(a Asset) int {
	b, _ := strconv.Atoi(strings.TrimPrefix(a.Software[0].Version, "10.0."))
	return b
}

// A build-only line's question is never one an advisory check or the AI's research reads (the advisory states fixed builds the bare
// build is never compared with): no check key, so no advisory verdict or AI reading can turn it into a finding or settle it.
func TestWindowsBuildOnly_NoAdvisoryCheck(t *testing.T) {
	t.Parallel()
	res := MatchAsset(winOneRelease, []Vuln{cve62215, cve33073}, nil, winNow)
	qs := questionsOfMatch(res)
	if len(qs) != 2 {
		t.Fatalf("%d questions, want one per CVE: %+v", len(qs), qs)
	}
	sw := winOneRelease.Software[0]
	keyQuestions(qs, map[string]line{sw.ID: {sw: sw}}, map[string]Vuln{cve62215.CVE: cve62215, cve33073.CVE: cve33073}, nil)
	for _, q := range qs {
		if checkable(q) || q.CheckKey != "" || q.Detail.Check != nil {
			t.Errorf("%s: checkable %v, key %q", q.CVE, checkable(q), q.CheckKey)
		}
		it := PossibleItem{Question: q, CVE: q.CVE, State: PossibleOpen}
		if c := PossibleCause(it, ReadState{Ready: true}); c != CauseVersionNeeded {
			t.Errorf("%s: cause %q, want %q", q.CVE, c, CauseVersionNeeded)
		}
		if deferrable(it) {
			t.Errorf("%s: deferrable", q.CVE)
		}
	}
}

// No update is named from a build without its revision: the fix of every reader (the finding's, the CVE page's, exposure's) is unknown.
func TestWindowsBuildOnly_NoFixStep(t *testing.T) {
	t.Parallel()
	for _, a := range []Asset{winOneRelease, winClientOrServer} {
		s := a.Software[0]
		for _, v := range []Vuln{cve62215, cve33073} {
			if f := FixOf(a, s, v); f.Kind != FixUnknown || f.Version != "" {
				t.Errorf("%s %s: FixOf %+v", s.Display, v.CVE, f)
			}
			if f := FixedInFor(a, v); f != nil {
				t.Errorf("%s %s: FixedInFor %+v", s.Display, v.CVE, f)
			}
			if f := FixedInOn(a, s, v); f != nil {
				t.Errorf("%s %s: FixedInOn %+v", s.Display, v.CVE, f)
			}
		}
	}
}

// A build-only line is no reached line: a device whose only versioned line is one cannot be checked, its version unknown; a device with
// another line the catalogue reached was checked, and its Windows line still waits for its revision (an item to review).
func TestWindowsBuildOnly_NotReached(t *testing.T) {
	t.Parallel()
	res := MatchAsset(winOneRelease, []Vuln{cve62215, cve33073}, nil, winNow)
	if len(res.Reached) != 0 {
		t.Errorf("reached %v, want none", res.Reached)
	}
	readable, known := checkReading(winOneRelease, res)
	c := checkOf(&checkRow{at: winNow, readable: readable, known: known}, time.Time{}, 3, true, false, winNow)
	if c.State != CheckCannotCheck || c.Reason == nil || *c.Reason != ReasonVersionUnknown {
		t.Errorf("check %+v, want cannot_check, version_unknown", c)
	}
	withIIS := winOneRelease
	withIIS.Software = append(slices.Clone(withIIS.Software), Software{ID: "s-iis", Display: "Microsoft IIS", Vendor: "microsoft", Product: "internet_information_services",
		Version: "10.0", Source: "nmap", CPE: "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*", KevKeys: []string{"microsoft|internet information services"}})
	iis := Vuln{CVE: "CVE-2026-21003", Vendor: "Microsoft", Product: "Internet Information Services", DateAdded: winDay("2026-10-14"), Published: winDay("2026-10-14"),
		Affected: []Affected{{CPE: "cpe:2.3:a:microsoft:internet_information_services:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "9.0"}}}}
	res = MatchAsset(withIIS, []Vuln{cve62215, iis}, nil, winNow)
	if !slices.Equal(res.Reached, []string{"s-iis"}) {
		t.Errorf("reached %v, want the IIS line alone", res.Reached)
	}
	// the IIS line was checked: so was the device; the Windows line still waits for its revision, an item to review
	if !slices.ContainsFunc(questionsOfMatch(res), versionWaitingQuestion) {
		t.Error("the match does not say a line waits")
	}
	readable, known = checkReading(withIIS, res)
	if c := checkOf(&checkRow{at: winNow, readable: readable, known: known}, time.Time{}, 3, true, false, winNow); c.State != CheckChecked {
		t.Errorf("check beside a checked line %+v, want checked", c)
	}
}

// Beside a row of the full build (an agent's release row, or one of a build the release table does not know) the build-only line is
// not read at all: the full build decides, and nothing is asked of the network's line.
func TestWindowsBuildOnly_AnAgentLineBesideIsTheOnlyOneRead(t *testing.T) {
	t.Parallel()
	ntlm := winOneRelease.Software[0]
	ntlm.ID = "s-ntlm"
	agent := winPC(26100, false, "4000", "x64")
	agent.Software = append(agent.Software, ntlm)
	res := MatchAsset(agent, []Vuln{cve62215, cve33073}, nil, winNow)
	for _, v := range []Vuln{cve62215, cve33073} {
		if !slices.ContainsFunc(res.New, func(m Match) bool { return m.CVE == v.CVE && m.SoftwareID == "s-win" }) {
			t.Errorf("%s: no finding on the agent's line (4000 is below the fix): %+v", v.CVE, res.New)
		}
	}
	if readsLine(res, "s-ntlm") {
		t.Errorf("the network's line was read beside the agent's: %+v", res)
	}
	unknown := Asset{ID: "a-pc", Name: "pc-02", OS: "Microsoft Windows", Software: []Software{
		{ID: "s-win", Display: "Windows (build 28500)", Vendor: "microsoft", Product: "Windows (build 28500)", Version: "10.0.28500.1000", Source: "agent",
			KevKeys: []string{"microsoft|windows"}}, ntlm}}
	res = MatchAsset(unknown, []Vuln{cve62215}, nil, winNow)
	if readsLine(res, "s-ntlm") {
		t.Errorf("the network's line was read beside an agent's unknown build: %+v", res)
	}
}

// Which CVEs reach a build-only line: an exploited one whose rows name Windows; one on no exploited list only when its rows name the
// line's own release (or, for an ambiguous build, its client or its server release); an exploited one whose evidence is too old opens no
// question (INV-14z), listed apart.
func TestWindowsBuildOnly_WhatReachesTheLine(t *testing.T) {
	t.Parallel()
	catalogue := func(cve string, rows ...nvdRow) Vuln {
		v := nvdWindows(cve, "2026-10-14", rows...)
		v.Vendor, v.Product, v.DateAdded, v.Published = "", "", time.Time{}, winDay("2026-10-14")
		return v
	}
	own := catalogue("CVE-2026-21010", nvdRow{"windows_11_24h2", "*", "*", "10.0.26100.6899"})
	server := catalogue("CVE-2026-21011", nvdRow{"windows_server_2025", "*", "*", "10.0.26100.6899"})
	other := catalogue("CVE-2026-21012", nvdRow{"windows_server_2012", "r2", "*", ""}, nvdRow{"windows_10_22h2", "*", "*", "10.0.19045.6456"})
	old := cve62215
	old.CVE, old.Published, old.EvidenceAt = "CVE-2014-21013", winDay("2014-05-01"), winDay("2014-06-01")
	for _, tc := range []struct {
		a     Asset
		v     Vuln
		asked bool
	}{
		{winOneRelease, own, true}, {winOneRelease, server, false}, {winOneRelease, other, false},
		{winClientOrServer, own, true}, {winClientOrServer, server, true}, {winClientOrServer, other, false},
		{winOneRelease, old, false}, {winOneRelease, cve36884, true},
	} {
		res := MatchAsset(tc.a, []Vuln{tc.v}, nil, winNow)
		if _, ok := askedPatch(res, tc.v.CVE); ok != tc.asked {
			t.Errorf("%s %s: asked %v, want %v", tc.a.Software[0].Display, tc.v.CVE, ok, tc.asked)
		}
		if got := decided(res, tc.v.CVE); got != "" {
			t.Errorf("%s %s: %s", tc.a.Software[0].Display, tc.v.CVE, got)
		}
	}
	if res := MatchAsset(winOneRelease, []Vuln{old}, nil, winNow); !slices.ContainsFunc(res.Silenced, func(u Unchecked) bool { return u.CVE == old.CVE }) {
		t.Errorf("an aged CVE is not listed apart: %+v", res.Silenced)
	}
}

// readsLine says the match read line sw at all: a finding, a proof, a question, a silenced pair or a reached line of it.
func readsLine(res MatchResult, sw string) bool {
	on := func(m Match) bool { return m.SoftwareID == sw }
	return slices.ContainsFunc(slices.Concat(res.New, res.Existing, res.NotAffected, res.Unlisted, res.NameOnly, res.Aged), on) ||
		slices.ContainsFunc(slices.Concat(res.Unchecked, res.Silenced), func(u Unchecked) bool { return u.SoftwareID == sw }) || slices.Contains(res.Reached, sw)
}
