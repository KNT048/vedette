package findings

import (
	"slices"
	"strings"
	"testing"
)

const cveRead = "CVE-2026-991200"

// readVuln is a catalogue CVE whose record states its versions only in words: no affected entry, and a model's reading of
// "Agent Flow before 4.0, from 2.0".
func readVuln(affected ...Affected) Vuln {
	if affected == nil {
		affected = []Affected{{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", AffectedOnly: true, Range: VersionRange{StartIncl: "2.0", EndExcl: "4.0"}}}
	}
	return Vuln{CVE: cveRead, NVDAnswered: true, Published: t0, Read: &RecordReading{Model: "claude-haiku", Day: "2026-12-28", Affected: affected}}
}

func flowDevice(version string) Asset {
	return Asset{ID: "a-1", Name: "nas01", Software: []Software{{ID: "s-flow", Vendor: "Quill", Product: "Agent Flow", Display: "Agent Flow",
		Version: version, Source: "agent", SeenAt: t0}}}
}

// readEnv is a box whose device runs Agent Flow at version, matched once against v.
func readEnv(t *testing.T, version string, v Vuln) *env {
	t.Helper()
	e := newEnv(t)
	e.inv.match["a-1"] = flowDevice(version)
	e.feeds.kev, e.feeds.vulns = nil, []Vuln{v}
	e.match()
	return e
}

func (e *env) readFinding() (state, origin, verified, via, fix, note string) {
	e.t.Helper()
	if err := e.db.Reader().QueryRowContext(e.t.Context(), `SELECT state, range_origin, verified, ifnull(via, ''), ifnull(fix_version, ''), ifnull(note, '')
		FROM fnd_finding WHERE cve = ?`, cveRead).Scan(&state, &origin, &verified, &via, &fix, &note); err != nil {
		e.t.Fatal(err)
	}
	return state, origin, verified, via, fix, note
}

func (e *env) flow(version string, v Vuln) {
	e.t.Helper()
	e.inv.match["a-1"] = flowDevice(version)
	e.feeds.vulns = []Vuln{v}
	e.match()
}

// A version the record's text names as affected is a finding, labelled as read by AI, not verified, its fix the release the text says the
// affected ones are before; without the reading the box says nothing of it.
func TestReading_OpensALabelledFinding(t *testing.T) {
	t.Parallel()
	e := readEnv(t, "3.1", readVuln())
	state, origin, verified, _, fix, _ := e.readFinding()
	if state != string(StateOpen) || origin != RangeReading || verified != string(VerifiedNo) || fix != "4.0" {
		t.Fatalf("finding %s origin %s verified %s fix %q", state, origin, verified, fix)
	}
	var summary string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT json_extract(evidence, '$.summary') FROM fnd_finding WHERE cve = ?`, cveRead).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{ReadingLabel, "claude-haiku", "2026-12-28", "versions from 2.0 before 4.0"} {
		if !strings.Contains(summary, want) {
			t.Errorf("evidence %q does not say %q", summary, want)
		}
	}
	for _, never := range []string{"CVE.org record lists", "NVD lists", "vendor"} {
		if strings.Contains(summary, never) {
			t.Errorf("evidence %q says %q", summary, never)
		}
	}
	v := readVuln()
	v.Read = nil
	if got := MatchAsset(flowDevice("3.1"), []Vuln{v}, nil, t0); len(got.New) != 0 {
		t.Errorf("without the reading: %+v", got.New)
	}
}

// A release outside the reading's range is told nothing by it: no finding, no "not affected", and the questions the data asks of the
// line stay as they were.
func TestReading_NeverSaysNotAffectedOrTakesAQuestionAway(t *testing.T) {
	t.Parallel()
	asked := Vuln{CVE: cveRead, NVDAnswered: true, Published: t0, Vendor: "Quill", Product: "Agent Flow"} // listed, no version anywhere
	for _, version := range []string{"4.0", "5.2", "1.0", ""} {
		for name, base := range map[string]Vuln{"on no list": {CVE: cveRead, NVDAnswered: true, Published: t0}, "listed": asked} {
			with := base
			with.Read = readVuln().Read
			a := flowDevice(version)
			have := map[string]bool{cveRead: true}
			before, after := MatchAsset(a, []Vuln{base}, have, t0), MatchAsset(a, []Vuln{with}, have, t0)
			if len(after.New)+len(after.Existing) != len(before.New)+len(before.Existing) || len(after.NotAffected) != len(before.NotAffected) ||
				len(after.Unchecked) != len(before.Unchecked) || len(after.NameOnly) != len(before.NameOnly) || len(after.NeedVersion) != len(before.NeedVersion) {
				t.Errorf("%s, version %q: with the reading %+v, without %+v", name, version, after, before)
			}
		}
	}
}

// A package its distribution built is the distribution's word alone; a sensor's guess is matched with nothing.
func TestReading_NeverOverTheDistributionOrAGuess(t *testing.T) {
	t.Parallel()
	a := flowDevice("3.1")
	a.Software[0].Guess = true
	if got := MatchAsset(a, []Vuln{readVuln()}, nil, t0); len(got.New) != 0 {
		t.Errorf("a guess: %+v", got.New)
	}
	a = flowDevice("3.1")
	a.OS, a.Software[0].Packaged, a.Software[0].PkgVersion, a.Software[0].PkgSource = "Ubuntu 24.04", true, "3.1-1ubuntu2", "agentflow"
	if got := MatchAsset(a, []Vuln{readVuln()}, nil, t0); len(got.New) != 0 {
		t.Errorf("the distribution's package: %+v", got.New)
	}
}

// A reading the publisher took back or changed, or the source turned off, ends what it opened while nothing else answers for the CVE.
func TestReading_Withdrawn(t *testing.T) {
	t.Parallel()
	gone := Vuln{CVE: cveRead, NVDAnswered: true, Published: t0}
	off := gone
	off.ReadOff = true
	for name, c := range map[string]struct {
		later Vuln
		note  string
	}{
		"gone from the file":    {gone, readingWithdrawnNote},
		"replaced":              {readVuln(Affected{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", AffectedOnly: true, Range: VersionRange{EndExcl: "3.0"}}), readingWithdrawnNote},
		"the source turned off": {off, readingOffNote},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := readEnv(t, "3.1", readVuln())
			e.flow("3.1", c.later)
			state, _, _, via, _, note := e.readFinding()
			if state != string(StateHandled) || via != string(ViaSharedWithdrawn) || note != c.note {
				t.Errorf("finding %s via %s (%q)", state, via, note)
			}
			e.flow("3.1", readVuln())
			if state, _, _, _, _, _ := e.readFinding(); state != string(StateOpen) {
				t.Errorf("the reading is back: %s", state)
			}
		})
	}
}

// NVD or the record starting to answer is no exit by itself: the finding closes only on a proof and is held otherwise.
func TestReading_Outranked(t *testing.T) {
	t.Parallel()
	nvd := func(cpe string, r VersionRange) Vuln {
		return Vuln{CVE: cveRead, NVDAnswered: true, ReadAnswered: true, Published: t0, Affected: []Affected{{CPE: cpe, Range: r}}}
	}
	const flow = "cpe:2.3:a:quill:agentflow:*:*:*:*:*:*:*:*"
	for name, c := range map[string]struct {
		later      Vuln
		state, via string
	}{
		"every version affected": {nvd(flow, VersionRange{}), string(StateOpen), ""},
		"another product name":   {nvd("cpe:2.3:a:quill:agent_flow_server:*:*:*:*:*:*:*:*", VersionRange{EndExcl: "4.0"}), string(StateOpen), ""},
		"proved fixed":           {nvd(flow, VersionRange{EndExcl: "3.0"}), string(StateHandled), string(ViaDataCorrected)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := readEnv(t, "3.1", readVuln())
			e.flow("3.1", c.later)
			state, _, _, via, _, note := e.readFinding()
			if state != c.state || c.via != "" && via == string(ViaSharedWithdrawn) || c.via == "" && via != "" {
				t.Errorf("finding %s via %s (%q)", state, via, note)
			}
		})
	}
	t.Run("NVD also calls it affected", func(t *testing.T) {
		t.Parallel()
		e := readEnv(t, "3.1", readVuln())
		e.flow("3.1", nvd(flow, VersionRange{EndExcl: "3.5"}))
		if state, origin, _, _, _, _ := e.readFinding(); state != string(StateOpen) || origin != RangeNVD {
			t.Errorf("finding %s origin %s", state, origin)
		}
	})
}

// A finding another source opened and only the reading still calls affected is shown as read by AI, and keeps that source's exit.
func TestReading_TheLabelFollowsTheEvidence(t *testing.T) {
	t.Parallel()
	cna := Vuln{CVE: cveRead, NVDAnswered: true, Published: t0, RangesFrom: RangesCVEOrgPartial, Origin: RangeCNA,
		Affected: []Affected{{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{EndExcl: "4.0"}}}}
	e := readEnv(t, "3.1", cna)
	labelled := func() bool {
		var id string
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE cve = ?`, cveRead).Scan(&id); err != nil {
			t.Fatal(err)
		}
		f, err := loadFinding(t.Context(), e.db.Reader(), id)
		if err != nil {
			t.Fatal(err)
		}
		return verificationOf(f, nil).ReadByAI
	}
	if labelled() {
		t.Fatal("the record's own rows are not a reading")
	}
	e.flow("3.1", readVuln())
	if _, origin, _, _, _, _ := e.readFinding(); origin != RangeCNA || !labelled() {
		t.Errorf("origin %s, labelled %v", origin, labelled())
	}
	e.flow("3.1", cna)
	if labelled() {
		t.Error("the record states its versions again")
	}
}

// An update past the reading's end ends the finding as any version move does; a move the reading says nothing about holds it.
func TestReading_AnUpdatePastTheEnd(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{"4.0": string(StateHandled), "5.1": string(StateHandled), "3.9": string(StateOpen), "1.0": string(StateOpen)} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			e := readEnv(t, "3.1", readVuln())
			e.flow(version, readVuln())
			if state, _, _, via, _, _ := e.readFinding(); state != want || want == string(StateHandled) && via != string(ViaVersionMoved) {
				t.Errorf("finding %s via %s, want %s", state, via, want)
			}
		})
	}
}

// A finding another source opened does not become the reading's: its exit is not the withdrawal's.
func TestReading_AnotherSourcesFindingIsNotTheReadings(t *testing.T) {
	t.Parallel()
	cna := Vuln{CVE: cveRead, NVDAnswered: true, Published: t0, RangesFrom: RangesCVEOrgPartial, Origin: RangeCNA,
		Affected: []Affected{{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{EndExcl: "4.0"}}}}
	e := readEnv(t, "3.1", cna)
	e.flow("3.1", readVuln())
	if state, origin, _, _, _, _ := e.readFinding(); state != string(StateOpen) || origin != RangeCNA {
		t.Fatalf("finding %s origin %s", state, origin)
	}
	e.flow("3.1", Vuln{CVE: cveRead, NVDAnswered: true, Published: t0})
	if state, _, _, via, _, _ := e.readFinding(); state != string(StateOpen) || via != "" {
		t.Errorf("finding %s via %s: want it held", state, via)
	}
}

// An exploited CVE with no version anywhere: the reading's finding is of the exploited list's urgency.
func TestReading_ExploitedCVE(t *testing.T) {
	t.Parallel()
	v := readVuln()
	v.Vendor, v.Product, v.Source, v.DateAdded = "Quill", "Agent Flow", "cisa-kev", t0
	got := MatchAsset(flowDevice("3.1"), []Vuln{v}, nil, t0)
	if len(got.New) != 1 || !got.New[0].byReading || len(got.Unchecked) != 0 {
		t.Fatalf("%+v", got)
	}
	if u := MatchAsset(flowDevice("4.2"), []Vuln{v}, nil, t0); len(u.New) != 0 || slices.ContainsFunc(u.NotAffected, func(Match) bool { return true }) {
		t.Errorf("a fixed release: %+v", u)
	}
}

// A reading of the maker's page the record names says so, with the address, in the finding's evidence.
func TestReading_FromTheMakersPage(t *testing.T) {
	t.Parallel()
	v := readVuln()
	v.Read.Page = "https://quill.example/security/2026-07"
	got := MatchAsset(flowDevice("3.1"), []Vuln{v}, nil, t0)
	if len(got.New) != 1 {
		t.Fatalf("%+v", got)
	}
	s := got.New[0].Evidence.Summary
	if !strings.Contains(s, ReadingPageLabel+" "+v.Read.Page) || strings.Contains(s, ReadingLabel) {
		t.Errorf("evidence %q", s)
	}
}

// An exact release the reading names is found when the device writes it the same way, though it orders against nothing.
func TestReading_AnExactReleaseThatDoesNotOrder(t *testing.T) {
	t.Parallel()
	const ver = "4.1.5cu.748_B20211015"
	v := readVuln(Affected{CPE: "cpe:2.3:*:quill:agentflow:" + ver + ":*:*:*:*:*:*:*", AffectedOnly: true})
	for version, want := range map[string]int{ver: 1, "4.1.5cu.749_B20220101": 0, "4.1.5": 0} {
		if got := MatchAsset(flowDevice(version), []Vuln{v}, nil, t0); len(got.New) != want {
			t.Errorf("%s: %d findings", version, len(got.New))
		}
	}
	e := readEnv(t, ver, v)
	e.match()
	if state, _, _, via, _, _ := e.readFinding(); state != string(StateOpen) || via != "" {
		t.Errorf("finding %s via %s on a second match", state, via)
	}
}

// A reading limited to some operating systems speaks only for a line known to run one of them.
func TestReading_OnItsSystemsOnly(t *testing.T) {
	t.Parallel()
	limited := func(systems ...string) Vuln {
		return readVuln(Affected{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", AffectedOnly: true, Systems: systems, Range: VersionRange{EndExcl: "14.8"}})
	}
	on := func(os string) Asset {
		a := flowDevice("14.7")
		a.AgentOS = os
		return a
	}
	for os, want := range map[string]int{"Microsoft Windows 11 Pro 10.0.26100": 0, "macOS 14.7": 1, "": 0} {
		got := MatchAsset(on(os), []Vuln{limited("macos")}, nil, t0)
		if len(got.New) != want {
			t.Errorf("%q: %d findings", os, len(got.New))
		}
		if want == 1 && !strings.Contains(got.New[0].Evidence.Summary, "before 14.8 on macOS") {
			t.Errorf("evidence %q", got.New[0].Evidence.Summary)
		}
	}
	e := newEnv(t)
	e.inv.match["a-1"] = on("macOS 14.7")
	e.feeds.kev, e.feeds.vulns = nil, []Vuln{limited("macos")}
	e.match()
	e.inv.match["a-1"] = on("") // the box lost sight of the system: nothing is withdrawn
	e.match()
	if state, _, _, via, _, _ := e.readFinding(); state != string(StateOpen) {
		t.Errorf("the system is not known any more: finding %s via %s", state, via)
	}
	e.inv.match["a-1"] = on("macOS 14.7")
	e.feeds.vulns = []Vuln{limited("windows")} // the next file names another system
	e.match()
	if state, _, _, via, _, note := e.readFinding(); state != string(StateHandled) || via != string(ViaSharedWithdrawn) || note != readingWithdrawnNote {
		t.Errorf("finding %s via %s (%q)", state, via, note)
	}
}

// A reading corrected to one system ends what it opened as a reading of every system, also on a device whose system the box does not
// know (a firewall): it would not open there now.
func TestReading_LimitedLater(t *testing.T) {
	t.Parallel()
	e := readEnv(t, "3.1", readVuln())
	if state, _, _, _, _, _ := e.readFinding(); state != string(StateOpen) {
		t.Fatalf("finding %s", state)
	}
	e.flow("3.1", readVuln(Affected{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", AffectedOnly: true, Systems: []string{"other"},
		Range: VersionRange{StartIncl: "2.0", EndExcl: "4.0"}}))
	if state, _, _, via, _, note := e.readFinding(); state != string(StateHandled) || via != string(ViaSharedWithdrawn) || note != readingWithdrawnNote {
		t.Errorf("finding %s via %s (%q)", state, via, note)
	}
}

// Every surface that words a finding's confirmation says the affected versions were read by AI: the view's verification, the notice's
// line, the AI's and MCP's sentence, and the count of a block and a card of fixes.
func TestReading_IsLabelledWhereverTheFindingIsWorded(t *testing.T) {
	t.Parallel()
	e := readEnv(t, "3.1", readVuln())
	views, err := e.svc.Views(t.Context(), ViewFilter{CVE: cveRead})
	if err != nil || len(views) != 1 {
		t.Fatalf("%v %v", views, err)
	}
	v := views[0]
	if j := v.JSON(); !j.Verification.ReadByAI {
		t.Error("the API view's verification does not say it")
	}
	if line := v.VerificationLine(); !strings.HasSuffix(line, "versions read by AI") {
		t.Errorf("line %q", line)
	}
	if s := v.ConfirmText(); !strings.Contains(s, "read by AI") {
		t.Errorf("confirmation %q", s)
	}
	row := cveRow(v)
	if !row.Verification.ReadByAI || row.AI {
		t.Errorf("row %+v: want the reading's mark, not the box's own AI's", row)
	}
}

// Releases the ordinary comparison does not order: the release written as an included bound is inside the range, and two releases
// written the same way but for their numbers order by the numbers. A release written another way is compared with nothing.
func TestReading_ReleasesAsWritten(t *testing.T) {
	t.Parallel()
	upTo := func(end string) VersionRange { return VersionRange{EndIncl: end} }
	before := func(end string) VersionRange { return VersionRange{StartIncl: "0", EndExcl: end} }
	for name, c := range map[string]struct {
		r       VersionRange
		yes, no []string
	}{
		"up to a build string": {upTo("GEN_ZTE_V1.0.0B28"), []string{"GEN_ZTE_V1.0.0B28", "gen_zte_v1.0.0b28", "GEN_ZTE_V1.0.0B07"}, []string{"GEN_ZTE_V1.0.0B29", "OTHER_V1.0.0B28"}},
		"up to a revision":     {upTo("r2117"), []string{"r2117", "r9"}, []string{"r2118", "2117"}},
		"before a letter":      {before("R14"), []string{"R13"}, []string{"R14", "R15", "13", "R13 beta"}},
		"before a prefixed":    {before("app.00007.00005"), []string{"app.00007.00004"}, []string{"app.00007.00005", "app.00008.00001"}},
		"between":              {VersionRange{StartIncl: "tdx1.2", EndExcl: "tdx1.5"}, []string{"tdx1.4", "tdx1.2"}, []string{"tdx1.1", "tdx1.5", "1.4"}},
		"before a date word":   {before("June-R1-2026"), []string{"June-R1-2025"}, []string{"July-R1-2025", "June-R1-2026"}},
		"a year leads":         {before("R2-2025"), []string{"R1-2025"}, []string{"R1-2026", "R3-2024"}},
		"two numberings":       {before("2026.2.3"), []string{"2026.2.2"}, []string{"263.9005.87", "2026.2.3"}},
		"a build beside years": {before("2026.2.3-b1"), nil, []string{"263.9005.87-b1"}},
	} {
		v := readVuln(Affected{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", AffectedOnly: true, Range: c.r})
		for _, version := range c.yes {
			if got := MatchAsset(flowDevice(version), []Vuln{v}, nil, t0); len(got.New) != 1 {
				t.Errorf("%s: %s: %d findings", name, version, len(got.New))
			}
		}
		for _, version := range c.no {
			if got := MatchAsset(flowDevice(version), []Vuln{v}, nil, t0); len(got.New) != 0 {
				t.Errorf("%s: %s: a finding", name, version)
			}
		}
	}
}

// What opens a finding on a release written as a build string or revision also ends it: an update past the end by that order is a
// version move; a release written another way, or an earlier one, ends nothing. A placeholder is no version and opens nothing.
func TestReading_AnUpdatePastAWrittenEnd(t *testing.T) {
	t.Parallel()
	read := func(r VersionRange) Vuln {
		return readVuln(Affected{CPE: "cpe:2.3:*:quill:agentflow:*:*:*:*:*:*:*:*", AffectedOnly: true, Range: r})
	}
	for name, c := range map[string]struct {
		r         VersionRange
		from, to  string
		movedAway bool
	}{
		"before a letter":      {VersionRange{StartIncl: "0", EndExcl: "R14"}, "R13", "R14", true},
		"before a prefixed":    {VersionRange{EndExcl: "app.00007.00005"}, "app.00007.00004", "app.00007.00005", true},
		"up to a build string": {VersionRange{EndIncl: "GEN_ZTE_V1.0.0B28"}, "GEN_ZTE_V1.0.0B28", "GEN_ZTE_V1.0.0B30", true},
		"written another way":  {VersionRange{EndExcl: "R14"}, "R13", "S15", false},
		"an earlier release":   {VersionRange{StartIncl: "R12", EndExcl: "R14"}, "R13", "R11", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := readEnv(t, c.from, read(c.r))
			e.flow(c.to, read(c.r))
			state, _, _, via, _, _ := e.readFinding()
			if c.movedAway && (state != string(StateHandled) || via != string(ViaVersionMoved)) || !c.movedAway && state != string(StateOpen) {
				t.Errorf("%s to %s: finding %s via %q", c.from, c.to, state, via)
			}
		})
	}
	for _, version := range []string{"0.0.0", "0.0", "0.0.0.0"} {
		if got := MatchAsset(flowDevice(version), []Vuln{read(VersionRange{EndExcl: "2.4.1"})}, nil, t0); len(got.New) != 0 {
			t.Errorf("%s: a placeholder opened a finding", version)
		}
	}
}
