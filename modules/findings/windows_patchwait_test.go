package findings

import (
	"slices"
	"testing"
)

// Devices whose Windows line the network read gave with its build alone: every CVE that reaches the line waits for the update
// revision, and the lists show the line as one waiting entry (reason windows_revision) instead of a row per CVE: the device, the
// build, the release (both candidates for an ambiguous build), how many CVEs, and the exploited ones by name, CISA KEV's before
// VulnCheck KEV's. Its questions are not rows of the possible list or Needs your input, not counted in possible; the device cannot be
// checked while it waits (badge and Home: never clean, never all clear). A device whose agent reads the full build beside it has
// no entry and is checked.
func TestWindowsPatchWaiting_OneEntryPerLine(t *testing.T) {
	t.Parallel()
	h := newHTTPEnv(t)
	e := h.env
	now := *e.clock
	recent := func(v Vuln, cve string, days int) Vuln {
		v.CVE, v.Published, v.DateAdded, v.NVDAnswered = cve, now.AddDate(0, 0, -days), now.AddDate(0, 0, -days), true
		return v
	}
	older := recent(cve62215, "CVE-2026-31001", 60)
	newer := recent(cve33073, "CVE-2026-31002", 30)
	byVulnCheck := recent(cve62215, "CVE-2026-31003", 20)
	byVulnCheck.Source = SourceVulnCheck
	catalogue := recent(nvdWindows("CVE-2026-31004", "2026-10-01", nvdRow{"windows_11_24h2", "*", "*", "10.0.26100.6899"}), "CVE-2026-31004", 40)
	catalogue.Vendor, catalogue.Product = "", ""

	one, either := winOneRelease, winClientOrServer
	one.Name, either.Name = "pc-01", "pc-02"
	agent := winPC(26100, false, "9000", "x64") // the agent's full build, above every fix, beside the network's line
	ntlm := winOneRelease.Software[0]
	ntlm.ID = "s-ntlm"
	agent.Software = append(agent.Software, ntlm)
	agent.Name = "pc-03"
	e.inv.assets, e.inv.match = map[string]AssetView{}, map[string]Asset{}
	for id, a := range map[string]Asset{"w-1": one, "w-2": either, "w-3": agent} {
		e.inv.assets[id] = AssetView{ID: id, Hostname: ptr(a.Name), IP: "192.0.2.30", Kind: "workstation", Approved: true}
		a.ID = id
		e.inv.match[id] = a
	}
	e.feeds.vulns = []Vuln{older, newer, byVulnCheck, catalogue}
	e.feeds.unlisted = map[string]bool{catalogue.CVE: true}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
		t.Fatalf("%d findings, want none from a build without its revision", n)
	}

	list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list.Items {
		if r.Undecided != nil && r.Undecided.Reason == UndecidedWindowsPatch {
			t.Errorf("%s on %s is a row of its own", r.CVE, r.Device.ID)
		}
	}
	c := list.Counts
	if c.Possible != 0 || c.Causes[CauseVersionNeeded] != 0 {
		t.Errorf("counts: possible %d, causes %v; want none: the lines' entries stand for them", c.Possible, c.Causes)
	}
	exploited := []string{older.CVE, newer.CVE, byVulnCheck.CVE} // CISA KEV's first, then VulnCheck KEV's
	want := map[string]VersionWaitingJS{
		"w-1": {Reason: WaitingWindowsRevision, Build: "10.0.26100", Releases: []string{"Windows 11 24H2"}, Count: 4, Exploited: 3, EveryVersion: exploited},
		"w-2": {Reason: WaitingWindowsRevision, Build: "10.0.26100", Releases: []string{"Windows 11 24H2", "Windows Server 2025"}, Count: 4, Exploited: 3, EveryVersion: exploited},
	}
	if len(c.VersionWaiting) != len(want) {
		t.Fatalf("%d entries, want one per build-only line: %+v", len(c.VersionWaiting), c.VersionWaiting)
	}
	for _, got := range c.VersionWaiting {
		w := want[got.Device.ID]
		if got.Device.Name == "" || got.Software == nil || got.Reason != w.Reason || got.Build != w.Build || !slices.Equal(got.Releases, w.Releases) ||
			got.Count != w.Count || got.Exploited != w.Exploited || !slices.Equal(got.EveryVersion, w.EveryVersion) {
			t.Errorf("entry %+v, want %+v", got, w)
		}
	}

	badges, checks, err := e.svc.DeviceBadges(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"w-1", "w-2"} {
		if b := badges[id]; b.Code != CodeCannotCheck {
			t.Errorf("%s badge %+v, want cannot_check: never clean while the line waits", id, b)
		}
		if ck := checks[id]; ck.State != CheckCannotCheck || ck.Reason == nil || *ck.Reason != ReasonVersionUnknown {
			t.Errorf("%s check %+v, want cannot_check, version_unknown", id, ck)
		}
	}
	if b, ok := badges["w-3"]; ok || checks["w-3"].State != CheckChecked {
		t.Errorf("the agent's device: badge %+v (%v), check %+v; want clean and checked", b, ok, checks["w-3"])
	}

	items, err := e.svc.inputItems(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(items, func(it InputItemJS) bool { return it.Kind == "question" }); i >= 0 {
		t.Errorf("Needs your input asks %+v, want none of the line's questions", items[i])
	}

	o := overviewJSON(t, h)
	if len(o.Possible.VersionWaiting) != 2 || o.Devices.Check.CannotCheck != 2 {
		t.Errorf("Home: %d waiting entries, %d devices cannot be checked; want 2 and 2", len(o.Possible.VersionWaiting), o.Devices.Check.CannotCheck)
	}
}

// The group's own rules on items: only an open, unanswered windows_patch_level question waits; a line's CVEs count once; the device
// counts one waiting line per line, beside its other possible CVEs; none of it is possible or deferrable.
func TestWindowsPatchWaiting_Items(t *testing.T) {
	t.Parallel()
	item := func(asset, sw, cve, reason string, exploited bool) PossibleItem {
		q := Question{AssetID: asset, SoftwareID: sw, CVE: cve, Kind: QuestionNotComparable, Detail: QuestionDetail{Version: "10.0.26100",
			Undecided: &Undecided{Reason: reason}, Windows: &WindowsPatchWait{Build: "10.0." + sw[2:], Releases: []string{"R" + sw[2:]}}}}
		return PossibleItem{Question: q, CVE: cve, State: PossibleOpen, Exploited: exploited, VersionWaiting: versionWaitingQuestion(q)}
	}
	answered := item("d-1", "s-26100", "CVE-2026-1", UndecidedWindowsPatch, true)
	answered.Question.Answer = AnswerAffected
	answered.VersionWaiting = versionWaitingQuestion(answered.Question)
	items := []PossibleItem{
		item("d-1", "s-26100", "CVE-2025-9999", UndecidedWindowsPatch, true),
		item("d-1", "s-26100", "CVE-2026-2", UndecidedWindowsPatch, false),
		item("d-1", "s-26100", "CVE-2026-2", UndecidedWindowsPatch, false), // twice on one line counts once
		item("d-1", "s-22631", "CVE-2026-2", UndecidedWindowsPatch, false),
		item("d-1", "s-other", "CVE-2026-3", UndecidedExactOnly, false),
		answered,
	}
	if answered.VersionWaiting || !items[0].VersionWaiting || items[4].VersionWaiting {
		t.Fatal("only an unanswered windows_patch_level question waits")
	}
	c := countPossible(items, ReadState{})
	if c.Possible != 2 {
		t.Errorf("possible %d, want the other line's CVE and the answered one (it left the wait)", c.Possible)
	}
	main, _, waiting := possibleByDevice(items, nil)
	if main["d-1"] != 2 || waiting["d-1"] != 2 {
		t.Errorf("device counts main %d waiting %d, want 2 possible and 2 waiting lines", main["d-1"], waiting["d-1"])
	}
	if deferrable(items[1]) {
		t.Error("a waiting Windows question is never deferred")
	}
}
