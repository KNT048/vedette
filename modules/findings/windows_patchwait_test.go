package findings

import (
	"slices"
	"testing"
)

// Devices whose Windows line the network read gave with its build alone: every CVE that reaches the line waits for the update
// revision, and the lists show one entry per device instead of a row per CVE: the device, the release (both candidates for an
// ambiguous build), the build, how many CVEs, and the exploited ones by name, CISA KEV's before VulnCheck KEV's. Its questions are not
// rows of the possible list or Needs your input, not counted in possible; the device badge counts the entry as one item (never clean),
// Home's counts carry it (never all clear while it exists), and a device whose only versioned line is one cannot be checked. A
// device whose agent reads the full build beside it has no entry.
func TestWindowsPatchWaiting_OneEntryPerDevice(t *testing.T) {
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
	if c.WindowsPatch != 8 || c.Possible != 0 || c.Causes[CauseVersionNeeded] != 0 {
		t.Errorf("counts: windows_patch %d, possible %d, causes %v; want 8 (4 CVEs on each of two devices), 0, none", c.WindowsPatch, c.Possible, c.Causes)
	}
	kev, vc := WindowsListCISA, WindowsListVulnCheck
	exploited := []WindowsPatchCVE{{CVE: newer.CVE, List: &kev}, {CVE: older.CVE, List: &kev}, {CVE: byVulnCheck.CVE, List: &vc}}
	want := map[string]WindowsPatchWaiting{
		"w-1": {Device: DistroWaitingDevice{ID: "w-1", Name: "pc-01"}, Build: "10.0.26100", Releases: []string{"Windows 11 24H2"}, Count: 4, ExploitedCVEs: exploited},
		"w-2": {Device: DistroWaitingDevice{ID: "w-2", Name: "pc-02"}, Build: "10.0.26100", Releases: []string{"Windows 11 24H2", "Windows Server 2025"}, Count: 4, ExploitedCVEs: exploited},
	}
	if len(c.WindowsPatchWaiting) != len(want) {
		t.Fatalf("%d entries, want one per device with a build-only line: %+v", len(c.WindowsPatchWaiting), c.WindowsPatchWaiting)
	}
	for _, got := range c.WindowsPatchWaiting {
		w := want[got.Device.ID]
		if got.Device.ID != w.Device.ID || got.Device.Name == "" || got.Build != w.Build || !slices.Equal(got.Releases, w.Releases) || got.Count != w.Count ||
			!slices.EqualFunc(got.ExploitedCVEs, w.ExploitedCVEs, func(a, b WindowsPatchCVE) bool { return a.CVE == b.CVE && deref(a.List) == deref(b.List) }) {
			t.Errorf("entry %+v, want %+v", got, w)
		}
	}

	badges, checks, err := e.svc.DeviceBadges(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"w-1", "w-2"} {
		if b, ok := badges[id]; !ok || b.Code != CodePossible || b.Count != 1 {
			t.Errorf("%s badge %+v (%v), want possible 1: the entry, never clean", id, b, ok)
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

	if o := overviewJSON(t, h).Possible; len(o.WindowsPatchWaiting) != 2 || o.WindowsPatch != 8 {
		t.Errorf("Home's counts: %d entries, %d items; want 2 and 8", len(o.WindowsPatchWaiting), o.WindowsPatch)
	}
}

// The group's own rules on items: only an open, unanswered windows_patch_level question is in it; a device's lines are one entry
// whose CVEs count once, its build the line with the most of them; the badge counts the entry once beside the device's other possible
// CVEs, and none of it is possible or deferrable.
func TestWindowsPatchWaiting_Items(t *testing.T) {
	t.Parallel()
	kev, vc := WindowsListCISA, WindowsListVulnCheck
	item := func(asset, sw, cve, reason, list string, exploited bool) PossibleItem {
		q := Question{AssetID: asset, SoftwareID: sw, CVE: cve, Kind: QuestionNotComparable, Detail: QuestionDetail{Version: "10.0.26100",
			Undecided: &Undecided{Reason: reason}, Windows: &WindowsPatchWait{Build: "10.0." + sw[2:], Releases: []string{"R" + sw[2:]}, List: list}}}
		return PossibleItem{Question: q, CVE: cve, State: PossibleOpen, Exploited: exploited}
	}
	answered := item("d-1", "s-26100", "CVE-2026-1", UndecidedWindowsPatch, kev, true)
	answered.Question.Answer = AnswerAffected
	items := []PossibleItem{
		item("d-1", "s-26100", "CVE-2025-9999", UndecidedWindowsPatch, vc, true),
		item("d-1", "s-26100", "CVE-2025-10000", UndecidedWindowsPatch, vc, true),
		item("d-1", "s-26100", "CVE-2024-1", UndecidedWindowsPatch, kev, true),
		item("d-1", "s-26100", "CVE-2026-2", UndecidedWindowsPatch, "", false),
		item("d-1", "s-22631", "CVE-2026-2", UndecidedWindowsPatch, "", false), // the same CVE on a second line counts once
		item("d-1", "s-other", "CVE-2026-3", UndecidedExactOnly, "", false),
		answered,
	}
	ws := windowsPatchWaiting(items)
	if len(ws) != 1 {
		t.Fatalf("%d entries, want one for the device: %+v", len(ws), ws)
	}
	w := ws[0]
	var names []string
	for _, x := range w.ExploitedCVEs {
		names = append(names, x.CVE+":"+deref(x.List))
	}
	if w.Count != 4 || w.Build != "10.0.26100" || !slices.Equal(names, []string{"CVE-2024-1:cisa", "CVE-2025-10000:vulncheck", "CVE-2025-9999:vulncheck"}) {
		t.Errorf("entry %+v (%v), want 4 CVEs on build 26100, CISA's first, then VulnCheck's newest first", w, names)
	}
	c := countPossible(items, ReadState{})
	if c.WindowsPatch != 5 || c.Possible != 2 {
		t.Errorf("counts %+v, want 5 waiting for the revision, and possible the other line's CVE and the answered one (it left the group)", c)
	}
	main, _ := possibleByDevice(items)
	if main["d-1"] != 3 {
		t.Errorf("badge count %d, want 3: the other line's CVE, the answered one and the entry", main["d-1"])
	}
	if answered.WindowsPatch() || deferrable(items[3]) {
		t.Error("an answered question is not in the group, and none of the group is deferred")
	}
}
