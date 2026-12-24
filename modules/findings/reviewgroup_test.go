package findings

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Every cause and state has one group, and a group says who moves the CVE next.
func TestReviewGroup(t *testing.T) {
	t.Parallel()
	on := ReadState{Ready: true, Auto: true}
	asked := func(reason string) PossibleItem {
		return PossibleItem{CVE: "CVE-2026-996001", State: PossibleOpen, Question: Question{CVE: "CVE-2026-996001", SoftwareID: "s", Kind: QuestionNoRangeData,
			CheckKey: "k", Detail: QuestionDetail{Version: "1.0", Check: &CheckID{Product: "p", Line: "1", Version: "1.0"}, Undecided: &Undecided{Reason: reason}}}}
	}
	with := func(it PossibleItem, f func(*PossibleItem)) PossibleItem { f(&it); return it }
	plain := asked(UndecidedRangesDoNotCover)
	exploited := func(it *PossibleItem) { it.Exploited = true }
	for _, tc := range []struct {
		name string
		it   PossibleItem
		rs   ReadState
		want string
	}{
		{"settled", with(plain, func(it *PossibleItem) { it.State = PossibleSettled }), on, ""},
		{"a proposal", with(plain, func(it *PossibleItem) { it.State = PossibleProposal }), on, GroupConfirm},
		{"under an update", with(plain, func(it *PossibleItem) { it.Deferred = &Deferred{} }), on, GroupUpdate},
		{"distribution triage", asked(DistroTriaging), on, GroupWaiting},
		{"exploited triage", with(asked(DistroTriaging), exploited), on, GroupWaiting},
		{"distribution has not listed it", asked(DistroNotListed), on, GroupWaiting},
		{"distribution's other build", asked(DistroOtherBuild), on, GroupUndecided},
		{"distribution's other package", asked(DistroOtherPackages), on, GroupUndecided},
		{"distribution's other release", asked(DistroOtherReleases), on, GroupUndecided},
		{"no distribution data", asked(DistroNoData), on, GroupUndecided},
		{"exploited, the distribution silent", with(asked(DistroOtherBuild), exploited), on, GroupYou},
		{"a rejected answer", with(plain, func(it *PossibleItem) { it.Check = &Check{RejectedBy: "ana@example.com"} }), on, GroupYou},
		{"a version to give", asked(UndecidedNoVersion), on, GroupYou},
		{"a system to say", asked(UndecidedPlatform), on, GroupYou},
		{"only the system is named", asked(UndecidedPlatformOnly), on, GroupYou},
		{"NVD has not listed it", asked(UndecidedNVDPending), on, GroupWaiting},
		{"to be read", plain, on, GroupChecking},
		{"budget used up", plain, ReadState{Ready: true, Auto: true, BudgetReached: true}, GroupChecking},
		{"no AI provider", plain, ReadState{}, GroupUndecided},
		{"no automatic reading", plain, ReadState{Ready: true}, GroupUndecided},
		{"exploited with no AI provider", with(plain, exploited), ReadState{}, GroupYou},
		{"held until a time", with(plain, func(it *PossibleItem) { it.Held = &Held{Until: t0.Add(time.Hour)} }), on, GroupChecking},
		{"held for a person", with(plain, func(it *PossibleItem) { it.Held = &Held{} }), on, GroupUndecided},
		{"nothing the AI is asked", with(plain, func(it *PossibleItem) {
			it.Question.CheckKey, it.Question.Detail.Check = "", nil
			it.Question.Detail.Version = ""
		}), on, GroupYou},
		{"no product to key a reading", with(plain, func(it *PossibleItem) { it.Question.CheckKey, it.Question.Detail.Check = "", nil }), on, GroupUndecided},
		{"page unreadable", with(plain, func(it *PossibleItem) { it.Unread = true }), on, GroupUndecided},
		{"the AI unsure", with(plain, func(it *PossibleItem) { it.Check = &Check{DecidedBy: DecidedAI, Verdict: VerdictUnsure} }), on, GroupUndecided},
		{"the vendor silent", with(plain, func(it *PossibleItem) { it.Check = &Check{Undecided: &Undecided{Reason: UndecidedNoReference}} }), on, GroupUndecided},
	} {
		if got := reviewGroup(tc.it, tc.rs); got != tc.want {
			t.Errorf("%s: group %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The CVEs of one software line that wait for the same input are one item under "you": the person answers once. Another line, another
// input of the line and a CVE only a person decides are items of their own.
func TestReviewGroups_OneInputIsOneItem(t *testing.T) {
	t.Parallel()
	ask := func(asset, sw, cve, reason string) PossibleItem {
		return PossibleItem{CVE: cve, State: PossibleOpen, Question: Question{AssetID: asset, SoftwareID: sw, CVE: cve, Kind: QuestionNoRangeData,
			Detail: QuestionDetail{Version: "6.9", Undecided: &Undecided{Reason: reason}}}}
	}
	exploited := ask("a-1", "s-1", "CVE-2026-996105", DistroOtherBuild)
	exploited.Exploited = true
	items := []PossibleItem{
		ask("a-1", "s-1", "CVE-2026-996101", UndecidedNetworkVersion), ask("a-1", "s-1", "CVE-2026-996102", UndecidedNetworkVersion),
		ask("a-1", "s-1", "CVE-2026-996103", UndecidedNetworkVersion), ask("a-1", "s-1", "CVE-2026-996104", UndecidedPlatform), exploited,
		ask("a-1", "s-2", "CVE-2026-996101", UndecidedNetworkVersion), ask("a-2", "s-1", "CVE-2026-996101", UndecidedNetworkVersion),
	}
	if got, want := reviewGroups(items, PossibleCounts{}, ReadState{}, 0), (ReviewGroups{You: 5}); got != want {
		t.Errorf("groups %+v, want %+v", got, want)
	}
}

// One device with every kind of row: the groups count what the page lists (its rows, one line per distribution release still triaging,
// one per line waiting for its version and per program out of support, and the AI answers), the badge counts the same items, and Home
// the same groups.
func TestReviewGroups_EveryKindOfRowAddsUp(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	const dev = "pc-01"
	lan := lanternAt("s-lan", "6.0.19")
	line := func(id, name, version string) Software {
		return Software{ID: id, Display: name, Vendor: "Quillfeather", Product: name, Version: version, Source: "agent"}
	}
	software := []Software{lan, line("s-win", "Pane", "10.0.26100"), line("s-new", "Nover", ""), line("s-def", "Defer", "1.0"), line("s-row", "Rows", "1.0")}
	e.inv.assets = map[string]AssetView{dev: {ID: dev, Hostname: ptr(dev), IP: "192.0.2.10", Kind: "workstation", Approved: true}}
	e.inv.match = map[string]Asset{dev: {ID: dev, Name: dev, OS: "Microsoft Windows 11 Pro", Software: software}}
	e.feeds.vulns, e.feeds.unlisted, e.feeds.signalled, e.feeds.unsupported = nil, map[string]bool{}, map[string]bool{}, map[string]bool{}
	cve := func(n int) string { return fmt.Sprintf("CVE-2026-997%03d", n) }
	quiet := func(n int) string {
		e.feeds.unlisted[cve(n)] = true
		e.feeds.vulns = append(e.feeds.vulns, Vuln{CVE: cve(n), Releases: lanternLines("2024-11-12")})
		return cve(n)
	}
	listed := func(n int) string {
		e.feeds.vulns = append(e.feeds.vulns, Vuln{CVE: cve(n)})
		return cve(n)
	}
	insert := func(id, sw, c, kind string, d QuestionDetail) {
		t.Helper()
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		n := max(len(d.CVEList), 1)
		var arg any
		var key string
		if c != "" {
			arg = c
		}
		if d.Check != nil {
			key = checkKey(c, *d.Check)
		}
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_question (id, asset_id, software_id, cve, kind, detail, cves, asked_at, check_key)
				VALUES (?, ?, ?, ?, ?, ?, ?, '2026-01-01T00:00:00.000Z', ?)`, id, dev, sw, arg, kind, string(b), n, key)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	und := func(reason string) *Undecided { return &Undecided{Reason: reason} }
	check := func(n int) *CheckID {
		return &CheckID{Product: "quillfeather|rows", Line: "1", Version: "1.0", Evidence: hashHex(fmt.Sprint(n))}
	}
	row := func(n int, reason string, more ...func(*QuestionDetail)) {
		d := QuestionDetail{Version: "1.0", Undecided: und(reason)}
		for _, f := range more {
			f(&d)
		}
		insert(fmt.Sprintf("q-%d", n), "s-row", cve(n), string(QuestionNoRangeData), d)
	}
	keyed := func(n int) func(*QuestionDetail) { return func(d *QuestionDetail) { d.Check = check(n) } }
	distro := func(d *QuestionDetail) {
		d.Distro = &DistroWait{Distribution: "Ubuntu", Release: "24.04", Package: "rows"}
	}
	// a line with no version, and a Windows line that waits for its revision
	insert("q-new", "s-new", "", string(QuestionVersionNeeded), QuestionDetail{CVEList: []string{quiet(1), quiet(2)}})
	insert("q-win", "s-win", quiet(3), string(QuestionNoRangeData), QuestionDetail{Version: "10.0.26100", Undecided: und(UndecidedWindowsPatch)})
	// a program out of support
	for n := 4; n <= 5; n++ {
		insert(fmt.Sprintf("q-%d", n), "s-lan", quiet(n), string(QuestionNoRangeData), QuestionDetail{Version: "6.0.19", Undecided: und(UndecidedRangesDoNotCover)})
	}
	// still triaging: one count line for two CVEs; the exploited one is a row
	for n := 6; n <= 7; n++ {
		quiet(n)
		row(n, DistroTriaging, distro)
	}
	listed(8)
	row(8, DistroTriaging, distro)
	quiet(9)
	row(9, DistroNotListed, distro)
	quiet(10)
	row(10, DistroOtherBuild, distro)
	quiet(11)
	row(11, UndecidedRangesDoNotCover) // no product to key a reading by
	listed(12)
	row(12, UndecidedRangesDoNotCover) // exploited, undecided
	quiet(13)
	row(13, UndecidedRangesDoNotCover, keyed(13)) // to be read
	quiet(14)
	row(14, UndecidedThirdPartyBuild, keyed(14), func(d *QuestionDetail) {
		d.Undecided.Ranges = []string{"cpe:2.3:a:quillfeather:rows:0.9:*:*:*:*:*:*:*"}
	}) // older build
	for _, n := range []int{15, 16, 17} { // proposal affected, proposal not affected, rejected
		quiet(n)
		row(n, UndecidedRangesDoNotCover, keyed(n))
	}
	quiet(18)
	row(18, UndecidedRangesDoNotCover, keyed(18), func(d *QuestionDetail) { d.Review = true }) // an answer beside an open finding
	insert("q-def", "s-def", quiet(19), string(QuestionNoRangeData), QuestionDetail{Version: "1.0", Undecided: und(UndecidedRangesDoNotCover)})
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		for _, f := range []Finding{
			{ID: "f-def", CVE: cve(20), AssetID: dev, SoftwareID: "s-def", State: StateOpen, Fix: Fix{Kind: FixDistroUpdate, Version: "1.0-2"}},
			{ID: "f-rev", CVE: cve(18), AssetID: dev, SoftwareID: "s-row", State: StateOpen, RangeOrigin: RangeAIRead},
		} {
			if err := writeTestFinding(t.Context(), tx, f); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fc := &fakeChecker{budget: ReadBudget{Auto: true}, records: map[string]CVERecordText{
		cve(14): {Read: true, Description: "A flaw in Quillfeather Rows."}}}
	e.svc.SetChecker(fc)
	items, err := e.svc.possibleItemsOf(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		var verdict string
		switch it.CVE {
		case cve(15):
			verdict = VerdictAffected
		case cve(16), cve(17), cve(18):
			verdict = VerdictNotAffected
		default:
			continue
		}
		c := Check{Key: it.Question.CheckKey, CVE: it.CVE, ID: *it.Question.Detail.Check, DecidedBy: DecidedAI, Verdict: verdict, Confidence: ConfidenceLikely,
			Reason: "The page says so.", Quote: "quote", Sources: []CheckSource{{URL: "https://vendor.example/a", Status: "ok", Cited: true}}, Model: "test-model",
			Profile: "test", CheckedBy: "ana@example.com", CheckedAt: e.svc.now()}
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { return insertCheck(t.Context(), tx, c) }); err != nil {
			t.Fatal(err)
		}
		if it.CVE == cve(17) {
			e.exec(`UPDATE fnd_possible_check SET rejected_by = 'ana@example.com', rejected_at = '2026-01-02T00:00:00.000Z' WHERE cve = '` + cve(17) + `'`)
		}
	}

	l, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	review, err := e.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	var page ReviewGroups
	badge := 0
	for _, r := range l.Items {
		switch {
		case r.DistroPending && !r.Exploited && r.Undecided.Reason == DistroTriaging: // the count line stands for it
		case *r.Group != GroupConfirm:
			page.add(*r.Group, 1)
		}
		if !r.DistroPending && r.Deferred == nil {
			badge++
		}
	}
	page.Confirm = review.Total
	c := l.Counts
	for _, w := range c.DistroWaiting {
		page.add(GroupWaiting, min(w.Rows, 1))
	}
	page.You += len(c.VersionWaiting) + len(c.SupportEnded)
	want := ReviewGroups{You: 5, Confirm: 3, Checking: 2, Waiting: 3, Undecided: 2, Update: 1}
	if c.Groups != want || page != want {
		t.Errorf("groups %+v, the page lists %+v, want %+v", c.Groups, page, want)
	}
	if c.OlderBuild != 1 || len(c.VersionWaiting) != 2 || len(c.SupportEnded) != 1 || c.Deferred != 1 {
		t.Errorf("counts %+v", c)
	}
	dc, err := e.svc.deviceCounts(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := dc[dev]
	if n := got.Possible + got.OlderBuild + got.VersionWaiting + got.SupportEnded; n != badge+len(c.VersionWaiting)+len(c.SupportEnded) {
		t.Errorf("badge %+v, want %d rows and %d items", got, badge, len(c.VersionWaiting)+len(c.SupportEnded))
	}
	home, err := e.fh.overviewIn(t.Context(), HomeSources{}, false, e.svc.now())
	if err != nil {
		t.Fatal(err)
	}
	if home.Possible.Groups != c.Groups || len(home.Possible.SupportEnded) != 1 {
		t.Errorf("Home %+v, want the page's %+v", home.Possible.Groups, c.Groups)
	}
}
