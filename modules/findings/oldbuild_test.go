package findings

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
)

// oldBuildWorld is one desktop (pc-01) running Acme Desk 3.7.6 and five CVEs whose only rows are the exact build 3.0.4 a third party
// tested (no range, no fix, not the vendor's record): CVE-2019-90101 says nothing more anywhere; the record of CVE-2026-90102 gives a
// solution and that of CVE-2026-90105 a workaround; CVE-2026-90103 has a reference tagged as the vendor's advisory; CVE-2021-90104 is
// on an exploited list. checker false leaves the box without a door to the CVE records; edit changes the records the checker gives.
func oldBuildWorld(t *testing.T, checker bool, edit ...func(map[string]CVERecordText)) *env {
	t.Helper()
	e := newEnv(t)
	tested := func(cve string) Vuln {
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Published: uncNew, Affected: []Affected{
			{CPE: "cpe:2.3:*:acme:acme_desk:3.0.4:*:*:*:*:*:*:*", AffectedOnly: true}, // the third party's record row beside NVD's copy
			{CPE: "cpe:2.3:a:acme:acme_desk:3.0.4:*:*:*:*:*:*:*"}}}
	}
	e.feeds.vulns = []Vuln{tested("CVE-2019-90101"), tested("CVE-2026-90102"), tested("CVE-2026-90103"), tested("CVE-2021-90104"),
		tested("CVE-2026-90105")}
	e.feeds.unlisted = map[string]bool{"CVE-2019-90101": true, "CVE-2026-90102": true, "CVE-2026-90103": true, "CVE-2026-90105": true}
	pc := Asset{ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{{ID: "s-desk", Display: "Acme Desk",
		Vendor: "Acme", Product: "Acme Desk", Version: "3.7.6", Source: "agent", KevKeys: []string{"acme|acme desk"}}}}
	e.inv.assets = map[string]AssetView{"pc-01": {ID: "pc-01", Name: "pc-01", Hostname: ptr("pc-01"), IP: "192.0.2.71", Kind: "workstation", Approved: true}}
	e.inv.match = map[string]Asset{"pc-01": pc}
	if checker {
		lab := RefLink{URL: "https://lab.example.com/advisories/acme-desk", Tags: []string{"Third Party Advisory"}}
		poc := RefLink{URL: "https://exploits.example.com/acme-desk", Tags: []string{"exploit"}}
		records := map[string]CVERecordText{
			"CVE-2019-90101": {Read: true, Description: "Acme Desk 3.0.4 contains a flaw.", Refs: []RefLink{lab, poc}},
			"CVE-2026-90102": {Read: true, Description: "Acme Desk 3.0.4 contains a flaw.", Solution: "Upgrade to 3.5.0 or later.", Refs: []RefLink{lab}},
			"CVE-2026-90103": {Read: true, Description: "Acme Desk 3.0.4 contains a flaw.", Refs: []RefLink{lab,
				{URL: "https://acme.example.com/security/2026-01", Tags: []string{"Vendor Advisory"}}}},
			"CVE-2021-90104": {Read: true, Description: "Acme Desk 3.0.4 contains a flaw.", Refs: []RefLink{lab, poc}},
			"CVE-2026-90105": {Read: true, Description: "Acme Desk 3.0.4 contains a flaw.", Workaround: "Turn off the preview pane.", Refs: []RefLink{lab}},
		}
		for _, f := range edit {
			f(records)
		}
		e.svc.SetChecker(&fakeChecker{records: records})
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	return e
}

// A CVE a third party reported for an older build it tested (every row an exact build older than the installed release), on no
// exploited list, whose record gives no fix, no workaround and no vendor reference, is listed apart as reported only for an older
// build, with the builds tested and the year of the report: it stays possible (nothing closes, no finding), and the counts give the
// main possible number and this group's number separately, on the list, on Home and on the device badge. A record that says anything
// more (a solution, a workaround, the vendor's advisory) or an exploited CVE stays in the main list.
func TestOlderBuild_AThirdPartysOldTestedBuildIsCountedApart(t *testing.T) {
	t.Parallel()
	e := oldBuildWorld(t, true)
	list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*OlderBuild{}
	for _, r := range list.Items {
		got[r.CVE] = r.OlderBuild
	}
	if len(got) != 5 {
		t.Fatalf("possible rows %v, want the five CVEs listed (the group is shown, never hidden)", got)
	}
	if ob := got["CVE-2019-90101"]; ob == nil || len(ob.Tested) != 1 || ob.Tested[0] != "3.0.4" || ob.Year != 2019 {
		t.Errorf("CVE-2019-90101: older build %+v, want tested [3.0.4] in 2019", ob)
	}
	for _, cve := range []string{"CVE-2026-90102", "CVE-2026-90103", "CVE-2021-90104", "CVE-2026-90105"} {
		if ob := got[cve]; ob != nil {
			t.Errorf("%s: older build %+v, want it in the main possible list", cve, ob)
		}
	}
	c := list.Counts
	if c.Possible != 4 || c.OlderBuild != 1 {
		t.Errorf("counts possible %d, older build %d; want 4 and 1", c.Possible, c.OlderBuild)
	}
	sum := 0
	for _, n := range c.Causes {
		sum += n
	}
	if sum != c.Possible {
		t.Errorf("causes add up to %d, want the main possible number %d", sum, c.Possible)
	}

	o, err := NewFindingHandlers(t.Context(), e.svc, e.inv, e.feeds, nil).Overview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if o.Possible.Possible != 4 || o.Possible.OlderBuild != 1 {
		t.Errorf("Home possible %d, older build %d; want 4 and 1", o.Possible.Possible, o.Possible.OlderBuild)
	}
	dc, err := e.svc.deviceCounts(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := dc["pc-01"]; d == nil || d.Possible != 4 || d.OlderBuild != 1 {
		t.Errorf("device counts %+v, want the 4 main possible CVEs and the 1 reported only for an older build", d)
	}
	// the badge never hides the group: it counts both and says how many are reported only for an older build
	st, err := e.svc.deviceStatuses(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b := st["pc-01"]; b == nil || b.Code != CodePossible || b.Count != 5 || b.OlderBuild != 1 {
		t.Errorf("device badge %+v, want possible 5 with 1 reported only for an older build", b)
	}

	// it never closes anything: the question stays open and no finding is made
	var open, findings int
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM fnd_question WHERE cve = 'CVE-2019-90101' AND answer IS NULL`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2019-90101'`).Scan(&findings); err != nil {
		t.Fatal(err)
	}
	if open != 1 || findings != 0 {
		t.Errorf("CVE-2019-90101: %d open questions, %d findings; want 1 and 0", open, findings)
	}
}

// Without the CVE record the box cannot say the vendor gave nothing: every row stays in the main list.
func TestOlderBuild_NoRecordNoGroup(t *testing.T) {
	t.Parallel()
	e := oldBuildWorld(t, false)
	list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if list.Counts.Possible != 5 || list.Counts.OlderBuild != 0 {
		t.Errorf("counts %+v, want 5 possible and none apart", list.Counts)
	}
	for _, r := range list.Items {
		if r.OlderBuild != nil {
			t.Errorf("%s: older build %+v without the record", r.CVE, r.OlderBuild)
		}
	}
}

// A CVE record the box holds but has not read (only NVD's copy of the CVE is stored) cannot say the vendor gave nothing: its solution
// and workaround are unknown, so the CVE stays in the main list.
func TestOlderBuild_RecordNotReadNoGroup(t *testing.T) {
	t.Parallel()
	e := oldBuildWorld(t, true, func(rs map[string]CVERecordText) {
		r := rs["CVE-2019-90101"]
		r.Read = false
		rs["CVE-2019-90101"] = r
	})
	list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if list.Counts.Possible != 5 || list.Counts.OlderBuild != 0 {
		t.Errorf("counts possible %d, older build %d; want 5 and 0 when the record was not read", list.Counts.Possible, list.Counts.OlderBuild)
	}
}

// A reading of the vendor's own page is the vendor's word, whatever it decided (a statement that does not decide this release, or one
// the AI was unsure of): the CVE stays in the main list. A reading of a third party's page says nothing from the vendor.
func TestOlderBuild_VendorPageReadingKeepsMainList(t *testing.T) {
	t.Parallel()
	base := PossibleItem{CVE: "CVE-2019-90101", State: PossibleOpen, Question: Question{CVE: "CVE-2019-90101", SoftwareID: "s-desk", CheckKey: "k1",
		Detail: QuestionDetail{Version: "3.7.6", Undecided: &Undecided{Reason: UndecidedThirdPartyBuild,
			Ranges: []string{"cpe:2.3:a:acme:acme_desk:3.0.4:*:*:*:*:*:*:*"}}}}}
	rs := ReadState{Ready: true}
	if olderBuildOf(base, rs) == nil {
		t.Fatal("the item without a reading must be in the group")
	}
	with := func(st LineStatement) PossibleItem {
		it := base
		it.Check = &Check{Reading: &st}
		return it
	}
	for name, st := range map[string]LineStatement{
		"a vendor statement that does not decide": {Status: StatementAffected, Quote: "Acme Desk 2.x is affected.", QuoteFound: true, VendorPage: true},
		"an unsure reading of the vendor's page":  {Status: StatementUnsure, VendorPage: true},
	} {
		if ob := olderBuildOf(with(st), rs); ob != nil {
			t.Errorf("%s: older build %+v, want the main list", name, ob)
		}
	}
	lab := LineStatement{Status: StatementAffected, Quote: "Acme Desk 2.x is affected.", QuoteFound: true}
	if olderBuildOf(with(lab), rs) == nil {
		t.Error("a reading of a third party's page: want the group")
	}
}

// The record is silent only when it was read and gives no solution, no workaround, no reference tagged as the vendor's, and no tag of
// the CVE Program that a party disputes the CVE or that the product was unsupported when it was assigned.
func TestOlderBuild_RecordSilent(t *testing.T) {
	t.Parallel()
	read := CVERecordText{Read: true, Description: "Acme Desk 3.0.4 contains a flaw."}
	cases := []struct {
		name string
		edit func(*CVERecordText)
		want bool
	}{
		{"nothing from the vendor", func(*CVERecordText) {}, true},
		{"not read", func(r *CVERecordText) { r.Read = false }, false},
		{"a solution", func(r *CVERecordText) { r.Solution = "Upgrade to 3.5.0." }, false},
		{"a patch reference", func(r *CVERecordText) {
			r.Refs = []RefLink{{URL: "https://acme.example.com/p", Tags: []string{"Patch"}}}
		}, false},
		{"disputed", func(r *CVERecordText) {
			r.Description = "** DISPUTED ** Acme Desk 3.0.4 contains a flaw. NOTE: the vendor states this is intended behavior."
		}, false},
		{"unsupported when assigned", func(r *CVERecordText) {
			r.Description = "** UNSUPPORTED WHEN ASSIGNED ** Acme Desk 3.0.4 contains a flaw."
		}, false},
	}
	for _, c := range cases {
		r := read
		c.edit(&r)
		if got := recordSilent(r); got != c.want {
			t.Errorf("%s: silent %v, want %v", c.name, got, c.want)
		}
	}
}

// The builds a row reads: every row an exact build the installed release is later than, each build once ("1.8.0 update401" keeps
// its update); a range, a build not older, a truncated list or an unreadable row reads none.
func TestOlderBuild_TestedBuilds(t *testing.T) {
	t.Parallel()
	full := make([]string, undecidedRows)
	for i := range full {
		full[i] = "cpe:2.3:a:acme:acme_desk:1.0.0:*:*:*:*:*:*:*"
	}
	cases := []struct {
		name string
		rows []string
		ver  string
		want []string
	}{
		{"one build, two writers", []string{"cpe:2.3:*:acme:acme_desk:3.0.4:*:*:*:*:*:*:*", "cpe:2.3:a:acme:acme_desk:3.0.4:*:*:*:*:*:*:*"}, "3.7.6", []string{"3.0.4"}},
		{"two builds", []string{"cpe:2.3:a:acme:acme_desk:2.5.0:*:*:*:*:*:*:*", "cpe:2.3:a:acme:acme_desk:3.0.4:*:*:*:*:*:*:*"}, "3.7.6", []string{"2.5.0", "3.0.4"}},
		{"an update part", []string{"cpe:2.3:a:acme:acme_desk:1.8.0:update401:*:*:*:*:*:*"}, "1.9.2", []string{"1.8.0 update401"}},
		{"a build not older", []string{"cpe:2.3:a:acme:acme_desk:3.0.4:*:*:*:*:*:*:*", "cpe:2.3:a:acme:acme_desk:3.9.0:*:*:*:*:*:*:*"}, "3.7.6", nil},
		{"the same build", []string{"cpe:2.3:a:acme:acme_desk:3.7.6:*:*:*:*:*:*:*"}, "3.7.6", nil},
		{"a range", []string{"cpe:2.3:a:acme:acme_desk:*:*:*:*:*:*:*:* [3.0.0, 3.1.0)"}, "3.7.6", nil},
		{"no version", []string{"cpe:2.3:a:acme:acme_desk:3.0.4:*:*:*:*:*:*:*"}, "", nil},
		{"not a CPE", []string{"acme desk 3.0.4"}, "3.7.6", nil},
		{"a full list may be cut", full, "3.7.6", nil},
	}
	for _, c := range cases {
		got := testedBuilds(c.rows, c.ver)
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: %v, want %v", c.name, got, c.want)
			}
		}
	}
}

// Any exploitation signal the reporting window keeps a CVE for (an exploited signal of a vendor or a researcher, an intrusion alert of
// this network, a public exploit dated inside the window; CVERecordText.Kept) keeps it in the main list, as an exploited list does.
func TestOlderBuild_AnExploitationSignalKeepsMainList(t *testing.T) {
	t.Parallel()
	e := oldBuildWorld(t, true, func(rs map[string]CVERecordText) {
		r := rs["CVE-2019-90101"]
		r.Kept = true
		rs["CVE-2019-90101"] = r
	})
	list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if list.Counts.Possible != 5 || list.Counts.OlderBuild != 0 {
		t.Errorf("counts %+v, want every CVE in the main list", list.Counts)
	}
}

// A device whose only possible CVEs are reported for an older build keeps a badge that says so; one with both counts both.
func TestOlderBuild_TheDeviceBadgeNeverHidesTheGroup(t *testing.T) {
	t.Parallel()
	cases := []struct {
		c    DeviceCounts
		want *DeviceStatus
	}{
		{DeviceCounts{OlderBuild: 2}, &DeviceStatus{Code: CodePossible, Count: 2, OlderBuild: 2}},
		{DeviceCounts{Possible: 3, OlderBuild: 1}, &DeviceStatus{Code: CodePossible, Count: 4, OlderBuild: 1}},
		{DeviceCounts{Possible: 3}, &DeviceStatus{Code: CodePossible, Count: 3}},
		{DeviceCounts{}, nil},
	}
	for _, c := range cases {
		got := DeviceStatusOf(c.c)
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("DeviceStatusOf(%+v) = %+v, want %+v", c.c, got, c.want)
		}
	}
	c := DeviceCounts{OlderBuild: 1}
	c.Findings[UrgencyExploited] = 2
	if got := DeviceStatusOf(c); got == nil || got.Code != LayerCode(UrgencyExploited) || got.Count != 2 {
		t.Errorf("an open finding's layer wins: %+v", got)
	}
}

// batchChecker is a checker that reads many records at once (RecordsReader); fail makes that read fail.
type batchChecker struct {
	*fakeChecker
	fail  bool
	calls int
}

func (b *batchChecker) Records(ctx context.Context, cves []string) (map[string]CVERecordText, error) {
	b.calls++
	if b.fail {
		return nil, errors.New("the catalogue cannot be read")
	}
	out := map[string]CVERecordText{}
	for _, cve := range cves {
		r, err := b.Record(ctx, cve)
		if err != nil {
			return nil, err
		}
		out[cve] = r
	}
	return out, nil
}

// A checker that reads records together gives the group its candidates' records in one read; when that read fails, each record is
// read alone, so the group is the same as with a checker that reads one at a time.
func TestOlderBuild_RecordsReadTogetherOrOneByOne(t *testing.T) {
	t.Parallel()
	group := func(t *testing.T, e *env) map[string]bool {
		t.Helper()
		list, err := e.svc.Possible(t.Context(), PossibleFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, r := range list.Items {
			out[r.CVE] = r.OlderBuild != nil
		}
		return out
	}
	want := group(t, oldBuildWorld(t, true))
	if !want["CVE-2019-90101"] {
		t.Fatalf("one at a time: group %v, want CVE-2019-90101 in it", want)
	}
	for _, fail := range []bool{false, true} {
		e := oldBuildWorld(t, true)
		b := &batchChecker{fakeChecker: e.svc.cfg.Checker.(*fakeChecker), fail: fail}
		e.svc.SetChecker(b)
		b.recorded = nil
		if got := group(t, e); !maps.Equal(got, want) {
			t.Errorf("read together (failing %v): group %v, want %v", fail, got, want)
		}
		if b.calls == 0 {
			t.Errorf("read together (failing %v): the records were never read together", fail)
		}
		if alone := slices.Contains(b.recorded, "CVE-2019-90101"); alone != true {
			t.Errorf("read together (failing %v): the candidate's record was not read (%v)", fail, b.recorded)
		}
	}
}
