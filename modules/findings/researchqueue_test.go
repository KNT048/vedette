package findings

import (
	"slices"
	"testing"
	"time"
)

// The automatic research never takes a CVE outside the reporting window (P-12): its reference pages are fetched by the CVE's id, and an
// old CVE asked for by id would tell the outside which software the network runs. It takes nothing after a start until the first full
// pass says which CVEs are outside the window; a CVE the pass read inside it is taken as before; a held line's question of an old CVE
// (its finding open on the line, so the line is judged in full) is not; a person's own check still reads it.
func TestResearch_NeverTakesAnOutsideCVE(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-82002"
	e, fc := lineWorld(t)
	runCheck(t, e)
	if aiReadFindings(t, e, "nas-01") != 1 {
		t.Fatal("no finding from the reading")
	}
	e.advance(statementRecheck + 24*time.Hour)
	takes := func() bool {
		return slices.ContainsFunc(e.svc.dueUnits(t.Context()), func(u checkUnit) bool { return u.cve == cve })
	}
	e.restart()
	e.svc.SetChecker(fc)
	if !possibleItemDue(t, e) {
		t.Fatal("a reading older than statementRecheck is not noted due")
	}
	if units := e.svc.dueUnits(t.Context()); len(units) != 0 {
		t.Fatalf("%d units taken before the first full pass", len(units))
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !possibleItemDue(t, e) || !takes() {
		t.Fatal("inside the window: the worker does not take the finding's due line")
	}
	for i := range e.feeds.vulns {
		if e.feeds.vulns[i].CVE == cve {
			e.feeds.vulns[i].OutsideWindow = true
		}
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !possibleItemDue(t, e) {
		t.Fatal("the held line's reading is no longer due: the test shows nothing")
	}
	if takes() {
		t.Fatal("the automatic research took a CVE outside the reporting window")
	}
	if _, err := e.svc.StartPossibleCheck(t.Context(), "nas-01", "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	e.svc.check.mu.Lock()
	pushed := slices.ContainsFunc(e.svc.check.rq.pushed, func(p pushedUnit) bool { return p.unit.cve == cve })
	e.svc.check.mu.Unlock()
	if !pushed {
		t.Fatal("a person's check does not read the old CVE")
	}
}

// A CVE an exploited list added this week goes to the front of the research, the newest first, before lines that waited longer; an
// older entry and a CVE on no list keep their order, and a CVE's units stay together.
func TestResearch_AFreshlyExploitedCVEGoesFirst(t *testing.T) {
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC) // 10:00 in the box's zone
	units := []checkUnit{{key: "a1", cve: "CVE-2020-0001"}, {key: "b1", cve: "CVE-2026-0002"}, {key: "c1", cve: "CVE-2026-0003"},
		{key: "c2", cve: "CVE-2026-0003"}, {key: "d1", cve: "CVE-2026-0004"}, {key: "e1", cve: "CVE-2026-0005"}}
	added := map[string]time.Time{
		"CVE-2020-0001": now.AddDate(-1, 0, 0),                            // on the list for a year: backlog
		"CVE-2026-0003": now.Add(-3 * time.Hour).Truncate(24 * time.Hour), // added today
		"CVE-2026-0005": now.AddDate(0, 0, -2),                            // added two days ago
	}
	orderFresh(units, added, now)
	var got []string
	for _, u := range units {
		got = append(got, u.key)
	}
	if want := []string{"c1", "c2", "e1", "a1", "b1", "d1"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}

// Two CVEs an exploited list added the same day go in id order, so the units of one CVE stay together whatever order they came in.
func TestResearch_FreshCVEsOfOneDayStayTogether(t *testing.T) {
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	day := now.Truncate(24 * time.Hour)
	units := []checkUnit{{key: "b1", cve: "CVE-2026-0009"}, {key: "a1", cve: "CVE-2026-0008"}, {key: "b2", cve: "CVE-2026-0009"}, {key: "a2", cve: "CVE-2026-0008"}}
	orderFresh(units, map[string]time.Time{"CVE-2026-0008": day, "CVE-2026-0009": day}, now)
	var got []string
	for _, u := range units {
		got = append(got, u.key)
	}
	if want := []string{"a1", "a2", "b1", "b2"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}
