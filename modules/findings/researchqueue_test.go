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
