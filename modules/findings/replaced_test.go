package findings

import (
	"slices"
	"testing"
	"time"
)

// A newer reading that replaced the version a person entered (inventory INV-73) says why in the history of every finding the first
// match after it closes or opens: "The agent reports 6.1.2, replacing 6.1.1 entered by op@example.test." A later match that opens a
// finding of the same line on new data says nothing of the person (INV-6d).
func TestINV6d_ALapseSaysWhyAFindingClosedOrOpened(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fixedIn612 := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.0", EndExcl: "6.1.2"}})
	from612 := qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{StartIncl: "6.1.2", EndExcl: "6.2.0"}})
	from612.CVE = "CVE-2022-27594"
	later := from612
	later.CVE = "CVE-2022-27595"
	put := func(a Asset, vulns ...Vuln) {
		t.Helper()
		e.inv.mu.Lock()
		e.inv.match[a.ID] = a
		e.inv.mu.Unlock()
		e.feeds.vulns = vulns
		if _, err := e.svc.UpsertFromMatch(t.Context(), a, vulns); err != nil {
			t.Fatal(err)
		}
	}
	entered := nas("6.1.1")
	entered.Software[0].Source, entered.Software[0].SetBy, entered.Software[0].SeenAt = "manual", "op@example.test", *e.clock
	put(entered, fixedIn612, from612)
	byCVE := func() map[string]Finding {
		t.Helper()
		fs, err := e.svc.Findings(t.Context(), "a-1")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]Finding{}
		for _, f := range fs {
			out[f.CVE] = f
		}
		return out
	}
	if fs := byCVE(); len(fs) != 1 || fs[fixedIn612.CVE].State != StateOpen {
		t.Fatalf("on the person's 6.1.1: %+v", fs)
	}
	e.advance(time.Hour)
	lapsed := nas("6.1.2")
	lapsed.Software[0].Source, lapsed.Software[0].SeenAt = "agent", *e.clock
	lapsed.Software[0].Replaced = &Replaced{Entered: "6.1.1", EnteredBy: "op@example.test", Reads: "6.1.2", Source: "agent", At: e.clock.Add(-time.Minute)}
	put(lapsed, fixedIn612, from612)
	want := "The agent reports 6.1.2, replacing 6.1.1 entered by op@example.test."
	note := func(f Finding, kind EventKind) string {
		t.Helper()
		evs, err := e.svc.Events(t.Context(), f.ID)
		if err != nil {
			t.Fatal(err)
		}
		for i := len(evs) - 1; i >= 0; i-- {
			if evs[i].Kind == kind {
				return evs[i].Detail.Note
			}
		}
		t.Fatalf("%s has no %s event: %+v", f.CVE, kind, evs)
		return ""
	}
	fs := byCVE()
	closed, opened := fs[fixedIn612.CVE], fs[from612.CVE]
	if closed.State != StateHandled || closed.Via != ViaVersionMoved {
		t.Fatalf("the finding of 6.1.1 after the lapse: %+v", closed)
	}
	if got := note(closed, EvHandled); got != want {
		t.Errorf("closed: note %q, want %q", got, want)
	}
	if opened.State != StateOpen {
		t.Fatalf("the finding of 6.1.2 after the lapse: %+v", opened)
	}
	if got := note(opened, EvCreated); got != want {
		t.Errorf("opened: note %q, want %q", got, want)
	}
	e.advance(time.Hour) // the next match, on data added since: nothing of the person
	put(lapsed, fixedIn612, from612, later)
	if got := note(byCVE()[later.CVE], EvCreated); got != "" {
		t.Errorf("a finding opened on new data says %q", got)
	}
	if got := len(slices.DeleteFunc(e.auditActions(), func(a string) bool { return a != "findings.created" })); got != 3 {
		t.Errorf("%d created audit rows, want 3", got)
	}
}

// replacedNote names the source in words and the person, or "a person" when not known; nothing when the line has no replaced value or
// the lapse is older than the device's last match.
func TestINV6d_ReplacedNoteWords(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	r := &Replaced{Entered: "JUNOS 15.1R7", Reads: "JUNOS 15.1R7.9", Source: "snmp", At: at}
	if got := replacedNote(Asset{}, Software{Replaced: r}); got != "The device's SNMP answer reports JUNOS 15.1R7.9, replacing JUNOS 15.1R7 entered by a person." {
		t.Errorf("note %q", got)
	}
	if got := replacedNote(Asset{checkedBefore: at.Add(time.Minute)}, Software{Replaced: r}); got != "" {
		t.Errorf("a lapse before the last match: %q", got)
	}
	if got := replacedNote(Asset{}, Software{}); got != "" {
		t.Errorf("no replaced value: %q", got)
	}
}
