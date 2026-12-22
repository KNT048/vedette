package findings

import (
	"testing"
	"time"
)

// An exploited-list entry a safe check exists for, added before any source has a record of the CVE, opens nothing on the product's name:
// it is asked about, waiting for the data. The record then makes it a finding, or takes the question away.
func TestNoRecordYet_AScannableEntryIsAQuestionUntilItsRecord(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-91500"
	for name, c := range map[string]struct {
		record   Vuln
		findings int
	}{
		"affected":               {fortiKEV(cve, VersionRange{StartIncl: "7.2.0", EndExcl: "7.2.7"}), 1},
		"not affected":           {fortiKEV(cve, VersionRange{EndExcl: "7.0.0"}), 0},
		"NVD's with no versions": {func() Vuln { v := fortiKEV(cve); v.NVDAnswered = true; return v }(), 1}, // the safe check decides
		"the CVE record alone":   {func() Vuln { v := fortiKEV(cve); v.Published = t0; return v }(), 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.approvedDevice("a-1", fortigate())
			e.feeds.vulns = []Vuln{fortiKEV(cve)}
			for range 2 { // the event's match, then the pass
				if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
					t.Fatal(err)
				}
				if _, err := e.svc.Reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			qs, err := e.svc.Questions(t.Context(), "a-1")
			if err != nil || len(qs) != 1 || qs[0].CVE != cve || !qs[0].Detail.NVDPending || e.count(`SELECT count(*) FROM fnd_finding`) != 0 {
				t.Fatalf("before any record: questions %+v %v, want one waiting for the data and no finding", qs, err)
			}
			awaits := func() bool {
				t.Helper()
				w, err := e.svc.AwaitsMatch(t.Context(), cve)
				if err != nil {
					t.Fatal(err)
				}
				return w
			}
			if !awaits() {
				t.Fatal("before any record: the scan of the entry is not told to wait")
			}
			e.feeds.vulns = []Vuln{c.record}
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			if n, q := e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`), e.count(`SELECT count(*) FROM fnd_question`); n != c.findings || q != 0 {
				t.Fatalf("after the record: %d findings, %d questions; want %d and none", n, q, c.findings)
			}
			if awaits() {
				t.Fatal("after the record: the scan of the entry is still told to wait")
			}
		})
	}
}

// The rule neither closes nor reopens a finding an earlier release opened on the name: an open one stays open, a person's handling stands.
func TestNoRecordYet_AnEarlierFindingStays(t *testing.T) {
	t.Parallel()
	const open, accepted = "CVE-2026-91502", "CVE-2026-91503"
	e := newEnv(t)
	e.approvedDevice("a-1", fortigate())
	before := []Vuln{fortiKEV(open), fortiKEV(accepted)}
	for i := range before {
		before[i].NVDAnswered = true // stands for the rule the finding was opened under
	}
	e.feeds.vulns = before
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fs, err := e.svc.Findings(t.Context(), "a-1")
	if err != nil || len(fs) != 2 {
		t.Fatalf("seed: %+v %v", fs, err)
	}
	for _, f := range fs {
		if f.CVE == accepted {
			if _, _, err := e.svc.Handle(t.Context(), []string{f.ID}, ResolutionAccepted, "until the upgrade", time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), outcomeUser); err != nil {
				t.Fatal(err)
			}
		}
	}
	states := func() map[string]State {
		t.Helper()
		fs, err := e.svc.Findings(t.Context(), "a-1")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]State{}
		for _, f := range fs {
			out[f.CVE] = f.State
		}
		return out
	}
	e.feeds.vulns = []Vuln{fortiKEV(open), fortiKEV(accepted)}
	for range 2 {
		e.advance(time.Hour)
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := states(); got[open] != StateOpen || got[accepted] != StateHandled {
			t.Fatalf("under the rule: %v, want the open one open and the accepted one handled", got)
		}
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding_event WHERE kind = 'reopened'`); n != 0 {
		t.Fatalf("%d findings opened again, want none", n)
	}
}
