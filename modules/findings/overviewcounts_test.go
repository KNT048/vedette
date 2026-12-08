package findings

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
)

// withSources wires the urgency inputs: each CVE's exploited signals (source id and age before t0) and the sources' names.
func withSources(e *httpEnv, signals map[string][]Signal) {
	e.svc.cfg.Urgency = UrgencySources{
		Facts: func(_ context.Context, cves []string) (map[string]CVEFacts, error) {
			out := map[string]CVEFacts{}
			for _, c := range cves {
				if gs, ok := signals[c]; ok {
					out[c] = CVEFacts{Signals: gs}
				}
			}
			return out, nil
		},
		Names: func(context.Context) (map[string]string, error) {
			return map[string]string{"cisa-kev": "CISA KEV", "rapid7-blog": "Rapid7", "vulncheck-kev": "VulnCheck KEV"}, nil
		},
	}
}

func exploitedBy(source string, age time.Duration) Signal {
	return Signal{Kind: SignalExploited, Source: source, FirstSeen: t0.Add(-age), Qualifies: true}
}

// overviewJSON computes a new overview (not the kept one) and returns it decoded as the web reads it.
func overviewJSON(t *testing.T, e *httpEnv) Overview {
	t.Helper()
	e.svc.gen.Add(1)
	if _, err := e.fh.refreshOverview(t.Context(), HomeSources{}); err != nil {
		t.Fatal(err)
	}
	conform[oas.FindingsGetFindingsOverviewOK](t, e, "GET", "/findings/overview", "viewer", "")
	_, b := e.raw("GET", "/findings/overview", "viewer", "")
	var o Overview
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

// Home reads the open findings by severity band, the fix totals and the evidence behind the exploited findings from the overview alone:
// the same numbers the By fix and By device lists give, devices nobody ignored only.
func TestOverview_SeverityFixesAndExploitedEvidence(t *testing.T) {
	e := modelEnv(t)
	e.feeds.cvss["CVE-2026-4001"] = CVSS{Score: 3.1, Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"} // lab-box, ignored
	withSources(e, map[string][]Signal{
		// nas01's finding: named by two sources, CISA's list twice
		"CVE-2026-1001": {exploitedBy("cisa-kev", 72*time.Hour), exploitedBy("cisa-kev", 80*time.Hour), exploitedBy("rapid7-blog", 100*time.Hour)},
		"CVE-2026-3001": {exploitedBy("cisa-kev", 24*time.Hour)},   // printer-07's
		"CVE-2026-4001": {exploitedBy("vulncheck-kev", time.Hour)}, // the ignored device's: the newest, never counted
	})
	o := overviewJSON(t, e)

	// three bands and the unscored: the ignored device's low finding is left out; the bands add up to the open findings
	if want := (SeverityCounts{Critical: 1, High: 4, Medium: 1, Unscored: 2}); o.Open.BySeverity != want {
		t.Errorf("by_severity %+v, want %+v", o.Open.BySeverity, want)
	}
	sv := o.Open.BySeverity
	if sum := sv.Critical + sv.High + sv.Medium + sv.Low + sv.None + sv.Unscored; sum != o.Open.Findings || sum != 8 {
		t.Errorf("the bands add up to %d, open findings %d", sum, o.Open.Findings)
	}

	// the fix totals are those of By fix: its total, and its cards under attack or exploited
	cards, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	want := OverviewFixes{Total: cards.Total}
	var sev SeverityCounts
	for _, c := range cards.Items {
		if c.Status == "under_attack" || c.Status == "exploited" {
			want.Exploited++
		}
		sev.Critical, sev.High, sev.Medium = sev.Critical+c.Severity.Critical, sev.High+c.Severity.High, sev.Medium+c.Severity.Medium
		sev.Low, sev.None, sev.Unscored = sev.Low+c.Severity.Low, sev.None+c.Severity.None, sev.Unscored+c.Severity.Unscored
	}
	if o.Fixes != want || want.Total != 5 || want.Exploited != 2 {
		t.Errorf("fixes %+v, By fix %+v", o.Fixes, want)
	}
	if sev != o.Open.BySeverity {
		t.Errorf("by_severity %+v, By fix's cards add up to %+v", o.Open.BySeverity, sev)
	}

	// the exploited findings: each source once per finding; the newest reason among them, the ignored device's left out
	wantEx := ExploitedEvidence{Findings: 2, BySource: []SourceCount{{"CISA KEV", 2}, {"Rapid7", 1}}, Newest: &NewestSignal{
		FindingID: "f-p1", CVE: "CVE-2026-3001", Device: deviceRefJS{ID: "a-new", Name: "printer-07", IP: new("192.0.2.77"), Kind: "printer"},
		Source: "CISA KEV", Date: t0.Add(-24 * time.Hour).Format(time.DateOnly)}}
	if !reflect.DeepEqual(o.Exploited, wantEx) {
		t.Errorf("exploited %+v %+v, want %+v %+v", o.Exploited, o.Exploited.Newest, wantEx, wantEx.Newest)
	}
	if o.Exploited.Findings != o.Open.ByStatus.UnderAttack+o.Open.ByStatus.Exploited {
		t.Errorf("exploited findings %d, by status %+v", o.Exploited.Findings, o.Open.ByStatus)
	}
}

// The newest signal is the newest dated reason of any source: a second source that named a finding later wins over the first.
func TestOverview_TheNewestSignalIsTheNewestDatedReason(t *testing.T) {
	e := modelEnv(t)
	withSources(e, map[string][]Signal{
		"CVE-2026-1001": {exploitedBy("cisa-kev", 72*time.Hour), exploitedBy("rapid7-blog", 2*time.Hour)},
		"CVE-2026-3001": {exploitedBy("cisa-kev", 24*time.Hour)},
	})
	n := overviewJSON(t, e).Exploited.Newest
	if n == nil || n.FindingID != "f-n1" || n.Source != "Rapid7" || n.Device.Name != "nas01" || n.Date != t0.Add(-2*time.Hour).Format(time.DateOnly) {
		t.Fatalf("newest %+v, want nas01's Rapid7 reason", n)
	}

	// no source the box can name: the findings are counted, with no source and no newest signal
	withSources(e, map[string][]Signal{"CVE-2026-1001": {exploitedBy("gone-source", time.Hour)}})
	ex := overviewJSON(t, e).Exploited
	if ex.Findings != 2 || len(ex.BySource) != 0 || ex.Newest != nil {
		t.Fatalf("exploited %+v, want 2 findings, no source, no newest", ex)
	}
}

// Ignoring a device takes its findings out of every new count of the overview.
func TestOverview_TheNewCountsLeaveOutAnIgnoredDevice(t *testing.T) {
	e := modelEnv(t)
	withSources(e, map[string][]Signal{
		"CVE-2026-1001": {exploitedBy("cisa-kev", 72*time.Hour)},
		"CVE-2026-3001": {exploitedBy("rapid7-blog", 24*time.Hour)},
	})
	before := overviewJSON(t, e)
	e.inv.mu.Lock()
	e.inv.ignored["a-new"] = true // printer-07: one unscored finding, exploited, its own fix card
	e.inv.mu.Unlock()
	o := overviewJSON(t, e)
	if o.Open.BySeverity.Unscored != before.Open.BySeverity.Unscored-1 || o.Open.BySeverity.Critical != before.Open.BySeverity.Critical {
		t.Errorf("by_severity %+v, before %+v", o.Open.BySeverity, before.Open.BySeverity)
	}
	if o.Fixes.Total != before.Fixes.Total-1 || o.Fixes.Exploited != before.Fixes.Exploited-1 {
		t.Errorf("fixes %+v, before %+v", o.Fixes, before.Fixes)
	}
	if o.Exploited.Findings != 1 || !reflect.DeepEqual(o.Exploited.BySource, []SourceCount{{"CISA KEV", 1}}) || o.Exploited.Newest == nil || o.Exploited.Newest.FindingID != "f-n1" {
		t.Errorf("exploited %+v %+v", o.Exploited, o.Exploited.Newest)
	}
}
