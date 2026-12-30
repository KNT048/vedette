package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/store"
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
			return map[string]string{"cisa-kev": "CISA KEV", "rapid7-blog": "Rapid7", "vulncheck-kev": "VulnCheck KEV", "exploit-db": "Exploit-DB",
				"acme-intel": "acme intel", "beta-watch": "Beta Watch"}, nil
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
	if err := e.fh.refreshOverview(t.Context(), HomeSources{}); err != nil {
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
	if o.Fixes != want || want.Total != 4 || want.Exploited != 2 { // fw01's Java 21 is one step: its update, no fix yet as its rest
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

// The menu's mark follows a finding made urgent and what alerts tell of an older one: a rise told as news or in a first-run summary, and
// one that opened again; not a rise under the Backlog mark, not a finding that is no longer urgent, not an ignored device's.
func TestOverview_NewsIsWhatAlertsTell(t *testing.T) {
	e := modelEnv(t)
	news := func() string {
		t.Helper()
		if at := overviewJSON(t, e).Open.NewsAt; at != nil {
			return *at
		}
		return ""
	}
	write := func(q string, args ...any) {
		t.Helper()
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	event := func(id string, kind EventKind, detail string, at time.Time) string {
		t.Helper()
		write(`INSERT INTO fnd_finding_event (finding_id, ts, actor, kind, detail) VALUES (?, ?, 'system', ?, ?)`, id, store.FormatTS(at), string(kind), detail)
		return at.UTC().Format(time.RFC3339)
	}
	write(`UPDATE fnd_finding SET urgency_at = ?`, store.FormatTS(t0.Add(time.Minute))) // each rose after it was made, untold
	if at := news(); at != "" {
		t.Fatalf("untold rises are news at %q", at)
	}
	write(`UPDATE fnd_finding SET first_seen = ?1, urgency_at = ?1 WHERE id = 'f-n1'`, store.FormatTS(t0.Add(30*time.Minute))) // made at its layer
	before := news()
	if before != t0.Add(30*time.Minute).UTC().Format(time.RFC3339) {
		t.Fatalf("a finding made urgent is news at %q", before)
	}
	event("f-n1", EvUrgencyChanged, `{"layer":2,"tell":"backlog"}`, t0.Add(time.Hour))
	event("f-n1", EvUrgencyChanged, `{"layer":3}`, t0.Add(time.Hour)) // a drop
	if at := news(); at != before {
		t.Fatalf("a silent rise and a drop moved the news from %q to %q", before, at)
	}
	for i, c := range []struct {
		kind   EventKind
		detail string
	}{{EvUrgencyChanged, `{"layer":2,"tell":"first_run"}`}, {EvUrgencyChanged, `{"layer":2,"tell":"news"}`}, {EvReopened, `{}`}, {EvAcceptanceExpire, `{}`}} {
		want := event("f-n1", c.kind, c.detail, t0.Add(time.Duration(i+2)*time.Hour))
		if at := news(); at != want {
			t.Errorf("%s %s: news at %q, want %q", c.kind, c.detail, at, want)
		}
	}
	write(`UPDATE fnd_finding SET urgency = 5 WHERE id = 'f-n1'`)
	if at := news(); at != "" {
		t.Errorf("a finding that is no longer urgent is still the news: %q", at)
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

// Only the reasons of layers 1 and 2 are the evidence of an exploited finding: a public exploit (layer 3) its row also lists is neither
// counted as a source nor the newest signal, however new.
func TestOverview_ALessUrgentReasonIsNotExploitedEvidence(t *testing.T) {
	e := modelEnv(t)
	withSources(e, map[string][]Signal{
		"CVE-2026-1001": {exploitedBy("cisa-kev", 72*time.Hour),
			{Kind: SignalPublicExploit, Source: "exploit-db", FirstSeen: t0.Add(-30 * time.Minute), Qualifies: true}},
	})
	rs, err := e.svc.reasonsOf(t.Context(), []Finding{{ID: "f-n1", AssetID: "a-nas", CVE: "CVE-2026-1001", Urgency: UrgencyExploited}})
	if err != nil || len(rs["f-n1"]) != 2 || rs["f-n1"][1].Layer != UrgencyPublicExploit {
		t.Fatalf("the row's reasons %+v %v, want CISA KEV and the public exploit", rs["f-n1"], err)
	}
	ex := overviewJSON(t, e).Exploited
	if !reflect.DeepEqual(ex.BySource, []SourceCount{{"CISA KEV", 1}}) {
		t.Errorf("by_source %+v, want CISA KEV alone", ex.BySource)
	}
	if ex.Newest == nil || ex.Newest.Source != "CISA KEV" || ex.Newest.Date != t0.Add(-72*time.Hour).Format(time.DateOnly) {
		t.Errorf("newest %+v, want the CISA KEV reason", ex.Newest)
	}
}

// Sources named by as many findings are ordered by name in any case, as the web orders names.
func TestOverview_SourcesOfEqualCountsByNameInAnyCase(t *testing.T) {
	e := modelEnv(t)
	withSources(e, map[string][]Signal{
		"CVE-2026-1001": {exploitedBy("beta-watch", 72*time.Hour), exploitedBy("acme-intel", 72*time.Hour), exploitedBy("cisa-kev", 72*time.Hour)},
		"CVE-2026-3001": {exploitedBy("cisa-kev", 24*time.Hour)},
	})
	want := []SourceCount{{"CISA KEV", 2}, {"acme intel", 1}, {"Beta Watch", 1}}
	if got := overviewJSON(t, e).Exploited.BySource; !reflect.DeepEqual(got, want) {
		t.Errorf("by_source %+v, want %+v", got, want)
	}
}

// Reasons that cannot be read fail the computation, like any count, rather than keeping an answer that says no source named them.
func TestOverview_UnreadableReasonsFailTheComputation(t *testing.T) {
	e := modelEnv(t)
	withSources(e, map[string][]Signal{"CVE-2026-1001": {exploitedBy("cisa-kev", 72*time.Hour)}})
	kept := overviewJSON(t, e)
	broken := errors.New("signals unreadable")
	e.svc.cfg.Urgency.Facts = func(context.Context, []string) (map[string]CVEFacts, error) { return nil, broken }
	e.svc.gen.Add(1)
	if err := e.fh.refreshOverview(t.Context(), HomeSources{}); !errors.Is(err, broken) {
		t.Fatalf("computation: %v, want the read's error", err)
	}
	e.fh.mu.RLock()
	got := e.fh.ov.val.Exploited
	e.fh.mu.RUnlock()
	if !reflect.DeepEqual(got, kept.Exploited) {
		t.Errorf("kept exploited %+v, want the previous answer %+v", got, kept.Exploited)
	}
}

// Home counts the affected devices of the Devices page against that page's total, and those the page does not list apart: a device
// nobody added yet has findings too (By device lists it), and counted with the others Home said "9 of 8 devices".
func TestOverview_AffectedDevicesOutsideTheDevicesPageAreCountedApart(t *testing.T) {
	e := modelEnv(t) // nas01 and fw01 are added, printer-07 is not, lab-box is ignored; each has open findings
	check := func(when string, src HomeSources, total, notAdded int) {
		t.Helper()
		e.svc.gen.Add(1)
		o, err := e.fh.overviewIn(t.Context(), src, e.svc.now())
		if err != nil {
			t.Fatal(err)
		}
		a := o.Devices.Affected
		sum := a.UnderAttack + a.Exploited + a.PublicExploit + a.CriticalEdge + a.UpdateRecommended
		if sum != 3 || o.Devices.Total != total || o.Devices.AffectedNotAdded != notAdded || o.Devices.NotAdded != notAdded || o.Devices.AffectedPublic != 0 {
			t.Errorf("%s: affected %d, devices %+v; want 3 affected, %d of them not added, and a total of %d", when, sum, o.Devices, notAdded, total)
		}
		if listed := sum - o.Devices.AffectedNotAdded - o.Devices.AffectedPublic; listed > o.Devices.Total {
			t.Errorf("%s: %d of %d devices", when, listed, o.Devices.Total)
		}
	}
	counts := func(added, waiting int) HomeSources {
		return HomeSources{Devices: func(context.Context) (int, int, error) { return added, waiting, nil }}
	}
	check("one not added", counts(2, 1), 2, 1)
	a := e.inv.assets["a-new"]
	a.Approved = true
	e.inv.assets["a-new"] = a
	check("every one added", counts(3, 0), 3, 0)
}
