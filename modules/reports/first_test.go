package reports

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// "Do these first" is Home's "Fix first": the same step for a software line (one release, the one the lists name), in Home's order,
// so the report never leads with another update than Home does. A switch on Junos OS 15.1R7.9 whose step is 23.2R2-S7.7 comes first
// as Home says it, not with the 15.1R7-S11 fix of its most urgent CVE; that CVE's own fix comes with it (cause_fix), as Home's
// headline says "It is not known to fix CVE-2020-1631, the CVE it is ranked by: it is fixed in 15.1R7-S11.", and so does the mail.
// A step counts only the findings the report lists as open, a step with none is left out, and a device the report leaves out (not
// added, with "include devices not added yet" off) is not asked for.
func TestDocumentDoTheseFirstIsHomesFixFirst(t *testing.T) {
	t.Parallel()
	sw := DeviceRef{ID: "a-sw", Name: "EX4200-48T", Added: true}
	junos := func(id, cve string, urgency int, score float64, own Fix) FindingView {
		return FindingView{ID: id, CVE: cve, Device: sw, Product: "Juniper Junos OS", Version: "15.1R7.9", Status: layerCode(urgency), Urgency: urgency,
			Severity: sev("critical", score), Verification: byBanner, Fix: own, FirstSeen: at("2026-11-01T09:00:00Z"), Events: []FindingEvent{created("2026-11-01T09:00:00Z")}}
	}
	step, train := fix("update", "Juniper Junos OS", "23.2R2-S7.7"), fix("update", "Juniper Junos OS", "15.1R7-S11")
	kev := junos("f-1631", "CVE-2020-1631", 2, 9.8, train)   // exploited, fixed on the running line only
	big := junos("f-36845", "CVE-2023-36845", 2, 9.8, step)  // exploited, the step fixes it
	other := junos("f-0001", "CVE-2024-0001", 5, 10.0, step) // the worst score
	later := junos("f-late", "CVE-2026-9999", 5, 5.0, step)  // opened after the period's end: not open in the report
	later.FirstSeen, later.Events = t0.Add(time.Hour), []FindingEvent{created(t0.Add(time.Hour).Format(time.RFC3339))}
	web := FindingView{ID: "f-apache", CVE: "CVE-2021-41773", Device: devWeb, Product: "Apache HTTP Server", Version: "2.4.49", Status: "exploited", Urgency: 2,
		Severity: sev("high", 7.5), Verification: byBanner, Fix: fix("update", "Apache HTTP Server", "2.4.51"), FirstSeen: at("2026-11-01T09:00:00Z"),
		Events: []FindingEvent{created("2026-11-01T09:00:00Z")}}
	lap := FindingView{ID: "f-7zip", CVE: "CVE-2025-0411", Device: devLap, Product: "7-Zip", Status: "under_attack", Urgency: 1, Severity: sev("high", 7.0),
		Verification: byBanner, Fix: fix("update", "7-Zip", "24.09"), FirstSeen: at("2026-11-01T09:00:00Z"), Events: []FindingEvent{created("2026-11-01T09:00:00Z")}}

	e := newEnv(t)
	e.views.vs = []FindingView{kev, big, other, later, web, lap}
	e.views.first = []FirstStep{ // Home's order: the laptop's 7-Zip (under attack), the switch's step (it clears more than Apache's)
		{DeviceID: devLap.ID, Product: "7-Zip", Fix: lap.Fix, Findings: []StepFinding{{ID: lap.ID}}},
		{DeviceID: sw.ID, Product: "Juniper Junos OS", Version: "15.1R7.9", Fix: step, LineChange: true,
			Findings: []StepFinding{{ID: kev.ID, Rest: &train}, {ID: big.ID}, {ID: later.ID}, {ID: other.ID}}},
		{DeviceID: "a-gone", Fix: step, Findings: []StepFinding{{ID: "f-not-in-the-report"}}},
		{DeviceID: devWeb.ID, Product: "Apache HTTP Server", Version: "2.4.49", Fix: web.Fix, Findings: []StepFinding{{ID: web.ID}}},
	}
	def := defaultDefinition()
	def.Options.IncludeNotAdded = false
	_, err := e.svc.SaveDefinition(e.ctx(), "admin@example.com", DefinitionInput{Name: def.Name, Options: def.Options, Recipients: []string{}})
	mustNoErr(t, err)
	doc, err := e.svc.Document(e.ctx())
	mustNoErr(t, err)
	first := doc.Summary.First
	if len(first) != 2 {
		t.Fatalf("first = %+v, want the switch's step and Apache's", first)
	}
	j := first[0]
	if j.Fix.Version == nil || *j.Fix.Version != "23.2R2-S7.7" || j.CVE != "CVE-2020-1631" || j.FindingID != kev.ID || j.Status != "exploited" ||
		j.CauseFix == nil || *j.CauseFix.Version != "15.1R7-S11" || j.FindingCount != 3 || j.Severity.Score != 10.0 ||
		j.Version == nil || *j.Version != "15.1R7.9" || !j.LineChange || len(j.Devices) != 1 || j.Devices[0].ID != sw.ID {
		t.Errorf("the switch's step = %+v", j)
	}
	if a := first[1]; a.CVE != "CVE-2021-41773" || a.CauseFix != nil || a.FindingCount != 1 {
		t.Errorf("Apache's step = %+v", a)
	}
	if len(e.views.outside) != 0 {
		t.Errorf("read outside the document's one read: %v", e.views.outside)
	}

	m := digest(doc, "rep-1")
	want := "Exploited: CVE-2020-1631 in Juniper Junos OS on EX4200-48T: update to 23.2R2-S7.7. It is not known to fix CVE-2020-1631, the CVE it is ranked by: it is fixed in 15.1R7-S11. " +
		"23.2R2-S7.7 is on another release line than 15.1R7.9: check that this device can run it. If it cannot, protect it another way or plan to replace it."
	if m.Action != want {
		t.Errorf("mail action = %q\nwant          %q", m.Action, want)
	}
	if len(m.Items) == 0 || !strings.HasPrefix(m.Items[0], "Then: Exploited: CVE-2021-41773") || strings.Contains(m.Items[0], "not known") {
		t.Errorf("mail items = %q", m.Items)
	}
}

// What the step does not fix, in the findings pages' words (findings.json byFix.need).
func TestFirstNoteSaysWhatTheCauseNeeds(t *testing.T) {
	t.Parallel()
	step := fix("update", "Juniper Junos OS", "23.2R2-S7.7")
	for _, tc := range []struct {
		own  Fix
		want string
	}{
		{fix("update", "Juniper Junos OS", "15.1R7-S11"), "it is fixed in 15.1R7-S11"},
		{Fix{Kind: "update", Product: "Juniper Junos OS"}, "no fixed release is named for it (see the vendor advisory)"},
		{Fix{Kind: "none_yet"}, "it has no fix yet"},
		{Fix{Kind: "end_of_life"}, "the product is at its end of life: no fix will come"},
	} {
		got := FirstNote(FirstThing{CVE: "CVE-2020-1631", Fix: step, CauseFix: &tc.own})
		if want := "It is not known to fix CVE-2020-1631, the CVE it is ranked by: " + tc.want + "."; got != want {
			t.Errorf("%+v: %q, want %q", tc.own, got, want)
		}
	}
	if got := FirstNote(FirstThing{CVE: "CVE-2021-41773", Fix: step}); got != "" {
		t.Errorf("a step that fixes its CVE: %q", got)
	}
}

// Home's first steps may hold only findings the report does not list as open (opened after the period's end: a calendar month read
// days into the next one). They are left out before the three are counted, so the steps after them are listed: never "Nothing urgent
// is open." while Still open lists exploited findings.
func TestDocumentDoTheseFirstReadsPastStepsThePeriodLeavesOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	after := t0.Add(time.Hour) // after the period's end (the document is made at t0)
	var steps []FirstStep
	for i := range 7 {
		f := FindingView{ID: fmt.Sprintf("f-%d", i), CVE: fmt.Sprintf("CVE-2026-%04d", i), Device: devWeb, Product: "Apache HTTP Server", Version: "2.4.49",
			Status: "exploited", Urgency: 2, Severity: sev("high", 7.5), Verification: byBanner, Fix: fix("update", "Apache HTTP Server", fmt.Sprintf("2.4.%d", 51+i)),
			FirstSeen: after, Events: []FindingEvent{created(after.Format(time.RFC3339))}}
		if i == 6 { // the one open at the period's end
			f.FirstSeen, f.Events = at("2026-11-01T09:00:00Z"), []FindingEvent{created("2026-11-01T09:00:00Z")}
		}
		e.views.vs = append(e.views.vs, f)
		steps = append(steps, FirstStep{DeviceID: devWeb.ID, Product: f.Product, Version: f.Version, Fix: f.Fix, Findings: []StepFinding{{ID: f.ID}}})
	}
	e.views.first = steps
	doc, err := e.svc.Document(e.ctx())
	mustNoErr(t, err)
	if got := doc.Summary.First; len(got) != 1 || got[0].FindingID != "f-6" {
		t.Fatalf("first = %+v, want the seventh step, the one open at the period's end", got)
	}
	if doc.Open.Total != 1 {
		t.Errorf("still open %d, want 1", doc.Open.Total)
	}
}

// Still open names one release per device step: findings of one device whose own fixes differ (the step's release, and the fix on the
// line the device runs) are listed under the step's release, the second one's own fix said once as its rest, none left out.
func TestDocumentStillOpenIsOneRowPerDeviceStep(t *testing.T) {
	t.Parallel()
	sw := DeviceRef{ID: "a-sw", Name: "EX4200-48T", Added: true}
	step, train := fix("update", "Juniper Junos OS", "23.2R2-S7.7"), fix("update", "Juniper Junos OS", "15.1R7-S11")
	mk := func(id, cve string, rest *Fix) FindingView {
		return FindingView{ID: id, CVE: cve, Device: sw, Product: "Juniper Junos OS", Version: "15.1R7.9", Status: "exploited", Urgency: 2,
			Severity: sev("critical", 9.8), Verification: byBanner, Fix: step, Rest: rest, FirstSeen: at("2026-11-01T09:00:00Z"),
			Events: []FindingEvent{created("2026-11-01T09:00:00Z")}}
	}
	e := newEnv(t)
	e.views.vs = []FindingView{mk("f-a", "CVE-2023-36845", nil), mk("f-b", "CVE-2020-1631", &train), mk("f-c", "CVE-2024-0001", nil)}
	doc, err := e.svc.Document(e.ctx())
	mustNoErr(t, err)
	keys, rests, n := map[string]bool{}, 0, 0
	for _, g := range doc.Open.Groups {
		for _, it := range g.Items {
			n++
			keys[it.Fix.Key] = true
			if it.RestFix != nil {
				rests++
				if *it.RestFix.Version != "15.1R7-S11" || it.CVE != "CVE-2020-1631" {
					t.Errorf("rest %+v on %s", it.RestFix, it.CVE)
				}
			}
		}
	}
	if n != 3 || doc.Open.Total != 3 || len(keys) != 1 || !keys[step.Key] || rests != 1 {
		t.Errorf("open rows %d (total %d), fixes %v, rests %d; want 3 rows under %s, one rest", n, doc.Open.Total, keys, rests, step.Key)
	}
}
