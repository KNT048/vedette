package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/notify/channel"
	"github.com/knt048/vedette/modules/reports"
)

// The fix of a finding in the report mail is the line the report page and the finding page show (findings' fixLine words): every kind
// has one, a fix with no release named says what to do, and a listed finding's own version is the "from" of an update.
func TestReportMailFixIsThePagesFixLine(t *testing.T) {
	v := func(s string) *string { return &s }
	cases := []struct {
		fix  reports.Fix
		from string
		want string
	}{
		{reports.Fix{Kind: "update", Product: "FortiOS", Version: v("7.2.11")}, "7.2.0", "Update FortiOS 7.2.0 → 7.2.11"},
		{reports.Fix{Kind: "update", Product: "FortiOS", Version: v("7.2.11")}, "", "Update FortiOS to 7.2.11"},
		{reports.Fix{Kind: "update", Product: "FortiOS"}, "7.2.0", "Update FortiOS to a fixed release"},
		{reports.Fix{Kind: "distro_update", Product: "openssl", Version: v("3.0.13-0ubuntu3.4")}, "3.0.13", "Install the openssl package 3.0.13-0ubuntu3.4 or later"},
		{reports.Fix{Kind: "distro_update", Product: "openssl"}, "", "Install the distribution's security updates for openssl"},
		{reports.Fix{Kind: "distro_update", Product: "python3-pip", Version: v("25.1.1+dfsg-1ubuntu2+esm3"), Channel: "ubuntu_pro"}, "", "Install the python3-pip package 25.1.1+dfsg-1ubuntu2+esm3 from Ubuntu Pro (ESM): only Ubuntu Pro has this fix"},
		{reports.Fix{Kind: "os_update", Product: "Windows 10 22H2", Ref: v("KB5066791"), Channel: "esu"}, "", "Install KB5066791 on Windows 10 22H2 (needs an Extended Security Updates subscription)"},
		{reports.Fix{Kind: "os_update", Product: "Windows 11 24H2", Version: v("10.0.26100.4061"), Ref: v("KB5058411")}, "", "Install KB5058411 on Windows 11 24H2"},
		{reports.Fix{Kind: "os_update", Product: "Windows 11 24H2", Version: v("10.0.26100.4061")}, "", "Update Windows 11 24H2 to build 10.0.26100.4061"},
		{reports.Fix{Kind: "os_update", Product: "Windows 11 24H2"}, "", "Install the latest cumulative update on Windows 11 24H2"},
		{reports.Fix{Kind: "feature_update", Product: "Windows 10", Version: v("22H2")}, "", "Move Windows 10 to release 22H2"},
		{reports.Fix{Kind: "feature_update", Product: "Windows 10"}, "", "Move Windows 10 to a later release"},
		{reports.Fix{Kind: "restart", Product: "Kernel", Version: v("7.0.0-44.44")}, "7.0.0", "Restart to run the installed Kernel 7.0.0-44.44"},
		{reports.Fix{Kind: "restart", Product: "Kernel"}, "", "Restart to run the installed Kernel"},
		{reports.Fix{Kind: "none_yet", Product: "Example Manager"}, "", "No fix known yet for Example Manager"},
		{reports.Fix{Kind: "unknown", Product: "Example Manager"}, "", "See the vendor advisory for the fixed release of Example Manager"},
	}
	for _, c := range cases {
		if got := reportFix(c.fix, c.from); got != c.want {
			t.Errorf("%s from %q: %q, want %q", c.fix.Kind, c.from, got, c.want)
		}
	}
}

// The mail says what the page says about counts beyond the listed rows: a group's header names its whole open total ("30 of 80
// findings shown"), and New says how many of all the new findings are still open and how many are listed.
func TestReportMailCountsBeyondTheListedRows(t *testing.T) {
	rows := func(n int) []reports.ReportFinding {
		out := make([]reports.ReportFinding, n)
		for i := range out {
			out[i] = reports.ReportFinding{FindingID: "f", CVE: "CVE-2026-1", Product: "nginx", Status: "update_recommended", Device: reports.DeviceRef{ID: "a", Name: "web-01", Added: true}}
		}
		return out
	}
	d := reports.Document{Open: &reports.ReportOpen{Grouping: "device", Total: 150, More: 50, Groups: []reports.OpenGroup{
		{Key: "a", Label: "web-01", Status: "exploited", Items: rows(70), Total: 70}, {Key: "b", Label: "switch-01", Status: "update_recommended", Items: rows(30), Total: 80}}},
		New: &reports.ReportNew{Total: 342, Open: 335, Items: rows(100), More: 242}}
	doc := reportMailDoc(d)
	var caps, paras []string
	for _, s := range doc.Sections {
		for _, tb := range s.Tables {
			caps = append(caps, tb.Caption)
		}
		paras = append(paras, s.Paragraphs...)
	}
	want := map[string]bool{"web-01 · 70 findings": false, "switch-01 · 30 of 80 findings shown": false, "342 findings, 335 still open; 100 listed.": false}
	for _, x := range append(caps, paras...) {
		if _, ok := want[x]; ok {
			want[x] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("mail lacks %q (captions %q, paragraphs %q)", k, caps, paras)
		}
	}
}

// The mail's coverage says how many added devices Vedette can't check yet, as the page does, and nothing when there are none.
func TestReportMailCoverageSaysWhatCannotBeChecked(t *testing.T) {
	t.Parallel()
	has := func(c reports.ReportCoverage, want string) bool {
		return slices.Contains(reportCoverageSection(&c, time.UTC).Paragraphs, want)
	}
	if !has(reports.ReportCoverage{Devices: 3, WithAgent: 3, CannotCheck: 2}, "2 devices can't be checked yet: add their versions on the Devices page.") {
		t.Error("two devices that can't be checked are not said")
	}
	if !has(reports.ReportCoverage{Devices: 3, WithAgent: 3, CannotCheck: 1}, "1 device can't be checked yet: add its version on the Devices page.") {
		t.Error("one device that can't be checked is not said")
	}
	for _, p := range reportCoverageSection(&reports.ReportCoverage{Devices: 3, WithAgent: 3}, time.UTC).Paragraphs {
		if strings.Contains(p, "can't be checked") {
			t.Errorf("a line with none: %q", p)
		}
	}
}

// The mail's coverage says a feed no device needs is not needed, as the page does, never "Never updated" or "Out of date".
func TestReportMailCoverageSaysAFeedIsNotNeeded(t *testing.T) {
	t.Parallel()
	at := "2026-12-16T00:00:00Z"
	sec := reportCoverageSection(&reports.ReportCoverage{Feeds: []reports.FeedState{
		{ID: "nvd", Name: "NVD", LastOKAt: &at, Stale: true},
		{ID: "debian-tracker", Name: "Debian security tracker", LastOKAt: &at, NotNeeded: true},
		{ID: "redhat-osv", Name: "Red Hat", NotNeeded: true},
	}}, time.UTC)
	rows := sec.Tables[1].Rows
	if len(rows) != 3 || !strings.HasPrefix(rows[0][1], "Out of date") || rows[1][1] != "Not needed: no device runs it" || rows[2][1] != "Not needed: no device runs it" {
		t.Fatalf("feed rows %q", rows)
	}
}

// The mail writes counts as the report page does, with a comma between thousands.
func TestReportMailCountsHaveThousandsSeparators(t *testing.T) {
	t.Parallel()
	if got := reportPlural(1338, "finding", "findings"); got != "1,338 findings" {
		t.Errorf("plural %q", got)
	}
	sec := reportCoverageSection(&reports.ReportCoverage{Devices: 1200, WithAgent: 1200}, time.UTC)
	if want := "Devices: 1,200. With an agent: 1,200 of 1,200. Not added yet: 0."; sec.Paragraphs[0] != want {
		t.Errorf("coverage line %q, want %q", sec.Paragraphs[0], want)
	}
}

// The mail of the management page has the page's decisions and events in its words, without a decision a person left out, and nothing
// of the work plan; the full mail has both, and a fix that names no release does not say twice to see the vendor.
func TestReportManagementMail(t *testing.T) {
	t.Parallel()
	v := "7.6.7"
	fw := reports.DeviceRef{ID: "a", Name: "edge-fw", Added: true}
	d := reports.Document{Title: "Security report", Org: "Acme", Period: reports.DocPeriod{From: "2026-12-16T00:00:00.000Z", To: "2026-12-23T00:00:00.000Z", TZ: "UTC"}, Options: reports.DefaultOptions,
		Brief: &reports.Brief{Level: reports.LevelAct, Devices: 9, AtRisk: 1, Exploited: 3, Overdue: 2, PlanSteps: 1, OpenBefore: 1, OpenNow: 3, Note: "The switch is ordered.",
			Decisions: []reports.Decision{{Key: "maintenance", Kind: reports.DecideMaintenance, Devices: []reports.DeviceRef{fw}, Systems: []string{"FortiGate"}, DeviceCount: 1, Findings: 3},
				{Key: "coverage", Kind: reports.DecideCoverage, DeviceCount: 4, WithAgent: 2, Hidden: true}},
			Steps:       []reports.BriefStep{{Kind: "now", Left: 3}, {Kind: "device", Device: &fw, System: "FortiGate", Left: 0}},
			Unexplained: []reports.Unexplained{{Kind: "exposed", Title: "Admin page of FortiGate open to the Internet", Target: "198.51.100.7"}}},
		Plan: &reports.Plan{FirstSteps: 1, FirstFindings: 3, Exploited: 3, Open: 3, First: []reports.PlanDevice{{Device: fw, Steps: []reports.PlanStep{
			{Product: "FortiGate", Version: "7.2.5", Fix: reports.Fix{Kind: "update", Product: "FortiGate", Version: &v}, Exploited: 3, Findings: 3, Due: "2026-01-30", Unproven: 1}}}}}}
	flat := func(doc *channel.Doc) string {
		var b strings.Builder
		b.WriteString(doc.Heading)
		for _, s := range doc.Sections {
			b.WriteString("\n" + s.Title + "\n" + strings.Join(s.Paragraphs, "\n"))
			for _, tb := range s.Tables {
				for _, r := range tb.Rows {
					b.WriteString("\n" + strings.Join(r, " | "))
				}
			}
		}
		return b.String()
	}
	page, full := flat(reportManagementDoc(d)), flat(reportMailDoc(d))
	for _, want := range []string{"Action needed: 1 device runs software", "1 decision is needed from you.", "The switch is ordered.", "Approve a maintenance window for FortiGate (edge-fw).", "FortiGate (edge-fw) updated | 0",
		"Admin page of FortiGate open to the Internet (198.51.100.7). Confirm it is closed."} {
		if !strings.Contains(page, want) || !strings.Contains(full, want) {
			t.Errorf("%q missing (management %v, full %v)", want, strings.Contains(page, want), strings.Contains(full, want))
		}
	}
	if strings.Contains(page+full, "Vedette agent") || strings.Contains(page, "Work plan") {
		t.Errorf("the mail holds what it should leave out:\n%s", page)
	}
	if !strings.Contains(full, "edge-fw | Update FortiGate 7.2.5 → 7.6.7. 1 flaw is not known to be fixed by it: see the vendor advisory | 3 | 3 | 30 Jan 2026") {
		t.Errorf("work plan:\n%s", full)
	}
}
