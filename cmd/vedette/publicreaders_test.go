package main

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/reports"
)

// fakePublicIssues is External exposure's side of findings.PublicSource for the wiring tests: its issues, and how often they were read.
type fakePublicIssues struct {
	mu     sync.Mutex
	issues []findings.PublicIssue
	reads  atomic.Int32
}

func (f *fakePublicIssues) Issues(context.Context) ([]findings.PublicIssue, error) {
	f.reads.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.issues), nil
}

// add adds one issue like the first one, at another place and with other CVEs (a scan of the background may be reading).
func (f *fakePublicIssues) add(id string, port int, cves ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	is := f.issues[0]
	is.ID, is.ServiceID, is.Port, is.CVEs = id, "xs-"+id, port, cves
	f.issues = append(f.issues, is)
}

func (f *fakePublicIssues) Handle(context.Context, []string, findings.Resolution, string, time.Time, string) (int, error) {
	return 0, nil
}

func (f *fakePublicIssues) Reopen(context.Context, []string, string) (int, error) { return 0, nil }

// publicStack is a stack with one FortiGate (one LAN finding of CVE-2026-1001) and External exposure's issues of two public targets:
// two strong open ones (two open findings), a weak one (a CVE to review, not open), one a person handled and a weak one a person
// closed from Needs review (in this week's report period: never open, so never handled either).
func publicStack(t *testing.T) (*stack, *fakePublicIssues) {
	t.Helper()
	s := newStack(t)
	for _, c := range []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"} {
		s.kev(c, "Fortinet", "FortiOS")
	}
	if id := s.addFortiGate(); s.nf(id, "") != 4 {
		t.Fatalf("LAN findings = %d, want 4", s.nf(id, ""))
	}
	seen := time.Now().UTC().Add(-48 * time.Hour)
	ip := findings.PublicTarget{ID: "xt-1", Value: "203.0.113.10", Kind: "ip"}
	dom := findings.PublicTarget{ID: "xt-2", Value: "vpn.example.com", Kind: "domain"}
	is := func(id string, tg findings.PublicTarget, port int, cve string) findings.PublicIssue {
		return findings.PublicIssue{ID: id, Target: tg, ServiceID: "xs-" + id, Host: tg.Value, Port: port, Engine: "match", CVEs: []string{cve},
			Basis: "version", Strong: true, CPE: "cpe:/o:fortinet:fortios:7.2.5", Product: "FortiOS", Version: "7.2.5", State: findings.PublicOpen,
			FirstSeen: seen, OpenedAt: seen, LastSeen: seen.Add(time.Hour)}
	}
	weak := is("i-weak", dom, 443, "CVE-2026-1003")
	weak.Strong, weak.Basis = false, "product"
	handled := is("i-handled", ip, 8443, "CVE-2026-1004")
	handled.State, handled.Resolution, handled.ResolvedBy, handled.ResolvedAt = findings.PublicHandled, findings.ResolutionFalsePositive, "it@acme.example", seen.Add(2*time.Hour)
	weakHandled := is("i-weak-h", dom, 8443, "CVE-2026-1004") // a CVE to review a person closed: never an open finding
	weakHandled.Strong, weakHandled.Basis = false, "product"
	weakHandled.State, weakHandled.Resolution, weakHandled.ResolvedBy, weakHandled.ResolvedAt = findings.PublicHandled, findings.ResolutionFalsePositive, "it@acme.example", time.Now().UTC().Add(-time.Hour)
	src := &fakePublicIssues{issues: []findings.PublicIssue{is("i-ip", ip, 443, "CVE-2026-1001"), is("i-dom", dom, 443, "CVE-2026-1002"), weak, handled, weakHandled}}
	s.d.FindingHandlers.SetPublic(src)
	return s, src
}

// The report states the open count Home states: the public targets' open findings are in its total, its rows and its PDPL risks,
// each from one read of External exposure.
func TestWiringReportOpenTotalEqualsHome(t *testing.T) {
	t.Parallel()
	s, src := publicStack(t)
	ctx := t.Context()
	home, err := s.d.FindingHandlers.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if home.Open.Findings != 6 {
		t.Fatalf("Home's open = %d, want 6 (4 LAN, 2 public)", home.Open.Findings)
	}
	before := src.reads.Load()
	doc, err := reportsService(*s.d).Document(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := src.reads.Load() - before; n != 1 {
		t.Errorf("the document read External exposure %d times, want once", n)
	}
	if doc.Summary == nil || doc.Open == nil {
		t.Fatalf("the default report has no summary or open section: %+v", doc.Options.Sections)
	}
	if doc.Summary.OpenNow != home.Open.Findings || doc.Open.Total != home.Open.Findings {
		t.Errorf("report open now %d, open total %d; Home's open %d", doc.Summary.OpenNow, doc.Open.Total, home.Open.Findings)
	}
	named := false
	for _, g := range doc.Open.Groups {
		for _, r := range g.Items {
			named = named || r.Device.Name == "203.0.113.10"
		}
	}
	if !named {
		t.Errorf("no open row names the public IP target: %+v", doc.Open.Groups)
	}
	// "Do these first" is Home's Fix first (findings.Service.FirstSteps): the same steps, the same fix, in the same order
	if len(home.First) == 0 || len(doc.Summary.First) != min(reports.MaxFirst, len(home.First)) {
		t.Errorf("Do these first lists %d, Home's Fix first %d", len(doc.Summary.First), len(home.First))
	}
	for i, f := range doc.Summary.First {
		if h := home.First[min(i, len(home.First)-1)]; f.Devices[0].ID != h.Device.ID || f.Fix.Key != h.Block.Fix.Key || f.CVE != h.Block.Cause {
			t.Errorf("Do these first #%d = %s on %s for %s; Home's = %s on %s for %s", i+1, f.Fix.Key, f.Devices[0].ID, f.CVE, h.Block.Fix.Key, h.Device.ID, h.Block.Cause)
		}
	}

	views, err := reportsViews{s.d.Findings}.Views(reportsViews{s.d.Findings}.Read(ctx))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		if v.ID == "ext:xt-2:xs-i-weak:CVE-2026-1003" || v.ID == "ext:xt-2:xs-i-weak-h:CVE-2026-1004" {
			t.Errorf("the report reads a CVE to review as a finding: %s %s", v.ID, v.Status)
		}
	}
	if doc.Summary.Handled != 1 {
		t.Errorf("summary handled %d, want 1: the strong issue a person handled, not the CVE to review closed from Needs review", doc.Summary.Handled)
	}

	pdpl, err := reportsFindings{s.d.Findings}.All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pdpl) != home.Open.Findings {
		t.Errorf("PDPL open findings %d, Home's open %d", len(pdpl), home.Open.Findings)
	}
	for _, f := range pdpl {
		if f.AssetID == "ext:xt-2" && f.DeviceName != "vpn.example.com" {
			t.Errorf("the public domain's risk is named %q", f.DeviceName)
		}
	}
}

// The assistant and the MCP tools list what Home counts; the readers of devices (a notice of a findings event) never read a public
// target's finding, so External exposure's own alert is the only one.
func TestWiringAssistantAndMCPCountAsHomeAndNoticesStayOnDevices(t *testing.T) {
	t.Parallel()
	s, _ := publicStack(t)
	ctx := t.Context()
	home, err := s.d.FindingHandlers.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := (aiAsk{findings: s.d.Findings, inv: s.d.Inventory}).Findings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	open, pub := 0, ""
	for _, r := range rows {
		if r.Status == "confirmed" || r.Status == "suspected" {
			open++
		}
		if r.AssetID == "ext:xt-1" && r.Status != "false_positive" {
			pub = r.Asset + " " + r.AssetIP
		}
	}
	if open != home.Open.Findings || pub != "203.0.113.10 203.0.113.10" {
		t.Errorf("assistant: %d open (Home %d), the IP target named %q", open, home.Open.Findings, pub)
	}
	cases := caseSource{findings: s.d.Findings}
	ms, err := (mcpSource{reg: s.d.Reg, findings: s.d.Findings, cases: cases}).Findings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mopen := 0
	for _, f := range ms {
		if f.Status == "confirmed" || f.Status == "suspected" {
			mopen++
		}
	}
	if mopen != home.Open.Findings {
		t.Errorf("MCP list_findings: %d open, Home %d", mopen, home.Open.Findings)
	}
	id := "ext:xt-1:xs-i-ip:CVE-2026-1001"
	if f, ok, err := (mcpSource{reg: s.d.Reg, findings: s.d.Findings, cases: cases}).Finding(ctx, id); err != nil || !ok || f.CVE != "CVE-2026-1001" {
		t.Errorf("MCP get_finding of a public finding: %+v %v %v", f, ok, err)
	}
	weakID := "ext:xt-2:xs-i-weak:CVE-2026-1003" // a CVE to review is not a finding of a reader outside the lists
	if f, ok, err := (mcpSource{reg: s.d.Reg, findings: s.d.Findings, cases: cases}).Finding(ctx, weakID); err != nil || ok {
		t.Errorf("MCP get_finding of a CVE to review: %+v %v %v", f, ok, err)
	}
	if r, ok, err := (aiAsk{findings: s.d.Findings, inv: s.d.Inventory, cases: cases}).Finding(ctx, weakID); err != nil || ok {
		t.Errorf("the assistant's get_finding of a CVE to review: %+v %v %v", r, ok, err)
	}
	facts, err := (aiFacts{cases: cases, inv: findingsInventory{s.d.Inventory}}).AffectedAssets(ctx, "CVE-2026-1001")
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 2 {
		t.Errorf("affected assets of CVE-2026-1001: %+v, want the FortiGate and the IP target", facts)
	}
	if _, ok, err := (notifyFindings{s.d}).Finding(ctx, id); err != nil || ok {
		t.Errorf("a notice of a public finding: ok %v %v (External exposure alerts on it itself)", ok, err)
	}
}

// The History page's count of exploited CVEs that matched nothing leaves out a CVE only a public target has: External exposure
// alerted on it, so it was not held back.
func TestWiringUnmatchedExploitedLeavesOutAPublicTargetsCVE(t *testing.T) {
	t.Parallel()
	s, src := publicStack(t)
	ctx := t.Context()
	now := time.Now().UTC()
	signal := func(cve string, stored time.Time) {
		t.Helper()
		s.exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies) VALUES (?1, 'exploited', 'rapid7-blog', ?2, ?2, ?2, 1)`,
			cve, store.FormatTS(stored))
	}
	signal("CVE-2019-0002", now.AddDate(0, -1, 0)) // the source's first load, a month ago: what follows is news
	signal("CVE-2026-1005", now.Add(-time.Hour))   // on no device: only on the public IP target below
	signal("CVE-2026-1006", now.Add(-time.Hour))   // on nothing at all
	count := func() int {
		t.Helper()
		n, err := notifySignals{s.d}.UnmatchedExploited(ctx, now.AddDate(0, 0, -7))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	s.d.FindingHandlers.SetPublic(nil)
	if n := count(); n != 2 {
		t.Fatalf("without External exposure: %d unmatched, want 2 (CVE-2026-1005 and CVE-2026-1006)", n)
	}
	src.add("i-only", 8080, "CVE-2026-1005")
	s.d.FindingHandlers.SetPublic(src)
	if v, err := s.d.Findings.View(s.d.Findings.WithPublic(ctx), "ext:xt-1:xs-i-only:CVE-2026-1005"); err != nil || !v.Finding.Open() {
		t.Fatalf("the fixture made no open public finding of CVE-2026-1005: %+v %v", v.Finding, err)
	}
	if n := count(); n != 1 {
		t.Errorf("with the public target's finding: %d unmatched, want 1 (CVE-2026-1006)", n)
	}
}
