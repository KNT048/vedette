package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// fakePublicIssues is External exposure's side of findings.PublicSource for the wiring tests: its issues, and how often they were read.
type fakePublicIssues struct {
	issues []findings.PublicIssue
	reads  atomic.Int32
}

func (f *fakePublicIssues) Issues(context.Context) ([]findings.PublicIssue, error) {
	f.reads.Add(1)
	return f.issues, nil
}

func (f *fakePublicIssues) Handle(context.Context, []string, findings.Resolution, string, time.Time, string) (int, error) {
	return 0, nil
}

func (f *fakePublicIssues) Reopen(context.Context, []string, string) (int, error) { return 0, nil }

// publicStack is a stack with one FortiGate (one LAN finding of CVE-2026-1001) and External exposure's issues of two public targets:
// two strong open ones (two open findings), a weak one (a CVE to review, not open) and one a person handled.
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
	src := &fakePublicIssues{issues: []findings.PublicIssue{is("i-ip", ip, 443, "CVE-2026-1001"), is("i-dom", dom, 443, "CVE-2026-1002"), weak, handled}}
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
	n, err := (notifySignals{s.d}).UnmatchedExploited(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d exploited CVEs counted as matching nothing: every one is on the FortiGate or a public target", n)
	}
}
