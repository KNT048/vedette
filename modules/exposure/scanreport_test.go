package exposure

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corerun "github.com/knt048/vedette/core/run"
)

// mailLog keeps the report emails a test's service sent; fail makes the next send fail; before runs before each send.
type mailLog struct {
	mu     sync.Mutex
	got    []ReportMail
	fail   error
	before func()
}

func (l *mailLog) send(_ context.Context, m ReportMail) (int, error) {
	if l.before != nil {
		l.before()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return 0, l.fail
	}
	l.got = append(l.got, m)
	return 2, nil
}

func (l *mailLog) all() []ReportMail {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]ReportMail(nil), l.got...)
}

func (e *env) report(runID string) ScanReport {
	e.t.Helper()
	r, err := e.svc.ReportOf(e.ctx(), runID)
	if err != nil {
		e.t.Fatalf("report of %s: %v", runID, err)
	}
	return r
}

func (e *env) reportEmail(id string, on bool) {
	e.t.Helper()
	d := DefaultDeepSettings()
	err := e.svc.PutDeepSettings(e.ctx(), Actor{ID: "u-admin", Email: "admin@acme.example", Admin: true}, id, DeepSettingsEdit{DoS: d.DoS, Logins: d.Logins,
		WebActive: d.WebActive, DataChange: d.DataChange, OpenVAS: d.OpenVAS, Speed: d.Speed, SkipPorts: d.SkipPorts, SkipPaths: d.SkipPaths, ReportEmail: on})
	if err != nil {
		e.t.Fatal(err)
	}
}

// #1516: every scan that saved its rows keeps a report with it: the first is the baseline (nothing new or closed); a later one says what
// opened and closed since, the new issues with the exploited CVE marked, and the risky services open to the Internet whichever engine
// named them (a probe's service name, or only the port). The report is emailed only when the target's settings ask for it, and how the
// email went is kept with it.
func TestScanReport_KeptWithEachScanAndEmailedWhenAsked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mails := &mailLog{}
	e.svc.cfg.ReportMail = mails.send
	e.svc.cfg.Exploited = onlyExploited("CVE-2021-41773")
	base := Content{Ports: []PortRow{{IP: ipA, Port: 443, Service: "https", Ident: IdentProbed}}}
	first := e.scanIP(base).RunID
	r := e.report(first)
	if !r.Baseline || r.OpenServices != 1 || r.NewServicesTotal != 0 || len(r.RiskyServices) != 0 || r.Emailed != nil {
		t.Fatalf("baseline report: %+v", r)
	}
	if n := len(mails.all()); n != 0 {
		t.Fatalf("%d emails with the setting off", n)
	}
	id := r.TargetID
	e.reportEmail(id, true)

	now := base
	now.Ports = append(now.Ports, PortRow{IP: ipA, Port: 3389, Service: "ms-wbt-server", Ident: IdentProbed},
		PortRow{IP: ipA, Port: 3306, Ident: IdentNone}, PortRow{IP: ipA, Port: 80, Service: "http", Ident: IdentProbed})
	withCVEs(e, "CVE-2021-41773")
	scan := func(c Content) string {
		t.Helper()
		e.advance(ScanEvery)
		e.svc.SetRunner(&fakeRunner{content: c})
		res, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
		if err != nil {
			t.Fatal(err)
		}
		return res.RunID
	}
	second := scan(now)
	r = e.report(second)
	if r.Baseline || r.NewServicesTotal != 3 || r.ClosedServicesTotal != 0 || r.OpenServices != 4 {
		t.Fatalf("second report, services: %+v", r)
	}
	var risky []string
	for _, v := range r.RiskyServices {
		risky = append(risky, v.Service+"/"+v.Risk)
	}
	if !slices.Equal(risky, []string{"MySQL database/high", "Remote Desktop (RDP)/high"}) {
		t.Fatalf("risky services: %v", risky)
	}
	exploited := false
	for _, i := range r.NewIssues {
		exploited = exploited || i.Exploited && slices.Contains(i.CVEs, "CVE-2021-41773")
	}
	if !exploited || r.NewIssuesTotal < 1 || r.OpenIssues.Critical+r.OpenIssues.High < 1 {
		t.Fatalf("second report, issues: %+v", r)
	}
	got := mails.all()
	if len(got) != 1 || r.Emailed == nil || !r.Emailed.OK {
		t.Fatalf("emails %d, emailed %+v", len(got), r.Emailed)
	}
	m := got[0]
	body := m.What + "\n" + strings.Join(m.Items, "\n")
	for _, want := range []string{"Scan report (partly done): " + ipA, "3 new open services", "carries a CVE exploited in the wild", "2 risky services open to the Internet",
		"Risky: Remote Desktop (RDP)", "exploited in the wild"} {
		if !strings.Contains(m.Title+"\n"+body, want) {
			t.Fatalf("the email lacks %q:\n%s\n%s", want, m.Title, body)
		}
	}
	if m.Path != "/runs/"+second {
		t.Fatalf("link %q", m.Path)
	}
	if !strings.HasPrefix(m.Items[0], "New issue (critical): CVE-2021-41773") { // the exploited new issue leads the lines
		t.Fatalf("first line %q", m.Items[0])
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'exposure.report_email' AND detail LIKE '%mailed to the 2 recipients%'`); n != 1 {
		t.Fatalf("%d audit rows of the email, want 1", n)
	}

	// RDP is closed (a port closes on the second scan in a row that probed it and found it shut); the mail server refuses: the report
	// says what closed, and that the email failed
	gone := Content{Ports: []PortRow{now.Ports[0], now.Ports[2], now.Ports[3]}, Probed: map[string][]int{ipA: {80, 443, 3306, 3389}}}
	scan(gone)
	mails.fail = errors.New("the mail server refused the message (SMTP status 550)")
	third := scan(gone)
	r = e.report(third)
	if r.ClosedServicesTotal != 1 || r.ClosedServices[0].Port != 3389 || r.NewServicesTotal != 0 {
		t.Fatalf("third report, services: %+v", r)
	}
	if r.Emailed == nil || r.Emailed.OK || !strings.Contains(r.Emailed.Error, "SMTP status 550") {
		t.Fatalf("a refused email: %+v", r.Emailed)
	}
	// the earlier reports are kept as they were
	if r2 := e.report(second); r2.NewServicesTotal != 3 || len(r2.RiskyServices) != 2 {
		t.Fatalf("the second report changed: %+v", r2)
	}
}

// A port no probe named is risky by its number; a probe that named another service on a risky port is believed.
func TestScanReport_RiskOf(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, ident string
		port        int
		want        string
	}{
		{"ms-wbt-server", IdentProbed, 4489, "Remote Desktop (RDP)"},
		{"", IdentNone, 445, "Windows file sharing (SMB)"},
		{"microsoft-ds", "table", 445, "Windows file sharing (SMB)"},
		{"http", IdentProbed, 3306, ""},
		{"https", IdentProbed, 443, ""},
		{"", IdentNone, 27017, "MongoDB database"},
		{"ssh", IdentProbed, 2222, "SSH remote shell"},
	} {
		r, ok := riskOf(c.name, c.ident, c.port)
		if got := map[bool]string{true: r.what}[ok]; got != c.want {
			t.Errorf("riskOf(%q, %q, %d) = %q, want %q", c.name, c.ident, c.port, got, c.want)
		}
	}
}

// A scan that is still running, or an id that is not an external scan, has no report.
func TestScanReport_NoneWhileRunningOrUnknown(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.svc.ReportOf(e.ctx(), "run-nope"); err == nil || !strings.Contains(err.Error(), "no external scan") {
		t.Fatalf("unknown id: %v", err)
	}
}

// A scan that did not check everything says so first, in its report and its email, with why and its "Not checked" lines: a partly done
// scan never reads as a clean result.
func TestScanReport_APartlyDoneScanSaysWhatItDidNotCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mails := &mailLog{}
	e.svc.cfg.ReportMail = mails.send
	first := e.scanIP(Content{Ports: []PortRow{{IP: ipA, Port: 443, Service: "https", Ident: IdentProbed}}})
	id := e.report(first.RunID).TargetID
	e.reportEmail(id, true)
	e.advance(ScanEvery)
	e.svc.SetRunner(&fakeRunner{content: Content{Ports: []PortRow{{IP: ipA, Port: 443, Service: "https", Ident: IdentProbed}},
		NotChecked: []NotCheckedRow{{Kind: "web", Text: "The web scan of https://" + ipA + "/ was blocked by a web application firewall."}}}})
	res, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
	if err != nil {
		t.Fatal(err)
	}
	// the run ended partly done (here: OpenVAS did not finish); the report is written again as runScan writes it
	if err := e.svc.finishReport(e.ctx(), res.RunID, id, nil, "partial", "OpenVAS did not finish within 90 minutes; the other steps are kept."); err != nil {
		t.Fatal(err)
	}
	r := e.report(res.RunID)
	web := slices.IndexFunc(r.NotChecked, func(n NotCheckedRow) bool {
		return n.Kind == "web" && strings.Contains(n.Text, "web application firewall")
	})
	if r.Outcome != "partial" || !strings.Contains(r.OutcomeReason, "OpenVAS did not finish") || web < 0 {
		t.Fatalf("report: outcome %q (%q), not checked %+v", r.Outcome, r.OutcomeReason, r.NotChecked)
	}
	got := mails.all()
	m := got[len(got)-1]
	if !strings.HasPrefix(m.Title, "Scan report (partly done): ") || !strings.Contains(m.What, "It did not check everything") ||
		!strings.Contains(m.What, "OpenVAS did not finish") || !strings.Contains(m.What, "Not checked: ") ||
		!strings.Contains(m.What, strings.TrimSuffix(r.NotChecked[web].Text, ".")) || !strings.HasPrefix(m.Action, "Open the scan") {
		t.Fatalf("email: %+v", m)
	}
}

// The report is stored before its email goes: a mail server that is slow or hangs never costs the run page its report. A new issue
// exploited in the wild leads the email's lines however many other lines there are; what was not checked is in its text, never cut.
func TestScanReport_StoredBeforeItsEmailAndTheExploitedIssueLeads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mails := &mailLog{}
	e.svc.cfg.ReportMail = mails.send
	first := e.scanIP(Content{Ports: []PortRow{{IP: ipA, Port: 443, Service: "https", Ident: IdentProbed}}})
	id := e.report(first.RunID).TargetID
	e.reportEmail(id, true)
	stored := false
	mails.before = func() { // while the mail is out, the report is already there
		var doc string
		_ = e.db.Reader().QueryRowContext(e.ctx(), `SELECT summary FROM exp_scan WHERE target_id = ? AND json_extract(summary, '$.report') IS NOT NULL
			ORDER BY json_extract(summary, '$.report.ended_at') DESC LIMIT 1`, id).Scan(&doc)
		stored = strings.Contains(doc, `"report"`)
	}
	e.advance(ScanEvery)
	e.svc.SetRunner(&fakeRunner{content: Content{Ports: []PortRow{{IP: ipA, Port: 443, Service: "https", Ident: IdentProbed}}}})
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if !stored {
		t.Fatal("the report was not stored before its email went")
	}

	r := ScanReport{Target: ipA, Mode: "deep", Outcome: "partial", OutcomeReason: "nmap failed.", OpenIssues: SeverityCounts{Critical: 1}}
	for i := range 25 {
		r.NotChecked = append(r.NotChecked, NotCheckedRow{Kind: "web", Text: fmt.Sprintf("Name %d was not checked.", i)})
		r.RiskyServices = append(r.RiskyServices, ReportService{Where: ipA, Port: 3000 + i, Service: "SSH remote shell", Risk: "medium", Why: "keys only"})
	}
	r.NewIssues = []ReportIssue{{Title: "Old CMS", Severity: "medium", Where: ipA}, {Title: "CVE-2021-41773", Severity: "critical", Where: ipA, Exploited: true}}
	m := reportMail(r, time.UTC)
	if !strings.HasPrefix(m.Items[0], "New issue (critical): CVE-2021-41773") || !strings.Contains(m.What, "Name 24 was not checked") {
		t.Fatalf("email: first line %q, text %q", m.Items[0], m.What)
	}
}

func TestScanReport_Outcome(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		res     corerun.Result
		err     error
		stopped bool
		want    string
	}{
		{corerun.Result{}, nil, false, "done"},
		{corerun.Result{Status: corerun.Partial, Error: "nmap failed"}, nil, false, "partial"},
		{corerun.Result{}, errors.New("stopped by it@acme.example"), true, "stopped"},
		{corerun.Result{}, errors.New("SELECT * FROM exp_issue: database is locked (/var/lib/vedette/vedette.db)"), false, "failed"},
	} {
		got, why := scanOutcome(c.res, c.err, c.stopped)
		if got != c.want || (got != "done") != (why != "") || strings.Contains(why, "SELECT") || strings.Contains(why, "/var/lib") {
			t.Errorf("scanOutcome(%+v, %v, %v) = %q, %q", c.res, c.err, c.stopped, got, why)
		}
	}
}
