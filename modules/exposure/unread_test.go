package exposure

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// An engine's coverage of a place (a page, a port, a certificate, a template or a script on a port, an address) holds only when that
// engine read the place in this run to the end. A step that did not really read it (no page, a port it gave up or that did not finish,
// a certificate or an admin page whose request got no answer, a version it did not read) keeps the issue found there open, and the
// scan says what it did not check. Each test pairs that with the run that did read the place and found nothing, which closes it.

// rescan runs a person's scan of target id with the runner's content c, and returns what it found.
func (e *env) rescan(id string, c Content) ScanResult {
	e.t.Helper()
	e.advance(ScanEvery)
	e.svc.SetRunner(&fakeRunner{content: c})
	s, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// issueStates counts the issues of engine whose key starts with prefix, by state.
func (e *env) issueStates(engine, prefix string) map[string]int {
	e.t.Helper()
	rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT state, count(*) FROM exp_issue WHERE engine = ? AND substr(key, 1, length(?)) = ? GROUP BY state`, engine, prefix, prefix)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			e.t.Fatal(err)
		}
		out[st] = n
	}
	return out
}

// ZAP's passive report with no page at the address read nothing there: the passive alert found on it before stays open, and the scan
// says ZAP reported no page, although ZAP read another page of the same run; a report that has the page and no alert closes it.
func TestUnread_APassiveReportWithNoPageClosesNoAlert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := &fakeWeb{report: cleanReport}
	e.wire(w)
	e.svc.cfg.Services = &fakeServices{scan: ServiceScan{Services: []ServiceRow{{IP: ipA, Port: 80, Name: "http", Method: "probed"}, {IP: ipA, Port: 443, Name: "https", Method: "probed"}}, Ports: 98}}
	id := e.committedIP(ipA).ID
	runner := Content{Ports: []PortRow{{IP: ipA, Port: 80, Service: "http", HTTP: true}, {IP: ipA, Port: 443, Service: "https", HTTP: true}}}
	e.rescan(id, runner)
	https := func() map[string]int { return e.issueStates("zap", "10036@https://") }
	if got := https(); got[IssueOpen] != 1 || e.issueStates("zap", "10036@http://")[IssueOpen] != 1 {
		t.Fatalf("after the first scan: https %v, http %v", got, e.issueStates("zap", "10036@http://"))
	}
	w.report = func(page string) []byte { // the http page is read and clean; the https one has no page in ZAP's report
		if strings.HasPrefix(page, "https://") {
			return []byte(`{"site":[]}`)
		}
		return emptyReport(page)
	}
	s := e.rescan(id, runner)
	if got := https(); got[IssueOpen] != 1 || got[IssueGone] != 0 {
		t.Fatalf("a report with no page closed the alert: %v", got)
	}
	if e.issueStates("zap", "10036@http://")[IssueGone] != 1 {
		t.Fatalf("the page read in the same run did not close its alert: %v", e.issueStates("zap", "10036@http://"))
	}
	if !lineWith(notChecked(s), "https://"+ipA+"/: ZAP reported no page at this address") {
		t.Fatalf("not checked %q", notChecked(s))
	}
	w.report = emptyReport
	e.rescan(id, runner)
	if got := https(); got[IssueGone] != 1 {
		t.Fatalf("a report that read the page and found nothing did not close the alert: %v", got)
	}
}

// ZAP's active report with no page at the address attacked nothing there: the page is not counted as attacked, its active alerts
// stay open, and the scan and the step say so; an active scan that finished on the page and found nothing closes them.
func TestUnread_AnActiveReportWithNoPageClosesNoActiveAlert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(xssReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	e.rescan(id, Content{Ports: webRoots()})
	if got := e.issueStates("zap", "40012@"); got[IssueOpen] != 3 {
		t.Fatalf("after the first scan: %v", got)
	}
	w.active = func(string) []byte { return []byte(`{"site":[]}`) }
	s := e.rescan(id, Content{Ports: webRoots()})
	if got := e.issueStates("zap", "40012@"); got[IssueOpen] != 3 {
		t.Fatalf("an active report with no page closed %d active alerts", 3-got[IssueOpen])
	}
	if !lineWith(notChecked(s), notActiveNoPage) || slices.ContainsFunc(s.Checks, func(c CheckRow) bool {
		return strings.HasPrefix(c.Text, "Active web scan (ZAP: spider and active rules")
	}) {
		t.Fatalf("not checked %q, checks %+v", notChecked(s), s.Checks)
	}
	if _, note := e.runStep(stepNameZAPAct); !strings.HasPrefix(note, "ZAP attacked none of 3 pages.") || !strings.Contains(note, "nothing was attacked there") {
		t.Fatalf("the active step's note %q", note)
	}
	w.active = emptyReport
	e.rescan(id, Content{Ports: webRoots()})
	if got := e.issueStates("zap", "40012@"); got[IssueGone] != 3 {
		t.Fatalf("an active scan that read the pages and found nothing closed %d of 3", got[IssueGone])
	}
}

// A run in which nuclei gave the port up as unresponsive: its no-match lines do not show the port is clear, so the template's issue
// stays open and the scan says why; a run on a port that kept answering closes it.
func TestUnread_TemplatesOnAPortNucleiGaveUpCloseNothing(t *testing.T) {
	t.Parallel()
	e, f := tplEnv(t)
	const cve = "CVE-2021-41773"
	f.results = []TemplateResult{{Port: 80, Template: cve, CVE: cve, Outcome: OutcomeMatched}}
	runner := Content{Ports: []PortRow{{IP: ipA, Port: 80, Service: "http", HTTP: true}}}
	s := e.scanIP(runner)
	if got := e.issueStates("nuclei", cve); got[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", got)
	}
	id := e.ipTargetID()
	f.results = []TemplateResult{{Port: 80, Template: cve, CVE: cve, Outcome: OutcomeNoMatch, GaveUp: true}}
	s = e.rescan(id, runner)
	if got := e.issueStates("nuclei", cve); got[IssueOpen] != 1 {
		t.Fatalf("a run nuclei gave the port up in closed the issue: %v", got)
	}
	if len(s.TemplatesRan) != 0 || !lineWith(notChecked(s), "Templates on "+ipA+":80: nuclei stopped sending to the port when it stopped answering, so its no-match results (1 template)") {
		t.Fatalf("templates ran %q, not checked %q", s.TemplatesRan, notChecked(s))
	}
	f.results = []TemplateResult{{Port: 80, Template: cve, CVE: cve, Outcome: OutcomeNoMatch}}
	e.rescan(id, runner)
	if got := e.issueStates("nuclei", cve); got[IssueGone] != 1 {
		t.Fatalf("a run that ran the template to the end and found nothing did not close it: %v", got)
	}
}

// scriptsScan is a deep scan's service run on ipA (22 and 443) with nmap's scripts; unfinished are the ports whose batch did not finish.
func scriptsScan(scripts []ScriptRow, unfinished ...int) ServiceScan {
	var got []ServiceRow
	for _, p := range []int{22, 443} {
		if !slices.Contains(unfinished, p) {
			got = append(got, ServiceRow{IP: ipA, Port: p, Name: map[int]string{22: "ssh", 443: "https"}[p], Method: "probed"})
		}
	}
	return ServiceScan{Ports: 65535, Services: got, Unfinished: unfinished, Scripts: scripts}
}

// nmap's scripts ran to the end only on the ports whose service run finished: an earlier script finding on a port whose batch did not
// finish, or about the address as a whole, stays open; one on a port they did finish on goes. A later run that finished everywhere
// and found nothing closes the rest.
func TestUnread_ScriptsCloseOnlyWhereTheirPortFinished(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vuln := func(port int, id string) ScriptRow {
		return ScriptRow{IP: ipA, Port: port, ID: id, Output: "VULNERABLE", Findings: []ScriptFinding{{State: "vulnerable", Title: id}}}
	}
	svc := &fakeServices{scan: scriptsScan([]ScriptRow{vuln(22, "ssh-weak"), vuln(443, "ssl-heartbleed"), vuln(0, "smb-vuln-ms17-010")})}
	e.svc.cfg.Services = svc
	runner := Content{Ports: []PortRow{{IP: ipA, Port: 22, Service: "ssh"}, {IP: ipA, Port: 443, Service: "https"}}}
	e.scanIP(runner)
	state := func(id string) string {
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT state FROM exp_issue WHERE engine = 'surface' AND key = ?`, keyScript+ipA+" "+id+":"+id).Scan(&st); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return st
	}
	for _, id := range []string{"ssh-weak", "ssl-heartbleed", "smb-vuln-ms17-010"} {
		if state(id) != IssueOpen {
			t.Fatalf("%s after the first scan: %s", id, state(id))
		}
	}
	svc.scan = scriptsScan(nil, 443) // the batch of 443 did not finish: the scripts did not read it
	s := e.rescan(e.ipTargetID(), runner)
	if state("ssl-heartbleed") != IssueOpen || state("smb-vuln-ms17-010") != IssueOpen || state("ssh-weak") != IssueGone {
		t.Fatalf("443 not read: ssl-heartbleed %s, the address's finding %s, 22's finding %s; want open, open, gone",
			state("ssl-heartbleed"), state("smb-vuln-ms17-010"), state("ssh-weak"))
	}
	if !slices.Equal(s.ScriptsRan, []string{scriptPortKey(ipA, 22)}) {
		t.Fatalf("scripts ran on %q", s.ScriptsRan)
	}
	svc.scan = scriptsScan(nil)
	e.rescan(e.ipTargetID(), runner)
	if state("ssl-heartbleed") != IssueGone || state("smb-vuln-ms17-010") != IssueGone {
		t.Fatalf("a run that finished everywhere: ssl-heartbleed %s, the address's finding %s", state("ssl-heartbleed"), state("smb-vuln-ms17-010"))
	}
}

// unfinishedDisruptive runs the disruptive scripts and says, like a scanner whose batch ran out, on which ports they did not finish.
type unfinishedDisruptive struct {
	fakeServices
	scripts    []ScriptRow
	unfinished []int
}

func (f *unfinishedDisruptive) ScanDisruptive(_ context.Context, _ ScanTarget, _ netip.Addr, ports []int) (ServiceScan, error) {
	return ServiceScan{Ports: len(ports), Scripts: f.scripts, Unfinished: f.unfinished}, nil
}

// nmap's disruptive scripts close a finding of theirs only on a port they finished on, and one about the address as a whole only when
// they finished on every port open there: a port they did not finish on keeps its finding, and the step says so.
func TestUnread_DisruptiveScriptsCloseOnlyWhereTheyFinished(t *testing.T) {
	t.Parallel()
	e := stepsEnv(t)
	*e.terms = true
	svc := &unfinishedDisruptive{fakeServices: *e.svc.cfg.Services.(*fakeServices), scripts: []ScriptRow{
		{IP: ipA, Port: 22, ID: "ssh-brute", Output: "x", Findings: []ScriptFinding{{State: "vulnerable", Title: "Weak SSH password"}}},
		{IP: ipA, Port: 443, ID: "http-slowloris-check", Output: "x", Findings: []ScriptFinding{{State: "vulnerable", Title: "Slowloris"}}},
		{IP: ipA, Port: 0, ID: "smb-brute", Output: "x", Findings: []ScriptFinding{{State: "vulnerable", Title: "Weak SMB password"}}}}}
	e.svc.cfg.Services = svc
	e.scanIP(gbOpen())
	state := func(title string) string {
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT state FROM exp_issue WHERE engine = 'surface' AND title = ?`, title).Scan(&st); err != nil {
			t.Fatalf("%s: %v", title, err)
		}
		return st
	}
	for _, title := range []string{"Weak SSH password", "Slowloris", "Weak SMB password"} {
		if state(title) != IssueOpen {
			t.Fatalf("%s after the first scan: %s", title, state(title))
		}
	}
	svc.scripts, svc.unfinished = nil, []int{22}
	s := e.rescan(e.ipTargetID(), gbOpen())
	if state("Weak SSH password") != IssueOpen || state("Weak SMB password") != IssueOpen || state("Slowloris") != IssueGone {
		t.Fatalf("22 not finished: 22 %s, the address %s, 443 %s; want open, open, gone", state("Weak SSH password"), state("Weak SMB password"), state("Slowloris"))
	}
	if st := stepOf(t, e.runDetail(e.ctx(), s.RunID), stepNameDisruptive); !strings.Contains(noteOf(st), "They did not finish on 1 port of "+ipA) {
		t.Fatalf("disruptive step note %q", noteOf(st))
	}
	svc.unfinished = nil
	e.rescan(e.ipTargetID(), gbOpen())
	if state("Weak SSH password") != IssueGone || state("Weak SMB password") != IssueGone {
		t.Fatalf("finished everywhere: 22 %s, the address %s", state("Weak SSH password"), state("Weak SMB password"))
	}
}

// ipTarget stores the proven IP target xt-i (198.51.100.41) for the replayed scans.
func (e *env) ipTarget() string {
	e.t.Helper()
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO exp_target (id, kind, value, origin, method, token, verified_at, created_at)
			VALUES ('xt-i', 'ip', '198.51.100.41', 'box', 'box_egress', '', ?, ?)`, store.FormatTS(t0), store.FormatTS(t0))
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return "198.51.100.41"
}

// A certificate that expires soon is read again only by a handshake that answered with it: a scan that saw its port open but read no
// certificate there (the handshake failed or timed out) keeps the warning and says so; one that read it renewed closes it.
func TestUnread_ACertificateNotReadKeepsItsWarning(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.ipTarget()
	open := Content{Ports: []PortRow{{IP: ip, Port: 443, Service: "https"}}, Services: []ServiceRow{{IP: ip, Port: 443, Name: "https", Method: "probed"}}}
	cert := func() map[string]int { return e.issueStates("surface", keyCertExpiry) }
	first := open
	first.Certs = []CertRow{{Host: ip, Issuer: "Example CA", ExpiresAt: "2026-11-25T00:00:00.000Z"}}
	e.replay("xt-i", "2026-11-19T02:00:00.000Z", first)
	if cert()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", cert())
	}
	out := e.replay("xt-i", "2026-11-20T02:00:00.000Z", open) // 443 answered, no certificate came back
	if cert()[IssueOpen] != 1 {
		t.Fatalf("a scan that read no certificate closed the warning: %v", cert())
	}
	if !slices.ContainsFunc(out.held, func(n NotCheckedRow) bool {
		return strings.HasPrefix(n.Text, "The certificate of "+ip+" was not read in this scan")
	}) {
		t.Fatalf("held lines %+v", out.held)
	}
	renewed := open
	renewed.Certs = []CertRow{{Host: ip, Issuer: "Example CA", ExpiresAt: "2027-06-01T00:00:00.000Z"}}
	e.replay("xt-i", "2026-11-21T02:00:00.000Z", renewed)
	if cert()[IssueGone] != 1 {
		t.Fatalf("a scan that read the renewed certificate did not close the warning: %v", cert())
	}
}

// An admin page is judged only where the scan read that page: a port seen open whose request of the page got no answer keeps the admin
// page found there before and says so; a scan that read the page and found no admin page closes it.
func TestUnread_AnAdminPageNotReadStaysListed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.ipTarget()
	const url = "https://198.51.100.41:8443"
	page := func(read bool) Content {
		c := Content{Ports: []PortRow{{IP: ip, Port: 8443, Service: "https-alt", HTTP: read}}, Services: []ServiceRow{{IP: ip, Port: 8443, Name: "https", Method: "probed"}}}
		if read {
			c.PagesRead = []PageRead{{URL: url, IP: ip}}
		}
		return c
	}
	admin := func() map[string]int { return e.issueStates("surface", keyAdminPage) }
	first := page(true)
	first.AdminPanels = []AdminRow{{URL: url, Product: "pfSense", IP: ip, Port: 8443, Risk: "danger"}}
	e.replay("xt-i", "2026-11-19T02:00:00.000Z", first)
	if admin()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", admin())
	}
	out := e.replay("xt-i", "2026-11-20T02:00:00.000Z", page(false))
	if admin()[IssueOpen] != 1 {
		t.Fatalf("a scan that did not read the page closed the admin page: %v", admin())
	}
	if !slices.ContainsFunc(out.held, func(n NotCheckedRow) bool {
		return strings.Contains(n.Text, ":8443: its page was not read in this scan")
	}) {
		t.Fatalf("held lines %+v", out.held)
	}
	e.replay("xt-i", "2026-11-21T02:00:00.000Z", page(true))
	if admin()[IssueGone] != 1 {
		t.Fatalf("a scan that read the page and found no admin page did not close it: %v", admin())
	}
}

// Two names on one address and port: the scan asks each name for its own page. The admin page of one is judged only by the read of
// that name: another name that answered on the address says nothing of it, nor does a firewall's block page answered for it; a read
// of that very page that found no admin page closes it.
func TestUnread_AnAdminPageIsJudgedByItsOwnName(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO exp_target (id, kind, value, origin, scope_mode, method, token, verified_at, created_at)
			VALUES ('xt-d', 'domain', 'example.com', 'person', 'all', 'dns_txt', '0123456789abcdef', ?, ?)`, store.FormatTS(t0), store.FormatTS(t0))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	const ip, www, adm = "198.51.100.51", "https://www.example.com", "https://admin.example.com"
	scan := func(read ...string) Content {
		host := func(name string) HostRow {
			return HostRow{Name: name, IP: ip, Source: "ct", IPs: []HostIP{{IP: ip, Family: "ipv4", Class: ClassPublic, Contacted: true}}}
		}
		c := Content{Hosts: []HostRow{host("www.example.com"), host("admin.example.com")}, Ports: []PortRow{{IP: ip, Port: 443, Service: "https", HTTP: true}}}
		for _, u := range read {
			c.PagesRead = append(c.PagesRead, PageRead{URL: u, IP: ip})
		}
		return c
	}
	admin := func() map[string]int { return e.issueStates("surface", keyAdminPage) }
	first := scan(www, adm)
	first.AdminPanels = []AdminRow{{URL: adm, Product: "pfSense", IP: ip, Port: 443, Risk: "danger"}}
	e.replay("xt-d", "2026-11-19T02:00:00.000Z", first)
	if admin()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", admin())
	}
	e.replay("xt-d", "2026-11-20T02:00:00.000Z", scan(www)) // the admin name timed out, www answered on the same address
	if admin()[IssueOpen] != 1 {
		t.Fatalf("another name's page closed the admin page: %v", admin())
	}
	blocked := scan(www, adm) // the admin name was answered by a firewall's challenge page
	blocked.Blocked = []BlockedPage{{URL: adm, Host: "admin.example.com", IP: ip, Port: 443, Status: 403, WAF: "Cloudflare"}}
	e.replay("xt-d", "2026-11-21T02:00:00.000Z", blocked)
	if admin()[IssueOpen] != 1 {
		t.Fatalf("a firewall's block page closed the admin page: %v", admin())
	}
	e.replay("xt-d", "2026-11-22T02:00:00.000Z", scan(www, adm))
	if admin()[IssueGone] != 1 {
		t.Fatalf("a read of the admin name's own page that found no admin page did not close it: %v", admin())
	}
}

// The comparison with exploited CVEs closes a CVE only where it could decide: a service whose version it needed and nmap did not read
// (a version gap), or one nmap printed no CPE for (nothing to look up), keeps the CVE found there before; a service read with its
// version and no match closes it.
func TestUnread_AComparisonWithoutTheVersionClosesNoCVE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.ipTarget()
	const cve = "CVE-2024-6387"
	svc := func(version, cpe string) Content {
		return Content{Ports: []PortRow{{IP: ip, Port: 22, Service: "ssh"}},
			Services: []ServiceRow{{IP: ip, Port: 22, Name: "ssh", Product: "OpenSSH", Version: version, CPE: cpe, Method: "probed"}}}
	}
	const other = "CVE-2023-38408" // decided without the version: not among the CVEs the version gap names
	m := &fakeMatcher{m: Matches{Compared: 1, Listed: 1500, Vulns: []VulnRow{{IP: ip, Port: 22, CVE: cve, Name: "regreSSHion", Basis: "version", Summary: "In range."},
		{IP: ip, Port: 22, CVE: other, Name: "ssh-agent", Basis: "product", Summary: "Every version."}}}}
	e.svc.cfg.Matcher = m
	match := func() map[string]int { return e.issueStates("match", cve) }
	e.replay("xt-i", "2026-11-19T02:00:00.000Z", svc("9.6p1", "cpe:/a:openbsd:openssh:9.6p1"))
	if match()[IssueOpen] != 1 || e.issueStates("match", other)[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v, %v", match(), e.issueStates("match", other))
	}
	m.m = Matches{Compared: 1, Listed: 1500, Gaps: []GapRow{{IP: ip, Port: 22, Software: "OpenSSH", CVEs: []string{cve}}}}
	e.replay("xt-i", "2026-11-20T02:00:00.000Z", svc("", "cpe:/a:openbsd:openssh"))
	if match()[IssueOpen] != 1 {
		t.Fatalf("a comparison without the version closed the CVE: %v", match())
	}
	if got := e.issueStates("match", other); got[IssueGone] != 1 { // the gap holds only the CVEs it names
		t.Fatalf("the CVE the comparison decided without the version stayed open: %v", got)
	}
	m.m = Matches{Listed: 1500}
	e.replay("xt-i", "2026-11-21T02:00:00.000Z", svc("", ""))
	if match()[IssueOpen] != 1 {
		t.Fatalf("a service with nothing to look up closed the CVE: %v", match())
	}
	m.m = Matches{Compared: 1, Listed: 1500}
	e.replay("xt-i", "2026-11-22T02:00:00.000Z", svc("9.8p1", "cpe:/a:openbsd:openssh:9.8p1"))
	if match()[IssueGone] != 1 {
		t.Fatalf("a comparison of the version read that matched nothing did not close the CVE: %v", match())
	}
}

// OpenVAS closes an issue only on a port its task was given: a port that stopped answering before OpenVAS ran was left out of its port
// list, so an issue there stays open while the same address's other port, scanned to the end, closes; a configuration fact stays
// open where its facts could not be read this time.
func TestUnread_OpenVASClosesOnlyOnThePortsItWasGiven(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.ipTarget()
	scan := Content{Ports: []PortRow{{IP: ip, Port: 22, Service: "ssh"}, {IP: ip, Port: 443, Service: "https"}},
		Services: []ServiceRow{{IP: ip, Port: 22, Name: "ssh", Method: "probed"}, {IP: ip, Port: 443, Name: "https", Method: "probed"}}}
	first := scan
	fact := gmpFacts[0].oid
	first.Greenbone = []GreenboneRow{{IP: ip, Port: "22/tcp", Severity: 7.5, Name: "Weak SSH cipher", OID: "1.3.6.1.4.1.25623.1.0.2", QoD: 80},
		{IP: ip, Port: "443/tcp", Severity: 7.5, Name: "Weak TLS cipher", OID: "1.3.6.1.4.1.25623.1.0.3", QoD: 80},
		{IP: ip, Port: "443/tcp", Severity: 2.6, Name: "A configuration fact", OID: fact, QoD: 80}}
	e.replay("xt-i", "2026-11-19T02:00:00.000Z", first)
	state := func(name string) string {
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT state FROM exp_issue WHERE engine = 'openvas' AND title = ?`, name).Scan(&st); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return st
	}
	for _, n := range []string{"Weak SSH cipher", "Weak TLS cipher", "A configuration fact"} {
		if state(n) != IssueOpen {
			t.Fatalf("%s after the first scan: %s", n, state(n))
		}
	}
	openVAS := func(o gbOutcome) {
		t.Helper()
		e.replay("xt-i", e.clock.Now().Add(ScanEvery).Format("2006-01-02T15:04:05.000Z"), scan)
		var runID string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT x.run_id FROM exp_scan x JOIN core_run r ON r.id = x.run_id WHERE x.target_id = 'xt-i' ORDER BY r.started_at DESC LIMIT 1`).Scan(&runID); err != nil {
			t.Fatal(err)
		}
		tg, err := loadTarget(e.ctx(), e.db.Reader(), "xt-i")
		if err != nil {
			t.Fatal(err)
		}
		if err := e.svc.write(e.ctx(), func(tx *sql.Tx, _ func(string, any)) error {
			_, err := e.svc.writeOpenVAS(e.ctx(), tx, tg, runID, e.clock.Now(), o, openVASCoverage(tg, o))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// 22 stopped answering before OpenVAS ran: its task got 443 only, finished there and found nothing; the facts were not read
	openVAS(gbOutcome{state: GBRunDone, given: map[string][]int{ip: {443}}, factsUnread: map[string]bool{ip: true}})
	if state("Weak SSH cipher") != IssueOpen || state("A configuration fact") != IssueOpen || state("Weak TLS cipher") != IssueGone {
		t.Fatalf("22 not given, facts unread: 22 %s, the fact %s, 443 %s; want open, open, gone", state("Weak SSH cipher"), state("A configuration fact"), state("Weak TLS cipher"))
	}
	openVAS(gbOutcome{state: GBRunDone, given: map[string][]int{ip: {22, 443}}})
	if state("Weak SSH cipher") != IssueGone || state("A configuration fact") != IssueGone {
		t.Fatalf("both ports given, facts read: 22 %s, the fact %s", state("Weak SSH cipher"), state("A configuration fact"))
	}
}

// A JavaScript library's exploited CVE is ZAP's read of the page alone: nmap's comparison of the port's server says nothing of it.
// A run whose ZAP read no page there, or whose lookup of the library's CVEs failed, keeps it open, whether or not nmap could compare
// the port; a run whose ZAP read the page without the library closes it, whether or not nmap printed a CPE for the port.
func TestUnread_AJavaScriptLibraryCVEClosesOnlyOnAPageZAPRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const cve = "CVE-2020-11023"
	added := "2025-01-23"
	m := &fakeLookupMatcher{listed: map[string]VulnRow{cve: {CVE: cve, Name: "jQuery XSS", DateAdded: &added}}}
	e.svc.cfg.Matcher = m
	e.svc.cfg.Services = &fakeServices{scan: ServiceScan{Ports: 98, Services: []ServiceRow{
		{IP: ipA, Port: 80, Name: "http", Method: "probed"}, // nmap read no product: nothing of the server to compare
		{IP: ipA, Port: 443, Name: "https", Method: "probed", Product: "nginx", Version: "1.25.0", CPE: "cpe:/a:igor_sysoev:nginx:1.25.0"},
	}}}
	jquery := func(page string) []byte {
		return zapReportOf(t, page, zapAlert{PluginID: "10003", Alert: "Vulnerable JS Library", Risk: "2", Confidence: "2",
			Instances: []map[string]string{{"uri": page + "js/jquery.js", "otherinfo": "The identified library jquery, version 3.4.1 is vulnerable.\n" + cve + "\n"}}})
	}
	w := &fakeWeb{report: jquery}
	e.wire(w)
	id := e.committedIP(ipA).ID
	runner := Content{Ports: []PortRow{{IP: ipA, Port: 80, Service: "http", HTTP: true}, {IP: ipA, Port: 443, Service: "https", HTTP: true}}}
	e.rescan(id, runner)
	js := func() map[string]int { return e.issueStates("match", cve) }
	if js()[IssueOpen] != 2 {
		t.Fatalf("after the first scan: %v", js())
	}
	w.report = func(string) []byte { return []byte(`{"site":[]}`) } // ZAP read no page; nmap compared 443 again
	e.rescan(id, runner)
	if js()[IssueOpen] != 2 {
		t.Fatalf("a run whose ZAP read no page closed the library's CVE: %v", js())
	}
	listed := m.listed
	w.report, m.listed, m.lookErr = jquery, nil, errors.New("the list could not be read")
	e.rescan(id, runner)
	if js()[IssueOpen] != 2 {
		t.Fatalf("a run whose lookup of the library's CVEs failed closed them: %v", js())
	}
	w.report, m.listed, m.lookErr = emptyReport, listed, nil
	e.rescan(id, runner)
	if js()[IssueGone] != 2 {
		t.Fatalf("a run whose ZAP read the pages without the library closed %d of 2", js()[IssueGone])
	}
}

// webMatchEnv is a scan of ipA whose port 80 nmap read as Apache httpd 2.4.58 (a CPE, no exploited CVE) and whose page there ZAP
// reads with report: a JavaScript library, a PHP version in X-Powered-By and an OpenSSL version in Server each name a CVE the list
// carries when it is the vulnerable one. It returns the fake ZAP, the target and the runner's content.
func webMatchEnv(t *testing.T) (*env, *fakeWeb, string, Content) {
	t.Helper()
	e := newEnv(t)
	added := "2025-01-23"
	m := &fakeLookupMatcher{
		listed: map[string]VulnRow{"CVE-2020-11023": {CVE: "CVE-2020-11023", Name: "jQuery XSS", DateAdded: &added}},
		byCPE: map[string][]string{"cpe:/a:php:php:8.1.10": {"CVE-2024-4577"}, "cpe:/a:openssl:openssl:3.0.1": {"CVE-2022-3602"},
			"cpe:/a:openssl:openssl:1.0.1e": {"CVE-2014-0160"}},
	}
	e.svc.cfg.Matcher = m
	e.svc.cfg.Services = &fakeServices{scan: ServiceScan{Ports: 98, Services: []ServiceRow{
		{IP: ipA, Port: 80, Name: "http", Method: "probed", Product: "Apache httpd", Version: "2.4.58", CPE: "cpe:/a:apache:http_server:2.4.58"}}}}
	w := &fakeWeb{}
	e.wire(w)
	return e, w, e.committedIP(ipA).ID, Content{Ports: []PortRow{{IP: ipA, Port: 80, Service: "http", HTTP: true}}}
}

// zapPageWith is ZAP's report of page with the JavaScript library jquery 3.4.1 (lib), and the response headers given.
func zapPageWith(t *testing.T, page string, lib bool, poweredBy, server string) []byte {
	t.Helper()
	var alerts []zapAlert
	if lib {
		alerts = append(alerts, zapAlert{PluginID: "10003", Alert: "Vulnerable JS Library", Risk: "2", Confidence: "2",
			Instances: []map[string]string{{"uri": page + "js/jquery.js", "otherinfo": "The identified library jquery, version 3.4.1 is vulnerable.\nCVE-2020-11023\n"}}})
	}
	if poweredBy != "" {
		alerts = append(alerts, zapAlert{PluginID: "10037", Alert: "X-Powered-By", Risk: "1", Confidence: "2", Instances: []map[string]string{{"uri": page, "evidence": "X-Powered-By: " + poweredBy}}})
	}
	if server != "" {
		alerts = append(alerts, zapAlert{PluginID: "10036", Alert: "Server Leaks Version", Risk: "1", Confidence: "3", Instances: []map[string]string{{"uri": page, "evidence": server}}})
	}
	return zapReportOf(t, page, alerts...)
}

// A CVE of a version ZAP read in a response header rests on that header, not on the server nmap read on the port: a run whose ZAP read
// no page keeps it although nmap compared the port, and so does a run whose page showed another product's version in another header;
// only that header showing a version of the same product the comparison decided closes it.
func TestUnread_AHeaderVersionCVEClosesOnlyByThatHeader(t *testing.T) {
	t.Parallel()
	e, w, id, runner := webMatchEnv(t)
	const cve = "CVE-2024-4577"
	php := func() map[string]int { return e.issueStates("match", cve) }
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "PHP/8.1.10", "") }
	e.rescan(id, runner)
	if php()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", php())
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'match' AND key = ? AND json_extract(detail, '$.match.web.header') = 'X-Powered-By'`, cve); n != 1 {
		t.Fatal("the issue does not keep the header it was read in")
	}
	w.report = func(string) []byte { return []byte(`{"site":[]}`) } // nmap read Apache on :80 again; ZAP read no page
	e.rescan(id, runner)
	if php()[IssueOpen] != 1 {
		t.Fatalf("a run whose ZAP read no page closed the header's CVE through nmap's comparison: %v", php())
	}
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "", "Apache/2.4.58 (Unix) OpenSSL/3.0.13") }
	e.rescan(id, runner)
	if php()[IssueOpen] != 1 {
		t.Fatalf("another product's version in another header closed the PHP CVE: %v", php())
	}
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "PHP/8.3.9", "") }
	e.rescan(id, runner)
	if php()[IssueGone] != 1 {
		t.Fatalf("the header showing a version of PHP that matched nothing did not close the CVE: %v", php())
	}
}

// Match issues stored before they kept how their CVE was matched: a JavaScript library's is told by its evidence line ("… (js_library)")
// and a header's by the sentence its description carries, also when a distribution's backport note follows it (a package suffix such
// as "-1ubuntu1"). Neither closes through nmap's comparison of the port; each closes where ZAP read again what it rests on.
func TestUnread_StoredMatchIssuesWithoutHowTheyMatched(t *testing.T) {
	t.Parallel()
	for _, header := range []string{"PHP/8.1.10", "PHP/8.1.10-1ubuntu1"} {
		t.Run(header, func(t *testing.T) {
			t.Parallel()
			e, w, id, runner := webMatchEnv(t)
			const lib, php = "CVE-2020-11023", "CVE-2024-4577"
			w.report = func(p string) []byte { return zapPageWith(t, p, true, header, "") }
			e.rescan(id, runner)
			if e.issueStates("match", lib)[IssueOpen] != 1 || e.issueStates("match", php)[IssueOpen] != 1 {
				t.Fatalf("after the first scan: %v, %v", e.issueStates("match", lib), e.issueStates("match", php))
			}
			if strings.Contains(header, "ubuntu") && e.count(`SELECT count(*) FROM exp_issue WHERE key = ? AND json_extract(detail, '$.description') LIKE '%header by ZAP. Ubuntu may have backported%'`, php) != 1 {
				t.Fatal("the description does not carry the backport note after the header sentence")
			}
			if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error { // as an older release stored them
				_, err := tx.ExecContext(e.ctx(), `UPDATE exp_issue SET detail = json_remove(detail, '$.match') WHERE engine = 'match'`)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			w.report = func(string) []byte { return []byte(`{"site":[]}`) }
			e.rescan(id, runner)
			if e.issueStates("match", lib)[IssueOpen] != 1 || e.issueStates("match", php)[IssueOpen] != 1 {
				t.Fatalf("a run whose ZAP read no page closed a stored issue: library %v, header %v", e.issueStates("match", lib), e.issueStates("match", php))
			}
			w.report = func(p string) []byte { return zapPageWith(t, p, false, "PHP/8.3.9", "") }
			e.rescan(id, runner)
			if e.issueStates("match", lib)[IssueGone] != 1 || e.issueStates("match", php)[IssueGone] != 1 {
				t.Fatalf("a run that read the page again did not close the stored issues: library %v, header %v", e.issueStates("match", lib), e.issueStates("match", php))
			}
		})
	}
}

// A header CVE stored before its product was kept rests on the product its summary says the port runs: another product's version
// decided in the same header (an Apache or nginx token of Server) leaves an OpenSSL CVE open; only an OpenSSL version decided there
// closes it.
func TestUnread_AStoredHeaderCVEClosesOnlyByItsOwnProduct(t *testing.T) {
	t.Parallel()
	e, w, id, runner := webMatchEnv(t)
	const heartbleed = "CVE-2014-0160"
	ssl := func() map[string]int { return e.issueStates("match", heartbleed) }
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "", "Apache/2.4.58 (Unix) OpenSSL/1.0.1e") }
	e.rescan(id, runner)
	if ssl()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", ssl())
	}
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error { // as an older release stored it
		_, err := tx.ExecContext(e.ctx(), `UPDATE exp_issue SET detail = json_remove(detail, '$.match') WHERE engine = 'match'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "", "nginx/1.25.3") } // a version in Server, of another product
	e.rescan(id, runner)
	if ssl()[IssueOpen] != 1 {
		t.Fatalf("another product's version in the same header closed the stored OpenSSL CVE: %v", ssl())
	}
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "", "Apache/2.4.58 (Unix) OpenSSL/3.0.13") }
	e.rescan(id, runner)
	if ssl()[IssueGone] != 1 {
		t.Fatalf("an OpenSSL version decided in the header did not close the stored CVE: %v", ssl())
	}
}

// A JavaScript library's CVE goes where the alert that showed the library (rule 10003) would go: not when this run's passes left out
// the path it was seen under, nor, found with the AJAX spider, when this run's pass did not run it there; and not when the versions ZAP
// read were not compared.
func TestUnread_ALibraryCVEFollowsTheCoverageOfItsAlert(t *testing.T) {
	t.Parallel()
	const site, page = "https://" + ipA + ":443", "https://" + ipA + "/"
	lib := issueWhere{key: "CVE-2020-11023", service: true, seen: true, ip: ipA, port: 443, basis: "js_library",
		web: &IssueWeb{Site: site, URLs: []string{page + "static/js/jquery.js"}}}
	ajax := lib
	ajax.web = &IssueWeb{Site: site, URLs: lib.web.URLs, Ajax: true}
	for _, tc := range []struct {
		name  string
		c     Content
		x     issueWhere
		close bool
	}{
		{"read again", Content{WebPages: []string{page}, webVersionsCompared: true}, lib, true},
		{"its path left out", Content{WebPages: []string{page}, WebSkippedPaths: []string{site + " /static/"}, webVersionsCompared: true}, lib, false},
		{"another path left out", Content{WebPages: []string{page}, WebSkippedPaths: []string{site + " /admin/"}, webVersionsCompared: true}, lib, true},
		{"found with the AJAX spider, read without it", Content{WebPages: []string{page}, webVersionsCompared: true}, ajax, false},
		{"found with the AJAX spider, read with it", Content{WebPages: []string{page}, WebAjaxPages: []string{page}, webVersionsCompared: true}, ajax, true},
		{"the versions not compared", Content{WebPages: []string{page}}, lib, false},
	} {
		w := scanWrite{target: Target{Kind: KindIP, Value: ipA}, c: tc.c}
		if got := scanCoverage(w)[EngineMatch](tc.x); got != tc.close {
			t.Errorf("%s: closes %t, want %t", tc.name, got, tc.close)
		}
	}
}

// nmap's scripts mark a port they finished on in a shape no address takes: on an IPv6 address the port's mark never reads as another
// address whose every port they finished on.
func TestUnread_AScriptPortNeverReadsAsAnAddress(t *testing.T) {
	t.Parallel()
	w := scanWrite{target: Target{Kind: KindIP, Value: "2001:db8::1"}, c: Content{ScriptsRan: []string{scriptPortKey("2001:db8::1", 1)}}}
	cover := scanCoverage(w)[EngineSurface]
	if cover(issueWhere{key: keyScript + "2001:db8::1:1 smb-vuln:x", ip: "2001:db8::1:1"}) {
		t.Fatal("a port of 2001:db8::1 closed a finding about the address 2001:db8::1:1")
	}
	if !cover(issueWhere{key: keyScript + "2001:db8::1 http-vuln:x", service: true, seen: true, ip: "2001:db8::1", port: 1}) {
		t.Fatal("the port the scripts finished on did not close its finding")
	}
}

// The line of a port nuclei gave up names only a port the step asked about: a result of another port is the scanner's error, said
// nowhere, as TemplatesCovered drops it.
func TestUnread_TheGivenUpLineNamesOnlyTheJobsPorts(t *testing.T) {
	t.Parallel()
	jobs := []TemplateJob{{Port: 80}}
	res := []TemplateResult{{Port: 80, Template: "a", Outcome: OutcomeNoMatch, GaveUp: true}, {Port: 8443, Template: "b", Outcome: OutcomeNoMatch, GaveUp: true}}
	got := gaveUpLines(ipA, jobs, res)
	if len(got) != 1 || !strings.HasPrefix(got[0].Text, "Templates on "+ipA+":80:") {
		t.Fatalf("lines %+v", got)
	}
}

// OpenVAS's results beyond the rows a scan keeps (the highest severity first) are still there: the issue of one the cap left out stays
// open, also when a row of the same test on another port was kept (an issue's key of no port is the same on both), while a result the
// scan kept and no longer reported closes.
func TestUnread_OpenVASResultsTheCapLeftOutStayOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.ipTarget()
	scan := Content{Ports: []PortRow{{IP: ip, Port: 22, Service: "ssh"}, {IP: ip, Port: 443, Service: "https"}},
		Services: []ServiceRow{{IP: ip, Port: 22, Name: "ssh", Method: "probed"}, {IP: ip, Port: 443, Name: "https", Method: "probed"}}}
	low := GreenboneRow{IP: ip, Port: "443/tcp", Severity: 4.3, Name: "Low result", OID: "1.3.6.1.4.1.25623.1.0.999", QoD: 80}
	gone := GreenboneRow{IP: ip, Port: "443/tcp", Severity: 9.8, Name: "Fixed result", OID: "1.3.6.1.4.1.25623.1.0.998", QoD: 80}
	twinKept := GreenboneRow{IP: ip, Port: "443/tcp", Severity: 9.9, Name: "Twin result", OID: "1.3.6.1.4.1.25623.1.0.997", QoD: 80}
	twinCut := GreenboneRow{IP: ip, Port: "22/tcp", Severity: 4.0, Name: "Twin result", OID: twinKept.OID, QoD: 80}
	first := scan
	first.Greenbone = []GreenboneRow{low, gone, twinKept, twinCut}
	e.replay("xt-i", "2026-11-19T02:00:00.000Z", first)
	state := func(name string, port int) string {
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT i.state FROM exp_issue i JOIN exp_service x ON x.id = i.service_id
			WHERE i.engine = 'openvas' AND i.title = ? AND x.port = ?`, name, port).Scan(&st); err != nil {
			t.Fatalf("%s on %d: %v", name, port, err)
		}
		return st
	}
	if state("Twin result", 22) != IssueOpen || state("Twin result", 443) != IssueOpen {
		t.Fatal("the same test on two ports is not two open issues")
	}
	all := []GreenboneRow{low, twinKept, twinCut}
	for i := range maxGreenboneRows - 1 { // with twinKept, as many results of a higher severity than low and twinCut as the scan keeps
		all = append(all, GreenboneRow{IP: ip, Port: "443/tcp", Severity: 7.5, Name: fmt.Sprintf("Result %d", i), OID: fmt.Sprintf("1.3.6.1.4.1.25623.1.1.%d", i), QoD: 80})
	}
	kept := sanitizeGreenbone(all)
	o := gbOutcome{rows: kept, cut: gbCut(all), state: GBRunDone, given: map[string][]int{ip: {22, 443}}}
	if !o.cut[openvasIssue(low).key] || !o.cut[openvasIssue(twinCut).key] {
		t.Fatalf("cut %v", o.cut)
	}
	e.replay("xt-i", "2026-11-20T02:00:00.000Z", scan)
	var runID string
	if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT x.run_id FROM exp_scan x JOIN core_run r ON r.id = x.run_id WHERE x.target_id = 'xt-i' ORDER BY r.started_at DESC LIMIT 1`).Scan(&runID); err != nil {
		t.Fatal(err)
	}
	tg, err := loadTarget(e.ctx(), e.db.Reader(), "xt-i")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.write(e.ctx(), func(tx *sql.Tx, _ func(string, any)) error {
		_, err := e.svc.writeOpenVAS(e.ctx(), tx, tg, runID, e.clock.Now(), o, openVASCoverage(tg, o))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if state("Low result", 443) != IssueOpen || state("Fixed result", 443) != IssueGone {
		t.Fatalf("the result the cap left out %s, the one no longer reported %s; want open and gone", state("Low result", 443), state("Fixed result", 443))
	}
	if state("Twin result", 22) != IssueOpen {
		t.Fatalf("the test the cap left out on 22, kept on 443, closed on 22: %s", state("Twin result", 22))
	}
}

// INV-53: a CVE the comparison read the port for and could not decide (Matches.Held: NVD lists exact releases only, only the name
// matched, the platform is not known…) keeps its open issue, and the run says why in a "Not checked" line; a port the comparison did
// not look up keeps it while the same product runs there, and closes it once another product does.
func TestUnread_AnUndecidedCVEStaysOpenAndSaysWhy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.ipTarget()
	const cve = "CVE-2021-41773"
	svc := func(product, version, cpe string) Content {
		return Content{Ports: []PortRow{{IP: ip, Port: 80, Service: "http"}},
			Services: []ServiceRow{{IP: ip, Port: 80, Name: "http", Product: product, Version: version, CPE: cpe, Method: "probed"}}}
	}
	m := &fakeMatcher{m: Matches{Compared: 1, Listed: 1500, Vulns: []VulnRow{{IP: ip, Port: 80, CVE: cve, Name: "Path traversal", Basis: "version",
		Summary: ip + " runs Apache httpd 2.4.49.", Product: "Apache httpd", Version: "2.4.49"}}}}
	e.svc.cfg.Matcher = m
	state := func() map[string]int { return e.issueStates("match", cve) }
	e.replay("xt-i", "2026-11-19T02:00:00.000Z", svc("Apache httpd", "2.4.49", "cpe:/a:apache:http_server:2.4.49"))
	if state()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", state())
	}
	const why = "NVD lists only the exact releases 2.4.49 as affected by CVE-2021-41773 and names no release that fixes it, so Apache httpd 2.4.62 is neither listed nor proved safe"
	m.m = Matches{Compared: 1, Listed: 1500, Held: []HeldRow{{IP: ip, Port: 80, CVE: cve, Reason: why}}}
	out := e.replay("xt-i", "2026-11-20T02:00:00.000Z", svc("Apache httpd", "2.4.62", "cpe:/a:apache:http_server:2.4.62"))
	if state()[IssueOpen] != 1 {
		t.Fatalf("a CVE the comparison could not decide was closed: %v", state())
	}
	line := ""
	for _, r := range out.held {
		if strings.HasPrefix(r.Text, cve+" on "+ip+" port 80 ") {
			line = r.Text
		}
	}
	if !strings.Contains(line, why) || !strings.Contains(line, " stays open until a scan can decide it or it is marked patched. ") {
		t.Fatalf("held lines = %+v", out.held)
	}
	m.m = Matches{Listed: 1500, Unlisted: []string{"Apache httpd (apache:http_server)"}} // looked up nothing: no entry under its name today
	e.replay("xt-i", "2026-11-21T02:00:00.000Z", svc("Apache httpd", "2.4.62", "cpe:/a:apache:http_server:2.4.62"))
	if state()[IssueOpen] != 1 {
		t.Fatalf("a port the comparison did not look up closed the CVE of the product it still runs: %v", state())
	}
	e.replay("xt-i", "2026-11-22T02:00:00.000Z", svc("nginx", "1.25.3", "cpe:/a:igor_sysoev:nginx:1.25.3"))
	if state()[IssueGone] != 1 {
		t.Fatalf("the port runs another product now, and the Apache CVE stayed open: %v", state())
	}
}

// INV-53: a CVE of a version ZAP read in a response header that the comparison could not decide keeps its open issue, although the
// same header showed a version of the same product (which, decided, closes it).
func TestUnread_AnUndecidedHeaderCVEStaysOpen(t *testing.T) {
	t.Parallel()
	e, w, id, runner := webMatchEnv(t)
	const cve = "CVE-2024-4577"
	php := func() map[string]int { return e.issueStates("match", cve) }
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "PHP/8.1.10", "") }
	e.rescan(id, runner)
	if php()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", php())
	}
	e.svc.cfg.Matcher.(*fakeLookupMatcher).held = map[string][]string{"cpe:/a:php:php:8.1.99": {cve}}
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "PHP/8.1.99", "") }
	e.rescan(id, runner)
	if php()[IssueOpen] != 1 {
		t.Fatalf("a header version the comparison could not decide closed the CVE: %v", php())
	}
	e.svc.cfg.Matcher.(*fakeLookupMatcher).held = nil
	e.rescan(id, runner)
	if php()[IssueGone] != 1 {
		t.Fatalf("the header's version, decided, did not close the CVE: %v", php())
	}
}

// INV-53: a CVE of a version ZAP read in a header stays open when nmap read the same product's version on the port but the comparison
// did not look the port up (no exploited CVE listed under its name today): nmap's read decides only a port the comparison compared.
func TestUnread_AHeaderCVEStaysOpenWhenThePortWasNotCompared(t *testing.T) {
	t.Parallel()
	e, w, id, runner := webMatchEnv(t)
	const cve = "CVE-2024-4577"
	php := func() map[string]int { return e.issueStates("match", cve) }
	w.report = func(p string) []byte { return zapPageWith(t, p, false, "PHP/8.1.10", "") }
	e.rescan(id, runner)
	if php()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", php())
	}
	// nmap now reads PHP 8.3.9 itself on :80, and the comparison looks nothing up (Unlisted); ZAP read no page
	e.svc.cfg.Services = &fakeServices{scan: ServiceScan{Ports: 98, Services: []ServiceRow{
		{IP: ipA, Port: 80, Name: "http", Method: "probed", Product: "PHP", Version: "8.3.9", CPE: "cpe:/a:php:php:8.3.9"}}}}
	e.svc.cfg.Matcher = &fakeMatcher{m: Matches{Listed: 1500, Unlisted: []string{"PHP (php:php)"}}}
	w.report = func(string) []byte { return []byte(`{"site":[]}`) }
	e.rescan(id, runner)
	if php()[IssueOpen] != 1 {
		t.Fatalf("nmap's read of a port the comparison did not look up closed the header's CVE: %v", php())
	}
}
