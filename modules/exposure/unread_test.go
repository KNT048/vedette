package exposure

import (
	"context"
	"database/sql"
	"errors"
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
	if !slices.Equal(s.ScriptsRan, []string{ipA + ":22"}) {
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

// An admin page is judged only where the scan read the port's page: a port seen open whose page request got no answer keeps the admin
// page found there before and says so; a scan that read the page and found no admin page closes it.
func TestUnread_AnAdminPageNotReadStaysListed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := e.ipTarget()
	page := func(read bool) Content {
		return Content{Ports: []PortRow{{IP: ip, Port: 8443, Service: "https-alt", HTTP: read}}, Services: []ServiceRow{{IP: ip, Port: 8443, Name: "https", Method: "probed"}}}
	}
	admin := func() map[string]int { return e.issueStates("surface", keyAdminPage) }
	first := page(true)
	first.AdminPanels = []AdminRow{{URL: "https://" + ip + ":8443", Product: "pfSense", IP: ip, Port: 8443, Risk: "danger"}}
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
	m := &fakeMatcher{m: Matches{Compared: 1, Listed: 1500, Vulns: []VulnRow{{IP: ip, Port: 22, CVE: cve, Name: "regreSSHion", Basis: "version", Summary: "In range."}}}}
	e.svc.cfg.Matcher = m
	match := func() map[string]int { return e.issueStates("match", cve) }
	e.replay("xt-i", "2026-11-19T02:00:00.000Z", svc("9.6p1", "cpe:/a:openbsd:openssh:9.6p1"))
	if match()[IssueOpen] != 1 {
		t.Fatalf("after the first scan: %v", match())
	}
	m.m = Matches{Compared: 1, Listed: 1500, Gaps: []GapRow{{IP: ip, Port: 22, Software: "OpenSSH", CVEs: []string{cve}}}}
	e.replay("xt-i", "2026-11-20T02:00:00.000Z", svc("", "cpe:/a:openbsd:openssh"))
	if match()[IssueOpen] != 1 {
		t.Fatalf("a comparison without the version closed the CVE: %v", match())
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
