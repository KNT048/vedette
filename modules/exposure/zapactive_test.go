package exposure

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	corerun "github.com/knt048/vedette/core/run"
)

// INV-24, the active web scan: when it runs, with which rules, and how its results are kept, against a fake ZAP.

// activeWeb is a fakeWeb that runs the active scan too: active returns its report, each call is recorded with its target, and hook runs
// at the start of each call.
type activeWeb struct {
	*fakeWeb
	active  func(page string) []byte
	cut     bool
	calls   []ScanTarget
	urls    []string
	hook    func()
	logRows []int    // rows in the probe log at each active call
	skipped []string // the rules the host says the settings left out of each page (WebScan.SkippedRules)
	rough   []string // the rules the host runs only with the disruptive rules by their class (WebScan.RoughRules)
	ajax    string   // what the host says became of the AJAX spider (WebScan.Ajax)
	mem     [4]int64 // the memory it read and its thresholds (WebScan.MemAvailableMB, MemTotalMB, AjaxMinAvailableMB, AjaxMinTotalMB)
}

// ajaxOf is the AJAX spider's part of a fake host's answer.
func (a *activeWeb) ajaxOf(s WebScan) WebScan {
	s.Ajax = a.ajax
	s.MemAvailableMB, s.MemTotalMB, s.AjaxMinAvailableMB, s.AjaxMinTotalMB = a.mem[0], a.mem[1], a.mem[2], a.mem[3]
	return s
}

func (a *activeWeb) Active(_ context.Context, st ScanTarget, p WebPage) (WebScan, error) {
	if a.hook != nil {
		a.hook()
	}
	a.calls, a.urls = append(a.calls, st), append(a.urls, p.URL)
	a.logRows = append(a.logRows, len(a.log.rows))
	return a.ajaxOf(WebScan{Report: a.active(p.URL), CutShort: a.cut, DisruptiveRules: zapTestDisruptiveRules, RoughRules: a.rough, SkippedRules: a.skipped,
		Guard: a.fakeWeb.guard, GuardSkipped: a.fakeWeb.guardSkipped}), nil
}

// zapTestDisruptiveRules are the rules the host names as run only with the disruptive rules (ZapActiveResult.DisruptiveRules).
var zapTestDisruptiveRules = []string{"7", "20015", "30001", "30002", "40014", "40016", "40017", "40018", "40019", "40020", "40021", "40022", "40044", "90026", "90034"}

func xssReport(page string) []byte {
	return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[{"pluginid":"40012","alert":"Cross Site Scripting (Reflected)","riskcode":"3","confidence":"2","cweid":"79","instances":[{"uri":%q}]},`+
		`{"pluginid":"10036","alert":"Server Leaks Version","riskcode":"1","confidence":"3","cweid":"200","instances":[{"uri":%q}]}]}]}`, strings.TrimSuffix(page, "/"), page+"search", page))
}

func emptyReport(page string) []byte {
	return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[]}]}`, strings.TrimSuffix(page, "/")))
}

// wireActive gives the service a web scanner that runs both passes.
func (e *env) wireActive(active func(string) []byte) *activeWeb {
	w := &activeWeb{fakeWeb: &fakeWeb{report: cleanReport}, active: active}
	l := &webLog{}
	w.log = l
	e.svc.cfg.Web, e.svc.cfg.Probes = w, l
	e.svc.cfg.Services = &fakeServices{scan: ServiceScan{Services: webServices(), Ports: 98}}
	e.svc.SetRunner(&fakeRunner{content: Content{Ports: webRoots()}})
	return w
}

// webRoots are the surface scan's answers of the web pages of webServices (its page request on each port): this scan read their
// root, so the active scan may attack them (activeBlock).
func webRoots() []PortRow {
	return []PortRow{{IP: ipA, Port: 80, Service: "http", HTTP: true}, {IP: ipA, Port: 443, Service: "https", HTTP: true}, {IP: ipA, Port: 18443, Service: "ssl/http", HTTP: true}}
}

func lineWith(lines []string, part string) bool {
	return slices.ContainsFunc(lines, func(s string) bool { return strings.Contains(s, part) })
}

// runStep is the step named name of the newest scan's run, as the run page reads it, and its note.
func (e *env) runStep(name string) (corerun.Step, string) {
	e.t.Helper()
	d := e.newestScanRun()
	for i, st := range d.Steps {
		if st.Name != name {
			continue
		}
		if name == stepNameZAPAct && (i == 0 || d.Steps[i-1].Name != stepNameZAP) {
			e.t.Fatalf("the active web scan is not right after the passive one: step %d", i+1)
		}
		note := ""
		if st.Note != nil {
			note = *st.Note
		}
		return st, note
	}
	e.t.Fatalf("no step %q in the run", name)
	return corerun.Step{}, ""
}

// A person's scan of a proven target runs the active scan, after the passive one, on the pages the passive scan read; each page is in
// the probe log before ZAP attacks it.
func TestZapActive_OnlyInAPersonsScanNow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(emptyReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "operator@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.urls, w.asked[:3]) {
		t.Fatalf("active on %q, passive on %q", w.urls, w.asked[:3])
	}
	for i, n := range w.logRows {
		if n != 3+i+1 { // 3 passive rows, then this page's active row
			t.Fatalf("probe log rows at the active calls: %v", w.logRows)
		}
	}
	if !strings.HasPrefix(w.log.rows[len(w.log.rows)-1].Tool, "ZAP active scan") {
		t.Fatalf("probe row: %+v", w.log.rows[len(w.log.rows)-1])
	}
	if st, note := e.runStep(stepNameZAPAct); st.Status != corerun.Done || note != "ZAP attacked 3 of 3 pages with the disruptive rules, 0 alerts." {
		t.Fatalf("the active step: %s %q", st.Status, note)
	}
}

// An automatic scan runs the active web scan only when its automatic checks turn it on: without, it keeps the passive baseline and says
// so in one plain line on the scan and on its run's active web scan step (skipped), so it does not look incomplete; with, it attacks
// the pages without the disruptive rules unless a confirmed group allows them.
func TestZapActive_AnAutomaticScanRunsItOnlyWhenItsChecksDo(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(emptyReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	e.autoRow(id, false, false, false, false, "")
	runID := e.scanAutoNow(id)
	if len(w.calls) != 0 || len(w.asked) != 3 {
		t.Fatalf("automatic, active scan off: %d active calls, %d passive", len(w.calls), len(w.asked))
	}
	if !slices.Contains(e.notCheckedOf(runID), notActiveOff(SetAutomatic)) {
		t.Fatalf("not checked: %q", e.notCheckedOf(runID))
	}
	if st, note := e.runStep(stepNameZAPAct); st.Status != corerun.Skipped || note != NotBySettings(SetAutomatic) {
		t.Fatalf("the active step: %s %q", st.Status, note)
	}
	if st, _ := e.runStep(stepNameZAP); st.Status != corerun.Done {
		t.Fatalf("the passive step: %s", st.Status)
	}
	e.autoRow(id, false, false, true, false, "")
	e.advance(ScanEvery)
	e.scanAutoNow(id)
	if len(w.calls) != 3 || w.calls[0].Mode.Disruptive || w.calls[0].Set != SetAutomatic {
		t.Fatalf("automatic, active scan on: %d active calls, %+v", len(w.calls), w.calls)
	}
}

// The disruptive rules go to every page of a person's scan whose mode allows the disruptive checks, and to none when the target's
// settings turn the disruptive groups off.
func TestZapActive_DisruptiveRulesFollowTheMode(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(emptyReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	scan := func() []bool {
		w.calls = nil
		e.advance(ScanEvery)
		if _, err := e.svc.Scan(e.ctx(), "operator@acme.example", id); err != nil {
			t.Fatal(err)
		}
		var out []bool
		for _, c := range w.calls {
			if !c.Mode.Full {
				t.Fatalf("not deep: %+v", c)
			}
			out = append(out, c.Mode.Disruptive)
		}
		return out
	}
	if got := scan(); !slices.Equal(got, []bool{true, true, true}) {
		t.Fatalf("every group on: %v", got)
	}
	e.acceptTerms(id, false) // the deep scan with no disruptive group
	if got := scan(); !slices.Equal(got, []bool{false, false, false}) {
		t.Fatalf("disruptive groups off: %v", got)
	}
}

// A domain's pages get the active scan with the disruptive rules the run allows, at any address.
func TestZapActive_ADomainsPagesGetTheDisruptiveRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(emptyReport)
	dom := e.committedDomain()
	e.acceptTerms(dom.ID, true)
	e.svc.SetRunner(&fakeRunner{content: Content{
		Hosts: []HostRow{{Name: "acme.example", IP: ipA}, {Name: "www.acme.example", IP: ipA}},
		Ports: []PortRow{{ipA, 443, "https", "", "", 0, false, "", nil, "", "", "", nil, true}},
	}})
	s, err := e.svc.Scan(e.ctx(), "admin@acme.example", dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.calls) != 2 {
		t.Fatalf("active calls: %q (passive %q), not checked %q", w.urls, w.asked, notChecked(s))
	}
	for _, c := range w.calls {
		if !c.Mode.Full || !c.Mode.Disruptive {
			t.Fatalf("a domain's page: %+v", c.Mode)
		}
	}
	if lineWith(notChecked(s), "ran without its disruptive rules") {
		t.Fatalf("not checked: %q", notChecked(s))
	}
}

// An alert both passes report is one row and one issue; an alert of the active scan is an issue with ZAP's risk, confidence and pass,
// apart from the exploited CVEs; a scan without the active pass never closes it, and a person's scan whose active pass no longer
// reports it does.
func TestZapActive_NoDoubleCount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(xssReport) // its 10036 is the passive baseline's alert too (cleanReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	s, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, r := range s.WebFindings {
		count[r.PluginID+"@"+r.Site]++
	}
	for k, n := range count {
		if n != 1 {
			t.Fatalf("%s is %d rows", k, n)
		}
	}
	if len(s.WebFindings) != 6 || len(s.Vulns) != 0 { // 3 pages: 10036 once each (passive), 40012 once each (active)
		t.Fatalf("rows: %+v", s.WebFindings)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '10036@%'`); n != 3 {
		t.Fatalf("%d issues of 10036, want one per page", n)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '40012@%' AND state = 'open'
		AND json_extract(detail, '$.zap.pass') = 'active' AND json_extract(detail, '$.zap.risk') = 'high' AND json_extract(detail, '$.zap.confidence') = 'medium'`); n != 3 {
		t.Fatalf("%d open active issues with ZAP's rating", n)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '10036@%' AND json_extract(detail, '$.zap.pass') = 'passive'`); n != 3 {
		t.Fatalf("%d passive issues", n)
	}
	e.advance(ScanEvery)
	e.scanAutoNow(id) // an automatic scan without the active web scan
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40012@%' AND state = 'open'`); n != 3 {
		t.Fatalf("an automatic scan without the active web scan closed %d active issues", 3-n)
	}
	w.active = emptyReport
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40012@%' AND state = 'gone'`); n != 3 {
		t.Fatalf("%d active issues gone after the active scan no longer found them", n)
	}
}

// A page cut short at the active scan's time limit keeps what it found and says so; the run's time for the active pass bounds how many
// pages it attacks, and says which were left.
func TestZapActive_CutShortAndTheRunLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(xssReport)
	w.cut = true
	w.hook = func() { e.advance(25 * time.Minute) }
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	s, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.calls) != 2 { // starts at 0 and 25 minutes; at 50 minutes a page of 21 more does not fit in 60
		t.Fatalf("active calls: %q", w.urls)
	}
	n := 0
	for _, r := range s.WebFindings {
		if r.PluginID == "40012" {
			n++
		}
	}
	if n != 2 || !lineWith(notChecked(s), notActiveCut) || !lineWith(notChecked(s), "1 page not attacked: the active pass of one scan takes at most 60 minutes") {
		t.Fatalf("findings %d, not checked %q", n, notChecked(s))
	}
	st, note := e.runStep(stepNameZAPAct)
	if st.Status != corerun.Partial || !strings.HasPrefix(note, "ZAP attacked 2 of 3 pages with the disruptive rules, 4 alerts. Cut short at its time limit on ") ||
		!strings.HasSuffix(note, "1 page not attacked.") {
		t.Fatalf("the active step: %s %q", st.Status, note)
	}
}

// A page whose active scan was cut short at its time limit did not run every rule, so an active alert it no longer reports is not
// "gone": only an active scan that finished on the page closes it.
func TestZapActive_ACutShortPageClosesNoActiveIssue(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(xssReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40012@%' AND state = 'open'`); n != 3 {
		t.Fatalf("%d open active issues, want 3", n)
	}
	w.active, w.cut = emptyReport, true
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40012@%' AND state = 'open'`); n != 3 {
		t.Fatalf("a cut-short active scan closed %d active issues", 3-n)
	}
	w.cut = false
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40012@%' AND state = 'gone'`); n != 3 {
		t.Fatalf("%d active issues gone after a finished active scan no longer found them, want 3", n)
	}
}

// persistentXSSReport is an active report with an alert of a disruptive rule (40014, persistent XSS) and one of a rule every active
// pass runs (40012, reflected XSS).
func persistentXSSReport(page string) []byte {
	return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[{"pluginid":"40014","alert":"Cross Site Scripting (Persistent)","riskcode":"3","confidence":"2","cweid":"79","instances":[{"uri":%q}]},`+
		`{"pluginid":"40012","alert":"Cross Site Scripting (Reflected)","riskcode":"3","confidence":"2","cweid":"79","instances":[{"uri":%q}]}]}]}`, strings.TrimSuffix(page, "/"), page+"guestbook", page+"search"))
}

// An active issue is closed only by a later active pass that ran the rule that found it: a pass without the disruptive rules never
// closes an issue of a disruptive rule (it stays open, its rating kept), while it does close one of a rule it ran itself; a later
// pass with the disruptive rules that no longer finds it closes it.
func TestZapActive_APassWithoutTheDisruptiveRulesClosesNoIssueOfThem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(persistentXSSReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	open := func(plugin string) int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '` + plugin + `@%' AND state = 'open'`)
	}
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if open("40014") != 3 || open("40012") != 3 {
		t.Fatalf("after the disruptive pass: %d open 40014, %d open 40012", open("40014"), open("40012"))
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40014@%' AND json_extract(detail, '$.zap.disruptive') = 1`); n != 3 {
		t.Fatalf("%d issues of 40014 say a disruptive rule found them", n)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40012@%' AND coalesce(json_extract(detail, '$.zap.disruptive'), 0) = 0`); n != 3 {
		t.Fatalf("%d issues of 40012 say a rule of every pass found them", n)
	}
	// The API carries it (Issue.detail.zap.disruptive).
	issues, err := e.svc.Issues(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	out, err := into[oas.ExposureGetExposureTreeIDIssuesOK](items[IssueView]{issues})
	if err != nil {
		t.Fatalf("the issues do not fit the API: %v", err)
	}
	flagged := 0
	for _, it := range out.Items {
		if z, ok := it.Detail.Zap.Get(); ok && z.Disruptive.Or(false) {
			flagged++
		}
	}
	if flagged != 3 {
		t.Fatalf("%d issues say detail.zap.disruptive in the API, want 3", flagged)
	}
	// The target's settings turn the disruptive groups off: the next person's scan runs the active pass without the disruptive rules.
	e.acceptTerms(id, false)
	w.active = emptyReport
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if c := w.calls[len(w.calls)-1]; c.Mode.Disruptive {
		t.Fatal("the pass with the disruptive groups off ran the disruptive rules")
	}
	if open("40014") != 3 {
		t.Fatalf("a pass without the disruptive rules closed %d issues of a disruptive rule", 3-open("40014"))
	}
	if open("40012") != 0 {
		t.Fatalf("a pass that ran the rule did not close %d issues it no longer found", open("40012"))
	}
	// The groups back on: a pass with the disruptive rules that no longer finds them closes them.
	e.acceptTerms(id, true)
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40014@%' AND state = 'gone'`); n != 3 {
		t.Fatalf("%d issues of 40014 gone after a disruptive pass no longer found them, want 3", n)
	}
}

// An issue of a rule that joined the disruptive class after it was stored (the time-based SQL injection rules, whose sleep runs once
// per row a query reads) keeps its stored detail.zap.disruptive false: a pass without the disruptive rules, which no longer runs the
// rule, must not close it; a pass that ran the disruptive rules and no longer finds it does.
func TestZapActive_ARuleThatJoinedTheDisruptiveClassKeepsItsIssueOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	timeBased := func(page string) []byte {
		return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[{"pluginid":"40019","alert":"SQL Injection - MySQL (Time Based)","riskcode":"3","confidence":"2","cweid":"89","instances":[{"uri":%q}]},`+
			`{"pluginid":"40012","alert":"Cross Site Scripting (Reflected)","riskcode":"3","confidence":"2","cweid":"79","instances":[{"uri":%q}]}]}]}`,
			strings.TrimSuffix(page, "/"), page+"search", page+"guestbook"))
	}
	w := e.wireActive(timeBased) // an older host: 40019 ran on every page and is in no rule list
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, false)
	open := func() int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '40019@%' AND state = 'open'`)
	}
	xssOpen := func() int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '40012@%' AND state = 'open'`)
	}
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if open() != 3 || e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40019@%' AND coalesce(json_extract(detail, '$.zap.disruptive'), 0) = 1`) != 0 {
		t.Fatalf("after the first pass: %d open, want 3 stored as found by a rule of every pass", open())
	}
	// The host now runs 40019 only with the disruptive rules: a pass without them does not look at it again.
	w.active, w.rough = emptyReport, []string{"40019", "40020", "40021", "40022"}
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if c := w.calls[len(w.calls)-1]; c.Mode.Disruptive {
		t.Fatal("the pass with the disruptive groups off ran the disruptive rules")
	}
	if open() != 3 {
		t.Fatalf("a pass that no longer runs the rule closed %d of its issues", 3-open())
	}
	if xssOpen() != 0 { // the list is per rule: an alert of a rule the pass ran goes as before
		t.Fatalf("%d issues of 40012, a rule the pass ran, stayed open", xssOpen())
	}
	// The default groups (data changes on, denial of service off): the host runs the disruptive rules without these four and says so.
	e.acceptTerms(id, true)
	w.skipped = []string{"40019", "40020", "40021", "40022"}
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if open() != 3 {
		t.Fatalf("a pass with the denial-of-service checks off closed %d issues of 40019", 3-open())
	}
	w.skipped = nil
	// A pass with the disruptive rules that no longer finds them closes them.
	e.acceptTerms(id, true)
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '40019@%' AND state = 'gone'`); n != 3 {
		t.Fatalf("%d issues of 40019 gone after a pass with the disruptive rules no longer found them, want 3", n)
	}
}

// A CVE-specific active rule of ZAP (here 40045, Spring4Shell) makes an issue that carries its CVE, so the exploited check sees it: with
// that CVE on the exploited list the scan that finds it alerts, and a passive alert of the same id carries no CVE.
func TestZapActive_ACVERuleCarriesItsCVEAndAlerts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	log := &alertLog{}
	e.svc.cfg.Alert = log.send
	e.svc.cfg.Exploited = onlyExploited("CVE-2022-22965")
	w := e.wireActive(emptyReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil { // the baseline: no alert
		t.Fatal(err)
	}
	if len(log.all()) != 0 {
		t.Fatalf("the baseline alerted: %+v", log.all())
	}
	w.active = func(page string) []byte {
		return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[{"pluginid":"40045","alert":"Spring4Shell","riskcode":"3","confidence":"2","cweid":"94","instances":[{"uri":%q}]}]}]}`,
			strings.TrimSuffix(page, "/"), page))
	}
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '40045@%' AND state = 'open' AND cves = '["CVE-2022-22965"]'`); n != 3 {
		t.Fatalf("%d open issues of 40045 carry CVE-2022-22965, want one per page", n)
	}
	got := log.all()
	if len(got) != 1 || got[0].Severity != AlertCritical || !strings.Contains(got[0].Text, "CVE-2022-22965") {
		t.Fatalf("alerts: %+v", got)
	}
	// a low-confidence alert of the same rule keeps the issue but names no CVE
	if rows := zapIssues([]WebFindingRow{{Site: "https://" + ipA, PluginID: "40045", Name: "x", Risk: "high", Confidence: "low", Pass: passActive}}); len(rows) != 1 || len(rows[0].cves) != 0 {
		t.Fatalf("low confidence: %+v", rows)
	}
	// a passive alert is not an active rule's: no CVE
	if rows := zapIssues([]WebFindingRow{{Site: "https://" + ipA, PluginID: "40045", Name: "x", Risk: "high", Pass: "passive"}}); len(rows) != 1 || len(rows[0].cves) != 0 {
		t.Fatalf("passive: %+v", rows)
	}
}

// The same alert at low confidence (a heuristic hit) is an issue without the CVE: no exploited alert.
func TestZapActive_ALowConfidenceCVERuleNamesNoCVE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	log := &alertLog{}
	e.svc.cfg.Alert = log.send
	e.svc.cfg.Exploited = onlyExploited("CVE-2022-22965")
	w := e.wireActive(emptyReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	w.active = func(page string) []byte {
		return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[{"pluginid":"40045","alert":"Spring4Shell","riskcode":"3","confidence":"1","cweid":"94","instances":[{"uri":%q}]}]}]}`,
			strings.TrimSuffix(page, "/"), page))
	}
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '40045@%' AND state = 'open' AND cves = '[]'`); n != 3 {
		t.Fatalf("%d open issues of 40045 without a CVE, want one per page", n)
	}
	if got := log.all(); len(got) != 0 {
		t.Fatalf("a low-confidence alert raised: %+v", got)
	}
}

// The settings turned off while the active pass runs are a person's choice: the pages not yet attacked are left out, the step says
// so and ends done, and the run is not partly done for it.
func TestZapActive_TurnedOffWhileTheScanRanKeepsTheRunDone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireActive(emptyReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	e.allGroups(id)
	w.hook = func() {
		if len(w.calls) == 0 { // while the first page is attacked
			e.deepRow(id, true, true, false, true, true, SpeedNormal, "[]", "[]")
		}
	}
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "operator@acme.example", id); err != nil {
		t.Fatal(err)
	}
	st, note := e.runStep(stepNameZAPAct)
	if len(w.calls) != 1 || st.Status != corerun.Done || !strings.Contains(note, "Turned off while this scan ran: 1 of 3 pages done.") {
		t.Fatalf("calls %d, active step %s %q", len(w.calls), st.Status, note)
	}
	if d := e.newestScanRun(); d.Status != corerun.Done {
		t.Fatalf("the run ended %s, want done", d.Status)
	}
}
