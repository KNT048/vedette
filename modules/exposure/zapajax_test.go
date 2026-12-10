package exposure

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/api/oas"
)

// INV-24a, ZAP's AJAX spider in the active web scan: when it is asked for, what the probe log says before ZAP starts, the line when it
// did not run, the rule that closes what only it found, and the pages the active scan never attacks; against a fake ZAP.

// The probe log row of every active page says before anything is sent whether the AJAX spider may run and what it may click: only
// when forms are posted (the disruptive rules with the data-change checks) and the target is not gentle, and then links, buttons and
// form fields; the whole row fits the 300 characters the scan module keeps, the rules last. A page asks the host for it only then.
func TestZapAjax_TheProbeLogSaysItFirst(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		m      ScanMode
		gentle bool
		ajax   string
		rules  string
	}{
		{ScanMode{Full: true, WebActive: true}, false, "forms sent with GET only; no AJAX spider", "disruptive rules off"},
		{ScanMode{Full: true, WebActive: true, Disruptive: true, DoS: true}, false, "forms sent with GET only; no AJAX spider", "disruptive rules on"},
		{ScanMode{Full: true, WebActive: true, Disruptive: true, Change: true}, false, "forms posted; AJAX spider 3 min if memory allows: links, buttons, form fields, never delete/reset/logout", "disruptive rules on"},
		{ScanMode{Full: true, WebActive: true, Disruptive: true, Change: true}, true, "forms posted; no AJAX spider (gentle)", "disruptive rules on"},
	} {
		st := ScanTarget{Mode: c.m, Gentle: c.gentle}
		if st.WebAjax() != strings.Contains(c.ajax, "AJAX spider 3 min") {
			t.Errorf("%+v gentle %v: asks for the AJAX spider %v", c.m, c.gentle, st.WebAjax())
		}
		for _, combined := range []bool{false, true} {
			tool := webActiveToolOf(st, combined)
			prefix := "ZAP active scan: "
			if combined {
				prefix = "ZAP passive and active scan in one run: "
			}
			if !strings.HasPrefix(tool, prefix) || !strings.Contains(tool, "spider 2 min, depth 5, "+c.ajax) || !strings.HasSuffix(tool, c.rules) || len("exposure: "+tool) > 300 {
				t.Errorf("%+v gentle %v combined %v: %q (%d characters)", c.m, c.gentle, combined, tool, len("exposure: "+tool))
			}
		}
	}
	// a person's scan: the row of each page is written before ZAP attacks it, with the tool of that page's target
	e := newEnv(t)
	w := e.wireActive(emptyReport)
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	if _, err := e.svc.Scan(e.ctx(), "operator@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if len(w.calls) != 3 {
		t.Fatalf("%d active calls", len(w.calls))
	}
	for i, n := range w.logRows {
		if row := w.log.rows[n-1]; row.URL != w.urls[i] || row.Tool != webActiveToolOf(w.calls[i], false) {
			t.Fatalf("the row before page %s: %+v", w.urls[i], row)
		}
	}
}

// A page attacked without the AJAX spider says why on the scan: the box lacked the memory, with what the host read and the least it
// runs it with (its own numbers, not this module's), or its memory could not be read, or its browser loaded nothing. A page whose
// AJAX spider ran, or was not asked for, says nothing of it.
func TestZapAjax_TheLineWhenTheAjaxSpiderDidNotRun(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ajax string
		mem  [4]int64
		want string
	}{
		{AjaxMemory, [4]int64{3000, 7168, 3584, 6656}, "ran without ZAP's AJAX spider: 3000 of 7168 MiB of memory free; it needs 3584 MiB free on a box of at least 6656 MiB"},
		{AjaxMemory, [4]int64{4000, 8000, 4096, 8192}, "4000 of 8000 MiB of memory free; it needs 4096 MiB free on a box of at least 8192 MiB"},
		{AjaxMemory, [4]int64{}, "ran without ZAP's AJAX spider: the box's memory could not be read"},
		{AjaxNoURLs, [4]int64{5120, 7168, 3584, 6656}, "ran without ZAP's AJAX spider: its browser did not load the site"},
		{AjaxRan, [4]int64{5120, 7168, 3584, 6656}, ""},
		{"", [4]int64{}, ""},
	} {
		e := newEnv(t)
		w := e.wireActive(xssReport)
		w.ajax, w.mem = c.ajax, c.mem
		id := e.committedIP(ipA).ID
		e.acceptTerms(id, true)
		s, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
		if err != nil {
			t.Fatal(err)
		}
		lines := slices.DeleteFunc(notChecked(s), func(l string) bool { return !strings.Contains(l, "AJAX spider") })
		switch {
		case c.want == "" && len(lines) != 0:
			t.Errorf("%q: %q", c.ajax, lines)
		case c.want != "" && (len(lines) != 3 || !lineWith(lines, c.want) || !lineWith(lines, "Alerts only the AJAX spider can reach stay open until a scan runs it.")):
			t.Errorf("%q %v: %q", c.ajax, c.mem, lines)
		}
	}
	// the line of a page with a long name is never clipped before what it means for the alerts
	long := "https://" + strings.Repeat("a", 40) + ".shop.example.com:65535/"
	for _, s := range []WebScan{{Ajax: AjaxMemory, MemAvailableMB: 99999, MemTotalMB: 999999, AjaxMinAvailableMB: 99999, AjaxMinTotalMB: 999999}, {Ajax: AjaxMemory}, {Ajax: AjaxNoURLs}} {
		if l := ajaxLine(long, s); !strings.HasSuffix(l, "until a scan runs it.") {
			t.Errorf("%+v: %q", s, l)
		}
	}
}

// ajaxPassiveReport is a passive report with an alert of the regular spider's pages (10036) and one only the AJAX spider's pages
// showed (10020, Missing Anti-clickjacking Header).
func ajaxPassiveReport(page string) []byte {
	return []byte(fmt.Sprintf(`{"site":[{"@name":%q,"alerts":[{"pluginid":"10036","alert":"Server Leaks Version","riskcode":"1","confidence":"3","cweid":"200","instances":[{"uri":%q}]},`+
		`{"pluginid":"10020","alert":"Missing Anti-clickjacking Header","riskcode":"2","confidence":"2","cweid":"1021","instances":[{"uri":%q}]}]}]}`,
		strings.TrimSuffix(page, "/"), page, page+"#/basket"))
}

// The AJAX mark: a passive alert of a run whose AJAX spider ran is marked only when the passive report written before the browser
// started does not have it (so the weekly baseline still closes an ordinary header fix), every active alert of such a run is, and
// the API carries it. A marked alert goes "gone" only after a later scan whose same pass ran the AJAX spider again, AND the
// disruptive rule; a scan whose box lacked the memory keeps it open. A passive one closes too when the AJAX spider never runs on
// the page under the run's settings (no form posted, the active scan off: the baseline alone), else it would never close.
func TestZapAjax_AnAjaxAlertClosesOnlyAfterAnotherAjaxRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireCombined(persistentXSSReport)
	w.report, w.before = ajaxPassiveReport, cleanReport
	w.ajax, w.rules = AjaxRan, append(slices.Clone(combinedRules), "40014") // the disruptive rule ran
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	open := func(plugin string) int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '` + plugin + `@%' AND state = 'open'`)
	}
	marked := func(plugin string) int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '` + plugin + `@%' AND json_extract(detail, '$.zap.ajax') = 1`)
	}
	scan := func() {
		t.Helper()
		e.advance(ScanEvery)
		if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	if open("10036") != 3 || open("10020") != 3 || open("40012") != 3 || open("40014") != 3 {
		t.Fatalf("after the first scan: %d, %d passive, %d active, %d disruptive open", open("10036"), open("10020"), open("40012"), open("40014"))
	}
	if marked("10036") != 0 || marked("10020") != 3 || marked("40012") != 3 || marked("40014") != 3 {
		t.Fatalf("marked: %d regular passive, %d AJAX-only passive, %d active, %d disruptive", marked("10036"), marked("10020"), marked("40012"), marked("40014"))
	}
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
		if z, ok := it.Detail.Zap.Get(); ok && z.Ajax.Or(false) {
			flagged++
		}
	}
	if flagged != 9 {
		t.Fatalf("%d issues say detail.zap.ajax in the API, want 9", flagged)
	}
	// The box lacks the memory: both passes find nothing. The ordinary passive alert closes; nothing found with the AJAX spider does.
	w.ajax, w.report, w.active = AjaxMemory, emptyReport, emptyReport
	scan()
	if open("10036") != 0 || open("10020") != 3 || open("40012") != 3 || open("40014") != 3 {
		t.Fatalf("a scan without the AJAX spider: %d, %d passive, %d active, %d disruptive open", open("10036"), open("10020"), open("40012"), open("40014"))
	}
	// The disruptive groups off: no form is posted, so the AJAX spider never runs on these pages. The passive alert found with it
	// closes (the passive pass is all that looks there); the active ones wait for an active pass that ran it.
	e.acceptTerms(id, false)
	w.ajax = ""
	scan()
	if open("10020") != 0 || open("40012") != 3 || open("40014") != 3 {
		t.Fatalf("a run that never runs the AJAX spider: %d passive, %d active, %d disruptive open", open("10020"), open("40012"), open("40014"))
	}
	// Forms again, but its browser loads nothing: the active ones stay.
	e.acceptTerms(id, true)
	w.ajax = AjaxNoURLs
	scan()
	if open("40012") != 3 || open("40014") != 3 {
		t.Fatalf("a run whose AJAX spider found nothing closed %d, %d", 3-open("40012"), 3-open("40014"))
	}
	w.ajax = AjaxRan
	scan()
	if open("40012") != 0 || open("40014") != 0 {
		t.Fatalf("a run with both left %d active, %d disruptive open", open("40012"), open("40014"))
	}
	// The baseline alone (an automatic scan whose checks keep the active scan off) closes a passive alert found with the AJAX spider.
	e2 := newEnv(t)
	w2 := e2.wireCombined(emptyReport)
	w2.report, w2.before, w2.ajax = ajaxPassiveReport, cleanReport, AjaxRan
	id2 := e2.committedIP(ipA).ID
	e2.acceptTerms(id2, true)
	if _, err := e2.svc.Scan(e2.ctx(), "admin@acme.example", id2); err != nil {
		t.Fatal(err)
	}
	if n := e2.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '10020@%' AND state = 'open' AND json_extract(detail, '$.zap.ajax') = 1`); n != 3 {
		t.Fatalf("%d AJAX-only passive issues open", n)
	}
	w2.report = emptyReport
	e2.autoRow(id2, false, false, false, false, "")
	e2.advance(ScanEvery)
	e2.scanAutoNow(id2)
	if len(w2.asked) != 3 {
		t.Fatalf("the baseline alone ran on %d pages", len(w2.asked))
	}
	if n := e2.count(`SELECT count(*) FROM exp_issue WHERE key LIKE '10020@%' AND state = 'gone'`); n != 3 {
		t.Fatalf("%d AJAX-only passive issues gone after the baseline alone no longer found them, want 3", n)
	}
	// Found without the AJAX spider (its box lacked the memory): a run without it closes it.
	e3 := newEnv(t)
	w3 := e3.wireCombined(xssReport)
	w3.ajax = AjaxMemory
	id3 := e3.committedIP(ipA).ID
	e3.acceptTerms(id3, true)
	if _, err := e3.svc.Scan(e3.ctx(), "admin@acme.example", id3); err != nil {
		t.Fatal(err)
	}
	if n := e3.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND state = 'open' AND coalesce(json_extract(detail, '$.zap.ajax'), 0) = 0`); n != 6 {
		t.Fatalf("%d open issues without the mark, want 6", n)
	}
	w3.report, w3.active = emptyReport, emptyReport
	e3.advance(ScanEvery)
	if _, err := e3.svc.Scan(e3.ctx(), "admin@acme.example", id3); err != nil {
		t.Fatal(err)
	}
	if n := e3.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND state = 'gone'`); n != 6 {
		t.Fatalf("%d issues gone after a run without the AJAX spider no longer found them, want 6", n)
	}
}

// markAjax: only the alerts the passive report before the browser does not have; all of them when that report is missing or
// unreadable (none can then be told apart).
func TestZapAjax_TheMarkFollowsTheReportBeforeTheBrowser(t *testing.T) {
	t.Parallel()
	const page = "https://8.8.8.8/"
	for _, c := range []struct {
		name   string
		before []byte
		want   map[string]bool
	}{
		{"before has 10036", cleanReport(page), map[string]bool{"10036": false, "10020": true}},
		{"before has nothing", emptyReport(page), map[string]bool{"10036": true, "10020": true}},
		{"no report before", nil, map[string]bool{"10036": true, "10020": true}},
		{"an unreadable report", []byte(`{"site":`), map[string]bool{"10036": true, "10020": true}},
	} {
		rows, err := parseZAPWithRules(ajaxPassiveReport(page), page)
		if err != nil {
			t.Fatal(err)
		}
		markAjax(rows, c.before, page)
		for _, r := range rows {
			if r.Ajax != c.want[r.PluginID] {
				t.Errorf("%s: %s marked %v", c.name, r.PluginID, r.Ajax)
			}
		}
	}
}

// A ZAP issue found with the AJAX spider keeps the mark when this scan reports it without, unless this scan's sample pages cover every
// one stored: else one run without the AJAX spider that saw it elsewhere would let the next one close it, and the run after open it
// again.
func TestZapAjax_TheMarkStaysUnlessThePagesCoverIt(t *testing.T) {
	t.Parallel()
	in := func(ajax bool, urls ...string) issueIn {
		return issueIn{engine: EngineZAP, detail: IssueDetail{Evidence: urls, ZAP: &IssueZAP{Pass: "passive", Ajax: ajax}}}
	}
	for _, c := range []struct {
		name    string
		in      issueIn
		state   string
		wasAjax bool
		was     string
		keep    bool
	}{
		{"seen elsewhere only", in(false, "https://a/x"), IssueOpen, true, `["https://a/#/basket"]`, true},
		{"seen where it was", in(false, "https://a/#/basket", "https://a/x"), IssueOpen, true, `["https://a/#/basket"]`, false},
		{"stored evidence unreadable", in(false, "https://a/x"), IssueOpen, true, `{`, true},
		{"not marked before", in(false, "https://a/x"), IssueOpen, false, `["https://a/#/basket"]`, false},
		{"marked now", in(true, "https://a/x"), IssueOpen, true, `["https://a/#/basket"]`, false},
		{"closed before", in(false, "https://a/x"), IssueGone, true, `["https://a/#/basket"]`, false},
		{"another engine", issueIn{engine: EngineNuclei}, IssueOpen, true, `[]`, false},
	} {
		if got := keepAjaxMark(c.in.engine, c.in.detail.ZAP, c.in.detail.Evidence, c.state, c.wasAjax, c.was); got != c.keep {
			t.Errorf("%s: keep %v", c.name, got)
		}
	}
}

// A page the active scan never attacks gets its passive scan only, never the one-run scan, the active scan or its AJAX spider, with
// one line naming the page and why: an admin console at its root (here the surface scan read phpMyAdmin there), or a root this scan
// did not read. A page of an admin product that is not dangerous to expose (Grafana) is attacked as before.
func TestZapAjax_APageTheActiveScanNeverAttacksIsPassiveOnly(t *testing.T) {
	t.Parallel()
	for _, combined := range []bool{false, true} {
		for _, why := range []string{"console", "unread"} {
			e := newEnv(t)
			var w *activeWeb
			var cw *combinedWeb
			if combined {
				cw = e.wireCombined(xssReport)
				w = cw.activeWeb
			} else {
				w = e.wireActive(xssReport)
			}
			content := Content{Ports: webRoots(), AdminPanels: []AdminRow{{URL: "https://" + ipA + "/", Product: "Grafana", IP: ipA, Port: 443, Risk: "warn"}}}
			want := "https://" + ipA + ":18443/: Active web scan (ZAP) is not run on an admin console (phpMyAdmin)"
			if why == "console" {
				content.AdminPanels = append(content.AdminPanels, AdminRow{URL: "https://" + ipA + ":18443/", Product: "phpMyAdmin", IP: ipA, Port: 18443, Risk: "danger"})
			} else {
				content.Ports = slices.DeleteFunc(content.Ports, func(p PortRow) bool { return p.Port == 18443 })
				want = "https://" + ipA + ":18443/: Active web scan (ZAP) did not run: this scan did not read the page's root (/)"
			}
			e.svc.SetRunner(&fakeRunner{content: content})
			id := e.committedIP(ipA).ID
			e.acceptTerms(id, true)
			s, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
			if err != nil {
				t.Fatal(err)
			}
			page := "https://" + ipA + ":18443/"
			attacked := slices.Clone(w.urls)
			if combined {
				attacked = append(attacked, cw.pages...)
			}
			if slices.Contains(attacked, page) || len(attacked) != 2 {
				t.Fatalf("combined %v, %s: attacked %q", combined, why, attacked)
			}
			if !slices.Contains(w.asked, page) {
				t.Fatalf("combined %v, %s: the page's passive scan did not run: %q", combined, why, w.asked)
			}
			if !lineWith(notChecked(s), want) {
				t.Fatalf("combined %v, %s: %q", combined, why, notChecked(s))
			}
			if _, note := e.runStep(stepNameZAPAct); !strings.HasPrefix(note, "ZAP attacked 2 of 2 pages") {
				t.Fatalf("combined %v, %s: the active step: %q", combined, why, note)
			}
		}
	}
}

// webConsole reads what this scan read of the page's root: the surface scan's admin row of risk danger of the page's own site (a
// page by name), or of its address and port (a page by address); what was read on the port by address only when the address serves
// that one name; and whether the root was read at all.
func TestZapAjax_WebConsoleReadsWhatThePortSays(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr(ipA)
	byIP := WebPage{URL: "https://" + ipA + ":10000/", Host: ipA, IP: ip, Port: 10000}
	byName := WebPage{URL: "https://shop.example.com/", Host: "shop.example.com", IP: ip, Port: 443}
	read := PortRow{IP: ipA, Port: 10000, Service: "http", HTTP: true}
	read443 := PortRow{IP: ipA, Port: 443, Service: "https", HTTP: true}
	host := func(name string) HostRow { return HostRow{Name: name, IP: ipA, IPs: []HostIP{{IP: ipA}}} }
	for _, c := range []struct {
		name    string
		page    WebPage
		c       Content
		product string
		read    bool
	}{
		{"nothing read", byIP, Content{}, "", false},
		{"read, no console", byIP, Content{Ports: []PortRow{read}}, "", true},
		{"a dangerous admin row of the address and port", byIP, Content{Ports: []PortRow{read}, AdminPanels: []AdminRow{{URL: "http://admin.example.com:10000/", IP: ipA, Port: 10000, Product: "Adminer", Risk: "danger"}}}, "Adminer", true},
		{"an admin row to restrict", byIP, Content{Ports: []PortRow{read}, AdminPanels: []AdminRow{{IP: ipA, Port: 10000, Product: "Grafana", Risk: "warn"}}}, "", true},
		{"a row of another port", byIP, Content{Ports: []PortRow{read}, AdminPanels: []AdminRow{{IP: ipA, Port: 443, Product: "Adminer", Risk: "danger"}}}, "", true},
		{"a row of another address", byIP, Content{Ports: []PortRow{read}, AdminPanels: []AdminRow{{IP: ipB, Port: 10000, Product: "Adminer", Risk: "danger"}}}, "", true},
		{"Webmin's Server header", byIP, Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "http", Server: "MiniServ/2.021"}}}, "Webmin", true},
		{"Portainer's title", byIP, Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "https", Title: "Portainer"}}}, "Portainer", true},
		{"Grafana's title", byIP, Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "https", Title: "Grafana"}}}, "", true},
		{"a port kept from an earlier scan", byIP, Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "https", Title: "Portainer", LastSeen: "2026-12-01T00:00:00.000Z"}}}, "", false},
		{"a port only service identification named", byIP, Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "http"}}}, "", false},
		{"by name: its own site's console", byName, Content{Ports: []PortRow{read443}, AdminPanels: []AdminRow{{URL: "https://shop.example.com/", IP: ipA, Port: 443, Product: "Portainer", Risk: "danger"}}}, "Portainer", true},
		{"by name: another site behind the same address", byName, Content{Ports: []PortRow{read443}, AdminPanels: []AdminRow{{URL: "https://admin.example.com/", IP: ipA, Port: 443, Product: "Portainer", Risk: "danger"}}}, "", true},
		{"by name: the port's title, one name on the address", byName, Content{Hosts: []HostRow{host("shop.example.com")}, Ports: []PortRow{{IP: ipA, Port: 443, Service: "https", Title: "Portainer"}}}, "Portainer", true},
		{"by name: the port's title, two names on the address", byName, Content{Hosts: []HostRow{host("shop.example.com"), host("admin.example.com")}, Ports: []PortRow{{IP: ipA, Port: 443, Service: "https", Title: "Portainer"}}}, "", true},
	} {
		product, read := webConsole(c.c, c.page)
		if product != c.product || read != c.read {
			t.Errorf("%s: %q read %v, want %q read %v", c.name, product, read, c.product, c.read)
		}
	}
}
