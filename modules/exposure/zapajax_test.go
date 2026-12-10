package exposure

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/api/oas"
)

// INV-24a, ZAP's AJAX spider in the active web scan: what the probe log says before ZAP starts, the line when it did not run, the
// rule that closes what only it found, and the admin consoles the active scan never attacks; against a fake ZAP.

// The probe log row of every active page names the AJAX spider and what it may click before anything is sent: buttons and form
// fields only when forms are posted (the disruptive rules with the data-change checks, as the host decides), links only otherwise;
// the whole row fits the 300 characters the scan module keeps, the rules last.
func TestZapAjax_TheProbeLogSaysItFirst(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		m      ScanMode
		clicks string
		rules  string
	}{
		{ScanMode{Full: true, WebActive: true}, "links only", "disruptive rules off"},
		{ScanMode{Full: true, WebActive: true, Disruptive: true, DoS: true}, "links only", "disruptive rules on"},
		{ScanMode{Full: true, WebActive: true, Disruptive: true, Change: true}, "links, buttons and form fields", "disruptive rules on"},
	} {
		for _, combined := range []bool{false, true} {
			tool := webActiveToolOf(c.m, combined)
			prefix := "ZAP active scan: "
			if combined {
				prefix = "ZAP passive and active scan in one run: "
			}
			if !strings.HasPrefix(tool, prefix) || !strings.Contains(tool, "AJAX spider 3 min if memory allows, "+c.clicks+", never delete/reset/logout") ||
				!strings.HasSuffix(tool, c.rules) || len("exposure: "+tool) > 300 {
				t.Errorf("%+v combined %v: %q (%d characters)", c.m, combined, tool, len("exposure: "+tool))
			}
			if posted := strings.Contains(tool, "forms posted"); posted != (c.m.Disruptive && c.m.Change) {
				t.Errorf("%+v: forms posted %v: %q", c.m, posted, tool)
			}
		}
	}
	// a person's scan: the row of each page is written before ZAP attacks it, with the tool of that page's mode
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
		if row := w.log.rows[n-1]; row.URL != w.urls[i] || row.Tool != webActiveToolOf(w.calls[i].Mode, false) {
			t.Fatalf("the row before page %s: %+v", w.urls[i], row)
		}
	}
}

// A page attacked without the AJAX spider says why on the scan: the box lacked the memory (with how much it had), or its browser
// loaded nothing. A page whose AJAX spider ran says nothing of it.
func TestZapAjax_TheLineWhenTheAjaxSpiderDidNotRun(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ajax string
		want string
	}{
		{AjaxMemory, "ran without ZAP's AJAX spider: the box had 3000 MiB of memory available, and it needs 3.5 GiB on a box of at least 6.5 GiB"},
		{AjaxNoURLs, "ran without ZAP's AJAX spider: its browser did not load the site"},
		{AjaxRan, ""},
		{"", ""},
	} {
		e := newEnv(t)
		w := e.wireActive(xssReport)
		w.ajax, w.memMiB = c.ajax, 3000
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
			t.Errorf("%q: %q", c.ajax, lines)
		}
	}
	// the line of a page with a long name is never clipped before what it means for the alerts
	long := "https://" + strings.Repeat("a", 40) + ".shop.example.com:65535/"
	for _, a := range []string{AjaxMemory, AjaxNoURLs} {
		if l := ajaxLine(long, WebScan{Ajax: a, MemAvailableMB: 99999}); !strings.HasSuffix(l, "until a scan runs it.") {
			t.Errorf("%s: %q", a, l)
		}
	}
}

// An alert found by a pass that read the AJAX spider's pages, passive or active, carries the mark (detail.zap.ajax, in the API too)
// and goes "gone" only after a later scan whose same pass ran the AJAX spider again: a scan whose box lacked the memory for it keeps
// it open. The rule is AND with the disruptive one: an alert of a disruptive rule found with both closes only after a run with both.
// An alert found without the AJAX spider closes as before.
func TestZapAjax_AnAjaxAlertClosesOnlyAfterAnotherAjaxRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.wireCombined(persistentXSSReport)
	w.ajax, w.rules = AjaxRan, append(slices.Clone(combinedRules), "40014") // the disruptive rule ran
	id := e.committedIP(ipA).ID
	e.acceptTerms(id, true)
	open := func(plugin string) int {
		return e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND key LIKE '` + plugin + `@%' AND state = 'open'`)
	}
	scan := func() {
		t.Helper()
		e.advance(ScanEvery)
		if _, err := e.svc.Scan(e.ctx(), "admin@acme.example", id); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	if open("10036") != 3 || open("40012") != 3 || open("40014") != 3 {
		t.Fatalf("after the first scan: %d passive, %d active, %d disruptive open", open("10036"), open("40012"), open("40014"))
	}
	if n := e.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND json_extract(detail, '$.zap.ajax') = 1`); n != 9 {
		t.Fatalf("%d issues carry the AJAX mark, want 9 (passive ones included)", n)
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
	// The box lacks the memory: both passes read only the regular spider's pages and find nothing; nothing found with the AJAX
	// spider closes.
	w.ajax, w.report, w.active = AjaxMemory, emptyReport, emptyReport
	scan()
	if open("10036") != 3 || open("40012") != 3 || open("40014") != 3 {
		t.Fatalf("a scan without the AJAX spider closed: %d passive, %d active, %d disruptive open", open("10036"), open("40012"), open("40014"))
	}
	// The AJAX spider again, without the disruptive rules: the passive alert and the active one of an every-pass rule close, the
	// disruptive one stays.
	e.acceptTerms(id, false)
	w.ajax = AjaxRan
	scan()
	if open("10036") != 0 || open("40012") != 0 || open("40014") != 3 {
		t.Fatalf("an AJAX run without the disruptive rules: %d passive, %d active, %d disruptive open", open("10036"), open("40012"), open("40014"))
	}
	// The disruptive rules again, without the AJAX spider: the disruptive alert found with it stays.
	e.acceptTerms(id, true)
	w.ajax = AjaxNoURLs
	scan()
	if open("40014") != 3 {
		t.Fatalf("a disruptive run without the AJAX spider closed %d disruptive issues", 3-open("40014"))
	}
	w.ajax = AjaxRan
	scan()
	if open("40014") != 0 {
		t.Fatalf("a run with both left %d disruptive issues open", open("40014"))
	}
	// Found without the AJAX spider: a run without it closes it.
	e2 := newEnv(t)
	w2 := e2.wireCombined(xssReport)
	w2.ajax = AjaxMemory
	id2 := e2.committedIP(ipA).ID
	e2.acceptTerms(id2, true)
	if _, err := e2.svc.Scan(e2.ctx(), "admin@acme.example", id2); err != nil {
		t.Fatal(err)
	}
	if n := e2.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND state = 'open' AND coalesce(json_extract(detail, '$.zap.ajax'), 0) = 0`); n != 6 {
		t.Fatalf("%d open issues without the mark, want 6", n)
	}
	w2.report, w2.active = emptyReport, emptyReport
	e2.advance(ScanEvery)
	if _, err := e2.svc.Scan(e2.ctx(), "admin@acme.example", id2); err != nil {
		t.Fatal(err)
	}
	if n := e2.count(`SELECT count(*) FROM exp_issue WHERE engine = 'zap' AND state = 'gone'`); n != 6 {
		t.Fatalf("%d issues gone after a run without the AJAX spider no longer found them, want 6", n)
	}
}

// A page that is an admin console at the root of its port (here the surface scan read phpMyAdmin there) gets its passive scan only:
// never the one-run scan, never the active scan or its AJAX spider, with one line saying why. A page of an admin product that is not
// dangerous to expose (Grafana) is attacked as before.
func TestZapAjax_AConsoleAtTheRootOfItsPortIsPassiveOnly(t *testing.T) {
	t.Parallel()
	for _, combined := range []bool{false, true} {
		e := newEnv(t)
		var w *activeWeb
		var cw *combinedWeb
		if combined {
			cw = e.wireCombined(xssReport)
			w = cw.activeWeb
		} else {
			w = e.wireActive(xssReport)
		}
		e.svc.SetRunner(&fakeRunner{content: Content{AdminPanels: []AdminRow{
			{URL: "https://" + ipA + ":18443/", Product: "phpMyAdmin", IP: ipA, Port: 18443, Risk: "danger"},
			{URL: "https://" + ipA + "/", Product: "Grafana", IP: ipA, Port: 443, Risk: "warn"},
		}}})
		id := e.committedIP(ipA).ID
		e.acceptTerms(id, true)
		s, err := e.svc.Scan(e.ctx(), "admin@acme.example", id)
		if err != nil {
			t.Fatal(err)
		}
		console := "https://" + ipA + ":18443/"
		attacked := slices.Clone(w.urls)
		if combined {
			attacked = append(attacked, cw.pages...)
		}
		if slices.Contains(attacked, console) || len(attacked) != 2 {
			t.Fatalf("combined %v: attacked %q", combined, attacked)
		}
		if !slices.Contains(w.asked, console) {
			t.Fatalf("combined %v: the console's passive scan did not run: %q", combined, w.asked)
		}
		if !lineWith(notChecked(s), console+": Active web scan (ZAP) is not run on an admin console (phpMyAdmin)") {
			t.Fatalf("combined %v: %q", combined, notChecked(s))
		}
		if _, note := e.runStep(stepNameZAPAct); !strings.HasPrefix(note, "ZAP attacked 2 of 2 pages") {
			t.Fatalf("combined %v: the active step: %q", combined, note)
		}
	}
}

// webConsole reads what the port says of itself: the surface scan's admin row (dangerous only), or what the deep scan's scripts
// read on the port (its title, Server header), never a port kept from an earlier scan, another port or another address.
func TestZapAjax_WebConsoleReadsWhatThePortSays(t *testing.T) {
	t.Parallel()
	page := WebPage{URL: "https://" + ipA + ":10000/", Host: ipA, IP: netip.MustParseAddr(ipA), Port: 10000}
	for _, c := range []struct {
		name string
		c    Content
		want string
	}{
		{"nothing known", Content{}, ""},
		{"a dangerous admin row", Content{AdminPanels: []AdminRow{{IP: ipA, Port: 10000, Product: "Adminer", Risk: "danger"}}}, "Adminer"},
		{"an admin row to restrict", Content{AdminPanels: []AdminRow{{IP: ipA, Port: 10000, Product: "Grafana", Risk: "warn"}}}, ""},
		{"a row of another port", Content{AdminPanels: []AdminRow{{IP: ipA, Port: 443, Product: "Adminer", Risk: "danger"}}}, ""},
		{"a row of another address", Content{AdminPanels: []AdminRow{{IP: ipB, Port: 10000, Product: "Adminer", Risk: "danger"}}}, ""},
		{"Webmin's Server header", Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "http", Server: "MiniServ/2.021"}}}, "Webmin"},
		{"Portainer's title", Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "https", Title: "Portainer"}}}, "Portainer"},
		{"Grafana's title", Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "https", Title: "Grafana"}}}, ""},
		{"a port kept from an earlier scan", Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "https", Title: "Portainer", LastSeen: "2026-12-01T00:00:00.000Z"}}}, ""},
		{"an ordinary site", Content{Ports: []PortRow{{IP: ipA, Port: 10000, Service: "https", Title: "Acme shop"}}}, ""},
	} {
		if got := webConsole(c.c, page); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
