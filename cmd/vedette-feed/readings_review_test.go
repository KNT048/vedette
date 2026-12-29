package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cvereadings"
)

// A paid answer stays until a better one replaces it: a page that fails or says nothing after its record changed, and a refusal
// about a changed text, take no reading away; a record that leaves the list and comes back is not asked again.
func TestReadings_APaidReadingStays(t *testing.T) {
	mode := "ok"
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		filler := strings.Repeat("<p>Security matters to us and we thank the reporters.</p>", 8)
		switch {
		case r.URL.Path == "/robots.txt":
			w.WriteHeader(http.StatusNotFound)
		case mode == "down":
			w.WriteHeader(http.StatusServiceUnavailable)
		case mode == "moved":
			_, _ = io.WriteString(w, "<title>Gone</title><p>This advisory has moved. See version 9.9 of our portal.</p>"+filler)
		default:
			_, _ = io.WriteString(w, "<title>Advisory</title><p>CVE-2026-0001</p><p>Widget before 2.0 is affected</p>"+filler)
		}
	})
	srv := httptest.NewTLSServer(site)
	t.Cleanup(srv.Close)
	model := &pageModel{}
	api := httptest.NewServer(model)
	t.Cleanup(api.Close)
	oldAPI, oldPages := rdAPIBase, newPages
	rdAPIBase = api.URL
	t.Cleanup(func() { rdAPIBase, newPages = oldAPI, oldPages })
	newPages = func() *pageFetcher {
		f := testFetcher(srv)
		transport := srv.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = dialTo(srv.Listener.Addr().String())
		transport.TLSClientConfig.InsecureSkipVerify = true
		f.client.Transport, f.robotsClient.Transport = transport, transport
		return f
	}
	d := t.TempDir()
	w := &readingWorld{t: t, dir: d, base: filepath.Join(d, "base"), state: filepath.Join(d, "state"), unread: filepath.Join(d, "unread.jsonl")}
	w.model = &readingModel{t: t, busy: map[string]bool{}}
	_ = os.MkdirAll(w.base, 0o750)
	rec := pointer("CVE-2026-0001", "widget", "A flaw.", "See references")
	rec.References = []cvereadings.Reference{{URL: "https://pages.widget.example/advisory"}}
	w.list(rec)
	w.run()
	if got := w.published(); len(got) != 1 {
		t.Fatalf("no reading to start with: %v", got)
	}
	w.publish()
	for i, m := range []string{"down", "moved"} {
		mode = m
		rec.Title = strings.Repeat("edited ", i+1)
		w.list(rec)
		report, _ := w.run()
		f, ok, err := readBaseReadings(w.out)
		if ok && (err != nil || len(f.Readings) != 1) {
			t.Fatalf("%s: the reading is gone\n%s", m, report)
		}
		if ok {
			w.publish()
		}
		l := ledger{}
		if _, err := l.readFile(filepath.Join(w.base, cvereadings.LedgerFile)); err != nil {
			t.Fatal(err)
		}
		if e := l[rec.CVE+pageKey]; len(e.Page.Passed) != 1 {
			t.Fatalf("%s: the paid answer is gone from the ledger: %+v\n%s", m, e.Page, report)
		}
	}
}

func TestReadings_ARefusalTakesNoTextReadingAway(t *testing.T) {
	w := newReadingWorld(t)
	rec := unreadRecord(1, "2026-12-01", "Widgetone before 2.0.")
	other := unreadRecord(2, "2026-12-01", "Widgettwo before 2.0.")
	w.list(rec, other)
	w.run()
	w.publish()
	rec.Text = "Widgetone before 2.0, decline." // the model refuses the edited record
	w.list(rec, other)
	report, asked := w.run()
	if !slices.Equal(asked, []string{rec.CVE}) {
		t.Fatalf("asked %v", asked)
	}
	l := ledger{}
	if _, err := l.readFile(filepath.Join(w.state, rdStateLedger)); err != nil {
		t.Fatal(err)
	}
	if f, ok, _ := readBaseReadings(w.out); ok && len(f.Readings) != 2 || !strings.Contains(l[rec.CVE].Answer, "Widgetone") {
		t.Fatalf("the reading is gone: %s", report)
	}
	// the record leaves the list and comes back: nothing is asked
	w.list(other)
	w.run()
	w.list(rec, other)
	if _, asked = w.run(); len(asked) != 0 {
		t.Errorf("asked %v", asked)
	}
}

// One request the API refuses is noted for its record and the others are asked; several in a row, or a refused key, stop the run.
func TestReadings_ARefusedRequest(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		bad    func(body string) bool
		asked  int
		noted  bool
	}{
		{"one", http.StatusBadRequest, func(b string) bool { return strings.Contains(b, "Widget3 ") }, 20, true},
		{"all", http.StatusBadRequest, func(string) bool { return true }, rdRefusals, false},
		{"the key", http.StatusUnauthorized, func(string) bool { return true }, 1, false},
		{"no credit", http.StatusPaymentRequired, func(string) bool { return true }, 1, false},
		{"no model", http.StatusNotFound, func(string) bool { return true }, 1, false},
	} {
		calls := 0
		answers := &readingModel{t: t, busy: map[string]bool{}}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			calls++
			if c.bad(string(body)) {
				w.WriteHeader(c.status)
				return
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			answers.ServeHTTP(w, r)
		}))
		w := newReadingWorld(t)
		rdAPIBase = srv.URL
		var records []cvereadings.Record
		for i := range 20 {
			records = append(records, unreadRecord(1000+i, "2026-12-01", "Widget"+string(rune('0'+i%10))+string(rune('a'+i))+" before 2.0."))
		}
		records[3].Text = "Widget3 before 2.0."
		w.list(records...)
		rep, _ := w.run("--calls", "1")
		l := ledger{}
		_, _ = l.readFile(filepath.Join(w.state, rdStateLedger))
		noted := false
		for _, e := range l {
			noted = noted || e.Stop == stopRefused
		}
		if calls != c.asked || noted != c.noted {
			t.Errorf("%s: %d calls, noted %v\n%s", c.name, calls, noted, rep)
		}
		srv.Close()
	}
}

// An account that runs out during a run marks no record, whatever status says so.
func TestReadings_TheAccountFailsDuringARun(t *testing.T) {
	for _, status := range []int{http.StatusPaymentRequired, http.StatusBadRequest} {
		calls := 0
		answers := &readingModel{t: t, busy: map[string]bool{}}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls++; calls > 5 {
				w.WriteHeader(status)
				return
			}
			answers.ServeHTTP(w, r)
		}))
		w := newReadingWorld(t)
		rdAPIBase = srv.URL
		var records []cvereadings.Record
		for i := range 20 {
			records = append(records, unreadRecord(1000+i, "2026-12-01", "Widget"+strconv.Itoa(i)+"x before 2.0."))
		}
		w.list(records...)
		w.run("--calls", "8")
		l := ledger{}
		_, _ = l.readFile(filepath.Join(w.state, rdStateLedger))
		for _, e := range l {
			if e.Stop == stopRefused {
				t.Errorf("%d: %s is noted as refused", status, e.CVE)
			}
		}
		srv.Close()
	}
}

// A refused record is asked again on later days, three times, then only when its text changes.
func TestEntry_ARefusedRequestIsAskedAgain(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for refusals, days := range map[int]int{1: 1, 2: 7, 3: 30} {
		e := rdEntry{Day: day.Format(time.DateOnly), Refusals: refusals}
		if e.refusedDue(day.AddDate(0, 0, days-1)) || !e.refusedDue(day.AddDate(0, 0, days)) {
			t.Errorf("after refusal %d: not asked again %d days later", refusals, days)
		}
	}
	for _, refusals := range []int{0, 4} {
		if (rdEntry{Day: "2026-12-01", Refusals: refusals}).refusedDue(day.AddDate(1, 0, 0)) {
			t.Errorf("%d refusals: asked again", refusals)
		}
	}
}

// [8]: only a list of fixes makes a release the fix.
func TestUnderFix(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, text, quote string
		want              bool
	}{
		{"a table with both columns", "Product | Affected Versions | Fixed Version\nWidget Agent | 7.1.0 | 7.1.1", "widget agent | 7.1.0 | 7.1.1", false},
		{"prose that asks to upgrade", "Please upgrade as soon as possible. This issue affects Widget Agent 7.1.0.", "widget agent 7.1.0", false},
		{"prose before the line", "Please upgrade as soon as possible, and read the whole of this long notice before you do anything else.\nWidget Agent 7.1.0", "widget agent 7.1.0", false},
		{"a heading", "The firmware is vulnerable.\nSolution Information\nKernel 5.4: Version 05.48.17", "kernel 5.4: version 05.48.17", true},
		{"the line itself", "It was fixed in the kernel: 05.17.03", "it was fixed in the kernel: 05.17.03", true},
	} {
		if got := underFix(c.text, c.quote); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// [8] through the screen: the affected release of a table with both columns, and of prose that asks to upgrade, stays itself.
func TestPageScreen_AnAffectedReleaseIsNeverWidened(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ page, quote string }{
		"a table": {"CVE-2026-1000\nProduct | Affected Versions | Fixed Version\nWidget Agent | 7.1.0 | 7.1.1", "Widget Agent | 7.1.0 | 7.1.1"},
		"prose":   {"CVE-2026-1000\nPlease upgrade as soon as possible. This issue affects Widget Agent 7.1.0.", "This issue affects Widget Agent 7.1.0."},
	} {
		rec := pointer("CVE-2026-1000", "acme", "A flaw.", "See references")
		one := []rdProduct{{Vendor: "Acme", Product: "Widget Agent", Part: "a",
			Versions: []rdRange{{From: "7.1.0", Until: "7.1.0", UntilIncluded: true, Quote: c.quote}}}}
		ck := newRDChecker(nil)
		_, passed := ck.pageScreen(rec, "Advisory", c.page, one, one)
		if got := entries(ck.quiet(chkReader).build(rec, passed)); got != "Acme/Widget Agent: 7.1.0" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// [9]: a fix for one system is no fix of another's line.
func TestReadingsLineStartsPerSystem(t *testing.T) {
	t.Parallel()
	answer := answerOf(product("Acme", "Meeting Client", before("5.10.1"), before("5.10.0")))
	for name, rec := range map[string]cvereadings.Record{
		"the text": {Text: "Acme Meeting Client before 5.10.1 on Windows and before 5.10.0 on macOS."},
		"the platforms": {Text: "Acme Meeting Client before 5.10.1 and 5.10.0.", Affected: []cvereadings.Stated{
			{Vendor: "Acme", Product: "Meeting Client", Platforms: []string{"Windows"}, Versions: []cvereadings.StatedVersion{{Version: "before 5.10.1"}}},
			{Vendor: "Acme", Product: "Meeting Client", Platforms: []string{"macOS"}, Versions: []cvereadings.StatedVersion{{Version: "before 5.10.0"}}}}},
	} {
		rec.CVE, rec.Published = "CVE-2026-1000", "2026-12-01"
		c := newRDChecker(nil)
		got := c.check(rec, answer)
		var all []string
		for _, a := range got {
			all = append(all, strings.Join(a.Systems, "+")+" "+entries([]cvereadings.Affected{a}))
		}
		slices.Sort(all)
		want := []string{"macos Acme/Meeting Client: 0<5.10.0", "windows Acme/Meeting Client: 0<5.10.1"}
		if !slices.Equal(all, want) {
			t.Errorf("%s: %q (%v)", name, all, c.count)
		}
	}
}
