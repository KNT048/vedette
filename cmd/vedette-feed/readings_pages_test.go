package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/cvereadings"
)

func pointer(cve, by, text, stated string) cvereadings.Record {
	return cvereadings.Record{CVE: cve, Assigner: by, Published: "2026-12-01", Reason: cvereadings.ReasonNoVersion, Text: text,
		Affected: []cvereadings.Stated{{Vendor: by, Product: "Widget", Versions: []cvereadings.StatedVersion{{Version: stated, Status: "affected"}}}}}
}

// Which page a record is read from: only one the record gives, never a refused site, a PDF or a page anyone writes on.
func TestPageOf(t *testing.T) {
	t.Parallel()
	ref := func(u string, tags ...string) cvereadings.Reference {
		return cvereadings.Reference{URL: u, Advisory: slices.Contains(tags, "vendor-advisory")}
	}
	xen := pointer("CVE-2026-1", "xen", "A flaw.", "consult Xen advisory XSA-479")
	cases := []struct {
		rec      cvereadings.Record
		refs     []cvereadings.Reference
		url, why string
		points   bool
	}{
		{xen, []cvereadings.Reference{ref("https://github.com/x/y/issues/1"), ref("https://xenbits.xenproject.org/xsa/advisory-479.html")},
			"https://xenbits.xenproject.org/xsa/advisory-479.html", "", true},
		{pointer("CVE-2026-2", "acme", "A flaw.", "See references"), []cvereadings.Reference{ref("https://other.example.net/a"),
			ref("https://acme.example.com/advisory#top", "vendor-advisory")}, "https://acme.example.com/advisory", "", true},
		{pointer("CVE-2026-3", "intel", "A flaw.", "See references"), []cvereadings.Reference{ref("https://intel.com/content/sa-1.html")}, "", pageRefused + " (intel.com)", true},
		{pointer("CVE-2026-4", "hik", "A flaw.", "https://www.hik.example.com/note.pdf"), nil, "", pagePDF, true},
		{pointer("CVE-2026-5", "acme", "A flaw.", "See references"), []cvereadings.Reference{ref("http://acme.example.com/a")}, "", pageNoAddress, true},
		{pointer("CVE-2026-6", "synology", "A flaw.", "see references"), []cvereadings.Reference{ref("https://www.synology.com/sa")}, "", pageRefused + " (synology.com)", true},
		// no version anywhere: only the maker's own advisory, tagged by the CNA
		{pointer("CVE-2026-7", "acme", "A flaw.", "n/a"), []cvereadings.Reference{ref("https://www.acme.com/sa", "vendor-advisory")}, "https://www.acme.com/sa", "", true},
		{pointer("CVE-2026-8", "acme", "A flaw.", "n/a"), []cvereadings.Reference{ref("https://blog.example.net/sa", "vendor-advisory")}, "", "", false},
		{pointer("CVE-2026-9", "acme", "A flaw.", "n/a"), []cvereadings.Reference{ref("https://www.acme.com/sa")}, "", "", false},
		{pointer("CVE-2026-10", "acme", "Before 2.0.", "n/a"), []cvereadings.Reference{ref("https://www.acme.com/sa", "vendor-advisory")}, "", "", false},
	}
	for _, c := range cases {
		c.rec.References = c.refs
		u, why, ok := pageOf(c.rec)
		if u != c.url || why != c.why || ok != c.points {
			t.Errorf("%s: %q %q %v", c.rec.CVE, u, why, ok)
		}
	}
}

// A version is kept only with a line of the page that holds it and stands with its product, on a page that speaks of the CVE.
func TestPageScreen(t *testing.T) {
	t.Parallel()
	page := "Security advisory\nCVE-2026-1000\nProducts\nAcme Rooms Client before 6.6.0 is affected\nAcme Meeting SDK before 7.1.0 is affected\n" +
		"Flasher tool: 6.76.00 is the fixed version of the Flasher tool"
	rec := pointer("CVE-2026-1000", "acme", "A flaw.", "See references")
	v := func(until, quote string) rdRange { return rdRange{Until: until, Quote: quote} }
	all := []rdProduct{
		{Vendor: "Acme", Product: "Rooms Client", Part: "a", Versions: []rdRange{v("6.6.0", "Acme Rooms Client before 6.6.0 is affected"),
			v("7.1.0", "Acme Meeting SDK before 7.1.0 is affected")}},
		{Vendor: "Acme", Product: "Meeting SDK", Part: "a", Versions: []rdRange{v("7.1.0", "Acme Meeting SDK before 7.1.0 is affected"),
			v("6.6.0", "Meeting SDK before 6.6.0"), v("7.1.0", "Acme Rooms Client before 6.6.0 is affected")}},
	}
	c := newRDChecker(map[string]bool{"roomsclient": true, "meetingsdk": true})
	kept, passed := c.pageScreen(rec, "Advisory", page, all, all)
	if got := entries(c.quiet(chkReader).build(rec, passed)); got != "Acme/Rooms Client: 0<6.6.0; Acme/Meeting SDK: 0<7.1.0" {
		t.Errorf("got %q (%v)", got, c.count)
	}
	for _, name := range []string{chkNearby, chkQuote, chkQuoted} {
		if c.count[name] == 0 {
			t.Errorf("%s was not counted: %v", name, c.count)
		}
	}
	if len(kept) != 2 || kept[1].Versions[1].Quote != "" {
		t.Errorf("a quote that is not on the page was kept: %+v", kept)
	}
	other := pointer("CVE-2026-2000", "acme", "A flaw.", "See references")
	if _, passed := c.pageScreen(other, "Advisory", page, all, all); passed != nil || c.count[chkOtherCVE] != 1 {
		t.Errorf("a page that does not name the CVE: %v", passed)
	}
}

// The releases a page lists under its solution are the fixes, whatever the answer calls them.
func TestPageScreen_AListOfFixes(t *testing.T) {
	t.Parallel()
	rec := pointer("CVE-2026-1000", "insyde", "A flaw.", "See references")
	page := "CVE-2026-1000\nThe firmware is vulnerable.\nSolution Information\nKernel 5.4: Version 05.48.17"
	one := []rdProduct{{Vendor: "Insyde", Product: "Kernel", Part: "o",
		Versions: []rdRange{{From: "05.48.17", Until: "05.48.17", UntilIncluded: true, Quote: "Kernel 5.4: Version 05.48.17"}}}}
	c := newRDChecker(nil)
	_, passed := c.pageScreen(rec, "SA", page, one, one)
	if len(passed) != 1 || passed[0].Versions[0].From != "" || passed[0].Versions[0].UntilIncluded || c.count[chkFixIncluded] != 1 {
		t.Errorf("%+v %v", passed, c.count)
	}
	page = "CVE-2026-1000\nOnly systems running Kernel 05.48.17 are vulnerable."
	one[0].Versions[0].Quote = "Only systems running Kernel 05.48.17 are vulnerable."
	if _, passed = c.pageScreen(rec, "SA", page, one, one); len(passed) != 1 || !passed[0].Versions[0].UntilIncluded {
		t.Errorf("an affected release: %+v", passed)
	}
}

func TestPageDue(t *testing.T) {
	t.Parallel()
	e := func(p rdPage) rdEntry { p.URL = "u"; return rdEntry{Hash: "h", Prompt: pagePrompt, Page: &p} }
	read := rdPage{First: "2026-12-01", Last: "2026-12-01"}
	for _, c := range []struct {
		name  string
		e     rdEntry
		known bool
		day   string
		want  bool
	}{
		{"new", rdEntry{}, false, "2026-12-01", true},
		{"before day 7", e(read), true, "2026-12-07", false},
		{"day 7", e(read), true, "2026-12-08", true},
		{"between", e(rdPage{First: "2026-12-01", Last: "2026-12-08", Looks: 1}), true, "2026-12-20", false},
		{"day 30", e(rdPage{First: "2026-12-01", Last: "2026-12-08", Looks: 1}), true, "2026-12-31", true},
		{"no more", e(rdPage{First: "2026-12-01", Last: "2026-12-31", Looks: 2}), true, "2027-12-01", false},
		{"failed, next day", e(rdPage{Fails: 1, Last: "2026-12-01"}), true, "2026-12-02", true},
		{"failed, same day", e(rdPage{Fails: 1, Last: "2026-12-01"}), true, "2026-12-01", false},
		{"failed four times", e(rdPage{Fails: 4, Last: "2026-12-04"}), true, "2026-12-09", false},
	} {
		if got := pageDueOn(c.e, c.known, "h", "u", c.day); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if !pageDueOn(e(read), true, "changed", "u", "2026-12-02") {
		t.Error("a changed record")
	}
}

type pageSite struct {
	asked []string
}

func (s *pageSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.asked = append(s.asked, r.URL.Path)
	w.Header().Set("Content-Type", "text/html")
	filler := strings.Repeat("<p>Security matters to us and we thank the reporters.</p>", 8)
	switch r.URL.Path {
	case "/robots.txt":
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /private/\n")
	case "/advisory":
		_, _ = io.WriteString(w, "<html><title>Advisory</title><p>CVE-2026-0001 CVE-2026-0002</p><table><tr><td>Widget before 2.0 is affected</td></tr></table>"+filler)
	case "/script":
		_, _ = io.WriteString(w, "<html><title>App</title><div id=root></div>")
	case "/moved":
		http.Redirect(w, r, "/private/page", http.StatusFound)
	case "/file":
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = io.WriteString(w, "%PDF-1.7")
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func testFetcher(srv *httptest.Server) *pageFetcher {
	f := newPageFetcher(srv.Client().Transport)
	f.check, f.gap = func(string) string { return "" }, 0
	return f
}

func TestPageFetcher(t *testing.T) {
	t.Parallel()
	site := &pageSite{}
	srv := httptest.NewTLSServer(site)
	t.Cleanup(srv.Close)
	f := testFetcher(srv)
	for path, want := range map[string]string{"/advisory": "", "/script": pageNeedsJS, "/private/page": pageRobots, "/moved": pageMoved,
		"/file": pageIsPDF, "/gone": pageFailed} {
		if _, _, why := f.read(context.Background(), srv.URL+path); why != want {
			t.Errorf("%s: %q, want %q", path, why, want)
		}
	}
	if slices.Contains(site.asked, "/private/page") {
		t.Error("asked for a page robots.txt disallows")
	}
	// the guard of the real client refuses an address that is not public
	guarded := newPageFetcher(nil)
	guarded.check = f.check
	if _, _, why := guarded.read(context.Background(), srv.URL+"/advisory"); why == "" {
		t.Error("read a loopback address")
	}
}

// pageModel answers a page's records with the one line of its table.
type pageModel struct{ calls int }

func (m *pageModel) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	m.calls++
	var answer pageAnswer
	for _, cve := range []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-9999"} {
		answer.Records = append(answer.Records, struct {
			CVE      string      `json:"cve"`
			Products []rdProduct `json:"products"`
		}{cve, []rdProduct{{Vendor: "", Product: "Widget", Part: "a", Versions: []rdRange{{Until: "2.0", Quote: "Widget before 2.0 is affected"}}}}})
	}
	text, _ := json.Marshal(answer)
	body, _ := json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": string(text)}}, "stop_reason": "end_turn",
		"usage": map[string]int{"input_tokens": 1000, "output_tokens": 200}})
	_, _ = w.Write(body)
}

// A page is fetched once for the records that name it, asked about once, published with its address, and nothing of it is kept but
// the quotes; a second run asks nothing.
func TestReadings_Pages(t *testing.T) {
	site := &pageSite{}
	srv := httptest.NewTLSServer(site)
	t.Cleanup(srv.Close)
	model := &pageModel{}
	api := httptest.NewServer(model)
	t.Cleanup(api.Close)
	oldAPI, oldPages := rdAPIBase, newPages
	rdAPIBase = api.URL
	t.Cleanup(func() { rdAPIBase, newPages = oldAPI, oldPages })

	d := t.TempDir()
	w := &readingWorld{t: t, dir: d, base: filepath.Join(d, "base"), state: filepath.Join(d, "state"), unread: filepath.Join(d, "unread.jsonl"), model: &readingModel{t: t, busy: map[string]bool{}}}
	_ = os.MkdirAll(w.base, 0o750)
	// the test server's address is no maker's site and is on an odd port: a record that points elsewhere takes its reference
	page := "https://pages.widget.example/advisory"
	newPages = func() *pageFetcher {
		f := testFetcher(srv)
		transport := srv.Client().Transport.(*http.Transport).Clone()
		transport.DialTLSContext = nil
		transport.DialContext = dialTo(srv.Listener.Addr().String())
		transport.TLSClientConfig.InsecureSkipVerify = true
		f.client.Transport, f.robotsClient.Transport = transport, transport
		return f
	}
	var listed []cvereadings.Record
	for _, cve := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		r := pointer(cve, "widget", "A flaw.", "See references")
		r.References = []cvereadings.Reference{{URL: page}}
		listed = append(listed, r)
	}
	w.list(listed...)
	report, _ := w.run()
	f, ok, err := readBaseReadings(w.out)
	if err != nil || !ok || len(f.Readings) != 2 || f.Readings[0].Page != page || f.Readings[0].Affected[0].Versions[0].LessThan != "2.0" {
		t.Fatalf("readings %+v %v\n%s", f.Readings, err, report)
	}
	fetched := len(site.asked)
	if model.calls != 1 || fetched != 2 { // robots.txt and the page
		t.Errorf("%d calls, fetched %v", model.calls, site.asked)
	}
	l := ledger{}
	if _, err := l.readFile(filepath.Join(w.out, cvereadings.LedgerFile)); err != nil {
		t.Fatal(err)
	}
	for _, e := range l {
		data, _ := json.Marshal(e)
		if strings.Contains(string(data), "thank the reporters") || e.Page == nil || e.Page.URL != page || e.Page.TextHash == "" {
			t.Errorf("ledger: %s", data)
		}
	}
	w.publish()
	if report, _ = w.run(); model.calls != 1 || len(site.asked) != fetched || !strings.Contains(report, "Nothing changed") {
		t.Errorf("asked again: %d calls\n%s", model.calls, report)
	}
}

func dialTo(address string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
}
