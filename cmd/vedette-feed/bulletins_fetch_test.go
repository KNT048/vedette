package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// bfServer is a made-up vendor site: the notices feed, release channels and changelogs. It records every
// path asked, in order.
type bfServer struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []string
	// pages maps a path to its content type and body; a missing path answers 404
	pages map[string][2]string
}

func (s *bfServer) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

func (s *bfServer) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = nil
}

func (s *bfServer) set(path, ctype, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pages[path] = [2]string{ctype, strings.ReplaceAll(body, "{base}", s.srv.URL)}
}

func changelogText(ver, day string, lines ...string) string {
	return "What's new in " + ver + " (" + day + "):\n\n" + strings.Join(lines, "\n") + "\n"
}

func newBFServer(t *testing.T) *bfServer {
	t.Helper()
	s := &bfServer{pages: map[string][2]string{}}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.got = append(s.got, r.URL.Path)
		p, ok := s.pages[r.URL.Path]
		s.mu.Unlock()
		if r.Header.Get("User-Agent") != bfUserAgent {
			http.Error(w, "no user agent", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/chunked":
			w.Header().Set("Content-Type", "text/plain")
			for range 3 {
				_, _ = w.Write([]byte(strings.Repeat("x", 100)))
				w.(http.Flusher).Flush()
			}
			return
		case r.URL.Path == "/elsewhere":
			http.Redirect(w, r, "https://elsewhere.invalid/x", http.StatusFound)
			return
		case r.URL.Path == "/ros/6.49/CHANGELOG":
			http.Redirect(w, r, "/files/6.49/CHANGELOG", http.StatusFound)
			return
		case !ok:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", p[0])
		_, _ = w.Write([]byte(p[1]))
	}))
	t.Cleanup(s.srv.Close)
	read := func(name string) string {
		return mustRead(t, filepath.Join("testdata", "bulletins", name))
	}
	s.set("/notices.xml", "text/xml", read("notices.xml"))
	s.set("/ros/STABLE", "text/plain", "7.25.2 1796645366\n")
	s.set("/ros/LONG", "text/plain", "7.24.1 1796645366\n")
	s.set("/ros/SIX", "text/plain", "6.49.1 1796645366\n")
	for ver, day := range map[string]string{"7.25.2": "2026-11-20", "7.25.1": "2026-11-02", "7.25": "2026-10-22", "7.24.1": "2026-10-01",
		"7.24": "2026-09-01", "7.23": "2026-07-01", "7.23.1": "2026-08-01", "6.49.1": "2026-06-01", "6.49": "2026-05-01"} {
		s.set("/ros/"+ver+"/CHANGELOG", "text/plain", changelogText(ver, day, "*) system - improve stability (includes CVE-2026-90031);"))
	}
	// a redirect within the host is followed
	s.set("/files/6.49/CHANGELOG", "text/plain; charset=utf-8", s.pages["/ros/6.49/CHANGELOG"][1])
	// a release whose file is not its changelog (a soft error page): not saved
	s.set("/ros/7.24.1/CHANGELOG", "text/plain", "Not found\n")
	return s
}

// bfSources writes a sources file for the server: a notices feed and release changelogs.
func bfSources(t *testing.T, base string) string {
	t.Helper()
	src := map[string]any{"sources": []map[string]any{
		{"id": "mikrotik-notices", "vendor": "MikroTik",
			"index":     map[string]any{"kind": "rss-full", "url": base + "/notices.xml", "link_prefix": base + "/supportsec/", "since": "2024-01-01"},
			"products":  []map[string]any{{"key": rosKey, "names": []string{"RouterOS", "v7 stable", "v7 long-term", "v7"}, "majors": []string{"6", "7"}, "page_names": []string{"RouterOS"}}},
			"terms_url": base + "/robots.txt", "notice": "made up"},
		{"id": "mikrotik-changelog", "vendor": "MikroTik",
			"index": map[string]any{"kind": "release-changelog", "url": base + "/ros/{version}/CHANGELOG",
				"channels": []string{base + "/ros/STABLE", base + "/ros/LONG", base + "/ros/SIX"},
				"header":   `^What's new in {version} \(([0-9]{4}-[0-9]{2}-[0-9]{2})\):?$`, "lines_since": []string{"7.23", "6.49"}},
			"products":  []map[string]any{{"key": rosKey, "names": []string{"RouterOS"}, "majors": []string{"6", "7"}}},
			"terms_url": base + "/robots.txt", "notice": "made up"},
	}}
	b, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "sources.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeClock is a clock that moves only when the fetcher sleeps; it records each sleep.
type fakeClock struct {
	mu     sync.Mutex
	t      time.Time
	sleeps []time.Duration
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sleeps = append(c.sleeps, d)
	c.t = c.t.Add(d)
	return nil
}

func newFetchRun(s *bfServer, dir string, clock *fakeClock, maxPages int) (*fetchRun, *bytes.Buffer) {
	var out bytes.Buffer
	return &fetchRun{client: fetchClient(s.srv.Client()), now: clock.now, sleep: clock.sleep, gap: time.Second, last: map[string]time.Time{},
		maxPages: maxPages, dir: dir, out: &out}, &out
}

func mustMeta(t *testing.T, path string) pageMeta {
	t.Helper()
	m, err := readMeta(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

func TestBulletinsFetchSavesEachSourcesPages(t *testing.T) {
	t.Parallel()
	s := newBFServer(t)
	srcs, err := loadBulletinSources(bfSources(t, s.srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	clock := &fakeClock{t: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}
	r, out := newFetchRun(s, dir, clock, 40)
	if err := r.run(t.Context(), srcs, ""); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	// the notices feed: each item in the window with the vendor's prefix is a page, its text read from the feed itself
	notice := mustMeta(t, filepath.Join(dir, "mikrotik-notices", "cve-2026-90011.meta.json"))
	if notice.URL != s.srv.URL+"/supportsec/cve-2026-90011/" || notice.Date != "2026-11-03" || notice.FetchedAt != "2026-12-19T08:00:00Z" {
		t.Fatalf("notice meta %+v", notice)
	}
	text := []byte(mustRead(t, filepath.Join(dir, "mikrotik-notices", "cve-2026-90011.txt")))
	if !strings.Contains(string(text), "v7 long-term - fixed, since 7.24.6\n") || !strings.HasPrefix(string(text), "CVE-2026-90011\n") || sha256Hex(text) != notice.SHA256 {
		t.Fatalf("notice text %q", text)
	}
	for _, gone := range []string{"old-notice", "x"} {
		if _, err := os.Stat(filepath.Join(dir, "mikrotik-notices", gone+".meta.json")); err == nil {
			t.Errorf("%s saved: an item before since, or outside the prefix", gone)
		}
	}
	if !strings.Contains(out.String(), "an item that links outside the source") {
		t.Errorf("no note of the foreign item:\n%s", out)
	}

	// the changelogs: each channel's line from its head down, the older lines of lines_since from their first release until one is
	// not found; a file whose header is not its release's is not saved
	var vers []string
	entries, _ := os.ReadDir(filepath.Join(dir, "mikrotik-changelog"))
	for _, e := range entries {
		if v, ok := strings.CutSuffix(e.Name(), ".meta.json"); ok {
			vers = append(vers, v)
		}
	}
	slices.Sort(vers)
	if want := []string{"6.49", "6.49.1", "7.23", "7.23.1", "7.24", "7.25", "7.25.1", "7.25.2"}; !slices.Equal(vers, want) {
		t.Fatalf("changelogs saved %v, want %v", vers, want)
	}
	if m := mustMeta(t, filepath.Join(dir, "mikrotik-changelog", "7.25.1.meta.json")); m.Date != "2026-11-02" || m.URL != s.srv.URL+"/ros/7.25.1/CHANGELOG" {
		t.Fatalf("changelog meta %+v", m)
	}
	if !strings.Contains(out.String(), "7.24.1: the first line is not this release's changelog header") {
		t.Errorf("no note of the changelog that is not one:\n%s", out)
	}

	// one request a second per host: every request after the first waited for the gap
	if len(clock.sleeps) == 0 || slices.ContainsFunc(clock.sleeps, func(d time.Duration) bool { return d <= 0 || d > time.Second }) {
		t.Errorf("sleeps %v", clock.sleeps)
	}

	// a second run asks only the indexes and the one probe that ends an older line: saved pages are not fetched again
	s.reset()
	r, out = newFetchRun(s, dir, clock, 40)
	if err := r.run(t.Context(), srcs, ""); err != nil {
		t.Fatal(err)
	}
	want := []string{"/notices.xml", "/ros/STABLE", "/ros/LONG", "/ros/SIX", "/ros/7.24.1/CHANGELOG", "/ros/7.23.2/CHANGELOG"}
	got := s.asked()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("second run asked %v, want %v\n%s", got, want, out)
	}

	// a vendor's update of a notice in its feed is saved as a changed page
	s.set("/notices.xml", "text/xml", strings.Replace(mustRead(t, "testdata/bulletins/notices.xml"), "since 7.24.6", "since 7.24.7", 1))
	r, out = newFetchRun(s, dir, clock, 40)
	if err := r.run(t.Context(), srcs, "mikrotik-notices"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 changed") {
		t.Fatalf("the changed notice:\n%s", out)
	}
	if m2 := mustMeta(t, filepath.Join(dir, "mikrotik-notices", "cve-2026-90011.meta.json")); m2.SHA256 == notice.SHA256 {
		t.Fatal("the notice's text was not saved again")
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: the test's own fixture
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBulletinsFetchStopsAtTheCap(t *testing.T) {
	t.Parallel()
	s := newBFServer(t)
	srcs, err := loadBulletinSources(bfSources(t, s.srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r, out := newFetchRun(s, dir, &fakeClock{t: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}, 3)
	if err := r.run(t.Context(), srcs, "mikrotik-changelog"); err != nil {
		t.Fatal(err)
	}
	pages := 0
	for _, p := range s.asked() {
		if strings.HasSuffix(p, "/CHANGELOG") {
			pages++
		}
	}
	if pages != 3 || !strings.Contains(out.String(), "stopped at --max-pages") {
		t.Fatalf("%d page requests at a cap of 3:\n%s", pages, out)
	}
}

func TestBulletinsFetchFollowsRedirectsWithinTheHostOnly(t *testing.T) {
	t.Parallel()
	s := newBFServer(t)
	r, _ := newFetchRun(s, t.TempDir(), &fakeClock{t: time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)}, 40)
	body, ctype, status, err := r.get(t.Context(), s.srv.URL+"/ros/6.49/CHANGELOG", bfMaxPageBytes)
	if err != nil || status != http.StatusOK || ctype != "text/plain" || !strings.HasPrefix(string(body), "What's new in 6.49 ") {
		t.Fatalf("same host: %v %d %q %q", err, status, ctype, body)
	}
	if _, _, _, err := r.get(t.Context(), s.srv.URL+"/elsewhere", bfMaxPageBytes); err == nil {
		t.Fatal("a redirect to another host was followed")
	}
	if _, _, _, err := r.get(t.Context(), strings.Replace(s.srv.URL, "https", "http", 1)+"/notices.xml", bfMaxPageBytes); err == nil {
		t.Fatal("an http address was asked")
	}
	if _, _, _, err := r.get(t.Context(), s.srv.URL+"/notices.xml", 100); err == nil || !strings.Contains(err.Error(), "larger than 100 bytes") {
		t.Fatalf("an answer whose length passes the cap was read: %v", err)
	}
	// an answer with no length that runs past the cap
	if _, _, _, err := r.get(t.Context(), s.srv.URL+"/chunked", 100); err == nil || !strings.Contains(err.Error(), "larger than 100 bytes") {
		t.Fatalf("a streamed answer past the cap was read: %v", err)
	}
	if body, _, _, err := r.get(t.Context(), s.srv.URL+"/chunked", 1000); err != nil || len(body) != 300 {
		t.Fatalf("a streamed answer under the cap: %v, %d bytes", err, len(body))
	}
}

func TestBulletinSourcesFileReads(t *testing.T) {
	t.Parallel()
	srcs, err := loadBulletinSources(filepath.Join("..", "..", "content", "catalog", "bulletin-sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, s := range srcs {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{"mikrotik-notices", "mikrotik-changelog", "microsoft-365-apps"}) {
		t.Fatalf("sources %v", ids)
	}
	for _, c := range []struct {
		source, written, key string
	}{
		{"mikrotik-notices", "  routerOS   7.25.1 ", rosKey},
		{"mikrotik-notices", "RouterOS7", ""},
		{"mikrotik-notices", "RouterOS Cloud", ""},
		{"mikrotik-notices", "RouterOS v7", rosKey},
		{"mikrotik-notices", "v7 long-term", rosKey},
		{"mikrotik-notices", "WinBox", ""},
	} {
		i := slices.IndexFunc(srcs, func(s bulletinSource) bool { return s.ID == c.source })
		p, ok := srcs[i].productOf(c.written)
		if ok != (c.key != "") || ok && p.Key != c.key {
			t.Errorf("%s: %q is %q (%v), want %q", c.source, c.written, p.Key, ok, c.key)
		}
	}
}

func TestBulletinSourcesRefuseAFaultySource(t *testing.T) {
	t.Parallel()
	base := `{"id": "s", "vendor": "V", "index": {"kind": "rss-full", "url": "https://a.example/f", "link_prefix": "https://a.example/p/"},
		"products": [{"key": "` + rosKey + `", "names": ["RouterOS"], "majors": ["7"], "page_names": ["RouterOS"]}], "terms_url": "https://a.example/t", "notice": "n"}`
	write := func(src string) string {
		p := filepath.Join(t.TempDir(), "s.json")
		if err := os.WriteFile(p, []byte(`{"sources": [`+src+`]}`), 0o600); err != nil { //nolint:gosec // G703: a file of this test's own directory
			t.Fatal(err)
		}
		return p
	}
	if _, err := loadBulletinSources(write(base)); err != nil {
		t.Fatalf("the base source: %v", err)
	}
	for name, src := range map[string]string{
		"unknown field":   strings.Replace(base, `"vendor"`, `"extra": 1, "vendor"`, 1),
		"http index":      strings.Replace(base, "https://a.example/f", "http://a.example/f", 1),
		"unknown kind":    strings.Replace(base, "rss-full", "html", 1),
		"unknown product": strings.Replace(base, rosKey, "nobody|nothing", 1),
		"key form":        strings.Replace(base, rosKey, "MikroTik|RouterOS", 1),
		"no names":        strings.Replace(base, `["RouterOS"]`, `[]`, 1),
		"bad major":       strings.Replace(base, `["7"]`, `["v7"]`, 1),
		"twice":           base + "," + base,
		"no page names":   strings.Replace(base, `, "page_names": ["RouterOS"]`, "", 1),
		"a release label": strings.Replace(base, `"page_names": ["RouterOS"]`, `"page_names": ["v7"]`, 1),
		"bad id":          strings.Replace(base, `"id": "s"`, `"id": "S s"`, 1),
		"changelog no version": `{"id": "c", "vendor": "V", "index": {"kind": "release-changelog", "url": "https://a.example/CHANGELOG", "channels": ["https://a.example/n"],
			"header": "^{version} \\(([0-9-]+)\\)$"}, "products": [{"key": "` + rosKey + `", "names": ["RouterOS"], "majors": ["7"]}], "terms_url": "https://a.example/t", "notice": "n"}`,
		"changelog two groups": `{"id": "c", "vendor": "V", "index": {"kind": "release-changelog", "url": "https://a.example/{version}", "channels": ["https://a.example/n"],
			"header": "^({version}) \\(([0-9-]+)\\)$"}, "products": [{"key": "` + rosKey + `", "names": ["RouterOS"], "majors": ["7"]}], "terms_url": "https://a.example/t", "notice": "n"}`,
	} {
		if _, err := loadBulletinSources(write(src)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestTokensStandAlone(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, tok string
		want      bool
	}{
		{"fixed, since 7.25.1", "7.25.1", true},
		{"fixed, since 7.25.1.", "7.25.1", true},
		{"fixed, since 7.25.10", "7.25.1", false},
		{"fixed, since 7.25.1.4", "7.25.1", false},
		{"fixed in v7.25.1", "7.25.1", true},
		{"fixed in rev7.25.1", "7.25.1", false},
		{"All 7.25.x releases are affected; fixed in 7.26.2", "7.25", false},
		{"6.49.* is affected", "6.49", false},
		{"7.25.X and later", "7.25", false},
		{"fixed in 7.25.", "7.25", true},
		{"fixed in 7.25. Users should upgrade", "7.25", true},
		{"Upgrade to 7.2.1-69057-11 or above.", "7.2.1-69057-1", false},
		{"Upgrade to 7.2.1-69057-11 or above.", "7.2.1-69057-11", true},
		{"(includes CVE-2026-90031, CVE-2026-90032);", "cve-2026-90031", true},
		{"CVE-2026-900311", "CVE-2026-90031", false},
		{"RouterOSX 7 | Critical", "RouterOS", false},
		{"RouterOS 7 | Critical", "rOUTERos", true},
	} {
		if got := lineHasToken(c.line, c.tok); got != c.want {
			t.Errorf("lineHasToken(%q, %q) = %v", c.line, c.tok, got)
		}
	}
}

func TestBulletinsFetchPrintsNoTerminalControls(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	printFetch(&out, &fetchReport{source: "s", notes: []string{"an item that links outside the source, left out: https://e.example/\r\x1b[2Kfake\u202eevil\u009b"}})
	if got := out.String(); strings.ContainsAny(got, "\r\x1b\u202e\u009b") || !strings.Contains(got, "https://e.example/ [2Kfake evil") {
		t.Fatalf("%q", got)
	}
	out.Reset()
	printFetch(&out, &fetchReport{source: "s", failed: "the feed does not read: \x1b]0;title\x07"})
	if strings.ContainsAny(out.String(), "\x1b\x07") {
		t.Fatalf("%q", out.String())
	}
}

func TestBuiltInSourcesAreTheFile(t *testing.T) {
	t.Parallel()
	built, err := loadBulletinSources("")
	if err != nil {
		t.Fatal(err)
	}
	file, err := loadBulletinSources(filepath.Join("..", "..", "content", "catalog", "bulletin-sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(built)
	b2, _ := json.Marshal(file)
	if !bytes.Equal(b1, b2) || len(built) == 0 {
		t.Fatal("the built-in sources are not the file's")
	}
}
