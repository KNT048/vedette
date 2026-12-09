package surface

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The readers of WordPress files take what a site sends as untrusted text: they say a component is installed only on the shape of
// its own file, never on a page that answers every path (a soft 404), and every version they return passes versionRE. The files
// under testdata/wp are written for these tests in the shape of the real ones.

func wpFile(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "wp", name)) //nolint:gosec // a fixed test file of this package
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReadReadme(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, file, ctype string
		status            int
		body              string
		want              fileShape
		stable, changelog string
	}{
		{name: "stable tag", file: "readme-stable.txt", status: 200, ctype: "text/plain", want: shapeFile, stable: "6.0", changelog: "6.0"},
		{name: "changelog newer than the stable tag", file: "readme-changelog-newer.txt", status: 200, ctype: "text/plain; charset=utf-8",
			want: shapeFile, stable: "3.3.17", changelog: "3.3.26"},
		{name: "trunk", file: "readme-trunk.txt", status: 200, want: shapeFile, stable: "", changelog: "1.6.1"},
		{name: "a title and no header", file: "readme-header-only.txt", status: 200, ctype: "text/plain", want: shapeStart},
		{name: "soft 404 page", file: "soft404.html", status: 200, ctype: "text/html; charset=UTF-8", want: shapeOther},
		{name: "soft 404 page sent as text", file: "soft404.html", status: 200, ctype: "text/plain", want: shapeOther},
		{name: "a readme sent as HTML", file: "readme-stable.txt", status: 200, ctype: "text/html", want: shapeOther},
		{name: "plain text of another shape", status: 200, ctype: "text/plain", body: "Not Found\n", want: shapeOther},
		{name: "not found", file: "readme-stable.txt", status: 404, ctype: "text/plain", want: shapeOther},
		{name: "redirect", status: 302, want: shapeOther},
		{name: "forbidden", status: 403, ctype: "text/plain", file: "readme-stable.txt", want: shapeOther},
		{name: "server error", status: 500, want: shapeOther},
		{name: "a hostile stable tag", status: 200, body: "=== X ===\nStable tag: 1.0;<script>\n", want: shapeFile},
		{name: "requires at least only", status: 200, body: "=== X ===\nRequires at least: 5.0\n\n== Changelog ==\n= v2.0.1 =\n", want: shapeFile,
			changelog: "2.0.1"},
		{name: "a v before the stable tag", status: 200, body: "=== X ===\r\nStable tag: v4.2\r\n", want: shapeFile, stable: "4.2"},
	} {
		body := []byte(c.body)
		if c.file != "" {
			body = wpFile(t, c.file)
		}
		got, stable, changelog := readReadme(c.status, c.ctype, body)
		if got != c.want || stable != c.stable || changelog != c.changelog {
			t.Errorf("%s: got %v %q %q, want %v %q %q", c.name, got, stable, changelog, c.want, c.stable, c.changelog)
		}
	}
}

// The first release of a changelog is read only from a line that heads a release, its version right after the mark; a line that
// names a version further on, or a date, is not one.
func TestFirstRelease(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ line, want string }{
		{"= 1.2.3 =", "1.2.3"},
		{"= 1.2.3 - 2024-01-15 =", "1.2.3"},
		{"== 4.0.1 ==", "4.0.1"},
		{"= Version 1.6.1 - 05 May 2022 =", "1.6.1"},
		{"#### 2.5.0", "2.5.0"},
		{"## [3.1.4] - 2024-02-01", "3.1.4"},
		{"**5.2.1**", "5.2.1"},
		{"**5.2.1 - 2024-01-15**", "5.2.1"},
		{"* 1.0.7", "1.0.7"},
		{"* 1.0.7 - Security fix", "1.0.7"},
		{"Version 7.3.2", "7.3.2"},
		{"v2.0.4", "2.0.4"},
		{"6.0.2 - 2024-03-01", "6.0.2"},
		{"6.0.2 – 2024-03-01", "6.0.2"},
		{"6.0.2 (2024-03-01)", "6.0.2"},
		{"**Note:** requires PHP 7.4", ""},
		{"Various fixes for 6.4.1", ""},
		{"* Various fixes for 6.4.1", ""},
		{"* 6.4 compatibility", ""},
		{"2024.01.15 - something", ""},
		{"= 2024.01.15 =", ""},
		{"Tested with WordPress 6.4.2.", ""},
	} {
		lines := []string{"=== X ===", "== Changelog ==", c.line, "= 0.9 =", "== Upgrade Notice =="}
		want := c.want
		if want == "" {
			want = "0.9" // the line was passed over: the release after it is the first
		}
		if got := firstRelease(lines); got != want {
			t.Errorf("%q: %q, want %q", c.line, got, want)
		}
	}
	if got := firstRelease([]string{"== Changelog ==", "* Fixes for 6.4.1", "== Upgrade Notice ==", "= 9.9 ="}); got != "" {
		t.Errorf("a release after the next section: %q", got)
	}
}

func TestReadStyle(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, file, ctype string
		status            int
		body              string
		want              fileShape
		version           string
	}{
		{name: "theme header", file: "style.css", status: 200, ctype: "text/css", want: shapeFile, version: "1.5"},
		{name: "charset first", status: 200, body: "@charset \"UTF-8\";\n/*\nTheme Name: X\nVersion: 2.0.3\n*/\n", want: shapeFile, version: "2.0.3"},
		{name: "no version", status: 200, body: "/*\nTheme Name: X\n*/\n", want: shapeFile},
		{name: "a stylesheet that is no theme", status: 200, ctype: "text/css", body: "body{color:red}\n/* Theme Name: X */", want: shapeOther},
		{name: "unterminated comment", status: 200, body: "/*\nTheme Name: X\nVersion: 1.0\n", want: shapeOther},
		{name: "soft 404 page", file: "soft404.html", status: 200, ctype: "text/html", want: shapeOther},
		{name: "not found", status: 404, want: shapeOther},
		{name: "forbidden", status: 403, file: "style.css", want: shapeOther},
		{name: "server error", status: 502, want: shapeOther},
		{name: "a hostile version", status: 200, body: "/*\nTheme Name: X\nVersion: 1.0 <b>\n*/", want: shapeFile},
	} {
		body := []byte(c.body)
		if c.file != "" {
			body = wpFile(t, c.file)
		}
		got, version := readStyle(c.status, c.ctype, body)
		if got != c.want || version != c.version {
			t.Errorf("%s: got %v %q, want %v %q", c.name, got, version, c.want, c.version)
		}
	}
}

// What an answer for a component's file says: 404 and 410 are absent, the file's own shape installed, 401 and 403 denied, an answer
// like the site's own to a missing file absent, anything else unreadable (never absent).
func TestJudge(t *testing.T) {
	t.Parallel()
	page404 := &missAnswer{status: 404}
	soft := &missAnswer{status: 200, html: true}
	home := &missAnswer{status: 301, html: true, to: "https://acme.example/"}
	shaped := &missAnswer{status: 200, shaped: true}
	for _, c := range []struct {
		name   string
		kind   string
		status int
		html   bool
		to     string
		shape  fileShape
		miss   *missAnswer
		want   readOutcome
	}{
		{"404", "plugin", 404, true, "", shapeOther, soft, outcomeAbsent},
		{"410, no baseline", "plugin", 410, false, "", shapeOther, nil, outcomeAbsent},
		{"the file", "plugin", 200, false, "", shapeFile, page404, outcomeInstalled},
		{"the file on a site that answers every 200 page", "theme", 200, false, "", shapeFile, soft, outcomeInstalled},
		{"a title with no header", "plugin", 200, false, "", shapeStart, page404, outcomeUnreadable},
		{"403", "plugin", 403, true, "", shapeOther, page404, outcomeDenied},
		{"403 where every miss is 403", "plugin", 403, true, "", shapeOther, &missAnswer{status: 403, html: true}, outcomeDenied},
		{"401", "theme", 401, false, "", shapeOther, nil, outcomeDenied},
		{"406 (a firewall rule)", "plugin", 406, true, "", shapeOther, page404, outcomeUnreadable},
		{"a redirect home while misses are 404", "plugin", 301, true, "https://acme.example/", shapeOther, page404, outcomeUnreadable},
		{"a redirect home like every miss", "plugin", 301, true, "https://acme.example/", shapeOther, home, outcomeAbsent},
		{"a redirect elsewhere than misses go", "plugin", 301, true, "https://acme.example/login", shapeOther, home, outcomeUnreadable},
		{"a redirect with no place", "plugin", 301, true, "", shapeOther, &missAnswer{status: 301}, outcomeUnreadable},
		{"a page like every miss", "plugin", 200, true, "", shapeOther, soft, outcomeAbsent},
		{"a page where misses are 404", "plugin", 200, true, "", shapeOther, page404, outcomeUnreadable},
		{"a page and no baseline", "plugin", 200, true, "", shapeOther, nil, outcomeUnreadable},
		{"text where misses are pages", "plugin", 200, false, "", shapeOther, soft, outcomeUnreadable},
		{"a server error like every miss", "plugin", 500, true, "", shapeOther, &missAnswer{status: 500, html: true}, outcomeUnreadable},
		{"a bad gateway like every miss", "plugin", 502, false, "", shapeOther, &missAnswer{status: 502}, outcomeUnreadable},
		{"a firewall rule's 406 like every miss", "plugin", 406, true, "", shapeOther, &missAnswer{status: 406, html: true}, outcomeUnreadable},
		{"text like every miss", "plugin", 200, false, "", shapeOther, &missAnswer{status: 200}, outcomeAbsent},
		{"a server error", "plugin", 500, true, "", shapeOther, page404, outcomeUnreadable},
		{"a readme where every miss is one", "plugin", 200, false, "", shapeFile, shaped, outcomeUnreadable},
		{"a theme where every readme miss is one", "theme", 200, false, "", shapeFile, shaped, outcomeInstalled},
	} {
		if got := judge(c.kind, c.status, c.html, c.to, c.shape, c.miss); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if got := redirectTo("http://acme.example/wp-content/plugins/x/readme.txt", "/?p=404"); got != "http://acme.example/" {
		t.Errorf("redirectTo %q", got)
	}
}

// The home page of a WordPress site: what tells it, its version, and the plugins and themes it links to on its own site with the
// ?ver= of their assets (evidence only).
func TestWordPressPage(t *testing.T) {
	t.Parallel()
	shop := origin{"https", "shop.example", 443}
	home := string(wpFile(t, "home.html"))
	if !isWordPress(shop, 200, http.Header{}, home) {
		t.Fatal("the home page is not taken for WordPress")
	}
	if isWordPress(shop, 404, http.Header{}, home) || isWordPress(shop, 200, http.Header{}, "<html><title>Plain</title></html>") {
		t.Fatal("a page that is not a WordPress home page is taken for one")
	}
	link := http.Header{"Link": {`<https://shop.example/wp-json/>; rel="https://api.w.org/"`}}
	if !isWordPress(shop, 200, link, "<html>headless</html>") {
		t.Fatal("the REST API Link header is not taken for WordPress")
	}
	gen := `<html><head><META NAME='generator' CONTENT='WordPress 6.4.2'></head></html>`
	if !isWordPress(shop, 200, http.Header{}, gen) || coreFromPage(gen) != "6.4.2" {
		t.Fatalf("generator: %q", coreFromPage(gen))
	}
	if v := coreFromPage(home); v != "5.5.3" {
		t.Fatalf("core %q", v)
	}
	for _, bad := range []string{`<meta name="generator" content="WordPress 5.5;rm">`, `<meta name="generator" content="WooCommerce 8.0">`,
		`<meta name="description" content="WordPress 5.5">`} {
		if v := coreFromPage(bad); v != "" {
			t.Errorf("%s: core %q", bad, v)
		}
	}
	plugins, themes := slugsOnPage(shop, home)
	if !slices.Equal(plugins, []string{"escaped-slider", "zeta-forms"}) || !slices.Equal(themes, []string{"example-theme"}) {
		t.Fatalf("plugins %q, themes %q", plugins, themes)
	}
	if v := pluginVers(shop, home); v["zeta-forms"] != "2.4.1" || v["escaped-slider"] != "3.0" || len(v) != 2 {
		t.Fatalf("vers %v", v)
	}
	// read at another name or port, the page's absolute links are another site's: only its path from the root counts
	for _, o := range []origin{{"http", "203.0.113.7", 80}, {"https", "shop.example", 8443}, {"http", "shop.example", 80}} {
		plugins, themes := slugsOnPage(o, home)
		if !slices.Equal(plugins, []string{"zeta-forms"}) || len(themes) != 0 || len(pluginVers(o, home)) != 0 {
			t.Errorf("%v: plugins %q, themes %q, vers %v", o, plugins, themes, pluginVers(o, home))
		}
	}
	opml := []byte(`<?xml version="1.0" encoding="UTF-8"?><!-- generator="WordPress/5.5.3" --><opml version="1.0"></opml>`)
	if v := coreFromOPML(opml); v != "5.5.3" {
		t.Fatalf("opml %q", v)
	}
	if v := coreFromOPML([]byte(`<!-- generator="WordPress/<x>" -->`)); v != "" {
		t.Fatalf("opml %q", v)
	}
}

// Only a page's own links into WordPress's folders make it WordPress: from its root, or a URL of its own host and port. A link to
// another host (an image of someone else's WordPress, a CDN) does not; links that all sit under a path put WordPress there.
func TestWordPressLinksOfThePageItself(t *testing.T) {
	t.Parallel()
	acme := origin{"https", "acme.example", 443}
	for _, c := range []struct {
		name, page string
		wp         bool
		sub        string
	}{
		{"an image of another site", `<img src="https://news.example/wp-content/uploads/2024/01/a.jpg">`, false, ""},
		{"a CDN", `<script src="//cdn.example/wp-includes/js/jquery.js"></script>`, false, ""},
		{"the same name on another port", `<img src="https://acme.example:8443/wp-content/uploads/a.jpg">`, false, ""},
		{"the same name over http", `<img src="http://acme.example/wp-content/uploads/a.jpg">`, false, ""},
		{"user info before the host", `<img src="https://acme.example@evil.example/wp-content/uploads/a.jpg">`, false, ""},
		{"a relative path", `<a href="blog/wp-content/x">x</a> and the words wp-content/ in text`, false, ""},
		{"from the root", `<link href='/wp-content/themes/t/style.css'>`, true, ""},
		{"its own name", `<img src="https://ACME.example/wp-content/uploads/a.jpg">`, true, ""},
		{"its own name and port", `<img src="https://acme.example:443/wp-includes/a.png">`, true, ""},
		{"scheme-relative", `<img src="//acme.example/wp-content/uploads/a.jpg">`, true, ""},
		{"escaped in a script", `var u = {"x":"https:\/\/acme.example\/wp-content\/plugins\/p\/a.js"};`, true, ""},
		{"under a path", `<link href="/blog/wp-content/themes/t/style.css"><script src="https://acme.example/blog/wp-includes/a.js">`, true, "/blog/"},
		{"under a path, and at the root", `<link href="/blog/wp-content/themes/t/style.css"><img src="/wp-content/uploads/a.png">`, true, ""},
		{"under a deep path", `<img src="/a/b/c/d/wp-content/uploads/x.png">`, true, "/a/b/c/"},
		{"under a path of another form", `<img src="/b&amp;x/wp-content/uploads/x.png">`, true, "?"},
		{"another site under a path", `<img src="https://news.example/blog/wp-content/uploads/a.jpg">`, false, ""},
	} {
		if got := isWordPress(acme, 200, http.Header{}, c.page); got != c.wp {
			t.Errorf("%s: WordPress %v, want %v", c.name, got, c.wp)
			continue
		}
		if c.wp {
			if p := readWPPage(acme, "https://acme.example/", c.page); p.sub != c.sub {
				t.Errorf("%s: under %q, want %q", c.name, p.sub, c.sub)
			}
		}
	}
	if p := readWPPage(acme, "https://acme.example/", `<img src="/blog/wp-content/plugins/p/a.png">`); p.stop() != "subpath:/blog/" || len(p.plugins) != 0 {
		t.Errorf("a plugin under a path: %+v", p)
	}
}

func checkVersion(t *testing.T, what, v string) {
	t.Helper()
	if v != "" && !versionRE.MatchString(v) {
		t.Fatalf("%s %q does not match versionRE", what, v)
	}
}

func FuzzReadReadme(f *testing.F) {
	for _, n := range []string{"readme-stable.txt", "readme-changelog-newer.txt", "readme-trunk.txt", "readme-header-only.txt", "soft404.html"} {
		f.Add(200, "text/plain", wpFile(f, n))
	}
	f.Add(403, "text/html", []byte("<h1>Forbidden</h1>"))
	f.Add(200, "text/plain", []byte("=== X ===\nStable tag: 1.0\n== Changelog ==\n**2024.01.15** - x\n* 1.2.3 -\n"))
	f.Fuzz(func(t *testing.T, status int, ctype string, body []byte) {
		got, stable, changelog := readReadme(status, ctype, body)
		checkVersion(t, "stable", stable)
		checkVersion(t, "changelog", changelog)
		if got != shapeFile && (stable != "" || changelog != "") {
			t.Fatalf("versions without the file: %v", got)
		}
	})
}

func FuzzReadStyle(f *testing.F) {
	f.Add(200, "text/css", wpFile(f, "style.css"))
	f.Add(200, "text/html", wpFile(f, "soft404.html"))
	f.Add(200, "", []byte("@charset \"UTF-8\";/*\nTheme Name: X\nVersion: 1\n*/"))
	f.Fuzz(func(t *testing.T, status int, ctype string, body []byte) {
		got, version := readStyle(status, ctype, body)
		checkVersion(t, "version", version)
		if got != shapeFile && version != "" {
			t.Fatalf("a version without an installed theme: %v", got)
		}
	})
}

func FuzzSlugsOnPage(f *testing.F) {
	f.Add(string(wpFile(f, "home.html")))
	f.Add(string(wpFile(f, "soft404.html")))
	f.Add(`<meta name="generator" content="WordPress 1.0"><a href="/wp-content/plugins/a-b/x.js?x=1&ver=2">`)
	f.Add(`<img src="https://shop.example:8443/blog/wp-content/themes/t/a.png"><img src='//x@shop.example/wp-includes/a'>`)
	o := origin{"https", "shop.example", 443}
	f.Fuzz(func(t *testing.T, page string) {
		plugins, themes := slugsOnPage(o, page)
		for _, s := range append(plugins, themes...) {
			if !slugRE.MatchString(s) {
				t.Fatalf("slug %q does not match slugRE", s)
			}
		}
		for s, v := range pluginVers(o, page) {
			if !slugRE.MatchString(s) || !versionRE.MatchString(v) {
				t.Fatalf("ver %q of %q", v, s)
			}
		}
		checkVersion(t, "core", coreFromPage(page))
		checkVersion(t, "opml", coreFromOPML([]byte(page)))
		_ = isWordPress(o, 200, http.Header{"Link": {page}}, page)
		if p := readWPPage(o, "https://shop.example/", page); p.sub != "" && p.sub != "?" && !strings.HasPrefix(p.stop(), "subpath:/") {
			t.Fatalf("under %q", p.sub)
		}
	})
}
