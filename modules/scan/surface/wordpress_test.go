package surface

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
		want              readOutcome
		stable, changelog string
	}{
		{name: "stable tag", file: "readme-stable.txt", status: 200, ctype: "text/plain", want: outcomeInstalled, stable: "6.0", changelog: "6.0"},
		{name: "changelog newer than the stable tag", file: "readme-changelog-newer.txt", status: 200, ctype: "text/plain; charset=utf-8",
			want: outcomeInstalled, stable: "3.3.17", changelog: "3.3.26"},
		{name: "trunk", file: "readme-trunk.txt", status: 200, want: outcomeInstalled, stable: "", changelog: "1.6.1"},
		{name: "a title and no header", file: "readme-header-only.txt", status: 200, ctype: "text/plain", want: outcomeUnreadable},
		{name: "soft 404 page", file: "soft404.html", status: 200, ctype: "text/html; charset=UTF-8", want: outcomeAbsent},
		{name: "soft 404 page sent as text", file: "soft404.html", status: 200, ctype: "text/plain", want: outcomeAbsent},
		{name: "a readme sent as HTML", file: "readme-stable.txt", status: 200, ctype: "text/html", want: outcomeAbsent},
		{name: "plain text of another shape", status: 200, ctype: "text/plain", body: "Not Found\n", want: outcomeAbsent},
		{name: "not found", file: "readme-stable.txt", status: 404, ctype: "text/plain", want: outcomeAbsent},
		{name: "redirect", status: 302, want: outcomeAbsent},
		{name: "gone", status: 410, want: outcomeAbsent},
		{name: "forbidden", status: 403, ctype: "text/html", body: "<h1>Forbidden</h1>", want: outcomeDenied},
		{name: "unauthorized", status: 401, want: outcomeDenied},
		{name: "server error", status: 500, want: outcomeUnreadable},
		{name: "a hostile stable tag", status: 200, body: "=== X ===\nStable tag: 1.0;<script>\n", want: outcomeInstalled},
		{name: "requires at least only", status: 200, body: "=== X ===\nRequires at least: 5.0\n\n== Changelog ==\n= v2.0.1 =\n", want: outcomeInstalled,
			changelog: "2.0.1"},
		{name: "a v before the stable tag", status: 200, body: "=== X ===\r\nStable tag: v4.2\r\n", want: outcomeInstalled, stable: "4.2"},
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

func TestReadStyle(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, file, ctype string
		status            int
		body              string
		want              readOutcome
		version           string
	}{
		{name: "theme header", file: "style.css", status: 200, ctype: "text/css", want: outcomeInstalled, version: "1.5"},
		{name: "charset first", status: 200, body: "@charset \"UTF-8\";\n/*\nTheme Name: X\nVersion: 2.0.3\n*/\n", want: outcomeInstalled, version: "2.0.3"},
		{name: "no version", status: 200, body: "/*\nTheme Name: X\n*/\n", want: outcomeInstalled},
		{name: "a stylesheet that is no theme", status: 200, ctype: "text/css", body: "body{color:red}\n/* Theme Name: X */", want: outcomeAbsent},
		{name: "unterminated comment", status: 200, body: "/*\nTheme Name: X\nVersion: 1.0\n", want: outcomeAbsent},
		{name: "soft 404 page", file: "soft404.html", status: 200, ctype: "text/html", want: outcomeAbsent},
		{name: "not found", status: 404, want: outcomeAbsent},
		{name: "forbidden", status: 403, want: outcomeDenied},
		{name: "server error", status: 502, want: outcomeUnreadable},
		{name: "a hostile version", status: 200, body: "/*\nTheme Name: X\nVersion: 1.0 <b>\n*/", want: outcomeInstalled},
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

// The home page of a WordPress site: what tells it, its version, and the plugins and themes it links to with the ?ver= of their
// assets (evidence only).
func TestWordPressPage(t *testing.T) {
	t.Parallel()
	home := string(wpFile(t, "home.html"))
	if !isWordPress(200, http.Header{}, home) {
		t.Fatal("the home page is not taken for WordPress")
	}
	if isWordPress(404, http.Header{}, home) || isWordPress(200, http.Header{}, "<html><title>Plain</title></html>") {
		t.Fatal("a page that is not a WordPress home page is taken for one")
	}
	link := http.Header{"Link": {`<https://shop.example/wp-json/>; rel="https://api.w.org/"`}}
	if !isWordPress(200, link, "<html>headless</html>") {
		t.Fatal("the REST API Link header is not taken for WordPress")
	}
	gen := `<html><head><META NAME='generator' CONTENT='WordPress 6.4.2'></head></html>`
	if !isWordPress(200, http.Header{}, gen) || coreFromPage(gen) != "6.4.2" {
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
	plugins, themes := slugsOnPage(home)
	if !slices.Equal(plugins, []string{"escaped-slider", "zeta-forms"}) || !slices.Equal(themes, []string{"example-theme"}) {
		t.Fatalf("plugins %q, themes %q", plugins, themes)
	}
	if v := pluginVers(home); v["zeta-forms"] != "2.4.1" || v["escaped-slider"] != "3.0" || len(v) != 2 {
		t.Fatalf("vers %v", v)
	}
	opml := []byte(`<?xml version="1.0" encoding="UTF-8"?><!-- generator="WordPress/5.5.3" --><opml version="1.0"></opml>`)
	if v := coreFromOPML(opml); v != "5.5.3" {
		t.Fatalf("opml %q", v)
	}
	if v := coreFromOPML([]byte(`<!-- generator="WordPress/<x>" -->`)); v != "" {
		t.Fatalf("opml %q", v)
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
	f.Fuzz(func(t *testing.T, status int, ctype string, body []byte) {
		got, stable, changelog := readReadme(status, ctype, body)
		checkVersion(t, "stable", stable)
		checkVersion(t, "changelog", changelog)
		if got != outcomeInstalled && (stable != "" || changelog != "") {
			t.Fatalf("versions without an installed component: %v", got)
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
		if got != outcomeInstalled && version != "" {
			t.Fatalf("a version without an installed theme: %v", got)
		}
	})
}

func FuzzSlugsOnPage(f *testing.F) {
	f.Add(string(wpFile(f, "home.html")))
	f.Add(string(wpFile(f, "soft404.html")))
	f.Add(`<meta name="generator" content="WordPress 1.0"><a href="/wp-content/plugins/a-b/x.js?x=1&ver=2">`)
	f.Fuzz(func(t *testing.T, page string) {
		plugins, themes := slugsOnPage(page)
		for _, s := range append(plugins, themes...) {
			if !slugRE.MatchString(s) {
				t.Fatalf("slug %q does not match slugRE", s)
			}
		}
		for s, v := range pluginVers(page) {
			if !slugRE.MatchString(s) || !versionRE.MatchString(v) {
				t.Fatalf("ver %q of %q", v, s)
			}
		}
		checkVersion(t, "core", coreFromPage(page))
		checkVersion(t, "opml", coreFromOPML([]byte(page)))
		_ = isWordPress(200, http.Header{"Link": {page}}, page)
	})
}
