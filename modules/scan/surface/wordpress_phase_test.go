package surface

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The WordPress phase of a scan: after the GET / of every page, the WordPress sites among them are read with passive GETs of public
// files, one request at a time at a shared pace, each in the probe log before it goes out, and a site's reads stop at the first sign
// that the site does not want them (a firewall's page, 429, 503, three failed connections).

// wpServer is a site in memory. It answers "/" with home and every other path from files, else from other (n: the how-many-th
// request after "/" this is), else 404; it keeps the paths asked with their time, and notes a request whose probe row was not
// written before it arrived.
type wpServer struct {
	mu       sync.Mutex
	home     string
	files    map[string]string
	other    func(path string, n int) string
	log      *probeLog
	scheme   string
	paths    []string
	at       []time.Time
	unlogged []string
}

func (w *wpServer) handler() handler {
	return serve(func(r *http.Request) string {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.paths = append(w.paths, r.URL.Path)
		w.at = append(w.at, time.Now())
		if w.log != nil && r.URL.Path != "/" {
			want := "GET " + cmpOr(w.scheme, "http") + "://" + r.Host + r.URL.Path
			if !slices.ContainsFunc(w.log.requests(), func(s string) bool { return strings.Contains(s, want+" false") || strings.Contains(s, want+" true") }) {
				w.unlogged = append(w.unlogged, r.URL.Path)
			}
		}
		switch {
		case r.URL.Path == "/":
			return w.home
		case w.files[r.URL.Path] != "":
			return w.files[r.URL.Path]
		case w.other != nil:
			return w.other(r.URL.Path, len(w.paths)-1)
		}
		return httpAnswer(404, "text/plain", "Not Found")
	})
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// missRE is the path of the read of a file no site has (missPath): asked shows it as "miss".
var missRE = regexp.MustCompile(`^/wp-content/plugins/[0-9a-f]{16}/readme\.txt$`)

func (w *wpServer) asked() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := slices.Clone(w.paths)
	for i, p := range out {
		if missRE.MatchString(p) {
			out[i] = "miss"
		}
	}
	return out
}

// gaps are the times between the requests after "/".
func (w *wpServer) gaps() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []time.Duration
	for i := 2; i < len(w.at); i++ {
		out = append(out, w.at[i].Sub(w.at[i-1]))
	}
	return out
}

func httpAnswer(status int, ctype, body string, headers ...string) string {
	h := ""
	for _, x := range headers {
		h += x + "\r\n"
	}
	return fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n%s\r\n%s", status, http.StatusText(status), ctype, len(body), h, body)
}

// wpHomeAt is the home page as the site at base ("http://203.0.113.7") writes it: its absolute links are of its own site.
func wpHomeAt(t *testing.T, base string) string {
	return httpAnswer(200, "text/html; charset=UTF-8", wpHomePage(t, base))
}

func wpHomePage(t *testing.T, base string) string {
	return strings.NewReplacer("https://shop.example", base, `https:\/\/shop.example`, strings.ReplaceAll(base, "/", `\/`)).Replace(string(wpFile(t, "home.html")))
}

func wpHome(t *testing.T) string { return wpHomeAt(t, "http://"+wpIP) }

// wpHomeNoGenerator is the home page without its generator meta: WordPress by its links only.
func wpHomeNoGenerator(t *testing.T) string {
	return httpAnswer(200, "text/html", strings.Replace(wpHomePage(t, "http://"+wpIP), `<meta content="WordPress 5.5.3" name="generator" />`, "", 1))
}

const wpIP = "203.0.113.7"

// scanWP scans the box's IP with one site on port 80.
func scanWP(t *testing.T, w *wpServer, log *probeLog, o Options) (Result, error) {
	t.Helper()
	n := &fakeNet{open: map[string]handler{wpIP + ":80": w.handler()}}
	return newScanner(t, n, fakeResolver{}, nil, log).IPWith(t.Context(), netip.MustParseAddr(wpIP), o)
}

func plugins(slugs ...string) []WPComponent {
	out := make([]WPComponent, len(slugs))
	for i, s := range slugs {
		out[i] = WPComponent{Kind: "plugin", Slug: s}
	}
	return out
}

func readme(path string) string { return "/wp-content/plugins/" + path + "/readme.txt" }

// buttons is the answer of a WordPress site to controlPath: its button styles.
var buttons = httpAnswer(200, "text/css", "/*! This file is auto-generated */.wp-core-ui .button-group{position:relative;display:inline-block}")

// A WordPress site: WordPress's own version from the page, then how it answers a file it cannot have, then the components the page
// links to, then the others by name, one every two seconds, each logged before it is sent. A component that is not there is asked
// and has no reading.
func TestWordPressSiteIsRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		log := &probeLog{}
		w := &wpServer{home: wpHome(t), log: log, files: map[string]string{
			readme("zeta-forms"):                         httpAnswer(200, "text/plain", string(wpFile(t, "readme-stable.txt"))),
			readme("beta-tools"):                         httpAnswer(200, "text/plain", string(wpFile(t, "readme-changelog-newer.txt"))),
			"/wp-content/themes/example-theme/style.css": httpAnswer(200, "text/css", string(wpFile(t, "style.css"))),
		}}
		comps := append(plugins("alpha-gallery", "zeta-forms", "Bad_Slug", "zeta-forms"), WPComponent{Kind: "theme", Slug: "example-theme"},
			WPComponent{Kind: "module", Slug: "x"}, WPComponent{Kind: "plugin", Slug: "beta-tools"})
		res, err := scanWP(t, w, log, Options{WordPress: comps})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"/", "miss", "/wp-content/themes/example-theme/style.css", readme("zeta-forms"), readme("alpha-gallery"), readme("beta-tools")}
		if got := w.asked(); !slices.Equal(got, want) {
			t.Fatalf("paths %q\nwant %q", got, want)
		}
		for _, g := range w.gaps() {
			if g < wpPace {
				t.Fatalf("requests %s apart: %v", g, w.gaps())
			}
		}
		if len(w.unlogged) != 0 {
			t.Fatalf("sent before the probe log had them: %q", w.unlogged)
		}
		if len(res.WordPress) != 1 || res.WordPressCut != 0 {
			t.Fatalf("sites %+v, cut %d", res.WordPress, res.WordPressCut)
		}
		site := res.WordPress[0]
		if site.URL != "http://"+wpIP || site.Host != wpIP || site.Port != 80 || site.IP.String() != wpIP || site.Stopped != "" {
			t.Fatalf("site %+v", site)
		}
		if c := site.Core; c != (WPReading{Kind: "core", URL: "http://" + wpIP + "/", Outcome: "installed", Version: "5.5.3", From: "generator"}) {
			t.Fatalf("core %+v", c)
		}
		wantReads := []WPReading{
			{Kind: "theme", Slug: "example-theme", URL: "http://" + wpIP + "/wp-content/themes/example-theme/style.css", Outcome: "installed", Version: "1.5", From: "style.css"},
			{Kind: "plugin", Slug: "zeta-forms", URL: "http://" + wpIP + readme("zeta-forms"), Outcome: "installed", Stable: "6.0", Changelog: "6.0", From: "readme", Ver: "2.4.1"},
			{Kind: "plugin", Slug: "beta-tools", URL: "http://" + wpIP + readme("beta-tools"), Outcome: "installed", Stable: "3.3.17", Changelog: "3.3.26", From: "readme"},
		}
		if !slices.Equal(site.Readings, wantReads) {
			t.Fatalf("readings %+v", site.Readings)
		}
		if !slices.Equal(site.Asked, []string{"core:", "theme:example-theme", "plugin:zeta-forms", "plugin:alpha-gallery", "plugin:beta-tools"}) {
			t.Fatalf("asked %q", site.Asked)
		}
		if !slices.Contains(log.requests(), "http "+wpIP+" GET http://"+wpIP+readme("alpha-gallery")+" true") {
			t.Fatalf("probe log %q", log.requests())
		}
	})
}

// A site that answers every path with a page of its own (a soft 404, its answer to a missing file too, asked again after the
// components) has nothing installed but the files it has; one that refuses a readme (403) has a component it would not show.
func TestWordPressSoft404AndDenied(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		soft := httpAnswer(200, "text/html; charset=UTF-8", string(wpFile(t, "soft404.html")))
		w := &wpServer{home: wpHome(t), other: func(string, int) string { return soft },
			files: map[string]string{readme("zeta-forms"): httpAnswer(200, "text/plain", string(wpFile(t, "readme-stable.txt"))),
				"/wp-content/themes/example-theme/style.css": httpAnswer(200, "text/css", string(wpFile(t, "style.css"))), controlPath: buttons}}
		res, err := scanWP(t, w, &probeLog{}, Options{WordPress: append(plugins("alpha-gallery", "beta-tools", "zeta-forms"), WPComponent{Kind: "theme", Slug: "example-theme"})})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.WordPress) != 1 || len(res.WordPress[0].Asked) != 5 || res.WordPress[0].Stopped != "" {
			t.Fatalf("soft 404: %+v", res.WordPress)
		}
		if got, want := w.asked(), []string{"/", "miss", "/wp-content/themes/example-theme/style.css", readme("zeta-forms"), readme("alpha-gallery"), readme("beta-tools"), "miss", controlPath}; !slices.Equal(got, want) {
			t.Fatalf("soft 404 paths %q", got)
		}
		if r := res.WordPress[0].Readings; len(r) != 2 || r[0].Slug != "example-theme" || r[1].Slug != "zeta-forms" || r[1].Outcome != "installed" || r[1].Stable != "6.0" {
			t.Fatalf("soft 404 readings: %+v", r)
		}
		w = &wpServer{home: wpHome(t), files: map[string]string{readme("alpha-gallery"): httpAnswer(403, "text/html", "<h1>Forbidden</h1>")}}
		res, err = scanWP(t, w, &probeLog{}, Options{WordPress: plugins("alpha-gallery", "beta-tools")})
		if err != nil {
			t.Fatal(err)
		}
		r := res.WordPress[0].Readings
		if len(r) != 1 || r[0].Slug != "alpha-gallery" || r[0].Outcome != "denied" || r[0].Stable != "" || res.WordPress[0].Stopped != "" {
			t.Fatalf("403: %+v", res.WordPress[0])
		}
	})
}

// How the site answers a file it cannot have tells a missing file from one it will not show: an answer like that one is absent, any
// other that is not the file (a firewall rule's 406, a redirect where misses are 404) is unreadable, never absent. With no answer
// to that read, only 404 and 410 are absent.
func TestWordPressTellsAMissingFile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		installed := httpAnswer(200, "text/plain", string(wpFile(t, "readme-stable.txt")))
		outcomes := func(site WPSite) map[string]string {
			out := map[string]string{}
			for _, r := range site.Readings {
				out[r.Slug] = r.Outcome
			}
			return out
		}
		reads := []string{"/", "miss", readme("zeta-forms"), readme("a1"), readme("a2")}
		for _, c := range []struct {
			name  string
			files map[string]string
			other func(path string, n int) string
			again bool // the missing file is read again after the components, and controlPath
			want  map[string]string
		}{
			{name: "mod_security's 406 while misses are 404",
				files: map[string]string{readme("a1"): httpAnswer(406, "text/html", "<html><title>406 Not Acceptable</title><body>Not Acceptable</body></html>")},
				want:  map[string]string{"a1": "unreadable", "zeta-forms": "installed"}},
			{name: "a readme redirected home while misses are 404",
				files: map[string]string{readme("a1"): httpAnswer(301, "text/html", "<html>Moved</html>", "Location: /")},
				want:  map[string]string{"a1": "unreadable", "zeta-forms": "installed"}},
			{name: "every miss redirected home",
				files: map[string]string{readme("zeta-forms"): installed, controlPath: buttons},
				other: func(string, int) string {
					return httpAnswer(301, "text/html", "<html>Moved</html>", "Location: http://"+wpIP+"/")
				},
				again: true,
				want:  map[string]string{"zeta-forms": "installed"}},
			{name: "every miss a page of the site's own",
				files: map[string]string{readme("zeta-forms"): installed, controlPath: buttons},
				other: func(string, int) string { return httpAnswer(200, "text/html", "<html><title>Not here</title></html>") },
				again: true,
				want:  map[string]string{"zeta-forms": "installed"}},
			{name: "no answer to the read of a missing file",
				other: func(p string, _ int) string {
					if missRE.MatchString(p) {
						return "" // the connection closes with no answer
					}
					return httpAnswer(200, "text/html", "<html><title>Not here</title></html>")
				},
				want: map[string]string{"a1": "unreadable", "a2": "unreadable", "zeta-forms": "unreadable"}},
		} {
			w := &wpServer{home: wpHome(t), files: c.files, other: c.other}
			res, err := scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1", "a2", "zeta-forms")})
			if err != nil {
				t.Fatal(err)
			}
			want := reads
			if c.again {
				want = append(slices.Clone(reads), "miss", controlPath)
			}
			if got := w.asked(); !slices.Equal(got, want) {
				t.Fatalf("%s: paths %q", c.name, got)
			}
			site := res.WordPress[0]
			if got := outcomes(site); !maps.Equal(got, c.want) || site.Stopped != "" || len(site.Asked) != 4 {
				t.Errorf("%s: outcomes %v, site %+v", c.name, got, site)
			}
		}
	})
}

// An origin that fails every request (a 502 for the missing file and for every readme alike) hides nothing: nothing is absent.
func TestWordPressFailingOriginHidesNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := &wpServer{home: wpHome(t), other: func(string, int) string { return httpAnswer(502, "text/html", "<html><body>Bad Gateway</body></html>") }}
		res, err := scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1", "a2", "zeta-forms")})
		if err != nil {
			t.Fatal(err)
		}
		if got := w.asked(); !slices.Equal(got, []string{"/", "miss", readme("zeta-forms"), readme("a1"), readme("a2")}) {
			t.Fatalf("paths %q", got)
		}
		site := res.WordPress[0]
		if site.Stopped != "" || len(site.Asked) != 4 || len(site.Readings) != 3 ||
			slices.ContainsFunc(site.Readings, func(r WPReading) bool { return r.Outcome != "unreadable" }) {
			t.Fatalf("site %+v", site)
		}
	})
}

// The missing file is read again after the components when an answer was absent for being like it: an answer that changed since
// (a firewall that began to redirect) or none makes every such answer unreadable; the same answer keeps them absent.
func TestWordPressMissingFileReadAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		soft := httpAnswer(200, "text/html", "<html><title>Not here</title></html>")
		installed := httpAnswer(200, "text/plain", string(wpFile(t, "readme-stable.txt")))
		for _, c := range []struct {
			name string
			end  string // the second answer to a missing file
			want map[string]string
		}{
			{"the same answer", soft, map[string]string{"zeta-forms": "installed"}},
			{"a redirect to a login", httpAnswer(302, "text/html", "", "Location: /login"), map[string]string{"zeta-forms": "installed", "a1": "unreadable", "a2": "unreadable"}},
			{"a page that is not a web page", httpAnswer(200, "text/plain", "gone"), map[string]string{"zeta-forms": "installed", "a1": "unreadable", "a2": "unreadable"}},
			{"no answer", "", map[string]string{"zeta-forms": "installed", "a1": "unreadable", "a2": "unreadable"}},
		} {
			misses := 0
			w := &wpServer{home: wpHome(t), files: map[string]string{readme("zeta-forms"): installed, controlPath: buttons}, other: func(p string, _ int) string {
				if missRE.MatchString(p) {
					if misses++; misses == 2 {
						return c.end
					}
				}
				return soft
			}}
			res, err := scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1", "a2", "zeta-forms")})
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"/", "miss", readme("zeta-forms"), readme("a1"), readme("a2"), "miss"}
			if c.end == soft { // the same answer: then the file every WordPress has
				want = append(want, controlPath)
			}
			if got := w.asked(); !slices.Equal(got, want) {
				t.Fatalf("%s: paths %q", c.name, got)
			}
			site := res.WordPress[0]
			got := map[string]string{}
			for _, r := range site.Readings {
				got[r.Slug] = r.Outcome
			}
			if !maps.Equal(got, c.want) || site.Stopped != "" || len(site.Asked) != 4 {
				t.Errorf("%s: outcomes %v, site %+v", c.name, got, site)
			}
		}
	})
}

// When answers were absent for being like the missing file, a file every WordPress has is read with the missing file's second read:
// a front layer that answers every path alike (one redirect, its query aside; one page; one stylesheet) answers it like the missing
// file or not with the file, and every answer like the missing file is unreadable then. So when that read is left out by the
// settings or gets no answer. A site with soft 404s and the file keeps its absents; one with plain 404s never needs the read.
func TestWordPressAFileEveryWordPressHas(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		soft := httpAnswer(200, "text/html", "<html><title>Not here</title></html>")
		unreadable := map[string]string{"a1": "unreadable", "a2": "unreadable"}
		again := []string{"/", "miss", readme("a1"), readme("a2"), "miss", controlPath}
		for _, c := range []struct {
			name  string
			files map[string]string
			other func(path string, n int) string
			skip  []string
			paths []string
			want  map[string]string
		}{
			{name: "every path the same redirect to a login",
				other: func(p string, _ int) string {
					return httpAnswer(302, "text/html", "", "Location: /wp-login.php?redirect_to="+url.QueryEscape(p))
				},
				paths: again, want: unreadable},
			{name: "every path the same page",
				other: func(string, int) string { return soft },
				paths: again, want: unreadable},
			{name: "every path the same stylesheet",
				other: func(string, int) string { return httpAnswer(200, "text/css", "body{margin:0}") },
				paths: again, want: unreadable},
			{name: "the file of another kind",
				files: map[string]string{controlPath: httpAnswer(200, "application/octet-stream", "\x00\x01")},
				other: func(string, int) string { return soft },
				paths: again, want: unreadable},
			{name: "the file left out by the settings",
				files: map[string]string{controlPath: buttons},
				other: func(string, int) string { return soft },
				skip:  []string{"/wp-includes/"},
				paths: again[:5], want: unreadable},
			{name: "no answer to the file",
				other: func(p string, _ int) string {
					if p == controlPath {
						return "" // the connection closes with no answer
					}
					return soft
				},
				paths: again, want: unreadable},
			{name: "soft 404s and the file",
				files: map[string]string{controlPath: buttons},
				other: func(string, int) string { return soft },
				paths: again, want: map[string]string{}},
			{name: "the file named by its rules alone",
				files: map[string]string{controlPath: httpAnswer(200, "text/plain", "/*! This file is auto-generated */.wp-core-ui .button{display:inline-block}")},
				other: func(string, int) string { return soft },
				paths: again, want: map[string]string{}},
			{name: "plain 404s",
				paths: again[:4], want: map[string]string{}},
		} {
			w := &wpServer{home: wpHome(t), files: c.files, other: c.other}
			res, err := scanWP(t, w, &probeLog{}, Options{SkipPaths: c.skip, WordPress: plugins("a1", "a2")})
			if err != nil {
				t.Fatal(err)
			}
			if got := w.asked(); !slices.Equal(got, c.paths) {
				t.Errorf("%s: paths %q", c.name, got)
			}
			site := res.WordPress[0]
			got := map[string]string{}
			for _, r := range site.Readings {
				got[r.Slug] = r.Outcome
			}
			if !maps.Equal(got, c.want) || site.Stopped != "" || !slices.Equal(site.Asked, []string{"core:", "plugin:a1", "plugin:a2"}) {
				t.Errorf("%s: outcomes %v, site %+v", c.name, got, site)
			}
		}
	})
}

// A component the home page links to is never absent: when its file is not there it is installed, its version not read, the page
// its evidence. When its file is answered like the missing file, that answer tells nothing on the site: every answer like it is
// unreadable.
func TestWordPressComponentsThePageLinksTo(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		page := WPReading{Kind: "plugin", Slug: "zeta-forms", URL: "http://" + wpIP + "/", Outcome: "installed", From: "page", Ver: "2.4.1"}
		w := &wpServer{home: wpHome(t)} // every file 404, its readme too
		res, err := scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1", "zeta-forms")})
		if err != nil {
			t.Fatal(err)
		}
		if r := res.WordPress[0].Readings; !slices.Equal(r, []WPReading{page}) {
			t.Fatalf("its readme 404: readings %+v", r)
		}

		soft := httpAnswer(200, "text/html", "<html><title>Not here</title></html>")
		w = &wpServer{home: wpHome(t), other: func(string, int) string { return soft }}
		res, err = scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1", "zeta-forms")})
		if err != nil {
			t.Fatal(err)
		}
		if got := w.asked(); !slices.Equal(got, []string{"/", "miss", readme("zeta-forms"), readme("a1")}) {
			t.Fatalf("like the missing file: paths %q", got)
		}
		want := []WPReading{page, {Kind: "plugin", Slug: "a1", URL: "http://" + wpIP + readme("a1"), Outcome: "unreadable"}}
		if r := res.WordPress[0].Readings; !slices.Equal(r, want) || res.WordPress[0].Stopped != "" {
			t.Fatalf("like the missing file: site %+v", res.WordPress[0])
		}
	})
}

// On a domain's scan, the settings of the box's own target at a site's address add to the domain's: its web paths to skip are never
// asked (the read of a redirect of "/" neither) and its gentle speed paces that site. Settings that cannot be read: nothing is read.
func TestWordPressTakesTheSettingsOfTheAddress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		box := netip.MustParseAddr("203.0.113.10")
		var askedAt []netip.Addr
		at := func(_ context.Context, ip netip.Addr) (AddrSettings, error) {
			askedAt = append(askedAt, ip)
			if ip != box {
				return AddrSettings{}, nil
			}
			return AddrSettings{SkipPaths: []string{"/wp-content/plugins/a1/", "/vi/"}, Gentle: true}, nil
		}
		dns := fakeResolver{"acme.example": addrs("203.0.113.10")}
		none := func(context.Context, netip.Addr) bool { return false }
		scan := func(w *wpServer, o Options) Result {
			t.Helper()
			n := &fakeNet{open: map[string]handler{"203.0.113.10:80": w.handler()}}
			res, err := newScanner(t, n, dns, nil, &probeLog{}).DomainWith(t.Context(), "acme.example", Names{}, none, o)
			if err != nil {
				t.Fatal(err)
			}
			return res
		}
		w := &wpServer{home: wpHome(t)}
		res := scan(w, Options{SkipPaths: []string{"/wp-content/themes/"}, AtAddress: at,
			WordPress: append(plugins("a1", "a2", "a3"), WPComponent{Kind: "theme", Slug: "example-theme"})})
		if got := w.asked(); !slices.Equal(got, []string{"/", "miss", readme("a2"), readme("a3")}) {
			t.Fatalf("paths %q", got)
		}
		if len(res.WordPress) != 1 || res.WordPress[0].SkippedByPath != 2 || !slices.Equal(askedAt, []netip.Addr{box}) {
			t.Fatalf("sites %+v, settings asked at %v", res.WordPress, askedAt)
		}
		if g := w.gaps(); len(g) != 2 || slices.ContainsFunc(g, func(d time.Duration) bool { return d < gentleWPPace }) {
			t.Fatalf("gaps %v", g)
		}

		w = &wpServer{home: httpAnswer(301, "text/html", "", "Location: /vi/"), files: map[string]string{"/vi/": wpHome(t)}}
		if res := scan(w, Options{AtAddress: at, WordPress: plugins("a2")}); !slices.Equal(w.asked(), []string{"/"}) || len(res.WordPress) != 0 {
			t.Fatalf("a redirect to a path the address skips: paths %q, sites %+v", w.asked(), res.WordPress)
		}

		w = &wpServer{home: wpHome(t)}
		res = scan(w, Options{WordPress: plugins("a2"), AtAddress: func(context.Context, netip.Addr) (AddrSettings, error) {
			return AddrSettings{}, errors.New("the settings are unreadable")
		}})
		if !slices.Equal(w.asked(), []string{"/"}) || len(res.WordPress) != 1 || res.WordPress[0].Stopped != "settings" || res.WordPressCut != 0 {
			t.Fatalf("unreadable settings: paths %q, sites %+v", w.asked(), res.WordPress)
		}
	})
}

// On a domain's scan, a site on a port the settings of the box's own target at its address skip is sent nothing (nor the read of a
// redirect of "/" there): its row says so and takes no place among the sites read, and http on 80 is read when https on 443 is
// the port skipped. Settings that cannot be read: a "/" that redirects within its site is not read either, and its row says why.
func TestWordPressSkipsThePortsOfTheAddress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dns := fakeResolver{"acme.example": addrs("203.0.113.10")}
		none := func(context.Context, netip.Addr) bool { return false }
		skip := func(ports ...int) func(context.Context, netip.Addr) (AddrSettings, error) {
			return func(context.Context, netip.Addr) (AddrSettings, error) { return AddrSettings{SkipPorts: ports}, nil }
		}
		scan := func(open map[string]handler, at func(context.Context, netip.Addr) (AddrSettings, error)) Result {
			t.Helper()
			res, err := newScanner(t, &fakeNet{open: open}, dns, nil, &probeLog{}).DomainWith(t.Context(), "acme.example", Names{}, none,
				Options{AtAddress: at, WordPress: plugins("a1")})
			if err != nil {
				t.Fatal(err)
			}
			return res
		}
		stops := func(res Result) map[string]string {
			out := map[string]string{}
			for _, s := range res.WordPress {
				out[s.URL] = s.Stopped
			}
			return out
		}

		plain := &wpServer{home: wpHome(t)}
		res := scan(map[string]handler{"203.0.113.10:80": plain.handler()}, skip(80))
		if !slices.Equal(plain.asked(), []string{"/"}) || !maps.Equal(stops(res), map[string]string{"http://acme.example": "port"}) ||
			!res.WordPress[0].NotStarted() || res.WordPressCut != 0 {
			t.Fatalf("its port skipped: paths %q, sites %+v", plain.asked(), res.WordPress)
		}

		plain = &wpServer{home: wpHome(t)}
		secure := &wpServer{home: wpHome(t), scheme: "https"}
		res = scan(map[string]handler{"203.0.113.10:80": plain.handler(), "203.0.113.10:443": overTLS(selfSigned(t, "acme.example", ""), secure.handler())}, skip(443))
		if !slices.Equal(plain.asked(), []string{"/", "miss", readme("a1")}) || !slices.Equal(secure.asked(), []string{"/"}) ||
			!maps.Equal(stops(res), map[string]string{"http://acme.example": "", "https://acme.example": "port"}) {
			t.Fatalf("443 skipped: http %q, https %q, sites %+v", plain.asked(), secure.asked(), res.WordPress)
		}

		redirect := func() *wpServer {
			return &wpServer{home: httpAnswer(301, "text/html", "", "Location: /vi/"), files: map[string]string{"/vi/": wpHome(t)}}
		}
		w := redirect()
		if res := scan(map[string]handler{"203.0.113.10:80": w.handler()}, skip(80)); !slices.Equal(w.asked(), []string{"/"}) || len(res.WordPress) != 0 {
			t.Fatalf("a redirect on a port skipped: paths %q, sites %+v", w.asked(), res.WordPress)
		}
		w = redirect()
		res = scan(map[string]handler{"203.0.113.10:80": w.handler()}, func(context.Context, netip.Addr) (AddrSettings, error) {
			return AddrSettings{}, errors.New("the settings are unreadable")
		})
		if !slices.Equal(w.asked(), []string{"/"}) || !maps.Equal(stops(res), map[string]string{"http://acme.example": "settings"}) || res.WordPressCut != 0 {
			t.Fatalf("a redirect, the settings unreadable: paths %q, sites %+v", w.asked(), res.WordPress)
		}
	})
}

// A firewall's page stops the site at once and is reported for the web checks after; so do 429 and 503, and three failed
// connections in a row.
func TestWordPressStopsWhenTheSiteSaysStop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		wordfence := httpAnswer(403, "text/html", "<html><title>Access blocked</title><body>Your access to this site has been limited by the site owner. Generated by Wordfence</body></html>")
		comps := plugins("a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8")
		w := &wpServer{home: wpHome(t), other: func(_ string, n int) string {
			if n >= 6 {
				return wordfence
			}
			return httpAnswer(404, "text/plain", "")
		}}
		res, err := scanWP(t, w, &probeLog{}, Options{WordPress: comps})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(w.asked()) - 1; got != 6 || res.WordPress[0].Stopped != "waf:Wordfence" || len(res.WordPress[0].Asked) != 5 { // a missing file, then core: and four plugins asked
			t.Fatalf("%d requests, site %+v", got, res.WordPress[0])
		}
		if !slices.ContainsFunc(res.Blocked, func(b Blocked) bool { return b.URL == "http://"+wpIP && b.WAF == "Wordfence" && b.Status == 403 }) {
			t.Fatalf("blocked %+v", res.Blocked)
		}
		for _, status := range []int{429, 503} {
			w := &wpServer{home: wpHome(t), other: func(string, int) string { return httpAnswer(status, "text/plain", "slow down") }}
			res, err := scanWP(t, w, &probeLog{}, Options{WordPress: comps})
			if err != nil {
				t.Fatal(err)
			}
			if got := len(w.asked()) - 1; got != 1 || res.WordPress[0].Stopped != fmt.Sprintf("status:%d", status) {
				t.Fatalf("%d: %d requests, site %+v", status, got, res.WordPress[0])
			}
		}
		w = &wpServer{home: wpHome(t), other: func(string, int) string { return "" }} // the connection closes with no answer
		res, err = scanWP(t, w, &probeLog{}, Options{WordPress: comps})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(w.asked()) - 1; got != 3 || res.WordPress[0].Stopped != "conn" || !slices.Equal(res.WordPress[0].Asked, []string{"core:"}) {
			t.Fatalf("conn: %d requests, site %+v", got, res.WordPress[0])
		}
	})
}

// One site a name: http on 80 and https on 443 both WordPress is the https one. At most maxWPSites a scan, the rest counted; one pace
// for all.
func TestWordPressSitesOfADomain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		plain := &wpServer{home: wpHome(t)}
		secure := &wpServer{home: wpHome(t), scheme: "https"}
		n := &fakeNet{open: map[string]handler{
			"203.0.113.10:80":  plain.handler(),
			"203.0.113.10:443": overTLS(selfSigned(t, "acme.example", ""), secure.handler()),
		}}
		dns := fakeResolver{"acme.example": addrs("203.0.113.10")}
		none := func(context.Context, netip.Addr) bool { return false }
		res, err := newScanner(t, n, dns, nil, &probeLog{}).DomainWith(t.Context(), "acme.example", Names{}, none, Options{WordPress: plugins("a1")})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.WordPress) != 1 || res.WordPress[0].URL != "https://acme.example" || res.WordPress[0].Host != "acme.example" || res.WordPress[0].Port != 443 {
			t.Fatalf("sites %+v", res.WordPress)
		}
		if !slices.Equal(plain.asked(), []string{"/"}) || !slices.Equal(secure.asked(), []string{"/", "miss", readme("a1")}) {
			t.Fatalf("http %q, https %q", plain.asked(), secure.asked())
		}

		w := &wpServer{home: wpHome(t)}
		n = &fakeNet{open: map[string]handler{"203.0.113.10:80": w.handler()}}
		dns = fakeResolver{}
		names := []string{"a.acme.example", "b.acme.example", "c.acme.example"}
		for _, h := range append(names, "acme.example") {
			dns[h] = addrs("203.0.113.10")
		}
		res, err = newScanner(t, n, dns, nil, &probeLog{}).DomainWith(t.Context(), "acme.example", Names{Chosen: names}, none,
			Options{WordPress: plugins("a1", "a2")})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.WordPress) != maxWPSites || res.WordPressCut != 1 {
			t.Fatalf("%d sites, cut %d", len(res.WordPress), res.WordPressCut)
		}
		if got := len(w.asked()); got != 4+3*3 {
			t.Fatalf("%d requests: %q", got, w.asked())
		}
		w.mu.Lock()
		var reads []time.Time
		for i, p := range w.paths {
			if p != "/" {
				reads = append(reads, w.at[i])
			}
		}
		w.mu.Unlock()
		for i := 1; i < len(reads); i++ {
			if d := reads[i].Sub(reads[i-1]); d < wpPace {
				t.Fatalf("reads of two sites %s apart", d)
			}
		}
	})
}

// Another port of the same name is a site of its own: https on 443 and http on 8080, both WordPress, are both read.
func TestWordPressSitesOfOtherPorts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		secure := &wpServer{home: wpHomeAt(t, "https://"+wpIP), scheme: "https"}
		alt := &wpServer{home: wpHomeAt(t, "http://"+wpIP+":8080")}
		n := &fakeNet{open: map[string]handler{wpIP + ":443": overTLS(selfSigned(t, "acme.example", ""), secure.handler()), wpIP + ":8080": alt.handler()}}
		res, err := newScanner(t, n, fakeResolver{}, nil, &probeLog{}).IPWith(t.Context(), netip.MustParseAddr(wpIP), Options{WordPress: plugins("a1")})
		if err != nil {
			t.Fatal(err)
		}
		var urls []string
		for _, s := range res.WordPress {
			urls = append(urls, s.URL)
		}
		slices.Sort(urls)
		if !slices.Equal(urls, []string{"http://" + wpIP + ":8080", "https://" + wpIP}) || res.WordPressCut != 0 {
			t.Fatalf("sites %q", urls)
		}
		for _, w := range []*wpServer{secure, alt} {
			if got := w.asked(); !slices.Equal(got, []string{"/", "miss", readme("a1")}) {
				t.Fatalf("paths %q", got)
			}
		}
	})
}

// Only the page's own links into WordPress's folders make it WordPress: a page that shows an image of someone else's WordPress
// site is not read. A WordPress whose own links all sit under a path is not read at the root: its site is stopped for that path and
// nothing is asked; a link of the page's own name and port is its own.
func TestWordPressOnlyItsOwnLinks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		img := httpAnswer(200, "text/html", `<html><title>Shop</title><img src="https://news.example/wp-content/uploads/2024/01/a.jpg"></html>`)
		w := &wpServer{home: img}
		res, err := scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1")})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(w.asked(), []string{"/"}) || len(res.WordPress) != 0 {
			t.Fatalf("another site's image: paths %q, sites %+v", w.asked(), res.WordPress)
		}
		blog := httpAnswer(200, "text/html", `<html><head><meta name="generator" content="WordPress 6.4.2">`+
			`<link rel="stylesheet" href="http://`+wpIP+`/blog/wp-content/themes/t/style.css"></head><body><img src="/blog/wp-includes/a.png"></body></html>`)
		w = &wpServer{home: blog}
		res, err = scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1")})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(w.asked(), []string{"/"}) || len(res.WordPress) != 1 {
			t.Fatalf("under /blog/: paths %q, sites %+v", w.asked(), res.WordPress)
		}
		if s := res.WordPress[0]; s.Stopped != "subpath:/blog/" || len(s.Asked) != 0 || len(s.Readings) != 0 || s.Core != (WPReading{}) {
			t.Fatalf("under /blog/: site %+v", s)
		}
		own := httpAnswer(200, "text/html", `<html><img src="http://`+wpIP+`/wp-content/uploads/a.png"></html>`)
		w = &wpServer{home: own}
		res, err = scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1")})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(w.asked(), []string{"/", "/wp-links-opml.php", "miss", readme("a1")}) || len(res.WordPress) != 1 || res.WordPress[0].Stopped != "" {
			t.Fatalf("its own link: paths %q, sites %+v", w.asked(), res.WordPress)
		}
	})
}

// "/" that redirects to a path of the same site is read once more, to tell WordPress; a redirect elsewhere is not followed.
func TestWordPressBehindARedirect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for _, loc := range []string{"/vi/", "http://" + wpIP + "/vi/?lang=vi"} {
			w := &wpServer{home: httpAnswer(301, "text/html", "", "Location: "+loc), files: map[string]string{"/vi/": wpHome(t)}}
			res, err := scanWP(t, w, &probeLog{}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(w.asked(), []string{"/", "/vi/"}) {
				t.Fatalf("%s: paths %q", loc, w.asked())
			}
			if len(res.WordPress) != 1 || res.WordPress[0].Core.Version != "5.5.3" || res.WordPress[0].Core.URL != "http://"+wpIP+"/vi/" {
				t.Fatalf("%s: sites %+v", loc, res.WordPress)
			}
		}
		for _, loc := range []string{"https://other.example/", "https://" + wpIP + "/vi/", "http://" + wpIP + ":8080/vi/", "/"} {
			w := &wpServer{home: httpAnswer(302, "text/html", "", "Location: "+loc), files: map[string]string{"/vi/": wpHome(t)}}
			res, err := scanWP(t, w, &probeLog{}, Options{WordPress: plugins("a1")})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(w.asked(), []string{"/"}) || len(res.WordPress) != 0 {
				t.Fatalf("%s: paths %q, sites %+v", loc, w.asked(), res.WordPress)
			}
		}
	})
}

// The paths a target's settings leave out are never asked, and are counted.
func TestWordPressSkipsTheTargetsPaths(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := &wpServer{home: wpHome(t)}
		res, err := scanWP(t, w, &probeLog{}, Options{SkipPaths: []string{"/wp-content/plugins/"},
			WordPress: append(plugins("a1", "a2"), WPComponent{Kind: "theme", Slug: "example-theme"})})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(w.asked(), []string{"/", "/wp-content/themes/example-theme/style.css"}) || res.WordPress[0].SkippedByPath != 2 {
			t.Fatalf("paths %q, site %+v", w.asked(), res.WordPress[0])
		}
		w = &wpServer{home: wpHomeNoGenerator(t)}
		res, err = scanWP(t, w, &probeLog{}, Options{SkipPaths: []string{"/wp-links"}})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(w.asked(), []string{"/"}) || res.WordPress[0].SkippedByPath != 1 || res.WordPress[0].Core.Outcome != "" {
			t.Fatalf("paths %q, site %+v", w.asked(), res.WordPress[0])
		}
	})
}

// A gentle target is read at one request every two seconds.
func TestWordPressGentlePace(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := &wpServer{home: wpHome(t)}
		if _, err := scanWP(t, w, &probeLog{}, Options{Gentle: true, WordPress: plugins("a1", "a2", "a3")}); err != nil {
			t.Fatal(err)
		}
		g := w.gaps()
		if len(g) != 3 || slices.ContainsFunc(g, func(d time.Duration) bool { return d < gentleWPPace || d > gentleWPPace+time.Millisecond }) {
			t.Fatalf("gaps %v", g)
		}
	})
}

// failingLog takes the first ok writes, then refuses.
type failingLog struct {
	probeLog
	mu sync.Mutex
	ok int
}

func (l *failingLog) Record(ctx context.Context, ps []Probe) error {
	l.mu.Lock()
	l.ok--
	refuse := l.ok < 0
	l.mu.Unlock()
	if refuse {
		return errors.New("disk full")
	}
	return l.probeLog.Record(ctx, ps)
}

// A read the probe log cannot take is not sent: the scan stops.
func TestWordPressNoReadWithoutTheLog(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := &wpServer{home: wpHome(t)}
		n := &fakeNet{open: map[string]handler{wpIP + ":80": w.handler()}}
		s, err := New(Config{Public: testPublic, Probes: &failingLog{ok: 4}, Dial: n.dial, Log: slog.New(slog.DiscardHandler)}) // the port scan's and the page's rows
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.IPWith(t.Context(), netip.MustParseAddr(wpIP), Options{WordPress: plugins("a1")}); err == nil {
			t.Fatal("the scan went on without the probe log")
		}
		if !slices.Equal(w.asked(), []string{"/"}) {
			t.Fatalf("paths %q", w.asked())
		}
	})
}

// The phase has its own time: a site it does not finish is stopped for time and the scan returns as usual; a site is asked at
// most maxWPRequests components. A caller's deadline that comes first binds the phase too: it ends before it, and the scan
// returns, never ErrTooLong.
func TestWordPressPhaseDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var comps []WPComponent
		for i := range 80 {
			comps = append(comps, WPComponent{Kind: "plugin", Slug: fmt.Sprintf("p%02d", i)})
		}
		w := &wpServer{home: wpHome(t)}
		n := &fakeNet{open: map[string]handler{"203.0.113.10:80": w.handler()}}
		dns := fakeResolver{"acme.example": addrs("203.0.113.10"), "b.acme.example": addrs("203.0.113.10"), "c.acme.example": addrs("203.0.113.10")}
		res, err := newScanner(t, n, dns, nil, &probeLog{}).DomainWith(t.Context(), "acme.example", Names{Chosen: []string{"b.acme.example", "c.acme.example"}},
			func(context.Context, netip.Addr) bool { return false }, Options{Gentle: true, WordPress: comps})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.WordPress) != 3 {
			t.Fatalf("sites %+v", res.WordPress)
		}
		var stopped []string
		for _, s := range res.WordPress {
			stopped = append(stopped, s.Stopped)
		}
		if !slices.Equal(stopped, []string{"cap", "time", "time"}) {
			t.Fatalf("stopped %q", stopped)
		}
		if a := len(res.WordPress[0].Asked); a != maxWPRequests+1 { // and core:
			t.Fatalf("first site asked %d", a)
		}
		if got := len(w.asked()) - 3; got > int(wpPhaseTimeout/gentleWPPace)+1 {
			t.Fatalf("%d reads in the phase", got)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		deadline, _ := ctx.Deadline()
		w = &wpServer{home: wpHome(t)}
		n = &fakeNet{open: map[string]handler{wpIP + ":80": w.handler()}}
		res, err = newScanner(t, n, fakeResolver{}, nil, &probeLog{}).IPWith(ctx, netip.MustParseAddr(wpIP), Options{WordPress: comps})
		if err != nil {
			t.Fatalf("the caller's deadline: %v (ErrTooLong: %v)", err, errors.Is(err, ErrTooLong))
		}
		if len(res.WordPress) != 1 || res.WordPress[0].Stopped != "time" {
			t.Fatalf("the caller's deadline: sites %+v", res.WordPress)
		}
		if a := len(res.WordPress[0].Asked); a < 10 || a > maxWPRequests {
			t.Fatalf("the caller's deadline: %d asked", a)
		}
		if !time.Now().Before(deadline) {
			t.Fatal("the scan returned at the caller's deadline")
		}
	})
}

// No components to ask: only WordPress's own version, from /wp-links-opml.php when the page does not name it.
func TestWordPressCoreOnly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		opml := `<?xml version="1.0" encoding="UTF-8"?><!-- generator="WordPress/5.5.3" --><opml version="1.0"><head><title>Links</title></head></opml>`
		w := &wpServer{home: wpHomeNoGenerator(t), files: map[string]string{"/wp-links-opml.php": httpAnswer(200, "text/xml", opml)}}
		res, err := scanWP(t, w, &probeLog{}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(w.asked(), []string{"/", "/wp-links-opml.php"}) {
			t.Fatalf("paths %q", w.asked())
		}
		want := WPReading{Kind: "core", URL: "http://" + wpIP + "/wp-links-opml.php", Outcome: "installed", Version: "5.5.3", From: "opml"}
		if s := res.WordPress[0]; s.Core != want || !slices.Equal(s.Asked, []string{"core:"}) || len(s.Readings) != 0 {
			t.Fatalf("site %+v", s)
		}
		w = &wpServer{home: wpHomeNoGenerator(t)} // the version is not given: WordPress is there, its version unread
		res, err = scanWP(t, w, &probeLog{}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if c := res.WordPress[0].Core; c.Outcome != "unreadable" || c.Version != "" {
			t.Fatalf("core %+v", c)
		}
	})
}
