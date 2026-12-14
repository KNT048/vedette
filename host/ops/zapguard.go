package ops

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/knt048/vedette/host/api"
)

// The link guard of every ZAP plan (zapguard.js, an httpsender script): a spider, ZAP's AJAX spider and an active scan request every
// link they find, and some applications delete or reset their data on a plain GET (measured: a test app's "Reset DB" link, followed by
// the spider of the passive pass, dropped its database; its active scan requested the page 3 more times). On each HTML page the
// spider or the AJAX spider reads, the guard finds the links and forms whose label (text, title, aria-label, an image's alt, a
// submit button) or address (the link, the form's action or formaction, a hidden field's value) says they delete, reset or sign out,
// and keeps ZAP from requesting them: a path without a query leaves the plan's context, and the full URL (ZAP compares a context's
// excludes with a URL without its query) is sent to a closed port of the container instead of the target, whichever job asks for
// it. Every request whose path or query has a word of api.ZapGuardURLWords goes there too, wherever ZAP found it (robots.txt,
// sitemap.xml, a redirect, a page's script), and the plan's context leaves out every path with one; the spiders also avoid logout
// links themselves and do not read URLs in HTML comments.
//
// It fails closed: the plan's context starts locked (zapGuardLock excludes every URL); zaparm.js hands the guard a test page with one
// destructive link, sends that link through ZAP's own sender and lifts the lock only when the guard ZAP runs blocked it; any error
// in the guard, or more URLs to leave out than it keeps, locks the context again and blocks every later request; and zapcheck.js,
// run before each report, says whether the guard still ran (ZAP disables a script whose call fails outside its own code). The
// scripts write zapGuardFile in the work folder; the host reads it into the result (zapReadGuard).
var (
	//go:embed zapguard.js
	zapGuardJS string
	//go:embed zaparm.js
	zapArmJS string
	//go:embed zapcheck.js
	zapCheckJS string
)

const (
	zapGuardName     = "vedette-guard"
	zapArmName       = "vedette-arm"
	zapCheckName     = "vedette-check"
	zapGuardFileName = "guard.js"
	zapArmFileName   = "arm.js"
	zapCheckFileName = "check.js"
	zapGuardFile     = "guard.tsv"
	zapGuardLock     = "^.*$"
	// zapGuardExcludes caps the paths the guard leaves out of the context, zapGuardBlocks the URLs with a query it blocks: past
	// either the run locks (overflow).
	zapGuardExcludes = 200
	zapGuardBlocks   = 1000
	// zapGuardFileMax bounds the guard's file the host reads: a line per URL left out (the guard writes none longer than
	// zapGuardLineMax) and the lines of its state. A bigger file is not read (failed): its last lines may say the guard stopped.
	zapGuardFileMax = 2 << 20
	zapGuardLineMax = 1100
)

// zapGuardScript is the guard with its parameters: the plan's page (never left out, as the root), the words of the labels and of the
// addresses, and the caps.
func zapGuardScript(pageURL string) []byte {
	cfg, _ := json.Marshal(struct {
		Page        string   `json:"page"`
		LabelWords  []string `json:"labelWords"`
		URLWords    []string `json:"urlWords"`
		MaxExcludes int      `json:"maxExcludes"`
		MaxBlocks   int      `json:"maxBlocks"`
	}{pageURL, zapAjaxWords, api.ZapGuardURLWords, zapGuardExcludes, zapGuardBlocks})
	return []byte(strings.Replace(zapGuardJS, "__VEDETTE_GUARD_CONFIG__", string(cfg), 1))
}

// zapGuardURLRE is the exclude of every URL of the page's origin that has a word of api.ZapGuardURLWords in its path (ZAP compares a
// context's excludes with a URL without its query; the guard blocks a query's words): the word with no letter right before or
// after it, in any case, and the two-word spellings (log-out, sign_out, shut down).
func zapGuardURLRE(pageURL string) string {
	words := slices.Clone(api.ZapGuardURLWords)
	words = append(words, `log[-_ +]?out`, `log[-_ +]?off`, `sign[-_ +]?out`, `shut[-_ +]?down`)
	// no lookaround: the same pattern in Java (ZAP) and in Go (the tests)
	return "(?i)^" + zapOriginRE(pageURL) + "/(?:.*[^a-z])?(?:" + strings.Join(words, "|") + ")(?:[^a-z].*)?$"
}

// guard writes the jobs that load the guard and its two scripts, and lift the plan's lock: the guard, the script that tests it, the
// script that checks it before each report (check), and the test's run.
func (z *zapPlanWriter) guard() {
	for _, s := range []struct{ kind, name, file string }{
		{"httpsender", zapGuardName, zapGuardFileName}, {"standalone", zapArmName, zapArmFileName}, {"standalone", zapCheckName, zapCheckFileName},
	} {
		z.w("  - type: script",
			"    parameters:",
			"      action: add",
			"      type: "+s.kind,
			"      engine: \"Graal.js\"",
			"      name: "+s.name,
			"      source: "+zapQuote(zapWorkDir+"/"+s.file))
	}
	z.run(zapArmName)
}

// check writes the run of the script that says whether the guard still runs: before each report.
func (z *zapPlanWriter) check() { z.run(zapCheckName) }

func (z *zapPlanWriter) run(name string) {
	z.w("  - type: script",
		"    parameters:",
		"      action: run",
		"      type: standalone",
		"      name: "+name)
}

// writeZapGuard writes the guard and its two scripts into the work folder, readable by the container's zap user.
func writeZapGuard(wrk, pageURL string) error {
	for name, b := range map[string][]byte{zapGuardFileName: zapGuardScript(pageURL), zapArmFileName: []byte(zapArmJS), zapCheckFileName: []byte(zapCheckJS)} {
		if err := os.WriteFile(filepath.Join(wrk, name), b, 0o644); err != nil { //nolint:gosec // ZAP's user reads it in the container
			return err
		}
	}
	return nil
}

// zapReadGuard reads what the guard of a run did (zapGuardFile, written in a folder the container owns: untrusted; opened as a
// regular file only, never through a link). Armed only when the file says so and nothing says the guard stopped ("error",
// "overflow", "locked"). A URL it left out is kept when it is of the page's own origin, within api.ZapMaxGuardPathLen and of the
// characters of a path to skip, with a word of the guard's lists, each once; a URL with a query whose path ZAP requested all the same
// ("c": the issue of that path was looked at again) is not; a "p" line (the root or the page, still scanned, a destructive form's
// submission to it blocked) is a partial skip. A URL of the origin that cannot be kept, a line too long, the guard's
// own "incomplete", or more than api.ZapMaxGuardSkips URLs make the run incomplete: core then closes nothing of the page.
func zapReadGuard(wrk string, p zapPage) (string, []api.ZapGuardSkip) {
	f, _, err := openRegularNoFollow(filepath.Join(wrk, zapGuardFile))
	if err != nil {
		return api.ZapGuardFailed, nil
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, zapGuardFileMax+1))
	if err != nil || len(b) > zapGuardFileMax {
		return api.ZapGuardFailed, nil
	}
	page, err := url.Parse(p.url)
	if err != nil {
		return api.ZapGuardFailed, nil
	}
	armed, locked, incomplete, bad := false, false, false, ""
	covered := map[string]bool{}
	var skips []api.ZapGuardSkip
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, "\t")
		switch {
		case len(line) > zapGuardLineMax:
			incomplete = incomplete || f[0] == "x"
		case f[0] == "armed":
			armed = true
		case f[0] == api.ZapGuardError || f[0] == api.ZapGuardOverflow:
			bad = cmp.Or(bad, f[0])
		case f[0] == "locked":
			locked = true
		case f[0] == "incomplete":
			incomplete = true
		case f[0] == "c" && len(f) == 2:
			if u, err := url.Parse(f[1]); err == nil && zapSameOrigin(page, u) {
				covered[strings.ToLower(zapPathOnly(u.EscapedPath()))] = true
			}
		case (f[0] == "x" || f[0] == "p") && len(f) == 4:
			u, err := url.Parse(f[1])
			if err != nil || !zapSameOrigin(page, u) {
				continue // another origin: out of the plan's context, never requested
			}
			s, ok := zapGuardSkip(u, f[2])
			if !ok {
				incomplete = true // a URL of the page that core could not be told about
				continue
			}
			s.Partial = f[0] == "p" // the root or the page: still scanned, a destructive form's submission to it blocked
			if !slices.ContainsFunc(skips, func(o api.ZapGuardSkip) bool { return o.Path == s.Path && o.Partial == s.Partial }) {
				skips = append(skips, s)
			}
		}
	}
	skips = slices.DeleteFunc(skips, func(s api.ZapGuardSkip) bool {
		path, _, query := strings.Cut(s.Path, "?")
		return query && !s.Partial && covered[strings.ToLower(zapPathOnly(path))]
	})
	if len(skips) > api.ZapMaxGuardSkips {
		skips, incomplete = skips[:api.ZapMaxGuardSkips], true
	}
	switch {
	case !armed:
		return api.ZapGuardFailed, nil
	case bad != "":
		return bad, skips
	case locked:
		return api.ZapGuardError, skips
	case incomplete:
		return api.ZapGuardIncomplete, skips
	}
	return api.ZapGuardArmed, skips
}

// zapPathOnly is an escaped path up to its first ';' (the path core keeps of an issue's address).
func zapPathOnly(path string) string {
	path, _, _ = strings.Cut(path, ";")
	return cmp.Or(path, "/")
}

// zapSameOrigin says u is of the page's origin: its scheme, its host in any case, its port with the scheme's own standing for none,
// and no user info.
func zapSameOrigin(page, u *url.URL) bool {
	return u.Scheme == page.Scheme && strings.EqualFold(u.Hostname(), page.Hostname()) && zapPortOf(u) == zapPortOf(page) && u.User == nil
}

// zapGuardSkip checks one URL of the page's origin the guard left out: its escaped path and query within the limits and in the
// characters of a path to skip, and a word of the guard's lists.
func zapGuardSkip(u *url.URL, word string) (api.ZapGuardSkip, bool) {
	path := u.EscapedPath()
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	if path == "" || len(path) > api.ZapMaxGuardPathLen || !api.ZapGuardPathOK(path) {
		return api.ZapGuardSkip{}, false
	}
	if !slices.Contains(zapAjaxWords, word) && !slices.Contains(api.ZapGuardURLWords, word) {
		return api.ZapGuardSkip{}, false
	}
	return api.ZapGuardSkip{Path: path, Word: word}, true
}

// zapPortOf is a URL's port, the scheme's own when it names none.
func zapPortOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return map[string]string{"http": "80", "https": "443"}[u.Scheme]
}
