package surface

import (
	"bytes"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// The readers of what a WordPress site sends: its home page (is it WordPress, its version, the plugins and themes it links to), a
// plugin's readme.txt, a theme's style.css and /wp-links-opml.php. Everything here is untrusted text (SYS-6): matched with
// linear-time regular expressions on at most maxPageBody bytes, and a reader says a component is installed only on the shape of its
// own file, never on a page that answers every path with 200 (a soft 404). Every version returned passes versionRE, every folder
// name slugRE; anything else is dropped (fail closed).

var (
	versionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.\-]{0,39}$`)
	slugRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)

	metaRE  = regexp.MustCompile(`(?is)<meta\b[^>]{0,1000}>`)
	attrRE  = regexp.MustCompile(`(?is)([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	opmlRE  = regexp.MustCompile(`generator="WordPress/([^"]{1,64})"`)
	assetRE = regexp.MustCompile(`/wp-content/(plugins|themes)/([a-z0-9][a-z0-9_-]{0,99})/([^"'\s<>()\\]{0,400})`)

	readmeTitleRE = regexp.MustCompile(`^===\s*.+\s*===$`)
	sectionRE     = regexp.MustCompile(`^==[^=].*==$`)
	changelogRE   = regexp.MustCompile(`(?i)^==\s*changelog\s*==$`)
	// a line that heads a release in a changelog ("= 1.2.3 =", "#### 1.2.3", "**1.2.3**", "Version 1.2.3", "1.2.3 - date"), not a
	// bullet that names some other version ("* Works with WordPress 6.4")
	releaseLineRE = regexp.MustCompile(`(?i)^(?:=|#|\*\*|v|version\b|[0-9])`)
	versionTokRE  = regexp.MustCompile(`[0-9]+(?:\.[0-9A-Za-z]+)+(?:-[0-9A-Za-z.]+)?`)
)

// readOutcome is what one read of a component's file says.
type readOutcome int

const (
	outcomeAbsent     readOutcome = iota // 404, a redirect, another 4xx, or a 200 that is not the file (a soft 404)
	outcomeInstalled                     // the file, in its own shape
	outcomeDenied                        // 401 or 403: there may be a component, the site would not say
	outcomeUnreadable                    // a server error, or a file that starts like the component's own but has no header
)

// String is the Outcome of a WPReading ("" for absent: no reading is kept).
func (r readOutcome) String() string {
	switch r {
	case outcomeInstalled:
		return "installed"
	case outcomeDenied:
		return "denied"
	case outcomeUnreadable:
		return "unreadable"
	}
	return ""
}

// isWordPress says whether a page is a WordPress site's: a 200 whose body links to /wp-content/ or /wp-includes/ (also written
// with escaped slashes, as in inline scripts), names WordPress as its generator, or whose Link header announces the REST API
// (api.w.org). rawBody is the page as it was sent.
func isWordPress(status int, h http.Header, rawBody string) bool {
	if status != http.StatusOK {
		return false
	}
	body := strings.ReplaceAll(rawBody, `\/`, "/")
	if strings.Contains(body, "/wp-content/") || strings.Contains(body, "/wp-includes/") {
		return true
	}
	for _, l := range h.Values("Link") {
		if strings.Contains(strings.ToLower(l), "api.w.org") {
			return true
		}
	}
	_, ok := generator(rawBody)
	return ok
}

// generator reads the page's <meta name="generator" content="WordPress …">: what follows "WordPress", and whether there is one.
func generator(rawBody string) (string, bool) {
	for _, tag := range metaRE.FindAllString(rawBody, 200) {
		var name, content string
		for _, m := range attrRE.FindAllStringSubmatch(tag, 20) {
			v := m[2] + m[3] + m[4] // one of them is set
			switch strings.ToLower(m[1]) {
			case "name":
				name = v
			case "content":
				content = v
			}
		}
		if !strings.EqualFold(strings.TrimSpace(name), "generator") {
			continue
		}
		f := strings.Fields(content)
		if len(f) > 0 && strings.EqualFold(f[0], "wordpress") {
			if len(f) > 1 {
				return f[1], true
			}
			return "", true
		}
	}
	return "", false
}

// coreFromPage is the WordPress version the page's generator meta names, "" when it names none that passes versionRE.
func coreFromPage(rawBody string) string {
	v, _ := generator(rawBody)
	return version(v)
}

// coreFromOPML is the version in the generator comment of /wp-links-opml.php ("WordPress/5.5.3"), "".
func coreFromOPML(body []byte) string {
	if m := opmlRE.FindSubmatch(body); m != nil {
		return version(string(m[1]))
	}
	return ""
}

// slugsOnPage are the plugin and theme folders the page links to (/wp-content/plugins/<slug>/…), each once, sorted.
func slugsOnPage(rawBody string) (plugins, themes []string) {
	for _, m := range assetRE.FindAllStringSubmatch(strings.ReplaceAll(rawBody, `\/`, "/"), 2000) {
		if m[1] == "plugins" {
			plugins = append(plugins, m[2])
		} else {
			themes = append(themes, m[2])
		}
	}
	slices.Sort(plugins)
	slices.Sort(themes)
	return slices.Compact(plugins), slices.Compact(themes)
}

// pluginVers is the ?ver= of each plugin's assets on the page, the first valid one a plugin: what the site says it loads, kept as
// evidence only (a plugin may set it to anything, WordPress's own version by default).
func pluginVers(rawBody string) map[string]string {
	out := map[string]string{}
	for _, m := range assetRE.FindAllStringSubmatch(strings.ReplaceAll(rawBody, `\/`, "/"), 2000) {
		if m[1] != "plugins" || out[m[2]] != "" {
			continue
		}
		_, query, ok := strings.Cut(m[3], "?")
		if !ok {
			continue
		}
		q, err := url.ParseQuery(strings.ReplaceAll(query, "&amp;", "&"))
		if err != nil {
			continue
		}
		if v := version(q.Get("ver")); v != "" {
			out[m[2]] = v
		}
	}
	return out
}

// version is v when it passes versionRE, a leading "v" taken off; "" otherwise.
func version(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	if versionRE.MatchString(v) {
		return v
	}
	return ""
}

// statusOutcome is what a status says before the body is read: ok when it is 200 and the body decides.
func statusOutcome(status int) (readOutcome, bool) {
	switch {
	case status == http.StatusOK:
		return outcomeAbsent, true
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return outcomeDenied, false
	case status >= 500:
		return outcomeUnreadable, false
	}
	return outcomeAbsent, false // 404, 410, a redirect (never followed), another answer: not there
}

// looksHTML says whether an answer is a web page (its type, or a body that starts with a tag): never a readme or a stylesheet.
func looksHTML(contentType string, body []byte) bool {
	if mt, _, err := mime.ParseMediaType(contentType); err == nil && (mt == "text/html" || mt == "application/xhtml+xml") {
		return true
	}
	return bytes.HasPrefix(trimText(body), []byte("<"))
}

// trimText drops a byte-order mark and the white space around a file.
func trimText(b []byte) []byte {
	return bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(b), []byte("\xef\xbb\xbf")))
}

// headerValue is the value of "Key: value" when line is that header line (any case, after comment marks), else "", false.
func headerValue(line, key string) (string, bool) {
	line = strings.TrimLeft(line, " \t*#@/")
	if len(line) < len(key) || !strings.EqualFold(line[:len(key)], key) {
		return "", false
	}
	return strings.TrimSpace(line[len(key):]), true
}

// readReadme reads a plugin's readme.txt. Installed: a 200 that is not a web page, whose first line is a title ("=== Name ==="),
// with a "Stable tag:" or "Requires at least:" line in its header. stable is the Stable tag ("trunk" is none), changelog the first
// release under "== Changelog ==": a readme's Stable tag often lags the release, so exposure takes the higher of the two. A title
// with no header line is a component whose version cannot be read (outcomeUnreadable).
func readReadme(status int, contentType string, body []byte) (r readOutcome, stable, changelog string) {
	if o, ok := statusOutcome(status); !ok {
		return o, "", ""
	}
	if looksHTML(contentType, body) {
		return outcomeAbsent, "", ""
	}
	lines := strings.Split(string(trimText(body)), "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	if len(lines) == 0 || !readmeTitleRE.MatchString(lines[0]) {
		return outcomeAbsent, "", ""
	}
	header, tagged := false, false
	for _, l := range lines[1:] {
		if sectionRE.MatchString(l) {
			break // the header ends at the first section
		}
		if v, ok := headerValue(l, "Stable tag:"); ok && !tagged { // the first one counts
			header, tagged = true, true
			if !strings.EqualFold(v, "trunk") {
				stable = version(v)
			}
		}
		if _, ok := headerValue(l, "Requires at least:"); ok {
			header = true
		}
	}
	if !header {
		return outcomeUnreadable, "", ""
	}
	return outcomeInstalled, stable, firstRelease(lines)
}

// firstRelease is the version of the first release line under "== Changelog ==", "" when there is none before the next section.
func firstRelease(lines []string) string {
	at := slices.IndexFunc(lines, changelogRE.MatchString)
	if at < 0 {
		return ""
	}
	for _, l := range lines[at+1 : min(len(lines), at+1+400)] {
		if sectionRE.MatchString(l) {
			return ""
		}
		if !releaseLineRE.MatchString(l) {
			continue
		}
		if v := version(versionTokRE.FindString(l)); v != "" {
			return v
		}
	}
	return ""
}

// readStyle reads a theme's style.css. Installed: a 200 that is not a web page whose first comment, before any rule, names the theme
// ("Theme Name:"); version is its "Version:".
func readStyle(status int, contentType string, body []byte) (r readOutcome, ver string) {
	if o, ok := statusOutcome(status); !ok {
		return o, ""
	}
	if looksHTML(contentType, body) {
		return outcomeAbsent, ""
	}
	css := trimText(body)
	start := bytes.Index(css, []byte("/*"))
	if start < 0 || start > 8<<10 || bytes.IndexByte(css[:start], '{') >= 0 {
		return outcomeAbsent, ""
	}
	end := bytes.Index(css[start+2:], []byte("*/"))
	if end < 0 {
		return outcomeAbsent, ""
	}
	named := false
	for l := range strings.SplitSeq(string(css[start+2:start+2+end]), "\n") {
		l = strings.TrimSpace(l)
		if v, ok := headerValue(l, "Theme Name:"); ok && v != "" {
			named = true
		}
		if v, ok := headerValue(l, "Version:"); ok && ver == "" {
			ver = version(v)
		}
	}
	if !named {
		return outcomeAbsent, ""
	}
	return outcomeInstalled, ver
}
