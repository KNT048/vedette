package surface

import (
	"bytes"
	"cmp"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The readers of what a WordPress site sends: its home page (is it WordPress, its version, the plugins and themes it links to), a
// plugin's readme.txt, a theme's style.css and /wp-links-opml.php. Everything here is untrusted text (SYS-6): matched with
// linear-time regular expressions on at most maxPageBody bytes. A reader says a component is installed only on the shape of its own
// file; whether an answer of another shape means "not there" is judged against how the same site answers a file it cannot have
// (judge, missAnswer), so a site that answers every path with a page of its own (a soft 404) neither shows components nor hides
// them, and one that fails every request (a 5xx, a firewall rule's 4xx) hides none. Every version returned passes versionRE, every
// folder name slugRE; anything else is dropped (fail closed).

var (
	versionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.\-]{0,39}$`)
	slugRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)

	metaRE = regexp.MustCompile(`(?is)<meta\b[^>]{0,1000}>`)
	attrRE = regexp.MustCompile(`(?is)([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	opmlRE = regexp.MustCompile(`generator="WordPress/([^"]{1,64})"`)
	// wpLinkRE is a link into /wp-content/ or /wp-includes/ that starts after a quote, "=", "(", ",", ";", ">" or a space: an
	// optional scheme and host ("https://name:port", "//name"), an optional path before the folder ("/blog"), the folder, and what
	// follows it. A path that does not start at such a mark ("blog/wp-content/", text) is no link.
	wpLinkRE = regexp.MustCompile(`(?:^|[\s"'=(,;>])((?i:https?:)?//[^/\s"'<>()\\?#]{1,262})?((?:/[^/\s"'<>()\\?#]{1,100}){0,8}?)/(wp-content|wp-includes)/([^"'\s<>()\\]{0,500})`)
	// assetRE is a plugin's or theme's file under /wp-content/: its kind, folder and the rest of its path.
	assetRE  = regexp.MustCompile(`^(plugins|themes)/([a-z0-9][a-z0-9_-]{0,99})/(.*)$`)
	subSegRE = regexp.MustCompile(`^[A-Za-z0-9._~%-]{1,40}$`)

	readmeTitleRE = regexp.MustCompile(`^===\s*.+\s*===$`)
	sectionRE     = regexp.MustCompile(`^==[^=].*==$`)
	changelogRE   = regexp.MustCompile(`(?i)^==\s*changelog\s*==$`)
	// releaseRE is a line that heads a release in a changelog, its version right after the mark: "= 1.2.3 =", "== 1.2.3 ==",
	// "#### 1.2.3", "**1.2.3**", "* 1.2.3", "Version 1.2.3", "v1.2.3", "1.2.3 - date", "1.2.3 (date)". A line that names a version
	// further on ("* Fixes for 6.4.1", "**Note:** requires PHP 7.4") is not one; neither is a date ("2024.01.15 - …", isDate).
	releaseRE = regexp.MustCompile(`(?i)^(?:` +
		`(?:=+|#+)\s*\[?(?:version:?\s*)?v?(` + versionTok + `)(?:$|[^0-9a-z_])` +
		`|\*\*\s*(?:version:?\s*)?v?(` + versionTok + `)\s*(?:\*\*|[-–—(:])` +
		`|\*\s+(?:version:?\s*)?v?(` + versionTok + `)\s*(?:$|[-–—(:])` +
		`|(?:version:?\s*v?|v)(` + versionTok + `)(?:$|[^0-9a-z_])` +
		`|\[?(` + versionTok + `)\]?\s*(?:$|[-–—(]))`)
)

// maxSubSeg is how many segments of a sub-path a site's stop reason keeps.
const maxSubSeg = 3

// versionTok is a version as a changelog writes it: numbers with at least one dot, an optional suffix ("1.2.3-beta").
const versionTok = `[0-9]+(?:\.[0-9A-Za-z]+)+(?:-[0-9A-Za-z.]+)?`

// readOutcome is what one read of a component's file says.
type readOutcome int

const (
	outcomeAbsent     readOutcome = iota // 404 or 410, or the 200 or redirect the site gives a file it cannot have (missAnswer)
	outcomeInstalled                     // the file, in its own shape
	outcomeDenied                        // 401 or 403: there may be a component, the site would not say
	outcomeUnreadable                    // any other answer: a server error, another 3xx or 4xx, a page or a file of another shape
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

// fileShape is what an answer is as a component's file.
type fileShape int

const (
	shapeOther fileShape = iota // not the file: another status, a web page, another shape
	shapeFile                   // the file in its own shape
	shapeStart                  // a readme's title with no header after it: the file, its version unreadable
)

// missAnswer is how a site answered a file it cannot have (a plugin folder of 16 random hex digits): the shape of its "not here".
// to is where a redirect went (redirectTo); shaped says the answer looked like a readme itself, so on this site the shape of a
// readme proves nothing.
type missAnswer struct {
	status int
	html   bool
	to     string
	shaped bool
}

// same says an answer is the site's "not here" for a missing file: a 200 of the same kind (page or not) as its 200 for one (a soft
// 404), or a redirect to the same place as its redirect. Any other status says nothing even when it is the same: a site that answers
// every request with a 5xx or a firewall rule's 4xx is failing, not missing every file.
func (m *missAnswer) same(status int, html bool, to string) bool {
	if m == nil || m.status != status || m.html != html {
		return false
	}
	switch {
	case status == http.StatusOK:
		return true
	case status >= 300 && status <= 399:
		return to != "" && m.to == to
	}
	return false
}

// judge is what one answer for a component's file says. 404 and 410 are absent; the file's own shape is installed (unless the
// site's answer to a missing readme had that shape too); 401 and 403 are denied, never absent; a 200 or redirect the same as the
// site's to a missing file (miss, nil when that read got no answer; missAnswer.same) is absent; anything else (a 5xx or another 4xx
// even when the missing file got the same) is unreadable, never absent.
func judge(kind string, status int, html bool, to string, shape fileShape, miss *missAnswer) readOutcome {
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return outcomeAbsent
	case shape == shapeFile && (kind != "plugin" || miss == nil || !miss.shaped):
		return outcomeInstalled
	case shape != shapeOther:
		return outcomeUnreadable
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return outcomeDenied
	case miss.same(status, html, to):
		return outcomeAbsent
	}
	return outcomeUnreadable
}

// redirectTo is where a redirect's Location goes, read against the URL asked: scheme, host and path, without query or fragment;
// "" when there is none.
func redirectTo(asked, location string) string {
	if location == "" {
		return ""
	}
	base, err := url.Parse(asked)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(location)
	if err != nil {
		return ""
	}
	u := base.ResolveReference(ref)
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.EscapedPath()
}

// origin is the scheme, host and port of a page: what a link must name to be the page's own.
type origin struct {
	scheme, host string
	port         int
}

// owns says whether a link's "scheme://host:port" or "//host" is the page's own host and port (the scheme's port when it names
// none).
func (o origin) owns(prefix string) bool {
	scheme, hostport, _ := strings.Cut(prefix, "//")
	scheme = strings.ToLower(strings.TrimSuffix(scheme, ":"))
	if scheme == "" {
		scheme = o.scheme
	}
	if strings.Contains(hostport, "@") {
		return false
	}
	u, err := url.Parse(scheme + "://" + hostport + "/")
	if err != nil {
		return false
	}
	port := cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443"}[scheme])
	return strings.EqualFold(u.Hostname(), o.host) && port == strconv.Itoa(o.port)
}

// wpLink is one link of a page into /wp-content/ or /wp-includes/ on the page's own site: sub the path before the folder ("" at
// the root, "/blog"), dir the folder, rest what follows it.
type wpLink struct{ sub, dir, rest string }

// wpLinks are the page's links into /wp-content/ and /wp-includes/ on its own site (also written with escaped slashes, as in inline
// scripts): a path from the root, or a URL of the page's own host and port. A link to another host (a CDN, someone else's site) is
// not the page's and says nothing about it.
func wpLinks(o origin, rawBody string) []wpLink {
	var out []wpLink
	for _, m := range wpLinkRE.FindAllStringSubmatch(strings.ReplaceAll(rawBody, `\/`, "/"), 2000) {
		if m[1] == "" || o.owns(m[1]) {
			out = append(out, wpLink{sub: m[2], dir: m[3], rest: m[4]})
		}
	}
	return out
}

// isWordPress says whether a page is a WordPress site's: a 200 that links into /wp-content/ or /wp-includes/ on its own site
// (wpLinks), names WordPress as its generator, or whose Link header announces the REST API (api.w.org). rawBody is the page as it
// was sent.
func isWordPress(o origin, status int, h http.Header, rawBody string) bool {
	if status != http.StatusOK {
		return false
	}
	if len(wpLinks(o, rawBody)) > 0 {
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

// subpath is where WordPress sits when every link of the page into its folders on its own site is under one path ("/blog/"),
// "" when one is at the root (or there is none). A path of another form is cut to its first maxSubSeg segments of subSegRE
// (WordPress is still under them); "?" when not even the first is of that form.
func subpath(links []wpLink) string {
	sub := ""
	for _, l := range links {
		if l.sub == "" {
			return ""
		}
		if sub == "" {
			sub = l.sub
		}
	}
	if sub == "" {
		return ""
	}
	out := ""
	for i, seg := range strings.Split(strings.TrimPrefix(sub, "/"), "/") {
		if i == maxSubSeg || !subSegRE.MatchString(seg) {
			break
		}
		out += "/" + seg
	}
	if out == "" {
		return "?"
	}
	return out + "/"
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

// asset is a plugin's or theme's file the page links to at the root of its own site.
type asset struct{ kind, slug, rest string }

// assets are the plugin and theme files the page links to under /wp-content/ at the root of its own site (wpLinks).
func assets(o origin, rawBody string) []asset {
	var out []asset
	for _, l := range wpLinks(o, rawBody) {
		if l.sub != "" || l.dir != "wp-content" {
			continue
		}
		if m := assetRE.FindStringSubmatch(l.rest); m != nil {
			out = append(out, asset{kind: m[1], slug: m[2], rest: m[3]})
		}
	}
	return out
}

// slugsOnPage are the plugin and theme folders the page links to on its own site (/wp-content/plugins/<slug>/…), each once,
// sorted.
func slugsOnPage(o origin, rawBody string) (plugins, themes []string) {
	for _, a := range assets(o, rawBody) {
		if a.kind == "plugins" {
			plugins = append(plugins, a.slug)
		} else {
			themes = append(themes, a.slug)
		}
	}
	slices.Sort(plugins)
	slices.Sort(themes)
	return slices.Compact(plugins), slices.Compact(themes)
}

// pluginVers is the ?ver= of each plugin's assets on the page (its own site's), the first valid one a plugin: what the site says it
// loads, kept as evidence only (a plugin may set it to anything, WordPress's own version by default).
func pluginVers(o origin, rawBody string) map[string]string {
	out := map[string]string{}
	for _, a := range assets(o, rawBody) {
		if a.kind != "plugins" || out[a.slug] != "" {
			continue
		}
		_, query, ok := strings.Cut(a.rest, "?")
		if !ok {
			continue
		}
		q, err := url.ParseQuery(strings.ReplaceAll(query, "&amp;", "&"))
		if err != nil {
			continue
		}
		if v := version(q.Get("ver")); v != "" {
			out[a.slug] = v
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

// looksHTML says whether an answer is a web page (its type, or a body that starts with a tag): never a readme or a stylesheet.
func looksHTML(contentType string, body []byte) bool {
	if mt, _, err := mime.ParseMediaType(contentType); err == nil && (mt == "text/html" || mt == "application/xhtml+xml") {
		return true
	}
	return bytes.HasPrefix(trimText(body), []byte("<"))
}

// looksCSS says whether an answer is a stylesheet: a 200 that is not a web page, sent as text/css or holding ".wp-core-ui" (the class
// every rule of WordPress's button styles, controlPath, sits under).
func looksCSS(status int, contentType string, body []byte) bool {
	if status != http.StatusOK || looksHTML(contentType, body) {
		return false
	}
	if mt, _, err := mime.ParseMediaType(contentType); err == nil && mt == "text/css" {
		return true
	}
	return bytes.Contains(body, []byte(".wp-core-ui"))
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

// readReadme reads the shape of a plugin's readme.txt. The file: a 200 that is not a web page, whose first line is a title
// ("=== Name ==="), with a "Stable tag:" or "Requires at least:" line in its header. stable is the Stable tag ("trunk" is none),
// changelog the first release under "== Changelog ==": a readme's Stable tag often lags the release, so exposure takes the higher of
// the two. A title with no header line is the file whose version cannot be read (shapeStart).
func readReadme(status int, contentType string, body []byte) (shape fileShape, stable, changelog string) {
	if status != http.StatusOK || looksHTML(contentType, body) {
		return shapeOther, "", ""
	}
	lines := strings.Split(string(trimText(body)), "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	if len(lines) == 0 || !readmeTitleRE.MatchString(lines[0]) {
		return shapeOther, "", ""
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
		return shapeStart, "", ""
	}
	return shapeFile, stable, firstRelease(lines)
}

// firstRelease is the version of the first release heading (releaseRE) under "== Changelog ==", "" when there is none before the
// next section.
func firstRelease(lines []string) string {
	at := slices.IndexFunc(lines, changelogRE.MatchString)
	if at < 0 {
		return ""
	}
	for _, l := range lines[at+1 : min(len(lines), at+1+400)] {
		if v, ok := releaseOf(l); ok {
			if v != "" {
				return v
			}
			continue
		}
		if sectionRE.MatchString(l) {
			return ""
		}
	}
	return ""
}

// releaseOf is the version of a release heading, ok when the line is one; "" for a heading whose version is not one (a date, a
// version of another form).
func releaseOf(line string) (string, bool) {
	m := releaseRE.FindStringSubmatch(line)
	if m == nil {
		return "", false
	}
	tok := cmp.Or(m[1], m[2], m[3], m[4], m[5])
	if first, _, _ := strings.Cut(tok, "."); len(first) >= 4 { // "2024.01.15": a date, not a release
		return "", true
	}
	return version(tok), true
}

// readStyle reads the shape of a theme's style.css. The file: a 200 that is not a web page whose first comment, before any rule,
// names the theme ("Theme Name:"); ver is its "Version:".
func readStyle(status int, contentType string, body []byte) (shape fileShape, ver string) {
	if status != http.StatusOK || looksHTML(contentType, body) {
		return shapeOther, ""
	}
	css := trimText(body)
	start := bytes.Index(css, []byte("/*"))
	if start < 0 || start > 8<<10 || bytes.IndexByte(css[:start], '{') >= 0 {
		return shapeOther, ""
	}
	end := bytes.Index(css[start+2:], []byte("*/"))
	if end < 0 {
		return shapeOther, ""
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
		return shapeOther, ""
	}
	return shapeFile, ver
}
