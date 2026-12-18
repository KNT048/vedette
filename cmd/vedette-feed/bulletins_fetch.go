package main

// bulletins-fetch: the pages of each bulletin source saved into a directory (bulletins_store.go), for bulletins-read and the
// aggregate step. Per source the index is read once a run, then only pages not saved yet are fetched (at most --max-pages requests a
// source), one request a second per host, plain HTTPS GETs with the project's User-Agent, redirects only within the same host and
// size caps on every answer. Nothing works around a site's bot protection: an answer other than 200 is a note, never retried. A
// source whose terms allow no robot (by_hand) has only its feed read; its pages are read from the copies a person saved.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/pagetext"
)

const (
	bfUserAgent     = "Vedette (+https://github.com/KNT048/vedette)"
	bfMaxIndexBytes = 4 << 20
	bfMaxPageBytes  = 2 << 20
	bfMaxChanBytes  = 1 << 10
	bfMaxItems      = 2000
	bfMaxPatches    = 40 // releases probed in one line
	bfTimeout       = 30 * time.Second
	bfMaxRedirects  = 3
	bfShowByHand    = 20 // pages to save by hand listed by name; the rest counted
)

type fetchRun struct {
	client   *http.Client
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration) error
	gap      time.Duration
	last     map[string]time.Time
	maxPages int
	refresh  time.Duration
	dir      string
	out      io.Writer
}

// fetchReport is what one source's fetch did.
type fetchReport struct {
	source            string
	items             int // pages the index lists (in the since window)
	added, changed    int
	requests          int // page requests
	unchanged         int
	capped            bool
	toSaveByHand      []string // "url -> file"
	notes             []string
	failed            string // the index could not be read
	refreshed, probes int
}

func runBulletinsFetch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bulletins-fetch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sources := fs.String("sources", "", "the bulletin sources file (content/catalog/bulletin-sources.json)")
	dir := fs.String("dir", "", "the directory of the saved pages, read and updated")
	maxPages := fs.Int("max-pages", 40, "page requests per source and run, at most")
	refreshDays := fs.Int("refresh-days", 30, "a page fetched more than this many days ago is fetched again when a run has requests left (0: never)")
	only := fs.String("source", "", "fetch this source only")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *sources == "" || *dir == "" || *maxPages < 1 || *maxPages > 1000 || *refreshDays < 0 {
		return errUsage
	}
	srcs, err := loadBulletinSources(*sources)
	if err != nil {
		return err
	}
	r := &fetchRun{client: fetchClient(nil), now: time.Now, sleep: sleepCtx, gap: time.Second, last: map[string]time.Time{}, maxPages: *maxPages,
		refresh: time.Duration(*refreshDays) * 24 * time.Hour, dir: *dir, out: stdout}
	return r.run(ctx, srcs, *only)
}

// fetchClient is the client of the fetch step: base's transport (nil: the default one), redirects only to https on the same host, at
// most bfMaxRedirects.
func fetchClient(base *http.Client) *http.Client {
	c := &http.Client{Timeout: bfTimeout}
	if base != nil {
		c.Transport = base.Transport
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > bfMaxRedirects || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
			return errors.New("a redirect to another host, or too many")
		}
		return nil
	}
	return c
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *fetchRun) run(ctx context.Context, srcs []bulletinSource, only string) error {
	if err := os.MkdirAll(r.dir, 0o755); err != nil { //nolint:gosec // G301: the saved pages are public text
		return err
	}
	failed := 0
	found := false
	for _, s := range srcs {
		if only != "" && s.ID != only {
			continue
		}
		found = true
		rep := &fetchReport{source: s.ID}
		switch s.Index.Kind {
		case kindRSSFull, kindRSSLinks:
			r.fetchRSS(ctx, s, rep)
		case kindChangelog:
			r.fetchChangelogs(ctx, s, rep)
		}
		if rep.failed != "" {
			failed++
		}
		printFetch(r.out, rep)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if !found {
		return fmt.Errorf("no bulletin source %q", only)
	}
	if failed > 0 {
		return fmt.Errorf("bulletins-fetch: the index of %d sources could not be read", failed)
	}
	return nil
}

func printFetch(w io.Writer, rep *fetchReport) {
	p := func(format string, a ...any) {
		_, _ = fmt.Fprintf(w, "vedette-feed: bulletins-fetch: "+rep.source+": "+format+"\n", a...)
	}
	if rep.failed != "" {
		p("the index could not be read: %s", rep.failed)
		return
	}
	capped := ""
	if rep.capped {
		capped = " (stopped at --max-pages: the rest on the next run)"
	}
	p("%d pages listed; %d new, %d changed, %d unchanged; %d page requests (%d probes of releases not found, %d pages fetched again)%s",
		rep.items, rep.added, rep.changed, rep.unchanged, rep.requests, rep.probes, rep.refreshed, capped)
	for _, n := range rep.notes {
		p("%s", n)
	}
	if len(rep.toSaveByHand) > 0 {
		p("%d pages to save by hand (the site's terms allow no robot), each as the file named:", len(rep.toSaveByHand))
		for i, s := range rep.toSaveByHand {
			if i == bfShowByHand {
				p("  and %d more", len(rep.toSaveByHand)-i)
				break
			}
			p("  %s", s)
		}
	}
}

// get makes one GET: the per-host gap first, the answer's body read up to limit. status is 0 when no answer came.
func (r *fetchRun) get(ctx context.Context, raw string, limit int64) (body []byte, final, ctype string, status int, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, "", "", 0, errors.New("not an https address")
	}
	if t, ok := r.last[u.Host]; ok {
		if wait := r.gap - r.now().Sub(t); wait > 0 {
			if err := r.sleep(ctx, wait); err != nil {
				return nil, "", "", 0, err
			}
		}
	}
	defer func() { r.last[u.Host] = r.now() }()
	ctx, cancel := context.WithTimeout(ctx, bfTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", "", 0, err
	}
	req.Header.Set("User-Agent", bfUserAgent)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, "", "", 0, errors.New("could not be reached, or redirected to another host")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, "", "", resp.StatusCode, nil
	}
	if resp.ContentLength > limit {
		return nil, "", "", resp.StatusCode, fmt.Errorf("larger than %d bytes", limit)
	}
	body, err = readAllLimit(resp.Body, limit)
	if err != nil {
		return nil, "", "", resp.StatusCode, err
	}
	ctype, _, _ = mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return body, resp.Request.URL.String(), ctype, resp.StatusCode, nil
}

// ---- RSS ----

type rssDoc struct {
	Channel struct {
		Items []rssItem `xml:"item"`
	} `xml:"channel"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	PubDate     string `xml:"pubDate"`
	Description string `xml:"description"`
}

// rssEntry is one item of a feed, checked: its page's id, address and day.
type rssEntry struct {
	id, link, date string
	item           rssItem
}

var rssDateLayouts = []string{time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "2 Jan 2006 15:04:05 -0700"}

func rssDay(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for _, l := range rssDateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.Format(time.DateOnly), true
		}
	}
	return "", false
}

// readRSS reads a feed's items: each item's link must start with the source's link_prefix, its id is the link's last path segment
// (lower case), its day the item's pubDate; items before since are left out. An item that does not read is a note.
func readRSS(data []byte, ix bulletinIndex) (entries []rssEntry, notes []string, err error) {
	var doc rssDoc
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		if strings.EqualFold(label, "utf-8") || strings.EqualFold(label, "us-ascii") {
			return in, nil
		}
		return nil, fmt.Errorf("the charset %q", clipText(label, 20))
	}
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("the feed does not read: %w", err)
	}
	items := doc.Channel.Items
	if len(items) == 0 {
		return nil, nil, errors.New("the feed lists no item")
	}
	if len(items) > bfMaxItems {
		return nil, nil, fmt.Errorf("the feed lists more than %d items", bfMaxItems)
	}
	seen := map[string]bool{}
	for _, it := range items {
		link := strings.TrimSpace(it.Link)
		day, ok := rssDay(it.PubDate)
		if !ok {
			notes = append(notes, "an item with no date it reads, left out: "+clipText(link, 100))
			continue
		}
		if ix.Since != "" && day < ix.Since {
			continue
		}
		if !strings.HasPrefix(link, ix.LinkPrefix) || !httpsURL(link) || len(link) > 300 {
			notes = append(notes, "an item that links outside the source, left out: "+clipText(link, 100))
			continue
		}
		u, _ := url.Parse(link)
		id := strings.ToLower(path.Base(strings.TrimSuffix(u.Path, "/")))
		if !bsPageIDRE.MatchString(id) || u.RawQuery != "" {
			notes = append(notes, "an item whose address gives no page id, left out: "+clipText(link, 100))
			continue
		}
		if seen[id] {
			notes = append(notes, "an item listed twice, read once: "+id)
			continue
		}
		seen[id] = true
		entries = append(entries, rssEntry{id: id, link: link, date: day, item: it})
	}
	return entries, notes, nil
}

func (r *fetchRun) fetchRSS(ctx context.Context, s bulletinSource, rep *fetchReport) {
	body, _, _, status, err := r.get(ctx, s.Index.URL, bfMaxIndexBytes)
	switch {
	case err != nil:
		rep.failed = err.Error()
		return
	case status != http.StatusOK:
		rep.failed = "the site answered " + strconv.Itoa(status)
		return
	}
	entries, notes, err := readRSS(body, s.Index)
	if err != nil {
		rep.failed = err.Error()
		return
	}
	rep.items, rep.notes = len(entries), notes
	switch {
	case s.Index.Kind == kindRSSFull:
		for _, e := range entries {
			r.saveItem(s, e, rep)
		}
	case s.Index.ByHand:
		for _, e := range entries {
			r.importByHand(s, e, rep)
		}
	default:
		r.fetchLinked(ctx, s, entries, rep)
	}
}

// itemText is the text of a feed item that carries its page whole: its title, then its description read as HTML.
func itemText(it rssItem) string {
	blocks, _ := pagetext.HTML("<html><body><h1>" + escapeHTML(strings.TrimSpace(it.Title)) + "</h1>" + it.Description + "</body></html>")
	return clipPageText(blocks)
}

func escapeHTML(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// clipPageText is a page's text, cut at bsMaxTextBytes.
func clipPageText(blocks []pagetext.Block) string {
	return pagetext.Text(pagetext.Clip(blocks, bsMaxTextBytes))
}

// saveItem saves a feed item that carries its page whole: a new page, or a page whose text changed (a vendor's update).
func (r *fetchRun) saveItem(s bulletinSource, e rssEntry, rep *fetchReport) {
	text := itemText(e.item)
	old, err := readMeta(filepath.Join(r.dir, s.ID, e.id+".meta.json"))
	switch {
	case err == nil && old.SHA256 == sha256Hex([]byte(text)):
		rep.unchanged++
		return
	case err == nil:
		rep.changed++
	default:
		rep.added++
	}
	m := pageMeta{URL: e.link, Date: e.date, FetchedAt: r.now().UTC().Format(time.RFC3339), Clipped: len(text) >= bsMaxTextBytes-1}
	if err := savePage(r.dir, s.ID, e.id, text, m); err != nil {
		rep.notes = append(rep.notes, e.id+": "+err.Error())
	}
}

// importByHand reads the copy of an item's page a person saved (<id>.html) into its text, once per saved copy; an item with no copy
// is listed to be saved.
func (r *fetchRun) importByHand(s bulletinSource, e rssEntry, rep *fetchReport) {
	sdir := filepath.Join(r.dir, s.ID)
	file := filepath.Join(sdir, e.id+".html")
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() {
		rep.toSaveByHand = append(rep.toSaveByHand, e.link+" -> "+file)
		return
	}
	data, err := ojReadFile(file, bfMaxPageBytes)
	if err != nil {
		rep.notes = append(rep.notes, e.id+".html: "+err.Error())
		return
	}
	sum := sha256Hex(data)
	old, err := readMeta(filepath.Join(sdir, e.id+".meta.json"))
	switch {
	case err == nil && old.HTMLSHA256 == sum:
		rep.unchanged++
		return
	case err == nil:
		rep.changed++
	default:
		rep.added++
	}
	blocks, _ := pagetext.HTML(string(data))
	text := clipPageText(blocks)
	m := pageMeta{URL: e.link, Date: e.date, FetchedAt: info.ModTime().UTC().Format(time.RFC3339), ByHand: true, HTMLSHA256: sum,
		Clipped: len(text) >= bsMaxTextBytes-1}
	if err := savePage(r.dir, s.ID, e.id, text, m); err != nil {
		rep.notes = append(rep.notes, e.id+": "+err.Error())
	}
}

// fetchLinked fetches the pages a feed links: new ones first (in the feed's order), then, while requests are left, saved ones older
// than the refresh age (oldest first).
func (r *fetchRun) fetchLinked(ctx context.Context, s bulletinSource, entries []rssEntry, rep *fetchReport) {
	type stale struct {
		e  rssEntry
		at time.Time
	}
	var olds []stale
	for _, e := range entries {
		m, err := readMeta(filepath.Join(r.dir, s.ID, e.id+".meta.json"))
		if err == nil {
			at, _ := time.Parse(time.RFC3339, m.FetchedAt)
			if r.refresh > 0 && r.now().Sub(at) > r.refresh {
				olds = append(olds, stale{e, at})
			} else {
				rep.unchanged++
			}
			continue
		}
		if rep.requests >= r.maxPages {
			rep.capped = true
			continue
		}
		if r.fetchPage(ctx, s, e, rep) {
			rep.added++
		}
		if ctx.Err() != nil {
			return
		}
	}
	slices.SortStableFunc(olds, func(a, b stale) int { return a.at.Compare(b.at) })
	for _, o := range olds {
		if rep.requests >= r.maxPages {
			rep.unchanged++
			continue
		}
		before, _ := readMeta(filepath.Join(r.dir, s.ID, o.e.id+".meta.json"))
		if r.fetchPage(ctx, s, o.e, rep) {
			rep.refreshed++
			if after, _ := readMeta(filepath.Join(r.dir, s.ID, o.e.id+".meta.json")); after.SHA256 != before.SHA256 {
				rep.changed++
			} else {
				rep.unchanged++
			}
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// fetchPage fetches one linked page and saves its text; false (with a note) when it was not read.
func (r *fetchRun) fetchPage(ctx context.Context, s bulletinSource, e rssEntry, rep *fetchReport) bool {
	rep.requests++
	body, final, ctype, status, err := r.get(ctx, e.link, bfMaxPageBytes)
	switch {
	case err != nil:
		rep.notes = append(rep.notes, e.id+": "+err.Error())
		return false
	case status != http.StatusOK:
		rep.notes = append(rep.notes, e.id+": the site answered "+strconv.Itoa(status))
		return false
	case ctype != "text/html" && ctype != "application/xhtml+xml":
		rep.notes = append(rep.notes, e.id+": not an HTML page ("+clipText(ctype, 40)+")")
		return false
	}
	blocks, _ := pagetext.HTML(string(body))
	text := clipPageText(blocks)
	m := pageMeta{URL: e.link, Date: e.date, FetchedAt: r.now().UTC().Format(time.RFC3339), Clipped: len(text) >= bsMaxTextBytes-1}
	if final != e.link {
		m.Final = final
	}
	if err := savePage(r.dir, s.ID, e.id, text, m); err != nil {
		rep.notes = append(rep.notes, e.id+": "+err.Error())
		return false
	}
	return true
}

// ---- release changelogs ----

var (
	bfChannelRE = regexp.MustCompile(`^([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?$`)
	bfDayRE     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

type release struct{ major, minor, patch int }

func (v release) String() string {
	if v.patch == 0 {
		return strconv.Itoa(v.major) + "." + strconv.Itoa(v.minor)
	}
	return strconv.Itoa(v.major) + "." + strconv.Itoa(v.minor) + "." + strconv.Itoa(v.patch)
}

func parseRelease(s string) (release, bool) {
	m := bfChannelRE.FindStringSubmatch(s)
	if m == nil {
		return release{}, false
	}
	v := release{major: atoiOr0(m[1]), minor: atoiOr0(m[2])}
	if m[3] != "" {
		v.patch = atoiOr0(m[3])
	}
	return v, true
}

func atoiOr0(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// fetchChangelogs reads the newest release of each channel, then the changelog of every release from there back: in the channel's
// own line every earlier release, in each older line down to lines_since (same major) every release from the line's first one up
// until one is not found. A release whose changelog is saved is not asked again (a release's changelog does not change).
func (r *fetchRun) fetchChangelogs(ctx context.Context, s bulletinSource, rep *fetchReport) {
	floors := map[int]int{}
	for _, l := range s.Index.LinesSince {
		v, _ := parseRelease(l)
		floors[v.major] = v.minor
	}
	var heads []release
	for _, c := range s.Index.Channels {
		body, _, _, status, err := r.get(ctx, c, bfMaxChanBytes)
		if err != nil || status != http.StatusOK {
			rep.failed = fmt.Sprintf("the channel %s could not be read (%v, status %d)", c, err, status)
			return
		}
		f := strings.Fields(string(body))
		v, ok := release{}, false
		if len(f) > 0 {
			v, ok = parseRelease(f[0])
		}
		if !ok {
			rep.failed = "the channel " + c + " does not name a release"
			return
		}
		heads = append(heads, v)
	}
	done := map[string]bool{}
	for _, h := range heads {
		for p := h.patch; p >= 0; p-- {
			if !r.changelog(ctx, s, release{h.major, h.minor, p}, done, rep) && ctx.Err() != nil {
				return
			}
		}
	}
	// older lines: from the newest line below each head down to the floor of its major, each line once
	walked := map[release]bool{}
	for _, h := range heads {
		walked[release{h.major, h.minor, 0}] = true // a channel's own line is read from its head
	}
	for _, h := range heads {
		floor, ok := floors[h.major]
		if !ok {
			continue
		}
		for minor := h.minor - 1; minor >= floor; minor-- {
			line := release{h.major, minor, 0}
			if walked[line] {
				continue
			}
			walked[line] = true
			for p := range bfMaxPatches {
				if !r.changelog(ctx, s, release{h.major, minor, p}, done, rep) {
					break // not found (or not read): the line ends here
				}
			}
			if ctx.Err() != nil {
				return
			}
		}
	}
}

// changelog saves the changelog of one release unless it is saved already; false when it was not found or not read.
func (r *fetchRun) changelog(ctx context.Context, s bulletinSource, v release, done map[string]bool, rep *fetchReport) bool {
	ver := v.String()
	if done[ver] {
		return true
	}
	done[ver] = true
	if _, err := readMeta(filepath.Join(r.dir, s.ID, ver+".meta.json")); err == nil {
		rep.unchanged++
		rep.items++
		return true
	}
	if rep.requests >= r.maxPages {
		rep.capped = true
		return false
	}
	rep.requests++
	link := strings.Replace(s.Index.URL, "{version}", ver, 1)
	body, _, ctype, status, err := r.get(ctx, link, bfMaxPageBytes)
	switch {
	case err != nil:
		rep.notes = append(rep.notes, ver+": "+err.Error())
		return false
	case status == http.StatusNotFound:
		rep.probes++
		return false
	case status != http.StatusOK:
		rep.notes = append(rep.notes, ver+": the site answered "+strconv.Itoa(status))
		return false
	case ctype != "text/plain":
		rep.notes = append(rep.notes, ver+": not a plain-text changelog ("+clipText(ctype, 40)+")")
		return false
	}
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	first, _, _ := strings.Cut(strings.TrimLeft(text, "\n"), "\n")
	re, _ := changelogHeader(s.Index.Header, ver)
	m := re.FindStringSubmatch(strings.TrimSpace(first))
	if m == nil || !bfDayRE.MatchString(m[1]) || !validDay(m[1]) {
		rep.notes = append(rep.notes, ver+": the first line is not this release's changelog header, not saved")
		return false
	}
	rep.items++
	rep.added++
	out := clipPageText(pagetext.Plain(text, true))
	meta := pageMeta{URL: link, Date: m[1], FetchedAt: r.now().UTC().Format(time.RFC3339), Clipped: len(out) >= bsMaxTextBytes-1}
	if err := savePage(r.dir, s.ID, ver, out, meta); err != nil {
		rep.notes = append(rep.notes, ver+": "+err.Error())
		return false
	}
	return true
}
