package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/pagetext"
	"github.com/knt048/vedette/core/store"

	"golang.org/x/net/html"
)

// Checking possible findings. Findings asks two things of this module for a CVE it cannot decide: the text of the CVE's public
// reference pages (the box fetches them itself: the AI never browses), and, only when findings' own reading of that text decides
// nothing, the AI's proposal of a verdict with the sentence it relied on. The call runs as the explain-finding job (its profile,
// fallback, budget, skill switch and internal-only rule), with no tools, no memory and no knowledge documents; what is sent is the CVE,
// the product's vendor and name, the version and release line, and the public text. Never a device name, address or other customer
// data.

// The limits of the reference fetch.
const (
	refMaxPages     = 8 // usable pages read per CVE (a failed, empty, duplicate or non-text one leaves its place)
	refFetchTimeout = 20 * time.Second
	refTotalTimeout = 90 * time.Second
	refMaxBody      = 2 << 20
	refMaxRedirects = 3
	refScanBytes    = 1 << 20 // the page's text the box keeps: its full copy for the excerpts and the quote check
	refCacheTTL     = 6 * time.Hour
	refCacheBytes   = 48 << 20
)

// RefPage is one reference page as the box read it.
type RefPage struct {
	URL    string `json:"url"`
	Title  string `json:"title,omitempty"`
	Status string `json:"status"` // ok, failed, skipped
	Note   string `json:"note,omitempty"`
	Text   string `json:"-"` // the page's full text (its blocks one per line; JSON as sent), at most refScanBytes; "" unless ok
	JSON   bool   `json:"-"` // the page is a JSON document (a CSAF advisory)
	Empty  bool   `json:"-"` // the page answered with no advisory text (an empty page, a script-rendered shell): fetching it again gives the same
	// Blocks is the page as headings, paragraphs and table rows with their header rows (pagetext), what excerpts are cut from.
	Blocks []pagetext.Block `json:"-"`
	Bytes  int              `json:"-"` // bytes of the body as received
	// Links are the http(s) addresses the page links to (its anchors, resolved; for a page that is not HTML, the addresses in its
	// text), at most refMaxLinks: the one hop a research may take from a page it read (researchRun.fetch).
	Links []string `json:"-"`
	// Final is the address the page was read from, after redirects ("" when it was not read): whose site a document is is judged on
	// both addresses
	Final string   `json:"-"`
	hash  [32]byte // the body's hash: two references to one page are read once
}

var errRefRedirect = errors.New("ai refs: redirect refused")

// reAdvisoryContent is what a page needs to be an advisory the box can read: a CVE id or a version number.
var reAdvisoryContent = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b|\b[0-9]+\.[0-9]+`)

// refFetcher reads public reference pages over HTTPS: only global unicast addresses on port 443, checked on the resolved address and
// again in the socket's Control hook (and so on every redirect, at most refMaxRedirects), no proxy, no cookies, no credentials. Pages
// are kept for refCacheTTL by address (refCacheBytes in all), so a page many CVEs cite (a quarterly advisory) is read once.
type refFetcher struct {
	client *http.Client
	now    func() time.Time
	mu     sync.Mutex
	cache  map[string]refCached
	bytes  int
}

type refCached struct {
	page RefPage
	at   time.Time
}

func newRefFetcher(resolve func(context.Context, string) ([]netip.Addr, error), connect dialFunc, via *outproxy.Router) *refFetcher {
	if connect == nil {
		connect = (&net.Dialer{Timeout: 10 * time.Second, Control: newsControl}).DialContext
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port != "443" {
			return nil, errNewsAddress
		}
		ips, err := resolve(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("ai refs: resolve: %w", err)
		}
		last := errNewsAddress
		for _, ip := range ips {
			if !newsPublicAddr(ip) {
				continue
			}
			c, err := connect(ctx, network, netip.AddrPortFrom(ip.Unmap(), 443).String())
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	tr := &http.Transport{Proxy: nil, DialContext: dial, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: refFetchTimeout, MaxResponseHeaderBytes: 64 << 10, MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second}
	return &refFetcher{now: time.Now, cache: map[string]refCached{}, client: &http.Client{Transport: via.Wrap(tr, refTrust), CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= refMaxRedirects || req.URL.Scheme != "https" || req.URL.User != nil || (req.URL.Port() != "" && req.URL.Port() != "443") {
			return errRefRedirect
		}
		return nil // the new host is checked by the dialer like the first
	}}}
}

// refTrust: a page comes from data (a CVE record, a page before it), so the box must be able to tell that its host is a public site
// (outproxy.Found); the advisory sites of the news fetcher are written in the product.
func refTrust(host string) outproxy.Trust {
	if newsHostAllowed(host) {
		return outproxy.Written
	}
	return outproxy.Found
}

// fetch reads the pages of urls, in order, until refMaxPages are read (a failed, empty, non-text or duplicate one does not count),
// within refTotalTimeout. A reference that redirects to a page read already, or whose body is one read already, is skipped as the same.
func (f *refFetcher) fetch(ctx context.Context, urls []string) []RefPage {
	ctx, cancel := context.WithTimeout(ctx, refTotalTimeout)
	defer cancel()
	out := []RefPage{}
	read := 0
	finals, bodies := map[string]string{}, map[[32]byte]string{}
	for _, raw := range urls {
		if read == refMaxPages {
			out = append(out, RefPage{URL: raw, Status: "skipped", Note: fmt.Sprintf("only %d pages are read per CVE", refMaxPages)})
			continue
		}
		p := f.cached(ctx, raw) // a page that fails leaves its place to the next one
		if p.Status == "ok" {
			first, seen := finals[p.Final]
			if !seen {
				first, seen = bodies[p.hash]
			}
			if seen {
				out = append(out, RefPage{URL: raw, Status: "skipped", Note: "the same page as " + clipRunes(first, 200)})
				continue
			}
			finals[p.Final], bodies[p.hash] = raw, raw
			read++
		}
		out = append(out, p)
	}
	return out
}

// cached is one, kept for refCacheTTL when it was read or answered for good (no text, not a text page); a failure that may pass is
// asked again.
func (f *refFetcher) cached(ctx context.Context, raw string) RefPage {
	now := f.now()
	f.mu.Lock()
	c, ok := f.cache[raw]
	f.mu.Unlock()
	if ok && now.Sub(c.at) < refCacheTTL {
		return c.page
	}
	p := f.one(ctx, raw)
	if p.Status != "ok" && !p.Empty {
		return p
	}
	size := len(p.Text) * 2 // the text and its blocks
	f.mu.Lock()
	defer f.mu.Unlock()
	if old, ok := f.cache[raw]; ok {
		f.bytes -= len(old.page.Text) * 2
	}
	for f.bytes+size > refCacheBytes && len(f.cache) > 0 { // the oldest go first
		oldest := ""
		for k, e := range f.cache {
			if oldest == "" || e.at.Before(f.cache[oldest].at) {
				oldest = k
			}
		}
		f.bytes -= len(f.cache[oldest].page.Text) * 2
		delete(f.cache, oldest)
	}
	f.cache[raw] = refCached{page: p, at: now}
	f.bytes += size
	return p
}

// refTextType says a Content-Type is a text page the box reads (HTML, plain text, JSON, XML); "" (none given) is read and sniffed.
func refTextType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	return ct == "" || strings.HasPrefix(ct, "text/") || ct == "application/xhtml+xml" || ct == "application/json" || strings.HasSuffix(ct, "+json") ||
		ct == "application/xml" || strings.HasSuffix(ct, "+xml")
}

func (f *refFetcher) one(ctx context.Context, raw string) RefPage {
	p := RefPage{URL: raw, Status: "failed"}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		p.Status, p.Note = "skipped", "not an https address"
		return p
	}
	ctx, cancel := context.WithTimeout(ctx, refFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		p.Status, p.Note = "skipped", "not an address"
		return p
	}
	req.Header.Set("Accept", "text/html, application/json;q=0.9, text/plain;q=0.8")
	req.Header.Set("User-Agent", "Vedette")
	resp, err := f.client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, errRefRedirect):
			p.Note = "the site redirected to an address the box does not follow"
		case errors.Is(err, errNewsAddress):
			p.Note = "the site's address is not a public internet address"
		case errors.Is(err, context.DeadlineExceeded):
			p.Note = "the site did not answer in time"
		default:
			p.Note = "the site could not be reached"
		}
		return p
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		p.Note = "the site answered " + strconv.Itoa(resp.StatusCode)
		return p
	}
	ct := resp.Header.Get("Content-Type")
	if !refTextType(ct) { // a download (a ZIP, an installer, a PDF) is not read at all
		p.Empty, p.Note = true, "the reference is not a text page ("+clipRunes(strings.Split(ct, ";")[0], 80)+")"
		return p
	}
	if resp.ContentLength > refMaxBody {
		p.Note = "the page is larger than 2 MiB"
		return p
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, refMaxBody+1))
	if err != nil {
		p.Note = "the page could not be read"
		return p
	}
	if len(body) > refMaxBody {
		p.Note = "the page is larger than 2 MiB"
		return p
	}
	p.Bytes, p.hash, p.Final = len(body), sha256.Sum256(body), resp.Request.URL.String()
	ct = strings.ToLower(ct)
	p.Links = pageLinks(string(body), resp.Request.URL, strings.Contains(ct, "html"))
	switch {
	case strings.Contains(ct, "json") || json.Valid(body) && len(body) > 0 && (body[0] == '{' || body[0] == '['):
		p.JSON, p.Text = true, clipBytes(string(body), refScanBytes)
		p.Blocks = pagetext.Plain(p.Text, true)
	case strings.Contains(ct, "html") || strings.Contains(strings.ToLower(string(body[:min(len(body), 512)])), "<html"):
		var title string
		p.Blocks, title = pagetext.HTML(sanitizeWeb(string(body)))
		p.Blocks = pagetext.Clip(p.Blocks, refScanBytes)
		p.Text, p.Title = pagetext.Text(p.Blocks), clipRunes(title, 200)
	default:
		p.Text = clipBytes(sanitizeWeb(string(body)), refScanBytes)
		p.Blocks = pagetext.Plain(p.Text, false)
	}
	// A page with no CVE id and no version number in its text states nothing a check can use: a script-rendered portal answers a
	// shell ("Loading", "Refresh") the box cannot run. It is not read (it leaves its place to the next page) and is marked empty:
	// fetching it again gives the same.
	if strings.TrimSpace(p.Text) == "" || !reAdvisoryContent.MatchString(p.Text) {
		p.Text, p.Blocks, p.Empty = "", nil, true
		p.Note = "the page has no advisory text the box can read (it may need a browser)"
		return p
	}
	p.Status = "ok"
	return p
}

// FetchReferences reads a CVE's public reference pages (findings chooses which, by their tags): the box's own HTTPS requests, no AI,
// no tokens. Each page says whether it was read and why not.
func (s *Service) FetchReferences(ctx context.Context, urls []string) []RefPage {
	return s.refs.fetch(ctx, urls)
}

// autoReadSummary starts the summary of every call of the automatic reading, answered or failed (its count tag): the daily count of
// reads counts these rows.
const autoReadSummary = "Read the vendor's statement"

// dailyReadsReached is the automatic reading's own stop: today's number of reads (Settings.DailyReads), or the identifications' share
// of it, is used up; it goes on tomorrow. It wraps ErrDailyReads.
func (s *Service) dailyReadsReached() error {
	wait := max(int(math.Ceil(s.meter.DayStart().AddDate(0, 0, 1).Sub(s.cfg.Clock()).Seconds())), 1)
	return dailyReadsError{apierr.New(http.StatusTooManyRequests, "budget_reached", "Today's automatic AI reads of vendor advisories are used up; the reading goes on tomorrow. "+
		"An administrator can change the number in Settings, AI.").With("retry_after", wait)}
}

// ErrDailyReads marks the refusal of an automatic call because today's automatic reads, or the identifications' share of them, ran
// out (a 429 budget_reached): the work it was for is still pending, unlike a stop of an AI that cannot run.
var ErrDailyReads = errors.New("ai: today's automatic AI reads are used up")

type dailyReadsError struct{ api *apierr.Error }

func (e dailyReadsError) Error() string   { return e.api.Error() }
func (e dailyReadsError) Unwrap() []error { return []error{e.api, ErrDailyReads} }

// readsKeptForIdentification is the stop of an automatic caller other than the identifications when only the reads held for their
// pending calls are left (AutoRead.Reserved): it goes on once they are used, or tomorrow.
func readsKeptForIdentification() error {
	return apierr.New(http.StatusTooManyRequests, "budget_reached", "The rest of today's automatic AI reads are kept for identifying software and devices; "+
		"the research goes on when they are used, or tomorrow. An administrator can change the number in Settings, AI.")
}

// AutoRead is how the automatic reading of vendor advisories stands: on or off, today's number of reads, how many are left, and whether
// background jobs are paused by this month's budget.
type AutoRead struct {
	Auto   bool
	Daily  int
	Used   int
	Left   int
	Paused bool
	// IdentifyUsed is how many of today's calls identified software or devices (identity.go, deviceidentity.go); IdentifyLeft how many
	// more they may make: at most half of the daily number, so the reading of advisories keeps its share.
	IdentifyUsed, IdentifyLeft int
	// Reserved is the reads of the day held for the identifications (software, devices, first-match checks): the calls they still
	// have pending (ReportIdentifyPending), and never less than what is left of their floor (identifyFloor, released over the day), at
	// most what is left of their share. OtherLeft is what every other automatic caller (the reading of advisories, the research, any
	// later background job) may still use: Left less Reserved.
	Reserved, OtherLeft int
	// ResearchUsed is how many of today's calls were the automatic research's; ResearchAllowed how many it may have made by now: the
	// daily number released in researchSlots equal parts over the day (researchAllowed).
	ResearchUsed, ResearchAllowed int
	// NextDay is the start of the next box day: when the day's count starts again from zero.
	NextDay time.Time
}

// AutoReadState reads how the automatic reading stands now. Its daily number counts the automatic identification of software too
// (identity.go): both are background AI calls of explaining findings under one switch. Every call that reached the provider counts,
// answered or failed (its rows carry the call's tag, JobSpec.countTag); a call stopped before it was sent ("Not sent") does not.
func (s *Service) AutoReadState(ctx context.Context) AutoRead {
	cfg := s.snap.Load().cfg
	st := AutoRead{Auto: !cfg.AutoReadOff, Daily: cfg.dailyReads(), NextDay: s.meter.DayStart().AddDate(0, 0, 1)}
	start := store.FormatTS(s.meter.DayStart())
	count := func(job Job, tag string) (int, error) {
		var n int
		err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM ai_activity WHERE job = ? AND trigger = 'system:schedule' AND ts >= ? AND
			substr(summary, 1, ?) = ? AND substr(summary, 1, ?) <> ?`, string(job), start, len(tag), tag, len(tag)+10, tag+": Not sent").Scan(&n)
		return n, err
	}
	read, err1 := count(JobExplainFinding, autoReadSummary)
	ident, err2 := count(JobExplainFinding, autoIdentifySummary)
	research, err3 := count(JobResearchCVEs, autoResearchSummary) // each layer of an automatic research is one call
	st.Used, st.IdentifyUsed, st.ResearchUsed = read+ident+research, ident, research
	if err1 != nil || err2 != nil || err3 != nil {
		st.Used, st.IdentifyUsed, st.ResearchUsed = st.Daily, st.Daily, st.Daily // a count that cannot be read holds the reading: never more reads than set
	}
	st.ResearchAllowed, _ = s.researchAllowed(st.Daily)
	st.Left = max(0, st.Daily-st.Used)
	st.IdentifyLeft = min(st.Left, max(0, identifyShare(st.Daily)-st.IdentifyUsed))
	if s.Ready(JobExplainFinding) == nil { // no profile runs them: nothing to hold for
		st.Reserved = min(st.IdentifyLeft, max(s.identifyPending(), s.floorLeft(st.Daily, st.IdentifyUsed)))
	}
	st.OtherLeft = max(0, st.Left-st.Reserved)
	st.Paused = s.scheduledPaused(ctx)
	return st
}

// The identifications that report the calls they still need (ReportIdentifyPending).
const (
	IdentifySoftware = "software" // findings' identification of software
	IdentifyDevices  = "devices"  // inventory's reading of what devices say about themselves
)

// identifyPendingTTL is how long a report of pending calls holds: an older one counts as none (its job stopped reporting).
const identifyPendingTTL = 24 * time.Hour

// pendingReport is the last report of one identification: the calls it still needs, and when it said so.
type pendingReport struct {
	calls int
	at    time.Time
}

// ReportIdentifyPending records the automatic AI calls an identification (IdentifySoftware, IdentifyDevices) still needs: the items it
// has due, by its batch size. A report replaces that identification's previous one; 0 says nothing is pending. Kept in memory only:
// after a restart nothing is held until the jobs report again.
func (s *Service) ReportIdentifyPending(who string, calls int) {
	if who != IdentifySoftware && who != IdentifyDevices {
		return
	}
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	if s.pending == nil {
		s.pending = map[string]pendingReport{}
	}
	s.pending[who] = pendingReport{calls: max(0, calls), at: s.cfg.Clock()}
}

// identifyPending is the calls the identifications still need, by their reports of the last identifyPendingTTL.
func (s *Service) identifyPending() int {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	now, n := s.cfg.Clock(), 0
	for _, r := range s.pending {
		if now.Sub(r.at) < identifyPendingTTL {
			n += r.calls
		}
	}
	return n
}

// identifyShare is the most automatic calls a day the identification of software may make: half of the daily number (at least one).
func identifyShare(daily int) int { return max(1, daily/2) }

// identifyFloor is the reads of a day no other automatic job may take from the identifications, pending or not: a fifth of the daily
// number (at least one). Work that appears later in the day (a device added at noon, a line a rematch found) still finds reads after
// the research's burst at midnight, which once used all 300 reads of a day in 80 minutes.
func identifyFloor(daily int) int { return max(1, daily/5) }

// researchSlots is the parts the automatic research's reads of a day are released in, one at the start of each equal part of the box
// day (00:00, 06:00, 12:00, 18:00). The exploited list grows mostly during US working hours, after the box's midnight: a CVE added
// then is researched the same day, instead of waiting for a midnight burst that used every read in 80 minutes.
const researchSlots = 4

// researchAllowed is how many automatic research calls the day allows by now: the parts released so far of the daily number (rounded
// up), so a part not used carries to the next; next is when the next part is released (zero in the last part).
func (s *Service) researchAllowed(daily int) (allowed int, next time.Time) {
	start := s.meter.DayStart()
	part := start.AddDate(0, 0, 1).Sub(start) / researchSlots
	k := min(max(int(s.cfg.Clock().Sub(start)/part)+1, 1), researchSlots)
	if k < researchSlots {
		next = start.Add(time.Duration(k) * part)
	}
	return (daily*k + researchSlots - 1) / researchSlots, next
}

// floorLeft is the part of the identifications' floor still held now: the floor released evenly over the day in whole reads, rounded
// down (what they did not use goes to the other jobs by the evening, the last read too, so a small daily number never holds the other
// jobs all day), less the reads they already made today.
func (s *Service) floorLeft(daily, used int) int {
	start := s.meter.DayStart()
	end := start.AddDate(0, 0, 1)
	rest := float64(end.Sub(s.cfg.Clock())) / float64(end.Sub(start))
	return max(0, int(math.Floor(float64(identifyFloor(daily))*min(1, max(0, rest))))-used)
}

// refMaxLinks caps the links kept of one page.
const refMaxLinks = 300

var urlInPage = regexp.MustCompile(`https?://[^\s"'<>()\[\]{}]+`)

// pageLinks lists the http(s) addresses a page links to: the href of its anchors resolved against its address for HTML, the addresses
// written in its text otherwise; without fragment, once each, at most refMaxLinks.
func pageLinks(body string, base *url.URL, isHTML bool) []string {
	var out []string
	add := func(raw string) {
		u, err := base.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(out) >= refMaxLinks {
			return
		}
		u.Fragment = ""
		if s := u.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if !isHTML {
		for _, m := range urlInPage.FindAllString(body, refMaxLinks*2) {
			add(strings.TrimRight(m, ".,;:"))
		}
		return out
	}
	z := html.NewTokenizer(strings.NewReader(body))
	for range 200_000 {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, attr := z.TagName()
		if string(name) != "a" || !attr {
			continue
		}
		for {
			k, v, more := z.TagAttr()
			if string(k) == "href" {
				add(string(v))
			}
			if !more {
				break
			}
		}
	}
	return out
}
