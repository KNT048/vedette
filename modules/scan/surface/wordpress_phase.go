package surface

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The WordPress phase of a scan (scan INV-12 (4b)): after the GET / of every page (and the one page read of a "/" that redirects to
// another path of the same site, followRedirects), the pages that are WordPress's (isWordPress) are read with passive GETs of
// public files: WordPress's own version (the page's generator, else /wp-links-opml.php), how the site answers a file it cannot have
// (one readme of a random plugin folder, the baseline judge compares with), each plugin's readme.txt and each theme's style.css that
// Options.WordPress names, and, when an answer was taken as absent for being like the missing file, that file again and one file
// every WordPress has (controlPath). It is how WPScan reads versions passively, and how it is kept from tripping the site's own
// defences:
//
//   - only GET, to the address, port and scheme of the page, the name in the Host header and SNI, no redirect followed, 64 KiB and
//     pageTimeout a request; a path under a prefix of Options.SkipPaths is never asked, nor, on a domain's scan, one under a prefix
//     the box's own target at the site's address skips (Options.AtAddress), nor a site on a port that target skips (WPSite.Stopped
//     "port"); settings that cannot be read: the site is not read ("settings");
//   - one request at a time for the whole phase, at most one every two seconds (Gentle, the target's or that of the box's own
//     target at the site's address: one every four); a site gets at most maxWPRequests component files, besides the reads of a
//     missing file (one before them, and one after them when an answer was taken as absent for being like it, with one of
//     controlPath) and, when its page names no version, the one of /wp-links-opml.php; at most maxWPSites sites a scan; the phase
//     ends within wpPhaseTimeout (and before the scan's own time cap), and a site it does not finish is stopped for "time": the
//     scan still returns;
//   - a site's reads stop at a firewall's block or challenge page (it goes into Result.Blocked, for the web checks after), at 429 or
//     503, and after wpConnErrors failed connections in a row;
//   - a site whose own links into /wp-content/ or /wp-includes/ are all under a path ("/blog/wp-content/") is not read at all (its
//     files are not at the root these reads ask): it is stopped for "subpath:<path>".
//
// Every request is a probe-log row before it goes out and again after; a row that cannot be written stops the scan, unsent.
const (
	maxWPSites = 3
	// maxWPRequests is the most component files (readme.txt, style.css) asked of one site: the reads of a missing file, of
	// controlPath and of /wp-links-opml.php are not counted in it.
	maxWPRequests  = 70
	wpPhaseTimeout = 6 * time.Minute
	wpPace         = 2 * time.Second // measured: a WordPress firewall limiting 404s to 30 a minute lets this pace through
	gentleWPPace   = 4 * time.Second
	wpConnErrors   = 3
	// wpReserve is what the phase leaves of the scan's time cap, for the probe-log rows after it.
	wpReserve = 10 * time.Second
	opmlPath  = "/wp-links-opml.php"
	// controlPath is a file every WordPress site has and serves to anyone (the button styles of its login page): a site that does
	// not answer it with a stylesheet, or answers it like a file it cannot have, does not tell files apart (read, controlOK).
	controlPath = "/wp-includes/css/buttons.min.css"
)

// wpPage is what a WordPress page said: where it was read, the version its generator names, the plugins and themes it links to and
// the ?ver= of the plugins' assets, all on its own site; sub the path WordPress sits under when it is not the root (subpath).
type wpPage struct {
	url             string
	core            string
	plugins, themes []string
	vers            map[string]string
	sub             string
}

// readWPPage reads a page of o that isWordPress accepted.
func readWPPage(o origin, pageURL, rawBody string) *wpPage {
	p := &wpPage{url: pageURL, core: coreFromPage(rawBody), vers: pluginVers(o, rawBody), sub: subpath(wpLinks(o, rawBody))}
	p.plugins, p.themes = slugsOnPage(o, rawBody)
	return p
}

// stop is why a site under a path is not read: "subpath:<path>", "subpath" when the path is of no form a line can show; "" at the
// root.
func (p *wpPage) stop() string {
	switch p.sub {
	case "":
		return ""
	case "?":
		return "subpath"
	}
	return "subpath:" + p.sub
}

// origin is the page's scheme, name and port.
func (j fetchJob) origin() origin {
	scheme := "http"
	if j.port.kind == webTLS {
		scheme = "https"
	}
	return origin{scheme: scheme, host: j.host, port: j.port.port}
}

func (p *wpPage) seen(c WPComponent) bool {
	if c.Kind == "theme" {
		return slices.Contains(p.themes, c.Slug)
	}
	return slices.Contains(p.plugins, c.Slug)
}

// path is where a component's file is.
func (c WPComponent) path() string {
	if c.Kind == "theme" {
		return "/wp-content/themes/" + c.Slug + "/style.css"
	}
	return "/wp-content/plugins/" + c.Slug + "/readme.txt"
}

// wpOut is what the phase adds to a result.
type wpOut struct {
	sites   []WPSite
	cut     int
	blocked []Blocked
}

// wordPress runs the phase over the pages fetchAll read (answers[i] of jobs[i]). An error is the probe log's: nothing of the scan
// is kept then.
func (s *Scanner) wordPress(ctx context.Context, jobs []fetchJob, answers []answer, o Options) (wpOut, error) {
	deadline := time.Now().Add(wpPhaseTimeout)
	if d, ok := ctx.Deadline(); ok && d.Add(-wpReserve).Before(deadline) {
		deadline = d.Add(-wpReserve)
	}
	wctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	at := siteOptions(ctx, o)
	pages := make([]*wpPage, len(jobs))
	var follow []int // the pages whose "/" redirects to a path of the same site
	followPath := map[int]string{}
	for i, a := range answers {
		switch {
		case !a.ok || jobs[i].port.kind == tlsOnly:
		case a.wp != nil:
			pages[i] = a.wp
		default:
			if p, ok := sameSitePath(jobs[i], a.status, a.locationRaw); ok {
				switch so, known := at(jobs[i].ip); {
				case !known: // not read, so not known to be WordPress: its site row says nothing was read there, and why
					pages[i] = &wpPage{url: jobs[i].url() + p}
				case !so.skips(jobs[i].port.port) && !skipsPath(so, p):
					follow = append(follow, i)
					followPath[i] = p
				}
			}
		}
	}
	if err := s.followRedirects(ctx, wctx, jobs, follow, followPath, pages); err != nil {
		return wpOut{}, err
	}
	var cands []int
	for i, p := range pages {
		if p != nil {
			cands = append(cands, i)
		}
	}
	// one site a name on the web's own ports: the https page of 443 when http on 80 and https on 443 are both WordPress (unless the
	// settings of the box's own target at the address skip 443: then the http one is read); another port is a site of its own
	secure := map[string]bool{}
	for _, i := range cands {
		if so, _ := at(jobs[i].ip); jobs[i].port.kind == webTLS && jobs[i].port.port == 443 && !so.skips(443) {
			secure[jobs[i].host] = true
		}
	}
	cands = slices.DeleteFunc(cands, func(i int) bool { return jobs[i].port.port == 80 && jobs[i].port.kind == web && secure[jobs[i].host] })
	var out wpOut
	comps := askList(o.WordPress)
	r := &wpReader{s: s}
	read := 0
	for _, i := range cands {
		j := jobs[i]
		so, known := at(j.ip)
		switch {
		case pages[i].sub != "": // a site under a path sends nothing, so it takes no place among the sites read
		case !known: // nor one whose address's settings could not be read
			out.sites = append(out.sites, WPSite{URL: j.url(), Host: j.host, IP: j.ip, Port: j.port.port, Stopped: "settings"})
			continue
		case so.skips(j.port.port): // nor one on a port they skip
			out.sites = append(out.sites, WPSite{URL: j.url(), Host: j.host, IP: j.ip, Port: j.port.port, Stopped: "port"})
			continue
		case read == maxWPSites:
			out.cut++
			continue
		default:
			read++
		}
		site, err := r.read(ctx, wctx, j, pages[i], comps, so)
		if err != nil {
			return wpOut{}, err
		}
		out.sites = append(out.sites, site)
	}
	out.blocked = r.blocked
	s.log.InfoContext(ctx, "exposure_scan_wordpress", "sites", len(out.sites), "cut", out.cut, "asked", len(comps))
	return out, nil
}

// followRedirects reads once the path that "/" of each page in follow redirects to: a page read like the GET / before it (a few at
// a time, not paced like the phase's reads), only to tell whether it is WordPress: pages[i] is set when it is.
func (s *Scanner) followRedirects(ctx, wctx context.Context, jobs []fetchJob, follow []int, path map[int]string, pages []*wpPage) error {
	if len(follow) == 0 || wctx.Err() != nil {
		return nil
	}
	probes := make([]Probe, len(follow))
	for k, i := range follow {
		probes[k] = wpProbe(jobs[i], path[i])
	}
	if err := s.record(ctx, probes, false); err != nil {
		return err
	}
	sem := make(chan struct{}, pageParallel)
	var wg sync.WaitGroup
	for k, i := range follow {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			rctx, cancel := context.WithTimeout(wctx, pageTimeout)
			defer cancel()
			resp, err := s.get(rctx, jobs[i], path[i])
			if err != nil {
				return
			}
			probes[k].Answered = true
			if o := jobs[i].origin(); isWordPress(o, resp.status, resp.header, string(resp.body)) {
				pages[i] = readWPPage(o, jobs[i].url()+path[i], string(resp.body))
			}
		})
	}
	wg.Wait()
	return s.record(ctx, probes, true)
}

// sameSitePath is the path a redirect of "/" goes to on the same scheme, name and port, without its query; false for any other
// answer, a redirect elsewhere or back to "/".
func sameSitePath(j fetchJob, status int, location string) (string, bool) {
	if !slices.Contains([]int{301, 302, 303, 307, 308}, status) || location == "" {
		return "", false
	}
	base, err := url.Parse(j.url() + "/")
	if err != nil {
		return "", false
	}
	ref, err := url.Parse(location)
	if err != nil {
		return "", false
	}
	u := base.ResolveReference(ref)
	port := func(u *url.URL) string {
		return cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
	}
	if u.Scheme != base.Scheme || u.User != nil || !strings.EqualFold(u.Hostname(), base.Hostname()) || port(u) != port(base) {
		return "", false
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") || p == "/" || len(p) > 300 {
		return "", false
	}
	return p, true
}

// siteOptions are the options of the reads of the sites at an address: o's, with the ports and web paths to skip and the speed of the
// box's own target at that address added (Options.AtAddress, asked once an address; its caller logs a failure); false when those
// could not be read: nothing is read there.
func siteOptions(ctx context.Context, o Options) func(netip.Addr) (Options, bool) {
	type got struct {
		o  Options
		ok bool
	}
	seen := map[netip.Addr]got{}
	return func(ip netip.Addr) (Options, bool) {
		if o.AtAddress == nil {
			return o, true
		}
		if g, ok := seen[ip]; ok {
			return g.o, g.ok
		}
		g := got{o: o}
		if set, err := o.AtAddress(ctx, ip); err == nil {
			g.ok = true
			g.o.SkipPorts = append(slices.Clone(o.SkipPorts), set.SkipPorts...)
			g.o.SkipPaths = append(slices.Clone(o.SkipPaths), set.SkipPaths...)
			g.o.Gentle = o.Gentle || set.Gentle
		}
		seen[ip] = g
		return g.o, g.ok
	}
}

func skipsPath(o Options, path string) bool {
	return slices.ContainsFunc(o.SkipPaths, func(p string) bool { return p != "" && strings.HasPrefix(path, p) })
}

// askList is what to ask a site: the valid components of o.WordPress, each once.
func askList(in []WPComponent) []WPComponent {
	var out []WPComponent
	for _, c := range in {
		if (c.Kind == "plugin" || c.Kind == "theme") && slugRE.MatchString(c.Slug) && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

func wpProbe(j fetchJob, path string) Probe {
	return Probe{ID: probeID(), Addr: j.ip, Label: j.host, Kind: strings.SplitN(j.url(), ":", 2)[0], Request: "GET " + j.url() + path}
}

// wpReader reads the sites of one phase one request at a time, each request after the one before by the pace of its site.
type wpReader struct {
	s       *Scanner
	last    time.Time
	blocked []Blocked
}

// wpAnswer is one read: resp nil when the connection gave no answer; stop is why the site's reads end here ("" to go on).
type wpAnswer struct {
	resp *reply
	stop string
}

// read reads one site with o, its options: WordPress's own version, then how the site answers a file it cannot have, then its
// components, the ones its page links to first, then by name. A site whose WordPress is under a path is not read. ctx is the scan's
// (the probe log), wctx the phase's (the requests).
//
// Each answer is judged once all are in. A component the page links to is never absent: when its file is not there it is installed,
// its version not read (From "page"). The answer to the missing file is trusted only while it tells files apart: when a component
// the page links to got the same answer, or, when some answer was absent for being like it, the missing file read again after the
// components is answered otherwise or not at all, or controlPath read then is not answered with a stylesheet unlike that answer
// (a front layer that answers every path alike: one page, one redirect), every answer like it is unreadable. A read of either that
// the settings skip proves nothing: the answers like it are unreadable then too.
func (r *wpReader) read(ctx, wctx context.Context, j fetchJob, page *wpPage, comps []WPComponent, o Options) (WPSite, error) {
	site := WPSite{URL: j.url(), Host: j.host, IP: j.ip, Port: j.port.port}
	if stop := page.stop(); stop != "" {
		site.Stopped = stop
		return site, nil
	}
	every := wpPace
	if o.Gentle {
		every = gentleWPPace
	}
	fails := 0
	get := func(path string) (wpAnswer, error) { return r.get(ctx, wctx, j, path, every, &fails) }
	var ask []WPComponent
	for _, c := range comps {
		if c.OnlyIfLinked && !page.seen(c) {
			continue // known only from a CVE record: not asked unless the page links to it
		}
		if skipsPath(o, c.path()) {
			site.SkippedByPath++
		} else {
			ask = append(ask, c)
		}
	}
	if page.core != "" {
		site.Core = WPReading{Kind: "core", URL: page.url, Outcome: "installed", Version: page.core, From: "generator"}
		site.Asked = append(site.Asked, "core:")
	} else if skipsPath(o, opmlPath) {
		site.SkippedByPath++
	} else {
		a, err := get(opmlPath)
		switch {
		case err != nil:
			return WPSite{}, err
		case a.stop != "":
			site.Stopped = a.stop
			return site, nil
		case a.resp != nil: // an answer: WordPress's own version was asked (no answer: it was not)
			site.Asked = append(site.Asked, "core:")
			site.Core = WPReading{Kind: "core", URL: j.url() + opmlPath, Outcome: "unreadable"}
			switch {
			case a.resp.status == http.StatusUnauthorized || a.resp.status == http.StatusForbidden:
				site.Core.Outcome = "denied"
			case a.resp.status == http.StatusOK && coreFromOPML(a.resp.body) != "":
				site.Core.Outcome, site.Core.Version, site.Core.From = "installed", coreFromOPML(a.resp.body), "opml"
			}
		}
	}
	var miss *missAnswer
	if p := missPath(); len(ask) > 0 && !skipsPath(o, p) {
		a, err := get(p)
		switch {
		case err != nil:
			return WPSite{}, err
		case a.stop != "":
			site.Stopped = a.stop
			return site, nil
		case a.resp != nil: // no answer: no baseline, only 404 and 410 say a component is not there
			miss = missOf(j, p, a.resp)
		}
	}
	slices.SortStableFunc(ask, func(a, b WPComponent) int {
		if sa, sb := page.seen(a), page.seen(b); sa != sb {
			if sa {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Slug, b.Slug), cmp.Compare(a.Kind, b.Kind))
	})
	type answered struct {
		rd         WPReading
		o          readOutcome
		seen, like bool // its page links to it; absent only for being answered like the missing file
	}
	var got []answered
	blind := false // the answer to the missing file does not tell files apart on this site
	for k, c := range ask {
		if k == maxWPRequests {
			site.Stopped = "cap"
			break
		}
		a, err := get(c.path())
		if err != nil {
			return WPSite{}, err
		}
		if a.stop != "" {
			site.Stopped = a.stop
			break
		}
		if a.resp == nil {
			continue // no answer: not asked, so nothing is concluded about it
		}
		site.Asked = append(site.Asked, c.Kind+":"+c.Slug)
		rd := WPReading{Kind: c.Kind, Slug: c.Slug, URL: j.url() + c.path()}
		ctype := a.resp.header.Get("Content-Type")
		var shape fileShape
		if c.Kind == "theme" {
			shape, rd.Version = readStyle(a.resp.status, ctype, a.resp.body)
			rd.From = "style.css"
		} else {
			shape, rd.Stable, rd.Changelog = readReadme(a.resp.status, ctype, a.resp.body)
			rd.From, rd.Ver = "readme", page.vers[c.Slug]
		}
		html, to := looksHTML(ctype, a.resp.body), redirectTo(rd.URL, a.resp.header.Get("Location"))
		o := judge(c.Kind, a.resp.status, html, to, shape, miss)
		g := answered{rd: rd, o: o, seen: page.seen(c), like: o == outcomeAbsent && miss.same(a.resp.status, html, to)}
		blind = blind || g.seen && g.like // a file the site has, answered like one it cannot have
		got = append(got, g)
	}
	if !blind && site.Stopped == "" && slices.ContainsFunc(got, func(g answered) bool { return g.like }) {
		// check reads path: blind unless the read is sent and answered as a site that tells files apart answers it (ok)
		check := func(path string, ok func(*reply) bool) (bool, error) {
			if skipsPath(o, path) {
				return true, nil
			}
			a, err := get(path)
			switch {
			case err != nil:
				return true, err
			case a.stop != "":
				site.Stopped = a.stop
			case a.resp != nil:
				return !ok(a.resp), nil
			}
			return true, nil
		}
		// the missing file again: an answer that changed since (a firewall that began to redirect, an origin that went down) or none
		// says the answers like the first one were not the site's "not here"; then a file every WordPress has: answered like a missing
		// file, or not with a stylesheet, it says the site answers every path alike (a login wall's redirect, one page for all)
		p := missPath()
		var err error
		blind, err = check(p, func(resp *reply) bool { return *missOf(j, p, resp) == *miss })
		if err == nil && !blind && site.Stopped == "" {
			blind, err = check(controlPath, func(resp *reply) bool { return controlOK(j, resp, miss) })
		}
		if err != nil {
			return WPSite{}, err
		}
	}
	for _, g := range got {
		switch {
		case g.o != outcomeAbsent:
		case g.seen: // its page links to it: installed, its version not read
			g.o = outcomeInstalled
			g.rd = WPReading{Kind: g.rd.Kind, Slug: g.rd.Slug, URL: page.url, From: "page", Ver: g.rd.Ver}
		case g.like && blind:
			g.o = outcomeUnreadable
		default:
			continue // not there
		}
		g.rd.Outcome = g.o.String()
		if g.o != outcomeInstalled {
			g.rd.From, g.rd.Version, g.rd.Stable, g.rd.Changelog = "", "", "", ""
		}
		site.Readings = append(site.Readings, g.rd)
	}
	return site, nil
}

// controlOK says the answer to controlPath is the file: a stylesheet (looksCSS) that is not the site's answer to a missing file.
func controlOK(j fetchJob, resp *reply, miss *missAnswer) bool {
	ctype := resp.header.Get("Content-Type")
	html := looksHTML(ctype, resp.body)
	return looksCSS(resp.status, ctype, resp.body) && !miss.same(resp.status, html, redirectTo(j.url()+controlPath, resp.header.Get("Location")))
}

// missOf is how the site answered the read of a missing file at path.
func missOf(j fetchJob, path string, resp *reply) *missAnswer {
	ctype := resp.header.Get("Content-Type")
	shape, _, _ := readReadme(resp.status, ctype, resp.body)
	return &missAnswer{status: resp.status, html: looksHTML(ctype, resp.body), to: redirectTo(j.url()+path, resp.header.Get("Location")),
		shaped: shape != shapeOther}
}

// missPath is a plugin readme no site has: a folder of 16 random hex digits.
func missPath() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	return "/wp-content/plugins/" + hex.EncodeToString(b) + "/readme.txt"
}

// get sends one GET of the site at its pace (every), logged before and after. fails counts the site's failed connections in a row.
func (r *wpReader) get(ctx, wctx context.Context, j fetchJob, path string, every time.Duration, fails *int) (wpAnswer, error) {
	if err := r.wait(wctx, every); err != nil {
		return wpAnswer{stop: "time"}, nil //nolint:nilerr // the phase's time is up: the site stops, the scan goes on
	}
	probe := []Probe{wpProbe(j, path)}
	if err := r.s.record(ctx, probe, false); err != nil {
		return wpAnswer{}, err
	}
	rctx, cancel := context.WithTimeout(wctx, pageTimeout)
	defer cancel()
	resp, err := r.s.get(rctx, j, path)
	probe[0].Answered = err == nil
	if rerr := r.s.record(ctx, probe, true); rerr != nil {
		return wpAnswer{}, rerr
	}
	if err != nil {
		if wctx.Err() != nil {
			return wpAnswer{stop: "time"}, nil
		}
		if *fails++; *fails >= wpConnErrors {
			return wpAnswer{stop: "conn"}, nil
		}
		return wpAnswer{}, nil
	}
	*fails = 0
	text := string(resp.body)
	if waf := wafOf(resp.status, resp.header, strings.ToLower(readTitle(text)), strings.ToLower(text)); waf != "" {
		if !slices.ContainsFunc(r.blocked, func(b Blocked) bool { return b.URL == j.url() && b.IP == j.ip }) {
			r.blocked = append(r.blocked, Blocked{URL: j.url(), Host: j.host, IP: j.ip, Port: j.port.port, Status: resp.status, WAF: waf})
		}
		return wpAnswer{stop: "waf:" + waf}, nil
	}
	if resp.status == http.StatusTooManyRequests || resp.status == http.StatusServiceUnavailable {
		return wpAnswer{stop: "status:" + strconv.Itoa(resp.status)}, nil
	}
	return wpAnswer{resp: resp}, nil
}

// wait holds the next request until every has passed since the phase's request before it; an error when the phase's time is up
// first.
func (r *wpReader) wait(wctx context.Context, every time.Duration) error {
	if err := wctx.Err(); err != nil {
		return err
	}
	if d := time.Until(r.last.Add(every)); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-wctx.Done():
			return wctx.Err()
		case <-t.C:
		}
	}
	r.last = time.Now()
	return nil
}

// get sends one GET of path to a page's site: the planned address only, the name in the Host header and SNI, no proxy, no redirect
// followed, at most maxPageBody read.
func (s *Scanner) get(ctx context.Context, j fetchJob, path string) (*reply, error) {
	target := netip.AddrPortFrom(j.ip, uint16(j.port.port)) //nolint:gosec // a port of commonPorts
	tr := &http.Transport{
		Proxy:                  nil, // straight to the target: a proxy would scan from somewhere else
		DialContext:            func(ctx context.Context, _, _ string) (net.Conn, error) { return s.dialTarget(ctx, target) },
		TLSClientConfig:        tlsConfig(j.host),
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url()+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPageBody)) // a body cut short is read as far as it came
	r := &reply{status: resp.StatusCode, header: resp.Header, body: body}
	if resp.TLS != nil {
		r.certs = resp.TLS.PeerCertificates
	}
	return r, nil
}

// reply is what one GET got: the status, the headers, at most maxPageBody of the body, the certificates of an HTTPS answer.
type reply struct {
	status int
	header http.Header
	body   []byte
	certs  []*x509.Certificate
}
