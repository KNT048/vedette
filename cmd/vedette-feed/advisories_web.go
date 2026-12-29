package main

// The polite reading of a maker's web site by advisories-fetch: robots.txt honoured for every address it asks, and a site's sitemaps
// as the list of an affected-list source's pages (HPE publishes no CSAF and no feed of its bulletins; its sitemap lists them).

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const (
	afMaxRobotsBytes  = 512 << 10
	afMaxSitemapBytes = 128 << 20 // a sitemap unpacked: 50,000 addresses at most by the protocol
	afMaxSitemaps     = 200
)

// robotsRules are the rules of one host's robots.txt that hold for the tool: the group naming it ("vedette"), else the "*" group.
// all is set when the file could not be read for a server fault (5xx): nothing is asked of the host then (RFC 9309 2.3.1.4).
type robotsRules struct {
	allow, disallow []string
	all             bool
}

// allowed says robots.txt of the address's host lets the tool ask for it, reading the file once a run per host: a missing file (any
// 4xx) allows everything, a server fault or no answer allows nothing.
func (f *advFetch) allowed(ctx context.Context, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if f.robots == nil {
		f.robots = map[string]*robotsRules{}
	}
	r, ok := f.robots[u.Host]
	if !ok {
		body, _, status, err := f.get(ctx, "https://"+u.Host+"/robots.txt", afMaxRobotsBytes)
		switch {
		case err != nil && status == 0 || status >= 500:
			r = &robotsRules{all: true}
		case status == 200:
			r = parseRobots(body)
		default:
			r = &robotsRules{}
		}
		f.robots[u.Host] = r
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return r.allows(path)
}

// robotsAgent is the name this tool goes by in a robots.txt (a product token, lower case).
const robotsAgent = "vedette"

// parseRobots reads the group of robots.txt that names robotsAgent, else the "*" group.
func parseRobots(body []byte) *robotsRules {
	type group struct {
		agents          []string
		allow, disallow []string
	}
	var groups []*group
	var cur *group
	inAgents := false
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), afMaxRobotsBytes)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "user-agent":
			if cur == nil || !inAgents {
				cur = &group{}
				groups = append(groups, cur)
			}
			cur.agents = append(cur.agents, strings.ToLower(v))
			inAgents = true
		case "allow", "disallow":
			inAgents = false
			if cur == nil || v == "" {
				continue
			}
			if k == "allow" {
				cur.allow = append(cur.allow, v)
			} else {
				cur.disallow = append(cur.disallow, v)
			}
		default:
			inAgents = false
		}
	}
	var star *group
	for _, g := range groups {
		for _, a := range g.agents {
			if a == robotsAgent {
				return &robotsRules{allow: g.allow, disallow: g.disallow}
			}
			if a == "*" && star == nil {
				star = g
			}
		}
	}
	if star == nil {
		return &robotsRules{}
	}
	return &robotsRules{allow: star.allow, disallow: star.disallow}
}

// allows says the path (with its query) is not disallowed: the longest matching rule decides, an allow winning a tie.
func (r *robotsRules) allows(path string) bool {
	if r.all {
		return false
	}
	best, allow := -1, true
	for _, p := range r.allow {
		if robotsMatch(p, path) && len(p) > best {
			best, allow = len(p), true
		}
	}
	for _, p := range r.disallow {
		if robotsMatch(p, path) && len(p) > best {
			best, allow = len(p), false
		}
	}
	return allow
}

// robotsMatch says a robots.txt path pattern matches the start of path: "*" any characters, a final "$" the end.
func robotsMatch(pattern, path string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	pattern = strings.TrimSuffix(pattern, "$")
	var b strings.Builder
	b.WriteString("^")
	for i, part := range strings.Split(pattern, "*") {
		if i > 0 {
			b.WriteString(".*")
		}
		b.WriteString(regexp.QuoteMeta(part))
	}
	if anchored {
		b.WriteString("$")
	}
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(path)
}

type sitemapDoc struct {
	Sitemaps []struct {
		Loc string `xml:"loc"`
	} `xml:"sitemap"`
	URLs []struct {
		Loc     string `xml:"loc"`
		LastMod string `xml:"lastmod"`
	} `xml:"url"`
}

// sitemaps lists an affected-list source's pages from its site's sitemap index: every sitemap of the index on the same host (gzipped
// or not), each address whose page_id expression gives a page id, read from the document address with that id; per id the newest
// lastmod. Each request honours robots.txt.
func (f *advFetch) sitemaps(ctx context.Context, s advisorySource) ([]listEntry, []string) {
	idRE, err := regexp.Compile(s.Fetch.PageID)
	if err != nil {
		return nil, []string{"page_id: " + err.Error()}
	}
	base, err := url.Parse(s.Fetch.Sitemap)
	if err != nil {
		return nil, []string{"sitemap: " + err.Error()}
	}
	var notes []string
	read := func(u string) (sitemapDoc, bool) {
		if !f.allowed(ctx, u) {
			notes = append(notes, u+": robots.txt disallows it")
			return sitemapDoc{}, false
		}
		body, _, status, err := f.get(ctx, u, afMaxListBytes)
		if err != nil || status != 200 {
			notes = append(notes, fmt.Sprintf("%s: %d %v", u, status, err))
			return sitemapDoc{}, false
		}
		if len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b {
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				notes = append(notes, u+": not gzip")
				return sitemapDoc{}, false
			}
			if body, err = readAllLimit(zr, afMaxSitemapBytes); err != nil {
				notes = append(notes, u+": "+err.Error())
				return sitemapDoc{}, false
			}
		}
		var d sitemapDoc
		if err := xml.NewDecoder(io.LimitReader(bytes.NewReader(body), afMaxSitemapBytes)).Decode(&d); err != nil {
			notes = append(notes, u+": not a sitemap")
			return sitemapDoc{}, false
		}
		return d, true
	}
	index, ok := read(s.Fetch.Sitemap)
	if !ok {
		return nil, notes
	}
	docs := []sitemapDoc{index} // an index that is itself a list of pages
	for i, sm := range index.Sitemaps {
		u, err := url.Parse(strings.TrimSpace(sm.Loc))
		if i == afMaxSitemaps || ctx.Err() != nil {
			break
		}
		if err != nil || u.Scheme != "https" || u.Host != base.Host {
			continue
		}
		if d, ok := read(u.String()); ok {
			docs = append(docs, d)
		}
	}
	newest := map[string]string{}
	var order []string
	for _, d := range docs {
		for _, e := range d.URLs {
			m := idRE.FindStringSubmatch(strings.TrimSpace(e.Loc))
			if m == nil || !pageIDRE.MatchString(m[1]) {
				continue
			}
			id := m[1]
			if have, seen := newest[id]; !seen {
				order = append(order, id)
				newest[id] = e.LastMod
			} else if e.LastMod > have {
				newest[id] = e.LastMod
			}
		}
	}
	out := make([]listEntry, 0, len(order))
	for _, id := range order {
		if len(out) == afMaxEntries {
			break
		}
		out = append(out, listEntry{url: strings.Replace(s.Fetch.Document, "{id}", id, 1), updated: newest[id], name: id + ".html"})
	}
	return out, notes
}
