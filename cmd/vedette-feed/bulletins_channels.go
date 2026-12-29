package main

// Pages of security updates of a product with update channels (bulletin-sources.json, index kind channel-builds): one page holds, per
// dated entry, the fixed build of every channel and the CVEs of that day. bulletins-fetch saves the page as it is (page.html), asking
// the site for it only if it changed since (ETag, Last-Modified); the aggregate step reads the saved page into channel-builds.json
// (core/bulletinfacts Channels), beside bulletins.json, keeping the dates the current file has and the page no longer lists. Only
// dates, build numbers, CVE ids and the address are kept. A second product with a page of this form is a source entry, not code.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/bulletinfacts"
)

const (
	bcPageFile    = "page.html"
	bcMetaFile    = "page.json"
	bcMaxPage     = 4 << 20
	bcMaxMeta     = 8 << 10
	bcMaxValidity = 300 // bytes of an ETag or Last-Modified kept
)

type channelMeta struct {
	URL          string `json:"url"`
	FetchedAt    string `json:"fetched_at"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	SHA256       string `json:"sha256"`
}

// fetchChannelPage asks for the source's page once, with what the saved copy's answer said of its version: an unchanged page is not
// sent again, and one that is the same text is not written again.
func (r *fetchRun) fetchChannelPage(ctx context.Context, s bulletinSource, rep *fetchReport) {
	dir := filepath.Join(r.dir, s.ID)
	var old channelMeta
	if data, err := ojReadFile(filepath.Join(dir, bcMetaFile), bcMaxMeta); err == nil {
		if json.Unmarshal(data, &old) != nil || old.URL != s.Index.URL {
			old = channelMeta{}
		}
		if _, err := os.Stat(filepath.Join(dir, bcPageFile)); err != nil {
			old = channelMeta{}
		}
	}
	rep.items, rep.requests = 1, 1
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Index.URL, nil)
	if err != nil {
		rep.failed = err.Error()
		return
	}
	req.Header.Set("User-Agent", bfUserAgent)
	if old.ETag != "" {
		req.Header.Set("If-None-Match", old.ETag)
	}
	if old.LastModified != "" {
		req.Header.Set("If-Modified-Since", old.LastModified)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		rep.failed = "could not be reached, or redirected to another host"
		return
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		rep.unchanged = 1
		return
	case resp.StatusCode != http.StatusOK:
		rep.failed = "the site answered " + strconv.Itoa(resp.StatusCode)
		return
	}
	body, err := readAllLimit(resp.Body, bcMaxPage)
	if err != nil {
		rep.failed = err.Error()
		return
	}
	// a page that reads as nothing (a bot check, a moved page) never replaces the copy saved
	if _, notes := readChannelPage(string(body)); len(notes) > 0 && notes[0] == bcNoEntry {
		rep.failed = bcNoEntry
		return
	}
	m := channelMeta{URL: s.Index.URL, FetchedAt: r.now().UTC().Format(time.RFC3339), ETag: resp.Header.Get("Etag"),
		LastModified: resp.Header.Get("Last-Modified"), SHA256: sha256Hex(body)}
	if len(m.ETag) > bcMaxValidity || len(m.LastModified) > bcMaxValidity {
		m.ETag, m.LastModified = "", ""
	}
	switch {
	case m.SHA256 == old.SHA256:
		rep.unchanged = 1
	case old.SHA256 == "":
		rep.added = 1
	default:
		rep.changed = 1
	}
	data, err := json.MarshalIndent(m, "", " ")
	if err == nil {
		err = os.MkdirAll(dir, 0o755) //nolint:gosec // G301: public pages
	}
	if err == nil && m.SHA256 != old.SHA256 {
		err = writeFile(filepath.Join(dir, bcPageFile), body)
	}
	if err == nil {
		err = writeFile(filepath.Join(dir, bcMetaFile), data)
	}
	if err != nil {
		rep.failed = err.Error()
	}
}

var (
	bcHeadRE  = regexp.MustCompile(`(?is)<h2[^>]*>(.*?)</h2>`)
	bcTagRE   = regexp.MustCompile(`(?s)<[^>]*>`)
	bcBreakRE = regexp.MustCompile(`(?i)<br\s*/?>|</p>|</li>`)
	// bcBuildRE is one line of an entry's channel list: "Monthly Enterprise Channel: Version 2610 (Build 20527.20278)", sometimes with
	// a note after the build ("released August 18", "rolled back").
	bcBuildRE = regexp.MustCompile(`:\s*Version\s+[0-9]{4}\s+\(Build\s+([0-9]{4,5}\.[0-9]{4,6})([^)\n]{0,60})\)`)
	bcCVERE   = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,7}`)
)

const bcNoEntry = "the page holds no dated entry with a build and a CVE"

// readChannelPage reads the dated entries of a page: per date, the lowest fixed build of each release line its channel list names
// and the CVEs named under it. An entry whose heading is no date is left out; one with CVEs and no build that reads is a note.
func readChannelPage(page string) (releases []bulletinfacts.ChannelRelease, notes []string) {
	heads := bcHeadRE.FindAllStringSubmatchIndex(page, bulletinfacts.MaxReleases*2)
	seen := map[string]bool{}
	for i, h := range heads {
		title := strings.TrimSpace(html.UnescapeString(bcTagRE.ReplaceAllString(page[h[2]:h[3]], "")))
		day, err := time.Parse("January 2, 2006", title)
		if err != nil {
			continue
		}
		end := len(page)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		body := page[h[1]:end]
		channels := body
		if j := strings.Index(channels, "<h3"); j >= 0 {
			channels = channels[:j] // the channel list stands before the applications' headings
		}
		text := html.UnescapeString(bcTagRE.ReplaceAllString(bcBreakRE.ReplaceAllString(channels, "\n"), ""))
		lowest := map[int]int{}
		for _, m := range bcBuildRE.FindAllStringSubmatch(text, -1) {
			line, rev, ok := bulletinfacts.Build(m[1])
			if !ok || strings.Contains(strings.ToLower(m[2]), "rolled back") {
				continue
			}
			if old, seen := lowest[line]; !seen || rev < old {
				lowest[line] = rev
			}
		}
		cves := slices.Compact(slices.SortedFunc(slices.Values(bcCVERE.FindAllString(body, -1)), bulletinfacts.CompareCVE))
		switch {
		case len(cves) == 0:
			continue // a month with no security update
		case len(lowest) == 0:
			notes = append(notes, title+": CVEs and no build that reads, left out")
			continue
		case len(lowest) > bulletinfacts.MaxLines || len(cves) > bulletinfacts.MaxReleaseCVEs:
			notes = append(notes, title+": more builds or CVEs than an entry holds, left out")
			continue
		}
		rel := bulletinfacts.ChannelRelease{Date: day.Format(time.DateOnly), CVEs: cves}
		for line, rev := range lowest {
			rel.Builds = append(rel.Builds, strconv.Itoa(line)+"."+strconv.Itoa(rev))
		}
		slices.Sort(rel.Builds)
		if seen[rel.Date] {
			notes = append(notes, title+": listed twice, the first kept")
			continue
		}
		seen[rel.Date] = true
		releases = append(releases, rel)
	}
	if len(releases) == 0 {
		return nil, append([]string{bcNoEntry}, notes...)
	}
	slices.SortFunc(releases, func(a, b bulletinfacts.ChannelRelease) int { return strings.Compare(a.Date, b.Date) })
	return releases, notes
}

// writeChannels makes channel-builds.json beside the facts file from the saved pages of the channel-builds sources. A source with no
// saved page, or one that does not read, keeps what the current file has of it. The file is rewritten only when its facts change.
func writeChannels(run bulletinsRun, now time.Time, stdout, stderr io.Writer) error {
	srcs, err := loadBulletinSources(run.sources)
	if err != nil {
		return err
	}
	out := filepath.Join(filepath.Dir(run.out), bulletinfacts.ChannelsFile)
	var old bulletinfacts.Channels
	data, err := ojReadFile(out, bulletinfacts.MaxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("%w: the current channel builds: %w", errBulletins, err)
	default:
		if old, err = bulletinfacts.ParseChannels(data); err != nil {
			return fmt.Errorf("%w: the current channel builds: %w", errBulletins, err)
		}
	}
	next := bulletinfacts.Channels{Schema: bulletinfacts.ChannelsSchema}
	cves := 0
	for _, s := range srcs {
		if s.Index.Kind != kindChannels {
			continue
		}
		src := bulletinfacts.ChannelSource{ID: s.ID, URL: s.Index.URL, Product: s.Products[0].Key, Prefix: s.Index.VersionPrefix, Records: s.Products[0].Records, Apart: s.Products[0].Apart}
		dates := map[string]bulletinfacts.ChannelRelease{}
		for _, o := range old.Sources {
			if o.ID == s.ID && o.Product == src.Product {
				for _, r := range o.Releases {
					dates[r.Date] = r
				}
			}
		}
		page, err := ojReadFile(filepath.Join(run.dir, s.ID, bcPageFile), bcMaxPage)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			_, _ = fmt.Fprintf(stderr, "vedette-feed: channel builds: %s: %v; what the file had is kept\n", s.ID, err)
		default:
			releases, notes := readChannelPage(string(page))
			for _, n := range notes {
				_, _ = fmt.Fprintf(stdout, "vedette-feed: channel builds: %s: %s\n", s.ID, plainText(n, 300))
			}
			for _, r := range releases {
				dates[r.Date] = r
			}
		}
		for _, r := range dates {
			src.Releases = append(src.Releases, r)
			cves += len(r.CVEs)
		}
		if len(src.Releases) == 0 {
			continue
		}
		slices.SortFunc(src.Releases, func(a, b bulletinfacts.ChannelRelease) int { return strings.Compare(a.Date, b.Date) })
		next.Sources = append(next.Sources, src)
	}
	slices.SortFunc(next.Sources, func(a, b bulletinfacts.ChannelSource) int { return strings.Compare(a.ID, b.ID) })
	if len(next.Sources) == 0 {
		return nil
	}
	if old.Version != "" {
		a, _ := json.Marshal(old.Sources)
		b, _ := json.Marshal(next.Sources)
		if string(a) == string(b) {
			_, _ = fmt.Fprintf(stdout, "vedette-feed: channel builds: unchanged, version %s\n", old.Version)
			return nil
		}
	}
	if next.Version, err = nextVersion(old.Version, now); err != nil {
		return err
	}
	encoded, err := bulletinfacts.EncodeChannels(next)
	if err != nil {
		return fmt.Errorf("%w: %w", errBulletins, err)
	}
	if err := writeFile(out, encoded); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: channel builds: %d sources, %d CVE listings, %d bytes, version %s\n", len(next.Sources), cves, len(encoded), next.Version)
	return nil
}
