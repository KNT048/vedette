package main

// advisories-fetch: the CSAF documents of each advisory source that is fetched (advisory-sources.json "fetch") saved under
// <dir>/<source id>/, for the aggregate step (--advisories-dir). A source names its provider-metadata.json (CSAF 2.0 section 7.1.1:
// the documents are listed by its ROLIE feeds of TLP WHITE or CLEAR, or by each directory's changes.csv) or one directory with its
// changes.csv. Only documents changed on or after the source's since day and not saved yet in that version are fetched, newest
// first, at most --max-docs requests a source and run (a source with a repository archive takes many due documents from one download
// of it instead: fromArchive); a document whose file name names CVEs none of which is on the KEV catalogue given
// (--kev) or has a qualifying public proof of concept (the PoC-in-GitHub index, saved first as exploitsFile) is not fetched
// (Microsoft's and Palo Alto's per-CVE documents). Every request is a plain HTTPS GET with the project's
// User-Agent, one a second per host, robots.txt honoured for every address (advisories_web.go), redirects only within the host, size caps on every answer, a document only from the host of
// the list that names it. Nothing works around a site's bot protection: an answer other than 200 is a note, never retried, and a 429
// or 403 ends the source's run (the rest waits for the next one). A source
// whose terms allow no automated reading has no fetch: its documents are saved by hand.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/feeds"
)

const (
	fetchIndexFile     = "fetched.json"
	afMaxListBytes     = 16 << 20 // a changes.csv (Microsoft's VEX list is about 2 MB) or a ROLIE feed
	afMaxMetadataBytes = 1 << 20
	afMaxEntries       = 200_000
	// afArchiveFrom is how many due documents make a source with an archive take them from it: fewer are fetched one by one.
	afArchiveFrom = 20
	// afMaxArchiveBytes bounds a repository archive as downloaded (CISA's CSAF repository is about 12 MB, 123 MB unpacked),
	// afMaxArchiveUnpacked what it may unpack to, afMaxArchiveHeld the documents taken from it (kept in memory until saved),
	// afMaxArchiveMembers its entries.
	afMaxArchiveBytes    = 256 << 20
	afMaxArchiveUnpacked = 1 << 30
	afMaxArchiveHeld     = 512 << 20
	afMaxArchiveMembers  = 500_000
)

var (
	afCVERE  = regexp.MustCompile(`(?i)cve-[0-9]{4}-[0-9]{4,7}`)
	afSafeRE = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

// fetchIndex is <dir>/<source>/fetched.json: per saved document's file name, where it came from and the change time its list gave.
type fetchIndex struct {
	Docs map[string]fetchedDoc `json:"docs"`
}

type fetchedDoc struct {
	URL     string `json:"url"`
	Updated string `json:"updated"`
}

func readFetchIndex(sdir string) (fetchIndex, error) {
	idx := fetchIndex{Docs: map[string]fetchedDoc{}}
	data, err := ojReadFile(filepath.Join(sdir, fetchIndexFile), afMaxListBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return idx, fmt.Errorf("%s: %w", fetchIndexFile, err)
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		return fetchIndex{Docs: map[string]fetchedDoc{}}, fmt.Errorf("%s does not read: %w", fetchIndexFile, err)
	}
	if idx.Docs == nil {
		idx.Docs = map[string]fetchedDoc{}
	}
	return idx, nil
}

// listEntry is one document a list names.
type listEntry struct {
	url, updated string
	name         string // the saved file's name; "" for docFileName of url
}

func (e listEntry) file() string {
	if e.name != "" {
		return e.name
	}
	return docFileName(e.url)
}

type advFetch struct {
	*fetchRun
	maxDocs int
	kev     map[string]bool // nil: every document
	robots  map[string]*robotsRules
}

func runAdvisoriesFetch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("advisories-fetch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sources := fs.String("sources", "", "an advisory sources file (default: the copy built into the tool, content/catalog/advisory-sources.json)")
	dir := fs.String("dir", "", "the directory of the saved advisories, read and updated")
	maxDocs := fs.Int("max-docs", 500, "document requests per source and run, at most")
	only := fs.String("source", "", "fetch this source only")
	kevFile := fs.String("kev", "", "a saved CISA KEV catalogue: a document whose file name names CVEs none of which it lists is not fetched")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *dir == "" || *maxDocs < 1 || *maxDocs > 20_000 {
		return errUsage
	}
	srcs, err := loadAdvisorySources(*sources)
	if err != nil {
		return err
	}
	f := &advFetch{fetchRun: &fetchRun{client: fetchClient(nil), now: time.Now, sleep: sleepCtx, gap: time.Second, last: map[string]time.Time{}, dir: *dir, out: stdout},
		maxDocs: *maxDocs}
	if *kevFile != "" {
		data, err := ojReadFile(*kevFile, feeds.MaxBodyBytes)
		if err != nil {
			return fmt.Errorf("the KEV catalogue: %w", err)
		}
		cat, err := feeds.ParseKEV(data)
		if err != nil || len(cat.Vulns) == 0 {
			return errors.New("the KEV catalogue does not read")
		}
		f.kev = map[string]bool{}
		for _, v := range cat.Vulns {
			f.kev[v.CVE] = true
		}
	}
	if *only == "" {
		f.exploits(ctx)
	}
	if f.kev != nil { // a per-CVE document of a CVE with a qualifying public proof of concept is kept too (as the aggregate step keeps it)
		if data, err := ojReadFile(filepath.Join(f.dir, exploitsFile), afMaxExploitsBytes); err == nil {
			if poc, err := feeds.PoCInGitHubCVEs(bytes.NewReader(data)); err == nil {
				for c := range poc {
					f.kev[c] = true
				}
			}
		}
	}
	found := false
	for _, s := range srcs {
		if *only != "" && s.ID != *only || !s.fetched() {
			continue
		}
		found = true
		f.source(ctx, s)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if !found {
		return fmt.Errorf("no fetched advisory source %q", *only)
	}
	return nil
}

func (f *advFetch) source(ctx context.Context, s advisorySource) {
	sdir := filepath.Join(f.dir, s.ID)
	if err := os.MkdirAll(sdir, 0o755); err != nil { //nolint:gosec // G301: the saved advisories are public documents
		_, _ = fmt.Fprintf(f.out, "advisories-fetch %s: %v\n", s.ID, err)
		return
	}
	idx, err := readFetchIndex(sdir)
	if err != nil {
		_, _ = fmt.Fprintf(f.out, "advisories-fetch %s: %v (not fetched: fix or remove the file)\n", s.ID, err)
		return
	}
	entries, notes := f.lists(ctx, s)
	slices.SortStableFunc(entries, func(a, b listEntry) int { return strings.Compare(b.updated, a.updated) }) // newest first
	var want []listEntry
	skipped := 0
	for _, e := range entries {
		name := e.file()
		if name == "" || s.Since != "" && e.updated != "" && e.updated[:min(10, len(e.updated))] < s.Since {
			continue
		}
		if have, ok := idx.Docs[name]; ok && have.Updated == e.updated && fileExists(filepath.Join(sdir, name)) {
			continue
		}
		if f.kev != nil && !namesKEV(e.url, f.kev) {
			skipped++
			continue
		}
		want = append(want, e)
	}
	var packed map[string][]byte // documents taken from the source's archive, by address
	if s.Fetch.Archive != "" && len(want) >= afArchiveFrom {
		var note string
		packed, note = f.fromArchive(ctx, s, want)
		notes = append(notes, note)
	}
	saved, failed, requests, capped := 0, 0, 0, false
	stopped := "" // the site asked to slow down or refused: no further request this run, the archive's documents are still saved
	for _, e := range want {
		if body, ok := packed[e.url]; ok { // no request: the archive held it
			if err := writeFile(filepath.Join(sdir, e.file()), body); err != nil {
				failed++
				continue
			}
			idx.Docs[e.file()] = fetchedDoc{URL: e.url, Updated: e.updated}
			if saved++; saved%50 == 0 {
				_ = writeIndex(sdir, idx)
			}
			continue
		}
		if stopped != "" {
			continue
		}
		if requests == f.maxDocs {
			capped = true
			continue // the archive may still hold later ones
		}
		requests++
		if !f.allowed(ctx, e.url) {
			failed++
			if len(notes) < 20 {
				notes = append(notes, e.url+": robots.txt disallows it")
			}
			continue
		}
		body, _, status, err := f.get(ctx, e.url, asMaxDocBytes)
		if status == 429 || status == 403 { // the site asks to slow down or refuses: no more requests, the rest waits for the next run
			failed++
			stopped = fmt.Sprintf("%s: %d", e.url, status)
			continue
		}
		if err != nil || status != 200 {
			failed++
			if len(notes) < 20 {
				notes = append(notes, fmt.Sprintf("%s: %d %v", e.url, status, err))
			}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		name := e.file()
		if err := writeFile(filepath.Join(sdir, name), body); err != nil {
			failed++
			continue
		}
		idx.Docs[name] = fetchedDoc{URL: e.url, Updated: e.updated}
		saved++
		if saved%50 == 0 { // keep what was saved if the run is cut
			_ = writeIndex(sdir, idx)
		}
	}
	if stopped != "" {
		notes = append(notes, fmt.Sprintf("%s: stopped this run, %d documents wait for the next", stopped, len(want)-saved-failed+1))
	}
	if err := writeIndex(sdir, idx); err != nil {
		notes = append(notes, err.Error())
	}
	more := ""
	if capped {
		more = fmt.Sprintf(" (cap reached: %d more next run)", len(want)-saved-failed)
	}
	_, _ = fmt.Fprintf(f.out, "advisories-fetch %s: %d listed, %d named no exploited CVE, %d saved, %d failed%s\n", s.ID, len(entries), skipped, saved, failed, more)
	for _, n := range notes {
		_, _ = fmt.Fprintf(f.out, "  note: %s\n", n)
	}
}

// exploitsURL is the PoC-in-GitHub index as one archive (nomi-sec, CC0): the same file the box's "PoC-in-GitHub" feed reads.
var exploitsURL = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"

// exploitsFile is where advisories-fetch saves it in the directory: the aggregate step keeps the advisory facts of the CVEs whose
// proof of concept passes the box's quality rule, beside the exploited lists' (exploitsKept).
const exploitsFile = "poc-in-github.tar.gz"

// afMaxExploitsBytes bounds the archive (the box's cap for the same file).
const afMaxExploitsBytes = 64 << 20

// exploits saves the PoC-in-GitHub archive, once a run (a whole-run fetch, not one of a single source): one request, robots.txt
// honoured; a failure is a note and the copy saved before stays.
func (f *advFetch) exploits(ctx context.Context) {
	if !f.allowed(ctx, exploitsURL) {
		_, _ = fmt.Fprintf(f.out, "advisories-fetch exploits: robots.txt disallows %s\n", exploitsURL)
		return
	}
	body, _, status, err := f.get(ctx, exploitsURL, afMaxExploitsBytes)
	if err != nil || status != 200 {
		_, _ = fmt.Fprintf(f.out, "advisories-fetch exploits: %d %v (the copy saved before is kept)\n", status, err)
		return
	}
	if err := os.MkdirAll(f.dir, 0o755); err != nil { //nolint:gosec // G301: public data
		_, _ = fmt.Fprintf(f.out, "advisories-fetch exploits: %v\n", err)
		return
	}
	if err := writeFile(filepath.Join(f.dir, exploitsFile), body); err != nil {
		_, _ = fmt.Fprintf(f.out, "advisories-fetch exploits: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(f.out, "advisories-fetch exploits: PoC-in-GitHub index saved (%d bytes)\n", len(body))
}

func writeIndex(sdir string, idx fetchIndex) error {
	data, err := json.MarshalIndent(idx, "", " ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(sdir, fetchIndexFile), append(data, '\n'))
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// namesKEV says a document's address names no CVE (every document is fetched then) or names one on the catalogue.
func namesKEV(u string, kev map[string]bool) bool {
	ids := afCVERE.FindAllString(u, -1)
	if len(ids) == 0 {
		return true
	}
	return slices.ContainsFunc(ids, func(id string) bool { return kev[strings.ToUpper(id)] })
}

// docFileName is the saved file's name of a document's address: its path below the host, every character but letters, digits, dots,
// dashes and underscores written "_", ending in .json; "" when that is not a name.
func docFileName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	p := strings.TrimPrefix(u.Path, "/")
	if i := strings.Index(p, "csaf/"); i >= 0 { // the part below the provider's csaf folder keeps names short
		p = p[i+len("csaf/"):]
	}
	n := afSafeRE.ReplaceAllString(p, "_")
	if len(n) > 180 {
		n = n[len(n)-180:]
	}
	if !strings.HasSuffix(n, ".json") || n == fetchIndexFile || strings.HasPrefix(n, ".") {
		return ""
	}
	return n
}

// lists reads the source's lists of documents: its provider-metadata's distributions, or its one directory.
func (f *advFetch) lists(ctx context.Context, s advisorySource) ([]listEntry, []string) {
	if s.Fetch.Sitemap != "" {
		return f.sitemaps(ctx, s)
	}
	if start := s.Fetch.ProviderMetadata + s.Fetch.Directory; !f.allowed(ctx, start) {
		return nil, []string{start + ": robots.txt disallows it"}
	}
	if s.Fetch.Directory != "" {
		es, err := f.changes(ctx, s.Fetch.Directory)
		if err != nil {
			return nil, []string{s.Fetch.Directory + "changes.csv: " + err.Error()}
		}
		return es, nil
	}
	body, _, status, err := f.get(ctx, s.Fetch.ProviderMetadata, afMaxMetadataBytes)
	if err != nil || status != 200 {
		return nil, []string{fmt.Sprintf("provider-metadata.json: %d %v", status, err)}
	}
	var pm struct {
		Distributions []struct {
			DirectoryURL string `json:"directory_url"`
			ROLIE        *struct {
				Feeds []struct {
					TLPLabel string `json:"tlp_label"`
					URL      string `json:"url"`
				} `json:"feeds"`
			} `json:"rolie"`
		} `json:"distributions"`
	}
	if err := json.Unmarshal(body, &pm); err != nil {
		return nil, []string{"provider-metadata.json does not read"}
	}
	var out []listEntry
	var notes []string
	seen := map[string]bool{}
	add := func(es []listEntry) {
		for _, e := range es {
			if !seen[e.url] && len(out) < afMaxEntries {
				seen[e.url] = true
				out = append(out, e)
			}
		}
	}
	for _, d := range pm.Distributions {
		if d.ROLIE != nil {
			for _, fd := range d.ROLIE.Feeds {
				if l := strings.ToUpper(fd.TLPLabel); l != "WHITE" && l != "CLEAR" || !httpsURL(fd.URL) {
					continue
				}
				es, err := f.rolie(ctx, fd.URL)
				if err != nil {
					notes = append(notes, fd.URL+": "+err.Error())
				}
				add(es)
			}
			continue
		}
		if d.DirectoryURL != "" && httpsURL(d.DirectoryURL) {
			dir := d.DirectoryURL
			if !strings.HasSuffix(dir, "/") {
				dir += "/"
			}
			es, err := f.changes(ctx, dir)
			if err != nil {
				notes = append(notes, dir+"changes.csv: "+err.Error())
			}
			add(es)
		}
	}
	return out, notes
}

// changes reads a directory's changes.csv: "<path below the directory>","<change time>" per document.
func (f *advFetch) changes(ctx context.Context, dir string) ([]listEntry, error) {
	body, _, status, err := f.get(ctx, dir+"changes.csv", afMaxListBytes)
	if err != nil {
		return nil, fmt.Errorf("%d %w", status, err)
	}
	if status != 200 {
		return nil, fmt.Errorf("%d", status)
	}
	base, err := url.Parse(dir)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord = -1
	var out []listEntry
	for len(out) < afMaxEntries {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return out, errors.New("changes.csv does not read")
		}
		if len(rec) < 2 || !strings.HasSuffix(rec[0], ".json") || strings.Contains(rec[0], "..") {
			continue
		}
		u, err := base.Parse(rec[0])
		if err != nil || u.Host != base.Host || u.Scheme != "https" {
			continue
		}
		out = append(out, listEntry{url: u.String(), updated: strings.TrimSpace(rec[1])})
	}
	return out, nil
}

// rolie reads a ROLIE feed: each entry's document (its content's src, else its self link) and its updated time.
func (f *advFetch) rolie(ctx context.Context, feedURL string) ([]listEntry, error) {
	body, _, status, err := f.get(ctx, feedURL, afMaxListBytes)
	if err != nil {
		return nil, fmt.Errorf("%d %w", status, err)
	}
	if status != 200 {
		return nil, fmt.Errorf("%d", status)
	}
	var doc struct {
		Feed struct {
			Entry []struct {
				Updated string `json:"updated"`
				Content struct {
					Src string `json:"src"`
				} `json:"content"`
				Link []struct {
					Rel  string `json:"rel"`
					Href string `json:"href"`
				} `json:"link"`
			} `json:"entry"`
		} `json:"feed"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("the ROLIE feed does not read")
	}
	base, _ := url.Parse(feedURL)
	var out []listEntry
	for _, e := range doc.Feed.Entry {
		src := e.Content.Src
		if src == "" {
			for _, l := range e.Link {
				if l.Rel == "self" {
					src = l.Href
				}
			}
		}
		u, err := url.Parse(src)
		if err != nil || u.Scheme != "https" || base == nil || u.Host != base.Host || !strings.HasSuffix(u.Path, ".json") {
			continue
		}
		out = append(out, listEntry{url: u.String(), updated: e.Updated})
		if len(out) == afMaxEntries {
			break
		}
	}
	return out, nil
}

// fromArchive downloads the source's repository archive once and returns the due documents it holds, by address: regular files
// only, each at most asMaxDocBytes, the whole bounded as downloaded and as unpacked. The note says what it gave or why nothing (the
// documents are then fetched one by one).
func (f *advFetch) fromArchive(ctx context.Context, s advisorySource, want []listEntry) (map[string][]byte, string) {
	fail := func(format string, a ...any) (map[string][]byte, string) {
		return nil, "archive: " + fmt.Sprintf(format, a...) + " (the documents are fetched one by one)"
	}
	if !f.allowed(ctx, s.Fetch.Archive) {
		return fail("robots.txt disallows %s", s.Fetch.Archive)
	}
	body, _, status, err := f.get(ctx, s.Fetch.Archive, afMaxArchiveBytes)
	if err != nil || status != 200 {
		return fail("%s: %d %v", s.Fetch.Archive, status, err)
	}
	due := make(map[string]bool, len(want))
	for _, e := range want {
		due[e.url] = true
	}
	got, err := archiveDocs(bytes.NewReader(body), s.Fetch.ArchiveBase, due)
	if err != nil {
		return fail("%v", err)
	}
	return got, fmt.Sprintf("archive: %d of %d due documents taken from one download (%d bytes)", len(got), len(want), len(body))
}

// archiveDocs reads a gzipped tar whose members sit below one top folder and returns, for each regular .json member whose address
// (base + its path below the top folder) is due, its bytes. A member larger than asMaxDocBytes is left out; more than
// afMaxArchiveMembers members, more than afMaxArchiveUnpacked bytes unpacked, more than afMaxArchiveHeld bytes of due documents, or
// an archive that does not read is an error.
func archiveDocs(r io.Reader, base string, due map[string]bool) (map[string][]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("not a gzip archive")
	}
	defer func() { _ = zr.Close() }()
	unpacked := &limitedReader{r: zr, left: afMaxArchiveUnpacked}
	tr := tar.NewReader(unpacked)
	got := map[string][]byte{}
	held := 0
	for n := 0; ; n++ {
		if n == afMaxArchiveMembers {
			return nil, fmt.Errorf("more than %d members", afMaxArchiveMembers)
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return got, nil
		}
		if err != nil {
			if unpacked.left <= 0 {
				return nil, fmt.Errorf("more than %d bytes unpacked", int64(afMaxArchiveUnpacked))
			}
			return nil, errors.New("the archive does not read")
		}
		if h.Typeflag != tar.TypeReg || h.Size > asMaxDocBytes || !strings.HasSuffix(h.Name, ".json") {
			continue
		}
		_, rest, ok := strings.Cut(h.Name, "/")
		if !ok || rest == "" || strings.Contains(rest, "..") || strings.HasPrefix(rest, "/") {
			continue
		}
		u := base + rest
		if !due[u] || got[u] != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, asMaxDocBytes+1))
		if err != nil || int64(len(data)) != h.Size {
			return nil, errors.New("the archive does not read")
		}
		if held += len(data); held > afMaxArchiveHeld {
			return nil, fmt.Errorf("more than %d bytes of documents", afMaxArchiveHeld)
		}
		got[u] = data
		if len(got) == len(due) {
			return got, nil
		}
	}
}

// limitedReader reads at most left bytes and then fails, so an archive cannot unpack without bound.
type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errors.New("unpacked size limit")
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
