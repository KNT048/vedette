package main

// The makers' advisories step of aggregate (--advisories-dir): the facts file advisories.json (core/advisoryfacts) made from the
// advisories saved under the directory, with no network: the same directory gives the same file. Two publication formats are read,
// each by one reader for every maker that publishes in it, never by code of one maker:
//
//   - csaf (advisories_csaf.go): CSAF 2.0 documents, saved by advisories-fetch from the maker's provider-metadata.json (its ROLIE
//     feeds or its directory's changes.csv) or by a person;
//   - affected-list (advisories_list.go): a bulletin page that lists each affected product with the release that fixes it
//     ("HPE Integrated Lights-Out 4 (iLO 4) - Prior to v2.81"), saved by a person where the maker's terms allow no automated reading.
//
// Of a CSAF document only the kept CVEs become facts: those on the KEV catalogue given (--kev), those whose proof of concept passes the
// box's quality rule in the PoC-in-GitHub index advisories-fetch saves into the directory (exploitsFile; the box reads the same index),
// and the list of CVEs to keep (--advisories-keep: one id a line, an addition): a maker's CSAF lists every CVE of every component it ships, and the
// file serves the CVEs a box matches. So is a bulletin page the fetch step saved (HPE's bulletins list hundreds of products per
// component CVE). A bulletin page a person saved is read for every CVE it names: it was saved for them. Facts only: the CVE,
// the product as the maker names it, release numbers, the advisory's date and address; no text of an advisory is kept. A source
// whose terms allow no automated reading at all is fetched by nobody: its documents are saved by hand (advisory-sources.json "fetch"
// empty). Any file that does not read (the sources, the KEV catalogue, the current facts file) writes no facts file: every error is
// printed and the command exits with exitAdvisories; an advisory that does not read is listed in the summary and skipped.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/advisoryfacts"
	"github.com/knt048/vedette/modules/feeds"
)

// errAdvisories is the error of an advisories step that wrote no facts file.
var errAdvisories = errors.New("the makers' advisories were not read: no facts file was written")

// exitAdvisories is the exit status of a run whose advisories step failed (the steps before it, when asked, succeeded).
const exitAdvisories = 5

// The publication formats an advisory source is read in.
const (
	formatCSAF         = "csaf"
	formatAffectedList = "affected-list"
)

// Caps of the sources file and of the saved files.
const (
	asMaxSourcesBytes = 1 << 20
	asMaxSources      = 64
	asMaxDocBytes     = 16 << 20 // one CSAF document (Siemens' largest are a few MB: their product trees)
	asMaxPageBytes    = 4 << 20  // one saved bulletin page
	asMaxDocsInDir    = 20_000   // saved documents of one source
)

// advisorySources is content/catalog/advisory-sources.json.
type advisorySources struct {
	About   string           `json:"_about"`
	Sources []advisorySource `json:"sources"`
}

type advisorySource struct {
	ID     string `json:"id"`
	Vendor string `json:"vendor"` // the maker; a CSAF document's own vendor branch wins (a coordinator such as CISA publishes many makers')
	Format string `json:"format"`
	// Fetch is where advisories-fetch reads the documents (csaf only): the maker's provider-metadata.json, or one directory of
	// documents with its changes.csv. Neither: the documents are saved by hand.
	// For an affected-list source, Sitemap is the site's sitemap index (its sitemaps, gzipped or not, list the pages), PageID the
	// expression whose one group is a page's id in a listed address, and Document the address with {id} its page is read from.
	Fetch struct {
		ProviderMetadata string `json:"provider_metadata"`
		Directory        string `json:"directory"`
		Sitemap          string `json:"sitemap"`
		PageID           string `json:"page_id"`
		Document         string `json:"document"`
		// Archive (directory only) is an https address of a gzipped tar of the repository the directory is a folder of, and
		// ArchiveBase the address its top folder stands for: a document at ArchiveBase+"x/y.json" is the archive's
		// "<top folder>/x/y.json". When many documents are due, they are taken from one download of the archive instead of one
		// request each; the directory's changes.csv still says which are due.
		Archive     string `json:"archive"`
		ArchiveBase string `json:"archive_base"`
	} `json:"fetch"`
	Since string `json:"since"` // the first day (YYYY-MM-DD) of the documents fetched
	// Page (affected-list only) is how a saved page is addressed and dated: url with {id} the saved file's name, the labels of its
	// date in the page's text, newest first.
	Page struct {
		URL        string   `json:"url"`
		DateLabels []string `json:"date_labels"`
	} `json:"page"`
	TermsURL string `json:"terms_url"`
	Notice   string `json:"notice"`
	// Hold says why the source's facts are not published yet (a maker's terms a person has still to read and record): its documents
	// are read and counted in the review, none of its facts is written to the file. "" publishes them.
	Hold string `json:"hold"`
}

var (
	pageIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	labelRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z ]{0,39}$`)
)

func (s advisorySource) check() error {
	f := s.Fetch
	switch {
	case !advisoryfacts.SourceRE.MatchString(s.ID):
		return errors.New("id")
	case strings.TrimSpace(s.Vendor) == "":
		return errors.New("no vendor")
	case s.Format != formatCSAF && s.Format != formatAffectedList:
		return fmt.Errorf("format %q", s.Format)
	case f.ProviderMetadata != "" && f.Directory != "":
		return errors.New("both provider_metadata and directory")
	case f.ProviderMetadata != "" && !httpsURL(f.ProviderMetadata) || f.Directory != "" && (!httpsURL(f.Directory) || !strings.HasSuffix(f.Directory, "/")):
		return errors.New("fetch is not an https address (a directory ends in /)")
	case (f.Archive != "" || f.ArchiveBase != "") && (f.Directory == "" || !httpsURL(f.Archive) || !httpsURL(f.ArchiveBase) ||
		!strings.HasSuffix(f.ArchiveBase, "/") || !strings.HasPrefix(f.Directory, f.ArchiveBase)):
		return errors.New("archive needs a directory, an https archive and an https archive_base (ending in /) the directory is below")
	case s.Format != formatCSAF && (f.ProviderMetadata != "" || f.Directory != ""):
		return errors.New("provider_metadata and directory are for CSAF")
	case s.Format != formatAffectedList && (f.Sitemap != "" || f.PageID != "" || f.Document != ""):
		return errors.New("sitemap, page_id and document are for an affected-list source")
	case (f.Sitemap != "" || f.PageID != "" || f.Document != "") && !sitemapFetchValid(f.Sitemap, f.PageID, f.Document):
		return errors.New("a sitemap fetch needs an https sitemap, a page_id expression with one group and a document address with {id} on the sitemap's host")
	case s.Since != "" && !validDayText(s.Since):
		return errors.New("since")
	case s.Format == formatAffectedList && (!httpsURL(strings.Replace(s.Page.URL, "{id}", "x", 1)) || strings.Count(s.Page.URL, "{id}") != 1 || len(s.Page.DateLabels) == 0):
		return errors.New("an affected-list source needs page.url with {id} and page.date_labels")
	case s.Format != formatAffectedList && (s.Page.URL != "" || len(s.Page.DateLabels) > 0):
		return errors.New("page is for an affected-list source")
	case !httpsURL(s.TermsURL) || strings.TrimSpace(s.Notice) == "" || len(s.Hold) > 300:
		return errors.New("terms_url and notice: what the maker's terms allow, checked by hand")
	}
	for _, l := range s.Page.DateLabels {
		if !labelRE.MatchString(l) {
			return fmt.Errorf("date label %q", l)
		}
	}
	return nil
}

func (s advisorySource) fetched() bool {
	return s.Fetch.ProviderMetadata != "" || s.Fetch.Directory != "" || s.Fetch.Sitemap != ""
}

// sitemapFetchValid says an affected-list source's fetch reads: an https sitemap index, an id expression with exactly one group, and
// a document address on the same host with {id} once.
func sitemapFetchValid(sitemap, pageID, document string) bool {
	re, err := regexp.Compile(pageID)
	if err != nil || re.NumSubexp() != 1 || !httpsURL(sitemap) || strings.Count(document, "{id}") != 1 || !httpsURL(strings.Replace(document, "{id}", "x", 1)) {
		return false
	}
	a, errA := url.Parse(sitemap)
	b, errB := url.Parse(strings.Replace(document, "{id}", "x", 1))
	return errA == nil && errB == nil && a.Host == b.Host
}

func validDayText(s string) bool {
	d, err := time.Parse(time.DateOnly, s)
	return err == nil && d.Format(time.DateOnly) == s
}

func loadAdvisorySources(path string) ([]advisorySource, error) {
	data := catalogdata.AdvisorySources
	if path != "" {
		var err error
		if data, err = ojReadFile(path, asMaxSourcesBytes); err != nil {
			return nil, fmt.Errorf("the advisory sources: %w", err)
		}
	}
	var f advisorySources
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("the advisory sources do not read: %w", err)
	}
	if dec.More() {
		return nil, errors.New("the advisory sources do not read: trailing data")
	}
	if len(f.Sources) == 0 || len(f.Sources) > asMaxSources {
		return nil, fmt.Errorf("the advisory sources: %d sources", len(f.Sources))
	}
	seen := map[string]bool{}
	for _, s := range f.Sources {
		if err := s.check(); err != nil {
			return nil, fmt.Errorf("the advisory source %q: %w", clipText(s.ID, 40), err)
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("the advisory source %q is listed twice", s.ID)
		}
		seen[s.ID] = true
	}
	return f.Sources, nil
}

// ---- the step ----

type advisoriesRun struct {
	sources, dir, out, summary, kev, keep string
}

// aStat is what one source's saved advisories gave.
type aStat struct {
	docs, unread, withKEV, facts int
	held                         int // facts of a source on hold: read, not published
	allVersions                  int // statements of every version with no fix (no bound a fact can hold)
	noVersion                    int // affected products whose version did not read
	notes                        []string
}

type aReport struct {
	stats               map[string]*aStat
	exploitKept         int    // CVEs kept for a qualifying public proof of concept, beside the exploited lists'
	exploitNote         string // why none were
	facts               []advisoryfacts.Fact
	added, withdrawn    []advisoryfacts.Fact
	version, oldVersion string
	unchanged           bool
	errs                []string
}

func runAdvisories(run advisoriesRun, now time.Time, stdout, stderr io.Writer) error {
	rep := &aReport{stats: map[string]*aStat{}}
	srcs, err := loadAdvisorySources(run.sources)
	if err != nil {
		rep.errs = append(rep.errs, err.Error())
	}
	kev := map[string]bool{}
	if data, err := ojReadFile(run.kev, feeds.MaxBodyBytes); err != nil {
		rep.errs = append(rep.errs, "the KEV catalogue: "+err.Error())
	} else if cat, err := feeds.ParseKEV(data); err != nil || len(cat.Vulns) == 0 {
		rep.errs = append(rep.errs, "the KEV catalogue does not read")
	} else {
		for _, v := range cat.Vulns {
			kev[v.CVE] = true
		}
	}
	switch data, err := ojReadFile(filepath.Join(run.dir, exploitsFile), afMaxExploitsBytes); {
	case errors.Is(err, fs.ErrNotExist):
		rep.exploitNote = "no PoC-in-GitHub index in the directory (advisories-fetch saves it): the exploited lists' CVEs only"
	case err != nil:
		rep.errs = append(rep.errs, "the PoC-in-GitHub index: "+err.Error())
	default:
		poc, err := feeds.PoCInGitHubCVEs(bytes.NewReader(data))
		if err != nil {
			rep.errs = append(rep.errs, "the PoC-in-GitHub index does not read: "+err.Error())
			break
		}
		for c := range poc {
			if !kev[c] {
				kev[c] = true
				rep.exploitKept++
			}
		}
	}
	if run.keep != "" {
		if data, err := ojReadFile(run.keep, 4<<20); err != nil {
			rep.errs = append(rep.errs, "the CVEs to keep: "+err.Error())
		} else {
			for i, l := range strings.Split(string(data), "\n") {
				if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				if !advisoryfacts.CVERE.MatchString(l) {
					rep.errs = append(rep.errs, fmt.Sprintf("the CVEs to keep, line %d: not a CVE id", i+1))
					break
				}
				kev[l] = true
			}
		}
	}
	var old advisoryfacts.Facts
	switch data, err := ojReadFile(run.out, advisoryfacts.MaxBytes); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		rep.errs = append(rep.errs, "the current facts file: "+err.Error())
	default:
		if old, err = advisoryfacts.Parse(data); err != nil {
			rep.errs = append(rep.errs, "the current facts file does not read: "+err.Error())
		}
	}
	if len(rep.errs) > 0 {
		for _, e := range rep.errs {
			_, _ = fmt.Fprintln(stderr, "vedette-feed: advisories:", e)
		}
		return errAdvisories
	}
	set := map[advisoryfacts.Fact]advisoryfacts.Fact{} // by everything the file's order looks at: the date is not part of it
	for _, s := range srcs {
		st := &aStat{}
		rep.stats[s.ID] = st
		for _, f := range readSource(run.dir, s, kev, st) {
			if s.Hold != "" { // read for the review, never published while on hold
				st.held++
				continue
			}
			key := f
			key.Date = ""
			if have, ok := set[key]; !ok {
				set[key] = f
				st.facts++
			} else if f.Date > have.Date { // the same statement under two dates (a revised advisory listed twice): the newest one
				set[key] = f
			}
		}
	}
	rep.facts = slices.SortedFunc(maps.Values(set), advisoryfacts.Compare)
	if len(rep.facts) > advisoryfacts.MaxFacts {
		_, _ = fmt.Fprintf(stderr, "vedette-feed: advisories: %d facts, more than a box reads (%d)\n", len(rep.facts), advisoryfacts.MaxFacts)
		return errAdvisories
	}
	rep.diff(old.Facts)
	rep.oldVersion = old.Version
	var data []byte
	if old.Version != "" && len(rep.added)+len(rep.withdrawn) == 0 {
		rep.version, rep.unchanged = old.Version, true
	} else {
		v, err := nextVersion(old.Version, now)
		if err != nil {
			return err
		}
		if data, err = advisoryfacts.Encode(advisoryfacts.Facts{Schema: advisoryfacts.Schema, Version: v, Facts: rep.facts}); err != nil {
			return err
		}
		rep.version = v
	}
	// the review first: a new facts file never stands without the review of its version
	if err := writeFile(run.summary, []byte(advisoriesSummary(rep, srcs))); err != nil {
		return err
	}
	if data != nil {
		if err := writeFile(run.out, data); err != nil {
			return err
		}
	}
	state := "written"
	if rep.unchanged {
		state = "unchanged"
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: advisories: %d facts (%d new, %d withdrawn) of %d exploited CVEs; version %s (%s)\n",
		len(rep.facts), len(rep.added), len(rep.withdrawn), countCVEs(rep.facts), rep.version, state)
	return nil
}

func countCVEs(facts []advisoryfacts.Fact) int {
	seen := map[string]bool{}
	for _, f := range facts {
		seen[f.CVE] = true
	}
	return len(seen)
}

func (rep *aReport) diff(old []advisoryfacts.Fact) {
	cur := map[advisoryfacts.Fact]bool{}
	for _, f := range rep.facts {
		cur[f] = true
	}
	was := map[advisoryfacts.Fact]bool{}
	for _, f := range old {
		was[f] = true
		if !cur[f] {
			rep.withdrawn = append(rep.withdrawn, f)
		}
	}
	for _, f := range rep.facts {
		if !was[f] {
			rep.added = append(rep.added, f)
		}
	}
}

// readSource is the facts of one source's saved advisories (<dir>/<id>/), only of the CVEs in kev.
func readSource(dir string, s advisorySource, kev map[string]bool, st *aStat) []advisoryfacts.Fact {
	sdir := filepath.Join(dir, s.ID)
	ents, err := os.ReadDir(sdir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		st.notes = append(st.notes, "the directory does not read: "+err.Error())
		return nil
	}
	idx, err := readFetchIndex(sdir)
	if err != nil {
		st.notes = append(st.notes, err.Error())
	}
	var out []advisoryfacts.Fact
	n := 0
	for _, e := range ents {
		name := e.Name()
		ext := filepath.Ext(name)
		if !e.Type().IsRegular() || name == fetchIndexFile || s.Format == formatCSAF && ext != ".json" || s.Format == formatAffectedList && ext != ".html" && ext != ".htm" {
			continue
		}
		if n++; n > asMaxDocsInDir {
			st.notes = append(st.notes, fmt.Sprintf("more than %d documents: the rest were not read", asMaxDocsInDir))
			break
		}
		limit := int64(asMaxDocBytes)
		if s.Format == formatAffectedList {
			limit = asMaxPageBytes
		}
		data, err := ojReadFile(filepath.Join(sdir, name), limit)
		if err != nil {
			st.unread++
			st.notes = append(st.notes, name+": "+err.Error())
			continue
		}
		var facts []advisoryfacts.Fact
		var kevSeen bool
		switch s.Format {
		case formatCSAF:
			facts, kevSeen, err = csafFacts(data, s, idx.Docs[name].URL, kev, st)
		case formatAffectedList:
			only := kev // a page the fetch step saved: the kept CVEs only, as for a CSAF document
			if _, fetched := idx.Docs[name]; !fetched {
				only = nil // a page a person saved: every CVE it names, it was saved for them
			}
			facts, kevSeen, err = listFacts(data, s, strings.TrimSuffix(name, ext), only, st)
		}
		if err != nil {
			st.unread++
			st.notes = append(st.notes, name+": "+err.Error())
			continue
		}
		st.docs++
		if kevSeen {
			st.withKEV++
		}
		out = append(out, facts...)
	}
	return out
}

// ---- the summary ----

func advisoriesSummary(rep *aReport, srcs []advisorySource) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Makers' advisory facts %s\n\n", rep.version)
	if rep.unchanged {
		b.WriteString("Unchanged: the facts are those of the current file.\n\n")
	} else if rep.oldVersion != "" {
		fmt.Fprintf(&b, "Replaces %s: %d new facts, %d withdrawn.\n\n", rep.oldVersion, len(rep.added), len(rep.withdrawn))
	}
	fmt.Fprintf(&b, "%d facts of %d CVEs.\n\n", len(rep.facts), countCVEs(rep.facts))
	if rep.exploitNote != "" {
		fmt.Fprintf(&b, "Kept CVEs: the exploited lists'; %s.\n\n", rep.exploitNote)
	} else {
		fmt.Fprintf(&b, "Kept CVEs: the exploited lists' and %d more with a public proof of concept that passes the quality rule (PoC-in-GitHub).\n\n", rep.exploitKept)
	}
	b.WriteString("| Source | Advisories read | Not read | With an exploited CVE | Facts | Every version, no fix | Version unread | Held, not published |\n|---|---|---|---|---|---|---|---|\n")
	for _, s := range srcs {
		st := rep.stats[s.ID]
		held := ""
		if s.Hold != "" {
			held = fmt.Sprintf("%d (%s)", st.held, mdCell(s.Hold))
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %s |\n", s.ID, st.docs, st.unread, st.withKEV, st.facts, st.allVersions, st.noVersion, held)
	}
	b.WriteString("\n")
	section := func(title string, fs []advisoryfacts.Fact) {
		if len(fs) == 0 {
			return
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n| CVE | Product | Affected | Source | Advisory |\n|---|---|---|---|---|\n", title, len(fs))
		for _, f := range fs {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", f.CVE, mdCell(f.Product), mdCell(affectedText(f)), f.Source, mdCell(f.URL))
		}
		b.WriteString("\n")
	}
	section("New", rep.added)
	section("Withdrawn", rep.withdrawn)
	ids := slices.Sorted(maps.Keys(rep.stats))
	notes := false
	for _, id := range ids {
		if len(rep.stats[id].notes) == 0 {
			continue
		}
		if !notes {
			b.WriteString("## Notes\n\n")
			notes = true
		}
		ns := rep.stats[id].notes
		sort.Strings(ns)
		for i, n := range ns {
			if i == 50 {
				fmt.Fprintf(&b, "- %s: %d more\n", id, len(ns)-50)
				break
			}
			fmt.Fprintf(&b, "- %s: %s\n", id, mdCell(n))
		}
	}
	return b.String()
}

// affectedText is a fact's versions in a few words: "< 2.81", "2.70", ">= 1.0, < 2.0", "<= 3.1".
func affectedText(f advisoryfacts.Fact) string {
	if f.Introduced != "" && f.Introduced == f.LastAffected {
		return f.Introduced
	}
	var parts []string
	if f.Introduced != "" {
		parts = append(parts, ">= "+f.Introduced)
	}
	if f.Fixed != "" {
		parts = append(parts, "< "+f.Fixed)
	}
	if f.LastAffected != "" {
		parts = append(parts, "<= "+f.LastAffected)
	}
	return strings.Join(parts, ", ")
}

func mdCell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ").Replace(s)
}
