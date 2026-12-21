package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/advisoryfacts"
)

// csafDoc is a made-up CSAF 2.0 document in the shapes the makers write: a vendor > product name > version range tree with a
// vendor_fix that names the fix (Siemens), exact versions with fixed versions of the same product (Palo Alto), a product with a CPE,
// a range of every version with no fix, and a CVE not on the KEV catalogue.
const csafDoc = `{
 "document": {
  "csaf_version": "2.0",
  "distribution": {"tlp": {"label": "WHITE"}},
  "tracking": {"id": "SSA-000001", "current_release_date": "2026-11-10T00:00:00Z", "initial_release_date": "2026-10-01T00:00:00Z"},
  "references": [{"category": "self", "url": "https://cert.example.com/advisories/ssa-000001.html"}]
 },
 "product_tree": {
  "branches": [{"category": "vendor", "name": "Example Electric", "branches": [
   {"category": "product_family", "name": "SWITCH X-200", "branches": [
    {"category": "product_name", "name": "SWITCH X204-2", "branches": [
     {"category": "product_version_range", "name": "vers:intdot/<5.2.6", "product": {"product_id": "1", "name": "SWITCH X204-2 < V5.2.6"}}]},
    {"category": "product_name", "name": "SWITCH X208", "branches": [
     {"category": "product_version_range", "name": "All versions >= V4.0", "product": {"product_id": "2", "name": "SWITCH X208 >= V4.0"}}]}
   ]},
   {"category": "product_name", "name": "Example OS", "branches": [
    {"category": "product_version", "name": "11.1.2", "product": {"product_id": "3", "name": "Example OS 11.1.2"}},
    {"category": "product_version", "name": "11.1.4", "product": {"product_id": "4", "name": "Example OS 11.1.4"}},
    {"category": "product_version", "name": "10.2.9", "product": {"product_id": "5", "name": "Example OS 10.2.9"}}]},
   {"category": "product_name", "name": "Legacy Panel", "branches": [
    {"category": "product_version_range", "name": "vers:all/*", "product": {"product_id": "6", "name": "Legacy Panel"}}]},
   {"category": "product_name", "name": "Gateway", "branches": [
    {"category": "product_version_range", "name": "vers:intdot/>=2.0|<2.81", "product": {"product_id": "7", "name": "Gateway",
     "product_identification_helper": {"cpe": "cpe:2.3:o:example:gateway_firmware:*:*:*:*:*:*:*:*"}}}]}
  ]}]
 },
 "vulnerabilities": [
  {"cve": "CVE-2026-90031",
   "product_status": {"known_affected": ["1", "2", "3", "5", "6", "7"], "fixed": ["4"]},
   "remediations": [{"category": "vendor_fix", "details": "Update to V4.5 or later version", "product_ids": ["2"]},
    {"category": "vendor_fix", "details": "Update to V5.2.6 or later version", "product_ids": ["1"]},
    {"category": "no_fix_planned", "details": "Currently no fix is planned", "product_ids": ["6"]}]},
  {"cve": "CVE-2026-90099", "product_status": {"known_affected": ["1"]}}
 ]
}`

func csafSource() advisorySource {
	s := advisorySource{ID: "example-csaf", Vendor: "Example Electric", Format: formatCSAF, TermsURL: "https://example.com/terms", Notice: "test"}
	return s
}

func factsSet(fs []advisoryfacts.Fact) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.CVE+" "+f.Product+" "+affectedText(f))
	}
	slices.Sort(out)
	return out
}

func TestCSAFFacts_ReadsTheProductTreeAndStatuses(t *testing.T) {
	t.Parallel()
	st := &aStat{}
	facts, kevSeen, err := csafFacts([]byte(csafDoc), csafSource(), "", map[string]bool{"CVE-2026-90031": true}, st)
	if err != nil || !kevSeen {
		t.Fatal(err, kevSeen)
	}
	got := factsSet(facts)
	want := []string{
		"CVE-2026-90031 example|gateway firmware >= 2.0, < 2.81",   // the CPE names the product as NVD does
		"CVE-2026-90031 exampleelectric|example os 10.2.9",         // an exact affected version is that version alone:
		"CVE-2026-90031 exampleelectric|example os 11.1.2",         // the versions between it and a fix are not stated
		"CVE-2026-90031 exampleelectric|switch x204-2 < 5.2.6",     // a range: its bounds, "V" dropped
		"CVE-2026-90031 exampleelectric|switch x208 >= 4.0, < 4.5", // an open range ends at the vendor_fix's release
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("facts\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if st.allVersions != 1 { // Legacy Panel: every version, no fix: no fact
		t.Errorf("every version, no fix: %d", st.allVersions)
	}
	for _, f := range facts {
		if f.URL != "https://cert.example.com/advisories/ssa-000001.html" || f.Date != "2026-11-10" || f.Source != "example-csaf" {
			t.Errorf("fact %+v", f)
		}
	}
}

func TestCSAFFacts_RefusesWhatIsNotPublicOrNotExploited(t *testing.T) {
	t.Parallel()
	st := &aStat{}
	if facts, kevSeen, err := csafFacts([]byte(csafDoc), csafSource(), "", map[string]bool{}, st); err != nil || kevSeen || len(facts) != 0 {
		t.Errorf("no exploited CVE: %v %v %d", err, kevSeen, len(facts))
	}
	amber := strings.Replace(csafDoc, `"WHITE"`, `"AMBER"`, 1)
	if _, _, err := csafFacts([]byte(amber), csafSource(), "", map[string]bool{"CVE-2026-90031": true}, st); err == nil {
		t.Error("a TLP:AMBER document was read")
	}
	if _, _, err := csafFacts([]byte(`{"document": {"csaf_version": "1.2"}}`), csafSource(), "", nil, st); err == nil {
		t.Error("not CSAF 2 was read")
	}
	noSelf := strings.Replace(csafDoc, `"category": "self"`, `"category": "external"`, 1)
	if _, _, err := csafFacts([]byte(noSelf), csafSource(), "", map[string]bool{"CVE-2026-90031": true}, st); err == nil {
		t.Error("a document with no address was read")
	}
	if facts, _, err := csafFacts([]byte(noSelf), csafSource(), "https://cert.example.com/csaf/ssa-000001.json", map[string]bool{"CVE-2026-90031": true}, st); err != nil ||
		len(facts) == 0 || facts[0].URL != "https://cert.example.com/csaf/ssa-000001.json" {
		t.Errorf("the fetched document's address: %v", err)
	}
}

func TestVersRanges(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in   string
		want []string
		all  bool
	}{
		{"vers:intdot/<2.81", []string{"< 2.81"}, false},
		{"vers:generic/>=1.0|<1.5|>=2.0|<=2.3", []string{">= 1.0, < 1.5", ">= 2.0, <= 2.3"}, false},
		{"<V3.1", []string{"< 3.1"}, false},
		{"All versions < V3.1 SP2", []string{"< 3.1"}, false},
		{"=4.2.1", []string{"4.2.1"}, false},
		{"vers:all/*", nil, true},
		{"All versions", nil, true},
		{">2.0", nil, false},
	} {
		rows, all := versRanges(c.in)
		var got []string
		for _, r := range rows {
			got = append(got, affectedText(r))
		}
		if all != c.all || !slices.Equal(got, c.want) {
			t.Errorf("%q: %v %v, want %v %v", c.in, got, all, c.want, c.all)
		}
	}
}

func TestRemediationRelease(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Update to V2.5 or later version":                   "2.5",
		"Upgrade the firmware to version 7.1.2":             "7.1.2",
		"Update to V2.5 or later; update to V3.1 for the X": "",
		"Currently no fix is available":                     "",
	} {
		if got, ok := remediationRelease(in); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
}

// bulletinPage is a made-up bulletin in the layout of HPE's: one table, inline metadata, one list item a product.
const bulletinPage = `<html><head><title>X</title><script>var t = "Prior to v9.99";</script></head><body><table><tr><td>
<h1>EXSB0001 rev.3 - Example Lights-Out</h1>
<span>Document ID:  exsb0001en_us</span><span>Last Updated:  2022-11-15</span><span>Release Date:  2022-09-15</span>
<p>References: CVE-2022-0778, CVE-2022-99999</p>
<ul>
<li>Example Integrated Lights-Out 5 (iLO 5) for Example Gen10 Servers - Prior to v2.72</li>
<li>Example Integrated Lights-Out 4 (iLO 4) - Prior to v2.81</li>
<li>Example ConvergedSystem 700 - Varies, based on server platform</li>
<li>Example ProLiant DL580 Gen10 Server -Prior to iLO 5 v2.72</li>
<li>Example Switch 2930 - 16.10.0003 and earlier</li>
<li>Example Apollo 2000 System ROM firmware prior to v1.26</li>
</ul></td></tr></table></body></html>`

func TestListFacts_ReadsTheAffectedList(t *testing.T) {
	t.Parallel()
	s := advisorySource{ID: "example-bulletins", Vendor: "Example", Format: formatAffectedList, TermsURL: "https://example.com/terms", Notice: "test"}
	s.Page.URL = "https://support.example.com/doc?docId={id}"
	s.Page.DateLabels = []string{"Last Updated", "Release Date"}
	st := &aStat{}
	facts, kevSeen, err := listFacts([]byte(bulletinPage), s, "exsb0001en_us", nil, st)
	if err != nil || !kevSeen {
		t.Fatal(err)
	}
	got := factsSet(facts)
	want := []string{
		"CVE-2022-0778 example|integrated lights-out 4 < 2.81",
		"CVE-2022-0778 example|integrated lights-out 5 < 2.72", // named for its servers: the product is the iLO
		"CVE-2022-0778 example|switch 2930 <= 16.10.0003",
		"CVE-2022-0778 example|apollo 2000 system rom firmware < 1.26", // no dash before "prior to"
		"CVE-2022-99999 example|integrated lights-out 4 < 2.81",        // every CVE the page names
		"CVE-2022-99999 example|integrated lights-out 5 < 2.72",
		"CVE-2022-99999 example|switch 2930 <= 16.10.0003",
		"CVE-2022-99999 example|apollo 2000 system rom firmware < 1.26",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("facts\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if facts[0].URL != "https://support.example.com/doc?docId=exsb0001en_us" || facts[0].Date != "2022-11-15" {
		t.Errorf("address and date: %+v", facts[0])
	}
	if _, _, err := listFacts([]byte(bulletinPage), s, "../x", nil, st); err == nil {
		t.Error("a file name that is no page id was read")
	}
	if _, _, err := listFacts([]byte(strings.ReplaceAll(bulletinPage, "Last Updated", "Changed")), advisorySource{ID: s.ID, Vendor: s.Vendor, Page: struct {
		URL        string   `json:"url"`
		DateLabels []string `json:"date_labels"`
	}{s.Page.URL, []string{"Last Updated"}}}, "exsb0001en_us", nil, st); err == nil {
		t.Error("a page with no date was read")
	}
}

func TestAdvisorySources_BuiltIn(t *testing.T) {
	t.Parallel()
	srcs, err := loadAdvisorySources("")
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]advisorySource{}
	for _, s := range srcs {
		byID[s.ID] = s
	}
	if h := byID["hpe-bulletins"]; h.Format != formatAffectedList || !h.fetched() || h.Fetch.Sitemap != "https://support.hpe.com/sitemap-index.xml" {
		t.Errorf("HPE's bulletins are read from the pages its sitemap lists: %+v", h)
	}
	if m := regexp.MustCompile(byID["hpe-bulletins"].Fetch.PageID).FindStringSubmatch("https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbhf04366en_us&docLocale=en_US"); m == nil || m[1] != "hpesbhf04366en_us" {
		t.Errorf("HPE's page id: %v", m)
	}
	// every maker the project reads is published (the owner's decision of 2026-12-19: facts and the link, never the text)
	want := []string{"siemens-csaf", "cisa-csaf-ot", "cisa-csaf-it", "schneider-csaf", "abb-csaf", "sick-csaf", "paloalto-csaf", "trendmicro-csaf", "hpe-bulletins"}
	if len(srcs) != len(want) {
		t.Errorf("%d sources, want %d", len(srcs), len(want))
	}
	for _, id := range want {
		if s, ok := byID[id]; !ok || s.Hold != "" || !strings.Contains(s.Notice, "facts only") || !strings.Contains(s.Notice, "never the document's text") {
			t.Errorf("%s: missing, held, or its notice does not say facts and link only: %+v", id, s)
		}
	}
	if s := byID["siemens-csaf"]; s.TermsURL != "https://www.siemens.com/productcert/terms-of-use" {
		t.Errorf("Siemens' terms: %+v", s)
	}
	for _, s := range srcs {
		if strings.Contains(s.TermsURL, "provider-metadata") {
			t.Errorf("%s: terms_url %s is the provider metadata, not the terms", s.ID, s.TermsURL)
		}
	}
	for _, id := range []string{"siemens-csaf", "cisa-csaf-ot", "schneider-csaf", "paloalto-csaf"} {
		if s := byID[id]; s.Format != formatCSAF || !s.fetched() {
			t.Errorf("%s: %+v", id, s)
		}
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"two fetches":  `{"sources":[{"id":"x","vendor":"X","format":"csaf","fetch":{"provider_metadata":"https://x.example/p.json","directory":"https://x.example/d/"},"terms_url":"https://x.example/t","notice":"n"}]}`,
		"no notice":    `{"sources":[{"id":"x","vendor":"X","format":"csaf","terms_url":"https://x.example/t"}]}`,
		"list fetched": `{"sources":[{"id":"x","vendor":"X","format":"affected-list","fetch":{"directory":"https://x.example/d/"},"page":{"url":"https://x.example/{id}","date_labels":["Date"]},"terms_url":"https://x.example/t","notice":"n"}]}`,
		"list no page": `{"sources":[{"id":"x","vendor":"X","format":"affected-list","terms_url":"https://x.example/t","notice":"n"}]}`,
		"http":         `{"sources":[{"id":"x","vendor":"X","format":"csaf","fetch":{"directory":"http://x.example/d/"},"terms_url":"https://x.example/t","notice":"n"}]}`,
		"unknown":      `{"sources":[{"id":"x","vendor":"X","format":"csaf","terms_url":"https://x.example/t","notice":"n","extra":1}]}`,
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAdvisorySources(p); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// TestRunAdvisories_WritesFactsAndReview: the aggregate step over a directory of a fetched CSAF document and a saved bulletin page,
// then again with nothing changed (same version), then with the page gone (its facts withdrawn, a newer version).
func TestRunAdvisories_WritesFactsAndReview(t *testing.T) {
	t.Parallel()
	dir, outDir := t.TempDir(), t.TempDir()
	srcPath := filepath.Join(outDir, "sources.json")
	srcs := `{"sources":[{"id":"example-csaf","vendor":"Example Electric","format":"csaf","fetch":{"directory":"https://cert.example.com/csaf/"},"terms_url":"https://x.example/t","notice":"n"},
 {"id":"example-bulletins","vendor":"Example","format":"affected-list","page":{"url":"https://support.example.com/doc?docId={id}","date_labels":["Last Updated"]},"terms_url":"https://x.example/t","notice":"n"}]}`
	for p, body := range map[string]string{
		srcPath: srcs,
		filepath.Join(dir, "example-csaf", "2026_ssa-000001.json"):    csafDoc,
		filepath.Join(dir, "example-csaf", "broken.json"):             "{",
		filepath.Join(dir, "example-bulletins", "exsb0001en_us.html"): bulletinPage,
		filepath.Join(dir, "example-bulletins", "notes.txt"):          "not read",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := advisoriesRun{sources: srcPath, dir: dir, out: filepath.Join(outDir, "advisories.json"), summary: filepath.Join(outDir, "a.md"), kev: kevFile(t)}
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	var stdout, stderr bytes.Buffer
	if err := runAdvisories(run, now, &stdout, &stderr); err != nil {
		t.Fatalf("%v %s", err, stderr.String())
	}
	f := readAdvisories(t, run.out)
	if f.Version != "2026.12.19.1" || len(f.Facts) != 13 { // 5 of the CSAF document, 8 of the page (it is read for every CVE it names)
		t.Fatalf("version %s, %d facts: %v", f.Version, len(f.Facts), factsSet(f.Facts))
	}
	sum := mustRead(t, run.summary)
	if !strings.Contains(sum, "| example-csaf | 1 | 1 | 1 | 5 | 1 |") || !strings.Contains(sum, "broken.json: not a JSON document") || !strings.Contains(sum, "## New (13)") {
		t.Errorf("summary:\n%s", sum)
	}
	stdout.Reset()
	if err := runAdvisories(run, now.Add(time.Hour), &stdout, &stderr); err != nil || !strings.Contains(stdout.String(), "(unchanged)") {
		t.Fatalf("again: %v %s", err, stdout.String())
	}
	if err := os.Remove(filepath.Join(dir, "example-bulletins", "exsb0001en_us.html")); err != nil {
		t.Fatal(err)
	}
	if err := runAdvisories(run, now.Add(2*time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if f := readAdvisories(t, run.out); f.Version != "2026.12.19.2" || len(f.Facts) != 5 || !strings.Contains(mustRead(t, run.summary), "## Withdrawn (8)") {
		t.Errorf("after the page went: %s %d", f.Version, len(f.Facts))
	}
	bad := run
	bad.kev = filepath.Join(outDir, "missing.json")
	if err := runAdvisories(bad, now, &stdout, &stderr); !errors.Is(err, errAdvisories) {
		t.Errorf("no KEV catalogue: %v", err)
	}
	var out, errOut bytes.Buffer
	for _, args := range [][]string{
		{"aggregate", "--advisories-dir", dir, "--advisories-summary", "x.md", "--advisories-out", "x.json"}, // no --kev
		{"aggregate", "--advisories-dir", dir, "--kev", run.kev, "--advisories-out", "x.json"},               // no summary
		{"aggregate", "--openjdk-dir", dir, "--openjdk-out", "x.json", "--advisories-summary", "x.md"},       // no --advisories-dir
		{"advisories-fetch", "--dir", dir, "--max-docs", "0"},
	} {
		if err := run2(t, args, &out, &errOut); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func run2(t *testing.T, args []string, stdout, stderr *bytes.Buffer) error {
	t.Helper()
	return run(t.Context(), args, stdout, stderr, newAggregator())
}

func readAdvisories(t *testing.T, path string) advisoryfacts.Facts {
	t.Helper()
	f, err := advisoryfacts.Parse([]byte(mustRead(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestAdvisoriesFetch_ROLIEAndDirectory: a provider-metadata.json with a ROLIE feed of TLP WHITE (read), one of TLP AMBER (not read)
// and a directory (its changes.csv); documents newer than since only, one a second per host, each saved once per change time, a
// per-CVE document whose CVE is not exploited not fetched, a document on another host never fetched.
func TestAdvisoriesFetch_ROLIEAndDirectory(t *testing.T) {
	t.Parallel()
	var srv *httptest.Server
	asked := map[string]int{}
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path]++
		b := srv.URL
		switch r.URL.Path {
		case "/.well-known/csaf/provider-metadata.json":
			_, _ = w.Write([]byte(`{"distributions":[{"rolie":{"feeds":[{"tlp_label":"WHITE","url":"` + b + `/csaf/white/feed.json"},{"tlp_label":"AMBER","url":"` + b + `/csaf/amber/feed.json"}]}},{"directory_url":"` + b + `/csaf/dir"}]}`))
		case "/csaf/white/feed.json":
			_, _ = w.Write([]byte(`{"feed":{"entry":[{"updated":"2026-11-10T00:00:00Z","content":{"src":"` + b + `/csaf/white/2026/ssa-000001.json"}},
{"updated":"2018-01-01T00:00:00Z","content":{"src":"` + b + `/csaf/white/2018/ssa-old.json"}},
{"updated":"2026-11-10T00:00:00Z","content":{"src":"https://elsewhere.example/ssa-x.json"}}]}}`))
		case "/csaf/dir/changes.csv":
			_, _ = w.Write([]byte("\"2026/cve-2026-90031.json\",\"2026-11-11T00:00:00Z\"\n\"2026/cve-2026-11111.json\",\"2026-11-11T00:00:00Z\"\n\"../x.json\",\"2026-11-11T00:00:00Z\"\n"))
		case "/csaf/white/2026/ssa-000001.json", "/csaf/dir/2026/cve-2026-90031.json":
			_, _ = w.Write([]byte(csafDoc))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	var out bytes.Buffer
	var slept time.Duration
	f := &advFetch{fetchRun: &fetchRun{client: fetchClient(srv.Client()), now: time.Now, sleep: func(_ context.Context, d time.Duration) error { slept += d; return nil },
		gap: time.Second, last: map[string]time.Time{}, dir: dir, out: &out}, maxDocs: 10, kev: map[string]bool{"CVE-2026-90031": true}}
	s := advisorySource{ID: "example-csaf", Vendor: "Example", Format: formatCSAF, Since: "2019-01-01"}
	s.Fetch.ProviderMetadata = srv.URL + "/.well-known/csaf/provider-metadata.json"
	f.source(t.Context(), s)
	for _, name := range []string{"white_2026_ssa-000001.json", "dir_2026_cve-2026-90031.json"} {
		if !fileExists(filepath.Join(dir, "example-csaf", name)) {
			t.Errorf("%s not saved: %s", name, out.String())
		}
	}
	if asked["/csaf/amber/feed.json"] != 0 || asked["/csaf/white/2018/ssa-old.json"] != 0 || asked["/csaf/dir/2026/cve-2026-11111.json"] != 0 || slept == 0 {
		t.Errorf("asked %v, slept %v", asked, slept)
	}
	idx, err := readFetchIndex(filepath.Join(dir, "example-csaf"))
	if err != nil || idx.Docs["white_2026_ssa-000001.json"].Updated != "2026-11-10T00:00:00Z" {
		t.Errorf("index %+v %v", idx, err)
	}
	f.source(t.Context(), s) // nothing changed: nothing fetched again
	if asked["/csaf/white/2026/ssa-000001.json"] != 1 || asked["/csaf/dir/2026/cve-2026-90031.json"] != 1 {
		t.Errorf("fetched again: %v", asked)
	}
	if u, _ := url.Parse(srv.URL); u.Host == "" {
		t.Fatal("no host")
	}
}

// A 429 ends the source's run: no further document is asked, the rest waits for the next run.
func TestAdvisoriesFetch_StopsWhenAskedToSlowDown(t *testing.T) {
	t.Parallel()
	var srv *httptest.Server
	asked := 0
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			http.NotFound(w, r) // no robots.txt: everything is allowed
			return
		}
		if r.URL.Path == "/csaf/changes.csv" {
			_, _ = w.Write([]byte("\"a.json\",\"2026-11-11T00:00:00Z\"\n\"b.json\",\"2026-11-10T00:00:00Z\"\n\"c.json\",\"2026-11-09T00:00:00Z\"\n"))
			return
		}
		asked++
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	var out bytes.Buffer
	f := &advFetch{fetchRun: &fetchRun{client: fetchClient(srv.Client()), now: time.Now, sleep: func(context.Context, time.Duration) error { return nil },
		gap: time.Second, last: map[string]time.Time{}, dir: t.TempDir(), out: &out}, maxDocs: 10}
	s := advisorySource{ID: "example-csaf", Vendor: "Example", Format: formatCSAF}
	s.Fetch.Directory = srv.URL + "/csaf/"
	f.source(t.Context(), s)
	if asked != 1 || !strings.Contains(out.String(), "stopped this run, 3 documents wait") {
		t.Errorf("asked %d: %s", asked, out.String())
	}
}

// A fact never states more versions than the document: first_affected runs to the product's first fix above it, last_affected starts
// at the product's first_affected below it, an exact version is itself alone, and the release a vendor_fix names only ends an open range.
func TestCSAFFacts_NeverWidensTheDocument(t *testing.T) {
	t.Parallel()
	doc := `{"document": {"csaf_version": "2.0", "tracking": {"current_release_date": "2026-11-10T00:00:00Z"},
 "references": [{"category": "self", "url": "https://cert.example.com/a.html"}]},
 "product_tree": {"branches": [{"category": "vendor", "name": "Example", "branches": [{"category": "product_name", "name": "Router", "branches": [
  {"category": "product_version", "name": "3.0", "product": {"product_id": "a"}},
  {"category": "product_version", "name": "3.4", "product": {"product_id": "b"}},
  {"category": "product_version", "name": "3.5", "product": {"product_id": "c"}},
  {"category": "product_version", "name": "4.1", "product": {"product_id": "d"}},
  {"category": "product_version", "name": "5.0", "product": {"product_id": "e"}}]}]}]},
 "vulnerabilities": [
  {"cve": "CVE-2026-90031", "product_status": {"first_affected": ["a"], "first_fixed": ["c"], "last_affected": ["b"]}},
  {"cve": "CVE-2026-90032", "product_status": {"known_affected": ["d"], "fixed": ["e"]},
   "remediations": [{"category": "vendor_fix", "details": "Update to V5.0 or later version", "product_ids": ["d"]}]}]}`
	facts, _, err := csafFacts([]byte(doc), csafSource(), "", map[string]bool{"CVE-2026-90031": true, "CVE-2026-90032": true}, &aStat{})
	if err != nil {
		t.Fatal(err)
	}
	got := factsSet(facts)
	want := []string{
		"CVE-2026-90031 example|router >= 3.0, < 3.5",  // first_affected to the first fix above it
		"CVE-2026-90031 example|router >= 3.0, <= 3.4", // last_affected from the first_affected below it
		"CVE-2026-90032 example|router 4.1",            // exact, though 5.0 is fixed: 4.2 to 4.9 are not stated
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("facts\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A source on hold is read and counted in the review, and none of its facts is written to the file.
func TestRunAdvisories_HeldSourcePublishesNothing(t *testing.T) {
	t.Parallel()
	dir, outDir := t.TempDir(), t.TempDir()
	srcPath := filepath.Join(outDir, "sources.json")
	srcs := `{"sources":[{"id":"example-bulletins","vendor":"Example","format":"affected-list","page":{"url":"https://support.example.com/doc?docId={id}","date_labels":["Last Updated"]},"terms_url":"https://x.example/t","notice":"n","hold":"terms not read yet"}]}`
	for p, body := range map[string]string{srcPath: srcs, filepath.Join(dir, "example-bulletins", "exsb0001en_us.html"): bulletinPage} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := advisoriesRun{sources: srcPath, dir: dir, out: filepath.Join(outDir, "advisories.json"), summary: filepath.Join(outDir, "a.md"), kev: kevFile(t)}
	var stdout, stderr bytes.Buffer
	if err := runAdvisories(run, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), &stdout, &stderr); err != nil {
		t.Fatalf("%v %s", err, stderr.String())
	}
	if f := readAdvisories(t, run.out); len(f.Facts) != 0 {
		t.Errorf("a held source's facts were published: %v", factsSet(f.Facts))
	}
	if sum := mustRead(t, run.summary); !strings.Contains(sum, "| 8 (terms not read yet) |") {
		t.Errorf("summary:\n%s", sum)
	}
}

// HPE's way: a sitemap index of gzipped and plain sitemaps lists the pages; only the addresses the page_id expression reads become
// pages, read from the document address; robots.txt is honoured for every address (a disallowed page is never asked), and a page is
// fetched again only when its lastmod moves.
func TestAdvisoriesFetch_SitemapAndRobots(t *testing.T) {
	t.Parallel()
	var srv *httptest.Server
	asked := map[string]int{}
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path]++
		b := srv.URL
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /api/document/*/translangs*\nDisallow: /api/document/exsbhf0002*\n"))
		case "/sitemap-index.xml":
			_, _ = w.Write([]byte(`<sitemapindex><sitemap><loc>` + b + `/sitemap-1.xml.gz</loc></sitemap><sitemap><loc>` + b + `/sitemap-2.xml</loc></sitemap>
<sitemap><loc>https://elsewhere.example/sitemap-3.xml</loc></sitemap></sitemapindex>`))
		case "/sitemap-1.xml.gz":
			_, _ = w.Write(gz(`<urlset><url><loc>` + b + `/doc?docId=exsbhf0001en_us&amp;docLocale=en_US</loc><lastmod>2026-12-11</lastmod></url>
<url><loc>` + b + `/doc?docId=a00012345en_us</loc><lastmod>2026-12-11</lastmod></url></urlset>`))
		case "/sitemap-2.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>` + b + `/doc?docId=exsbhf0002en_us</loc><lastmod>2026-12-12</lastmod></url>
<url><loc>` + b + `/doc?docId=exsbhf0001en_us</loc><lastmod>2026-12-14</lastmod></url></urlset>`))
		case "/api/document/exsbhf0001en_us":
			_, _ = w.Write([]byte(bulletinPage))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	var out bytes.Buffer
	f := &advFetch{fetchRun: &fetchRun{client: fetchClient(srv.Client()), now: time.Now, sleep: func(context.Context, time.Duration) error { return nil },
		gap: time.Second, last: map[string]time.Time{}, dir: dir, out: &out}, maxDocs: 10}
	s := advisorySource{ID: "example-bulletins", Vendor: "Example", Format: formatAffectedList}
	s.Fetch.Sitemap, s.Fetch.PageID, s.Fetch.Document = srv.URL+"/sitemap-index.xml", `docId=(exsb[a-z]{2}[0-9]{4}en_us)(?:&|$)`, srv.URL+"/api/document/{id}"
	f.source(t.Context(), s)
	if !fileExists(filepath.Join(dir, "example-bulletins", "exsbhf0001en_us.html")) {
		t.Fatalf("not saved: %s", out.String())
	}
	if asked["/api/document/exsbhf0002en_us"] != 0 || !strings.Contains(out.String(), "robots.txt disallows it") || asked["/robots.txt"] != 1 {
		t.Errorf("robots.txt not honoured: %v %s", asked, out.String())
	}
	idx, _ := readFetchIndex(filepath.Join(dir, "example-bulletins"))
	if idx.Docs["exsbhf0001en_us.html"].Updated != "2026-12-14" {
		t.Errorf("index %+v", idx)
	}
	f.source(t.Context(), s)
	if asked["/api/document/exsbhf0001en_us"] != 1 {
		t.Errorf("fetched again with the same lastmod: %v", asked)
	}
}

func TestParseRobots(t *testing.T) {
	t.Parallel()
	r := parseRobots([]byte("User-agent: other\nDisallow: /\n\nUser-agent: *\nDisallow: /private\nAllow: /private/open\nDisallow: /*.pdf$\n"), "vedette")
	for path, want := range map[string]bool{"/": true, "/private/x": false, "/private/open/x": true, "/a.pdf": false, "/a.pdf?x": true} {
		if got := r.allows(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
	if !parseRobots([]byte("User-agent: Vedette\nAllow: /\nUser-agent: *\nDisallow: /\n"), "vedette").allows("/x") {
		t.Error("the group naming the tool wins")
	}
	if (&robotsRules{all: true}).allows("/") {
		t.Error("a server fault allows nothing")
	}
}

// A bulletin page the fetch step saved keeps the kept CVEs only (KEV, the keep list), as a CSAF document does; the same page saved by
// hand keeps every CVE it names.
func TestRunAdvisories_FetchedPagesKeepTheKeptCVEsOnly(t *testing.T) {
	t.Parallel()
	dir, outDir := t.TempDir(), t.TempDir()
	srcPath := filepath.Join(outDir, "sources.json")
	srcs := `{"sources":[{"id":"example-bulletins","vendor":"Example","format":"affected-list","page":{"url":"https://support.example.com/doc?docId={id}","date_labels":["Last Updated"]},"terms_url":"https://x.example/t","notice":"n"}]}`
	sdir := filepath.Join(dir, "example-bulletins")
	for p, body := range map[string]string{srcPath: srcs, filepath.Join(sdir, "exsb0001en_us.html"): bulletinPage,
		filepath.Join(sdir, fetchIndexFile): `{"docs":{"exsb0001en_us.html":{"url":"https://support.example.com/api/exsb0001en_us","updated":"2026-12-11"}}}`} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keep := filepath.Join(outDir, "keep.txt")
	if err := os.WriteFile(keep, []byte("# public exploits\nCVE-2022-0778\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := advisoriesRun{sources: srcPath, dir: dir, out: filepath.Join(outDir, "advisories.json"), summary: filepath.Join(outDir, "a.md"), kev: kevFile(t), keep: keep}
	var stdout, stderr bytes.Buffer
	if err := runAdvisories(run, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), &stdout, &stderr); err != nil {
		t.Fatalf("%v %s", err, stderr.String())
	}
	f := readAdvisories(t, run.out)
	if len(f.Facts) != 4 || slices.ContainsFunc(f.Facts, func(x advisoryfacts.Fact) bool { return x.CVE != "CVE-2022-0778" }) {
		t.Errorf("a fetched page: %v", factsSet(f.Facts))
	}
}

// pocArchiveOf is a PoC-in-GitHub archive with one repository of the given stars per CVE.
func pocArchiveOf(t *testing.T, stars map[string]int) []byte {
	t.Helper()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, cve := range slices.Sorted(maps.Keys(stars)) {
		body := fmt.Sprintf(`[{"full_name":"someone/%s","owner":{"login":"someone"},"html_url":"https://github.com/someone/%s","fork":false,"created_at":"2022-03-16T00:00:00Z","stargazers_count":%d}]`, cve, cve, stars[cve])
		if err := tw.WriteHeader(&tar.Header{Name: "PoC-in-GitHub-master/" + cve[4:8] + "/" + cve + ".json", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(tb.Bytes())
	_ = zw.Close()
	return gz.Bytes()
}

// The kept CVEs need no flag: beside the KEV catalogue, the CVEs whose proof of concept passes the box's quality rule in the
// PoC-in-GitHub index advisories-fetch saved into the directory. CVE-2022-0778 (on no exploited list, iLO 4 below 2.81 in an HPE
// bulletin the fetch step read) becomes a fact; CVE-2022-99999 (a 3-star repository) does not; without the index, neither.
func TestRunAdvisories_PublicProofOfConceptKeepsTheCVE(t *testing.T) {
	t.Parallel()
	for _, withIndex := range []bool{true, false} {
		dir, outDir := t.TempDir(), t.TempDir()
		srcPath := filepath.Join(outDir, "sources.json")
		srcs := `{"sources":[{"id":"example-bulletins","vendor":"Example","format":"affected-list","page":{"url":"https://support.example.com/doc?docId={id}","date_labels":["Last Updated"]},"terms_url":"https://x.example/t","notice":"n"}]}`
		sdir := filepath.Join(dir, "example-bulletins")
		files := map[string]string{srcPath: srcs, filepath.Join(sdir, "exsb0001en_us.html"): bulletinPage,
			filepath.Join(sdir, fetchIndexFile): `{"docs":{"exsb0001en_us.html":{"url":"https://support.example.com/api/exsb0001en_us","updated":"2026-12-11"}}}`}
		if withIndex {
			files[filepath.Join(dir, exploitsFile)] = string(pocArchiveOf(t, map[string]int{"CVE-2022-0778": 120, "CVE-2022-99999": 3}))
		}
		for p, body := range files {
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		run := advisoriesRun{sources: srcPath, dir: dir, out: filepath.Join(outDir, "advisories.json"), summary: filepath.Join(outDir, "a.md"), kev: kevFile(t)}
		var stdout, stderr bytes.Buffer
		if err := runAdvisories(run, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), &stdout, &stderr); err != nil {
			t.Fatalf("%v %s", err, stderr.String())
		}
		f := readAdvisories(t, run.out)
		ilo := slices.ContainsFunc(f.Facts, func(x advisoryfacts.Fact) bool {
			return x.CVE == "CVE-2022-0778" && x.Product == "example|integrated lights-out 4" && x.Fixed == "2.81"
		})
		other := slices.ContainsFunc(f.Facts, func(x advisoryfacts.Fact) bool { return x.CVE == "CVE-2022-99999" })
		sum := mustRead(t, run.summary)
		if withIndex && (!ilo || other || !strings.Contains(sum, "1 more with a public proof of concept")) ||
			!withIndex && (len(f.Facts) != 0 || !strings.Contains(sum, "no PoC-in-GitHub index")) {
			t.Errorf("index %v: %v\n%s", withIndex, factsSet(f.Facts), sum)
		}
	}
}

// advisories-fetch saves the PoC-in-GitHub index into the directory first; a failed download keeps the copy saved before.
func TestAdvisoriesFetch_SavesTheExploitIndex(t *testing.T) {
	arch := pocArchiveOf(t, map[string]int{"CVE-2022-0778": 120})
	fail := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/robots.txt":
			http.NotFound(w, r)
		case fail:
			w.WriteHeader(http.StatusBadGateway)
		default:
			_, _ = w.Write(arch)
		}
	}))
	defer srv.Close()
	old := exploitsURL
	exploitsURL = srv.URL + "/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"
	defer func() { exploitsURL = old }()
	dir := t.TempDir()
	var out bytes.Buffer
	f := &advFetch{fetchRun: &fetchRun{client: fetchClient(srv.Client()), now: time.Now, sleep: func(context.Context, time.Duration) error { return nil },
		gap: time.Second, last: map[string]time.Time{}, dir: dir, out: &out}}
	f.exploits(t.Context())
	if got := mustRead(t, filepath.Join(dir, exploitsFile)); got != string(arch) {
		t.Fatalf("not saved: %s", out.String())
	}
	fail = true
	f.exploits(t.Context())
	if got := mustRead(t, filepath.Join(dir, exploitsFile)); got != string(arch) || !strings.Contains(out.String(), "the copy saved before is kept") {
		t.Errorf("a failed download replaced the copy: %s", out.String())
	}
}

// TestRunAdvisories_SameStatementUnderTwoDatesIsOneFact: an advisory saved twice (an old copy and its revision, two file names)
// states the same facts under two dates; the file lists each once, with the newest date, and reads back.
func TestRunAdvisories_SameStatementUnderTwoDatesIsOneFact(t *testing.T) {
	t.Parallel()
	dir, outDir := t.TempDir(), t.TempDir()
	srcPath := filepath.Join(outDir, "sources.json")
	srcs := `{"sources":[{"id":"example-csaf","vendor":"Example Electric","format":"csaf","fetch":{"directory":"https://cert.example.com/csaf/"},"terms_url":"https://x.example/t","notice":"n"}]}`
	older := strings.Replace(csafDoc, "2026-11-10T00:00:00Z", "2026-10-20T00:00:00Z", 1)
	if older == csafDoc {
		t.Fatal("the fixture's date changed")
	}
	for p, body := range map[string]string{
		srcPath: srcs,
		filepath.Join(dir, "example-csaf", "2026_ssa-000001.json"):     csafDoc,
		filepath.Join(dir, "example-csaf", "2026_ssa-000001-old.json"): older,
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := advisoriesRun{sources: srcPath, dir: dir, out: filepath.Join(outDir, "advisories.json"), summary: filepath.Join(outDir, "a.md"), kev: kevFile(t)}
	var stdout, stderr bytes.Buffer
	if err := runAdvisories(run, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), &stdout, &stderr); err != nil {
		t.Fatalf("%v %s", err, stderr.String())
	}
	f := readAdvisories(t, run.out) // Parse refuses a file with two facts the order cannot tell apart
	if len(f.Facts) != 5 {
		t.Fatalf("%d facts: %v", len(f.Facts), factsSet(f.Facts))
	}
	for _, x := range f.Facts {
		if x.Date != "2026-11-10" {
			t.Errorf("%s has date %s, want the newest", x.CVE, x.Date)
		}
	}
}

// testArchive is a gzipped tar of a repository whose top folder is "repo-main": each file under it, plus the given extra headers.
func testArchive(t *testing.T, files map[string]string, extra ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := tw.WriteHeader(&tar.Header{Name: "repo-main/" + name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range extra {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestAdvisoriesFetch_TakesDueDocumentsFromTheArchive: with many documents due, one download of the repository archive gives them
// (no request each); a due document the archive lacks is fetched by itself; the next run, with nothing due, downloads nothing.
func TestAdvisoriesFetch_TakesDueDocumentsFromTheArchive(t *testing.T) {
	t.Parallel()
	var srv *httptest.Server
	asked := map[string]int{}
	var csvBody strings.Builder
	files := map[string]string{}
	for i := range 25 {
		name := fmt.Sprintf("2026/icsa-%02d.json", i)
		fmt.Fprintf(&csvBody, "%q,%q\n", name, "2026-11-11T00:00:00Z")
		if i != 7 { // the archive is a little behind the list
			files["csaf/white/"+name] = fmt.Sprintf(`{"n":%d}`, i)
		}
	}
	files["csaf/white/README.md.json.txt"] = "not a document"
	archive := testArchive(t, files)
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path]++
		switch {
		case r.URL.Path == "/archive.tgz":
			_, _ = w.Write(archive)
		case r.URL.Path == "/repo/main/csaf/white/changes.csv":
			_, _ = w.Write([]byte(csvBody.String()))
		case strings.HasPrefix(r.URL.Path, "/repo/main/csaf/white/2026/"):
			_, _ = w.Write([]byte(`{"fetched":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	var out bytes.Buffer
	f := &advFetch{fetchRun: &fetchRun{client: fetchClient(srv.Client()), now: time.Now, sleep: func(context.Context, time.Duration) error { return nil },
		gap: time.Second, last: map[string]time.Time{}, dir: dir, out: &out}, maxDocs: 10}
	s := advisorySource{ID: "example-csaf", Vendor: "Example", Format: formatCSAF}
	s.Fetch.Directory = srv.URL + "/repo/main/csaf/white/"
	s.Fetch.Archive = srv.URL + "/archive.tgz"
	s.Fetch.ArchiveBase = srv.URL + "/repo/main/"
	if err := (advisorySource{ID: "x", Vendor: "X", Format: formatCSAF, Fetch: s.Fetch, TermsURL: "https://x.example/t", Notice: "n"}).check(); err != nil {
		t.Fatalf("the source does not check: %v", err)
	}
	f.source(t.Context(), s)
	perDoc := 0
	for p, n := range asked {
		if strings.HasPrefix(p, "/repo/main/csaf/white/2026/") {
			perDoc += n
		}
	}
	if asked["/archive.tgz"] != 1 || perDoc != 1 || asked["/repo/main/csaf/white/2026/icsa-07.json"] != 1 {
		t.Fatalf("asked %v: %s", asked, out.String())
	}
	sdir := filepath.Join(dir, "example-csaf")
	if got := mustRead(t, filepath.Join(sdir, "white_2026_icsa-03.json")); got != `{"n":3}` {
		t.Errorf("icsa-03 is %q", got)
	}
	if got := mustRead(t, filepath.Join(sdir, "white_2026_icsa-07.json")); got != `{"fetched":true}` {
		t.Errorf("icsa-07 is %q", got)
	}
	idx, err := readFetchIndex(sdir)
	if err != nil || len(idx.Docs) != 25 || !strings.Contains(out.String(), "25 saved, 0 failed") || !strings.Contains(out.String(), "24 of 25 due documents") {
		t.Fatalf("index %d %v: %s", len(idx.Docs), err, out.String())
	}
	f.source(t.Context(), s) // nothing due: no download
	if asked["/archive.tgz"] != 1 {
		t.Errorf("the archive was downloaded again: %v", asked)
	}
}

// archiveDocs takes regular .json files below the top folder only, never a link, a path that climbs out or one not due, and refuses
// what is not a gzipped tar.
func TestArchiveDocs_TakesRegularDueFilesOnly(t *testing.T) {
	t.Parallel()
	base := "https://raw.example/repo/main/"
	data := testArchive(t, map[string]string{"a/x.json": "x", "a/y.json": "y"},
		&tar.Header{Name: "repo-main/a/link.json", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink},
		&tar.Header{Name: "repo-main/../a/up.json", Mode: 0o644, Typeflag: tar.TypeReg})
	due := map[string]bool{base + "a/x.json": true, base + "a/link.json": true, base + "../a/up.json": true, base + "a/missing.json": true}
	got, err := archiveDocs(bytes.NewReader(data), base, due)
	if err != nil || len(got) != 1 || string(got[base+"a/x.json"]) != "x" {
		t.Errorf("%v %v", got, err)
	}
	if _, err := archiveDocs(strings.NewReader("not gzip"), base, due); err == nil {
		t.Error("a file that is not gzip read")
	}
}

// An archive needs a directory below its base, both https.
func TestAdvisorySource_ArchiveNeedsADirectoryBelowItsBase(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ dir, archive, base string }{
		{"", "https://codeload.example/r.tgz", "https://raw.example/r/"},
		{"https://raw.example/r/csaf/", "https://codeload.example/r.tgz", "https://raw.example/other/"},
		{"https://raw.example/r/csaf/", "http://codeload.example/r.tgz", "https://raw.example/r/"},
		{"https://raw.example/r/csaf/", "https://codeload.example/r.tgz", ""},
	} {
		s := advisorySource{ID: "x", Vendor: "X", Format: formatCSAF, TermsURL: "https://x.example/t", Notice: "n"}
		s.Fetch.Directory, s.Fetch.Archive, s.Fetch.ArchiveBase = c.dir, c.archive, c.base
		if s.check() == nil {
			t.Errorf("%+v checked", c)
		}
	}
}

// A 429 on a document the archive lacks ends the requests, not the run: the archive's documents after it are still saved, and the
// other document the archive lacks is not asked.
func TestAdvisoriesFetch_ArchiveDocumentsSavedAfterA429(t *testing.T) {
	t.Parallel()
	var srv *httptest.Server
	asked := map[string]int{}
	var csvBody strings.Builder
	files := map[string]string{}
	for i := range 22 {
		name := fmt.Sprintf("2026/icsa-%02d.json", i)
		fmt.Fprintf(&csvBody, "%q,%q\n", name, "2026-11-11T00:00:00Z")
		if i != 0 && i != 5 {
			files["csaf/"+name] = fmt.Sprintf(`{"n":%d}`, i)
		}
	}
	archive := testArchive(t, files)
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path]++
		switch {
		case r.URL.Path == "/archive.tgz":
			_, _ = w.Write(archive)
		case r.URL.Path == "/repo/main/csaf/changes.csv":
			_, _ = w.Write([]byte(csvBody.String()))
		case strings.HasPrefix(r.URL.Path, "/repo/main/csaf/2026/"):
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	var out bytes.Buffer
	f := &advFetch{fetchRun: &fetchRun{client: fetchClient(srv.Client()), now: time.Now, sleep: func(context.Context, time.Duration) error { return nil },
		gap: time.Second, last: map[string]time.Time{}, dir: dir, out: &out}, maxDocs: 10}
	s := advisorySource{ID: "example-csaf", Vendor: "Example", Format: formatCSAF}
	s.Fetch.Directory = srv.URL + "/repo/main/csaf/"
	s.Fetch.Archive = srv.URL + "/archive.tgz"
	s.Fetch.ArchiveBase = srv.URL + "/repo/main/"
	f.source(t.Context(), s)
	if asked["/repo/main/csaf/2026/icsa-00.json"] != 1 || asked["/repo/main/csaf/2026/icsa-05.json"] != 0 {
		t.Errorf("asked %v", asked)
	}
	if !strings.Contains(out.String(), "20 saved, 1 failed") || !strings.Contains(out.String(), "stopped this run, 2 documents wait") {
		t.Errorf("%s", out.String())
	}
}
