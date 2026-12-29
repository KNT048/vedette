package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/feeds"
)

const (
	contribA = "c-aaaaaaaaaaaaaaaaaaaaaa"
	contribB = "c-bbbbbbbbbbbbbbbbbbbbbb"
	contribC = "c-cccccccccccccccccccccc"
)

var testNow = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

// testItem is the shared vectors' valid claim that needs agreement: bash unaffected from 4.3p30 on, cited from a third-party security
// tracker.
func testItem() communityfeed.Claim {
	return communityfeed.Claim{
		Fact: communityfeed.Fact{CVE: "CVE-2014-6278", Product: communityfeed.Product{CPE: "cpe:2.3:a:gnu:bash", Purl: "pkg:generic/bash"},
			Scheme: communityfeed.SchemeDotted, Status: communityfeed.StatusUnaffected, Scope: communityfeed.ScopeRange, Introduced: "4.3p30"},
		URL: "https://security-tracker.example.net/bash/1147414", Quote: "This parser bug was corrected upstream in bash 4.3p30.",
		QuoteCheck: communityfeed.QuoteTool, Model: "gpt-4o", ResearchedAt: "2026-11-28", RecordModified: "2026-11-20T10:15:00Z",
	}
}

// affectedItem is the same page's affected range: every release before 4.3p30. One checked quote is enough for it.
func affectedItem() communityfeed.Claim {
	it := testItem()
	it.Status, it.Introduced, it.Fixed = communityfeed.StatusAffected, "0", "4.3p30"
	return it
}

func itemJSON(t *testing.T, it communityfeed.Claim) string {
	t.Helper()
	b, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func submissionJSON(contributor string, items ...string) string {
	return `{"schema":"vedette.research.v2","contributor":"` + contributor + `","box_version":"0.1.12","claims":[` + strings.Join(items, ",") + `]}`
}

func writeText(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// submit writes one submission file of contributor on day ("2026/11/28").
func submit(t *testing.T, dir, day, contributor string, items ...communityfeed.Claim) {
	t.Helper()
	var js []string
	for _, it := range items {
		js = append(js, itemJSON(t, it))
	}
	name := fmt.Sprintf("%s/%s-%08x.json", day, contributor, len(js)*7919+len(day))
	for i := 0; ; i++ {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if _, err := os.Stat(p); os.IsNotExist(err) {
			writeText(t, p, submissionJSON(contributor, js...))
			return
		}
		name = fmt.Sprintf("%s/%s-%08x.json", day, contributor, i)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// fakeWeb serves pages by address and counts the requests.
type fakeWeb struct {
	mu     sync.Mutex
	pages  map[string]string
	finals map[string]string // the address a page redirects to, when it does
	hits   map[string]int
	order  []string
}

func (w *fakeWeb) read(_ context.Context, u string) evidence.Page {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.hits == nil {
		w.hits = map[string]int{}
	}
	w.hits[u]++
	w.order = append(w.order, u)
	text, ok := w.pages[u]
	if !ok {
		return evidence.Page{Note: "the site answered 404"}
	}
	return evidence.Page{OK: true, Text: text, Final: cmp.Or(w.finals[u], u)}
}

func newTestAggregator(w *fakeWeb) *aggregator {
	return &aggregator{read: w.read, now: func() time.Time { return testNow }, workers: 3, maxTime: time.Minute, cnas: testCNAs}
}

// testCNAs is the CVE Program's CNA list of one day (testdata/cna-list-2026-12-02.json.gz), with a CNA for the vendor of the tests'
// product (gnu: its advisories under ftp.gnu.org/gnu), as a run reads it.
func testCNAs(context.Context) (*feeds.CNAIndex, error) {
	f, err := os.Open("testdata/cna-list-2026-12-02.json.gz")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	var entries []any
	if err := json.NewDecoder(z).Decode(&entries); err != nil {
		return nil, err
	}
	var data []byte
	entries = append(entries, map[string]any{"shortName": "gnu", "organizationName": "GNU Project", "scope": "GNU software.",
		"contact":            []any{map[string]any{"email": []any{map[string]any{"emailAddr": "security@gnu.org"}}}},
		"securityAdvisories": map[string]any{"advisories": []any{map[string]any{"url": "https://ftp.gnu.org/gnu/"}}},
		"CNA":                map[string]any{"type": []string{"Open Source"}}})
	if data, err = json.Marshal(entries); err != nil {
		return nil, err
	}
	return feeds.ReadCNAIndex(bytes.NewReader(data))
}

type runResult struct {
	rep  *report
	feed communityfeed.Feed
	raw  []byte
}

// aggregateOnce runs the aggregator on dir and the feed at out, writes the new feed when there is one, and returns it parsed.
func aggregateOnce(t *testing.T, a *aggregator, dir, out string) runResult {
	t.Helper()
	rep, raw, err := a.aggregate(context.Background(), dir, out)
	if err != nil {
		t.Fatal(err)
	}
	if raw != nil {
		if err := os.WriteFile(out, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res := runResult{rep: rep, raw: raw}
	if data, err := os.ReadFile(filepath.Clean(out)); err == nil {
		f, dropped, err := communityfeed.ParseFeed(data)
		if err != nil || dropped != 0 {
			t.Fatalf("the feed does not read back whole: dropped %d, %v", dropped, err)
		}
		res.feed = f
	}
	return res
}

// pageWeb serves the security tracker page of testItem and the records of the two CVEs the tests use, both referencing that page
// in an ADP container (so a page there is re-readable by a receiving box but not the vendor's own), with other pages of adpRefs.
func pageWeb() *fakeWeb {
	refs := append([]string{testItem().URL}, adpRefs...)
	return &fakeWeb{pages: map[string]string{
		testItem().URL:                      "Bug 1147414 (CVE-2014-6278)\nThis parser bug was corrected upstream in bash 4.3p30.",
		evidence.RecordURL("CVE-2014-6278"): recordWithADP("CVE-2014-6278", refs...),
		evidence.RecordURL("CVE-2014-7169"): recordWithADP("CVE-2014-7169", refs...),
	}}
}

// adpRefs are references the records of pageWeb carry besides testItem's page: a project on a code host, a public bug tracker and a
// mailing-list archive.
var adpRefs = []string{"https://github.com/bminor/bash/commit/1", "https://bugzilla.example.net/show_bug.cgi?id=1147414",
	"https://seclists.org/oss-sec/2014/q3/650"}

// recordWithADP is a published CVE record whose CNA references nothing and whose ADP container references refs.
func recordWithADP(cve string, refs ...string) string {
	var rs []string
	for _, r := range refs {
		rs = append(rs, `{"url":"`+r+`"}`)
	}
	return `{"cveMetadata":{"cveId":"` + cve + `","state":"PUBLISHED","assignerShortName":"mitre"},"containers":{"cna":{"providerMetadata":{"shortName":"mitre"},` +
		`"descriptions":[{"lang":"en","value":"A flaw."}],"references":[]},"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"references":[` +
		strings.Join(rs, ",") + `]}]}}`
}

// recordJSON is a published CVE record whose CNA references refs.
func recordJSON(cve string, refs ...string) string { return recordJSONBy(cve, "mitre", refs...) }

// recordJSONBy is a published record of cve that the CNA of short name cna wrote, citing refs.
func recordJSONBy(cve, cna string, refs ...string) string {
	var rs []string
	for _, r := range refs {
		rs = append(rs, `{"url":"`+r+`"}`)
	}
	return `{"cveMetadata":{"cveId":"` + cve + `","state":"PUBLISHED","assignerShortName":"` + cna + `"},"containers":{"cna":{"providerMetadata":{"shortName":"` + cna + `"},` +
		`"descriptions":[{"lang":"en","value":"A flaw."}],"references":[` + strings.Join(rs, ",") + `]}}}`
}

// A not affected fact from one box, on a page that is not the vendor's, is held; a second box (another id in the same month) that
// agrees makes it accepted; the same box twice, or the same box again next month under its new id, is still one box.
func TestAggregate_NotAffectedNeedsTwoDistinctBoxes(t *testing.T) {
	t.Parallel()
	two := [][2]string{{"2026/11/27", contribA}, {"2026/11/28", contribB}}
	cases := []struct {
		name string
		subs [][2]string // day, contributor
		want int         // items in the feed
		url  string      // the page, when not testItem's
	}{
		{"one box", [][2]string{{"2026/11/28", contribA}}, 0, ""},
		{"the same box twice", [][2]string{{"2026/11/27", contribA}, {"2026/11/28", contribA}}, 0, ""},
		{"one box in two months under two ids", [][2]string{{"2026/10/30", contribA}, {"2026/11/02", contribB}}, 0, ""},
		{"two boxes in one month", two, 1, ""},
		{"two boxes on the referenced project's advisory", two, 1, "https://github.com/bminor/bash/security/advisories/GHSA-abcd-efgh-ijkl"},
		// two ids cost one sender nothing: they count only on a page a receiving box can re-read (one the record references) and no
		// sender can write on
		{"two boxes on a page the record does not reference", two, 0, "https://notes.example.org/bash"},
		{"two ids on the sender's own project on a referenced code host", two, 0, "https://github.com/someone/notes/blob/main/bash.md"},
		{"two ids on an issue of the referenced project", two, 0, "https://github.com/bminor/bash/issues/12"},
		{"two ids on a referenced public bug tracker", two, 0, "https://bugzilla.example.net/show_bug.cgi?id=2"},
		{"two ids on a referenced mailing-list archive", two, 0, "https://seclists.org/fulldisclosure/2026/Nov/1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
			web := pageWeb()
			for i, s := range c.subs {
				it := testItem()
				it.ResearchedAt = fmt.Sprintf("2026-11-%02d", 10+i)
				if c.url != "" {
					it.URL = c.url
					web.pages[it.URL] = "CVE-2014-6278\n" + it.Quote
				}
				submit(t, dir, s[0], s[1], it)
			}
			r := aggregateOnce(t, newTestAggregator(web), dir, out)
			if len(r.feed.Claims) != c.want {
				t.Fatalf("feed items = %d, want %d (held %d)", len(r.feed.Claims), c.want, len(r.rep.held))
			}
			if c.want == 0 && len(r.rep.held) != 1 {
				t.Errorf("held = %d, want 1", len(r.rep.held))
			}
			if c.want == 1 && r.feed.Claims[0].Contributors != 2 {
				t.Errorf("contributors = %d, want 2", r.feed.Claims[0].Contributors)
			}
		})
	}
}

// One box is enough for a not affected fact whose quote is the vendor's own word: on a site the product vendor's CNA names in the CVE
// Program's CNA list or that the vendor's own record cites, in the referenced project named like the product on a code host or
// registry of the vendor's own record, or the CNA's own text in the record. A domain the record merely cites, another CNA's site, a
// domain that merely contains the vendor's word, a page anyone can write on, or a code-hosting project the record does not reference
// (or that is not the product's), is not.
func TestAggregate_VendorDomain(t *testing.T) {
	t.Parallel()
	record := `{"cveMetadata":{"cveId":"CVE-2014-6278","state":"PUBLISHED","assignerShortName":"gnu"},
		"containers":{"cna":{"providerMetadata":{"shortName":"gnu"},"descriptions":[{"lang":"en","value":"GNU Bash through 4.3 bash43-026 processes trailing strings after certain malformed function definitions."}],
		"references":[{"url":"https://lists.acme-security.org/announce/2014/1"},{"url":"https://github.com/bminor/bash/commit/1"},
		{"url":"https://www.npmjs.com/package/bash"},{"url":"https://raw.githubusercontent.com/bminor/bash/master/CHANGES"},
		{"url":"https://sourceforge.net/projects/bash/files/"},{"url":"https://github.com/researcher/poc"},{"url":"https://blog.researcher.example/bash"},
		{"url":"https://security.gnu.org/advisories/bash-1"}]}}}`
	cases := []struct {
		name, url, text string
		record          bool // the item cites the CVE record
		accepted        bool
	}{
		{"the product vendor's site in the CNA list", "https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-030", "", false, true},
		{"the vendor's site its own record cites", "https://security.gnu.org/advisories/bash-2", "", false, true},
		{"another host of the vendor's domain", "https://lists.gnu.org/archive/bash", "", false, false},
		{"another path of the vendor's listed host", "https://ftp.gnu.org/pub/bash", "", false, false},
		{"another CNA's site (it is not the product's vendor)", "https://access.redhat.com/security/cve/CVE-2014-6278", "", false, false},
		// a host the record cites is not the vendor's: a researcher's site, a coordinator's, a domain that lapsed and was registered again
		{"a domain of a CNA reference", "https://www.acme-security.org/advisories/bash", "", false, false},
		{"a researcher's blog the record cites", "https://blog.researcher.example/bash", "", false, false},
		{"a researcher's repository the record cites", "https://github.com/researcher/poc/blob/main/README.md", "", false, false},
		// the vendor's name under another top-level domain, and pages anyone can write on the vendor's or the CNA's own domain
		{"the vendor's name under another top-level domain", "https://gnu.lol/bash", "", false, false},
		{"a discussion on the CNA's customer portal", "https://access.redhat.com/discussions/1", "", false, false},
		{"a wiki on the vendor's domain", "https://wiki.gnu.org/bash", "", false, false},
		{"a question on the vendor's domain", "https://www.gnu.org/questions/12", "", false, false},
		{"the referenced project on a code host", "https://github.com/bminor/bash/blob/master/CHANGES", "", false, true},
		{"another project on the same code host", "https://github.com/someone/bash/blob/master/CHANGES", "", false, false},
		{"the vendor's word inside another domain", "https://gnu.example.net/bash", "", false, false},
		{"a mailing list archive", "https://seclists.org/oss-sec/2014/q3/650", "", false, false},
		{"the referenced project's own advisory", "https://github.com/bminor/bash/security/advisories/GHSA-abcd-efgh-ijkl", "", false, true},
		// anyone can publish on these: a free hosting or blog subdomain named like the vendor, a comment on the referenced project or
		// on a public bug tracker or forum of a referenced domain
		{"a free hosting subdomain named like the vendor", "https://gnu.pages.dev/bash", "", false, false},
		{"a blog subdomain named like the vendor", "https://gnu.blogspot.com/2014/bash.html", "", false, false},
		{"a project site subdomain named like the vendor", "https://gnu.github.io/bash", "", false, false},
		{"an issue of the referenced project", "https://github.com/bminor/bash/issues/12", "", false, false},
		{"a pull request of the referenced project", "https://github.com/bminor/bash/pull/12", "", false, false},
		{"a commit page of the referenced project (anyone may comment)", "https://github.com/bminor/bash/commit/2", "", false, false},
		{"a public bug tracker on a referenced domain", "https://bugzilla.acme-security.org/show_bug.cgi?id=1", "", false, false},
		{"a user forum on the CNA's domain", "https://community.redhat.com/t/bash/1", "", false, false},
		// sites of many projects or packages: only the project of a reference is its own
		{"the referenced package on a package registry", "https://www.npmjs.com/package/bash", "", false, true},
		{"another package on a referenced package registry", "https://www.npmjs.com/package/bash-notes", "", false, false},
		{"the referenced project's raw file (a fork's commit is served there too)", "https://raw.githubusercontent.com/bminor/bash/master/NEWS", "", false, false},
		{"a file of the referenced project at a commit id", "https://github.com/bminor/bash/blob/0123abcd/CHANGES", "", false, false},
		{"a search page on the vendor's listed site", "https://ftp.gnu.org/gnu/?s=bash+5.3+is+not+affected", "", false, false},
		{"another owner's raw file on a referenced file host", "https://raw.githubusercontent.com/someone/bash/master/NEWS", "", false, false},
		{"the referenced project's code on a project host", "https://sourceforge.net/p/bash/code/ci/master/tree/CHANGES", "", false, true},
		{"another project on a referenced project host", "https://sourceforge.net/p/someone/code/ci/master/tree/CHANGES", "", false, false},
		{"a ticket of the referenced project", "https://sourceforge.net/p/bash/tickets/12/", "", false, false},
		{"the CNA's text in the record", communityfeed.RecordURL("CVE-2014-6278"),
			"GNU Bash through 4.3 bash43-026 processes trailing strings after certain malformed function definitions.", true, true},
	}
	// a vendor page that does not name the CVE: its quote may be about another CVE
	cases = append(cases, struct {
		name, url, text string
		record          bool
		accepted        bool
	}{"a vendor page that does not name the CVE", "https://access.redhat.com/errata/RHSA-2014:1306", "", false, false})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
			it := testItem()
			it.URL = c.url
			if c.text != "" {
				it.Quote, it.Introduced = c.text, "4.3" // the bound the record's text names
			}
			submit(t, dir, "2026/11/28", contribA, it)
			web := &fakeWeb{pages: map[string]string{evidence.RecordURL(it.CVE): record}}
			switch {
			case strings.Contains(c.name, "does not name the CVE"):
				web.pages[c.url] = "Bash update\n" + it.Quote
			case !c.record:
				web.pages[c.url] = "CVE-2014-6278\n" + it.Quote
			}
			r := aggregateOnce(t, newTestAggregator(web), dir, out)
			if got := len(r.feed.Claims) == 1; got != c.accepted {
				t.Fatalf("accepted = %v, want %v (held %d, not found %d)", got, c.accepted, len(r.rep.held), len(r.rep.notFound))
			}
			if c.accepted && !strings.Contains(r.rep.added[0].why, "a checked quote on ") {
				t.Errorf("why = %q", r.rep.added[0].why)
			}
		})
	}
}

// The CNA's own text in the record is the vendor's word only when the CNA is the product vendor's own: a third party's CNA (a
// coordinator, an ecosystem's database) speaks for no vendor, and one box citing its text needs a second.
func TestAggregate_RecordTextOfTheVendorsOwnCNA(t *testing.T) {
	t.Parallel()
	const text = "GNU Bash through 4.3 bash43-026 processes trailing strings after certain malformed function definitions."
	for cna, accepted := range map[string]bool{"gnu": true, "mitre": false, "redhat": false} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		it := testItem()
		it.URL, it.Quote, it.Introduced = communityfeed.RecordURL(it.CVE), text, "4.3"
		submit(t, dir, "2026/11/28", contribA, it)
		record := `{"cveMetadata":{"cveId":"CVE-2014-6278","state":"PUBLISHED","assignerShortName":"` + cna + `"},"containers":{"cna":` +
			`{"providerMetadata":{"shortName":"` + cna + `"},"descriptions":[{"lang":"en","value":"` + text + `"}],"references":[]}}}`
		r := aggregateOnce(t, newTestAggregator(&fakeWeb{pages: map[string]string{evidence.RecordURL(it.CVE): record}}), dir, out)
		if got := len(r.feed.Claims) == 1; got != accepted {
			t.Errorf("record of %s: accepted %v, want %v", cna, got, accepted)
		}
	}
}

// A page asked on the vendor's site and read from another page after redirects is the vendor's only when both are: a redirect to a
// page anyone writes, even on the vendor's host, is not the vendor's word.
func TestAggregate_VendorPageAfterRedirect(t *testing.T) {
	t.Parallel()
	const asked = "https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-030"
	for final, accepted := range map[string]bool{"": true, asked: true, "https://ftp.gnu.org/gnu/bash/questions/1": false, "https://lists.gnu.org/x": false} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		it := testItem()
		it.URL = asked
		submit(t, dir, "2026/11/28", contribA, it)
		web := &fakeWeb{pages: map[string]string{evidence.RecordURL(it.CVE): recordJSON(it.CVE), it.URL: "CVE-2014-6278\n" + it.Quote},
			finals: map[string]string{asked: final}}
		r := aggregateOnce(t, newTestAggregator(web), dir, out)
		if got := len(r.feed.Claims) == 1; got != accepted {
			t.Errorf("read from %q: accepted %v, want %v", final, got, accepted)
		}
		if md := summaryMarkdown(r.rep); !strings.Contains(md, "The CVE Program's CNA list read this run: ") || !strings.Contains(md, "sha256 ") {
			t.Errorf("the summary does not name the CNA list read:\n%s", md)
		}
	}
}

// Without the CNA list (not reachable this run) no page is the vendor's own domain: one box's not affected fact on the vendor's
// site waits for a second box or a later run, and the summary says why.
func TestAggregate_NoCNAListNoVendorDomain(t *testing.T) {
	t.Parallel()
	for _, cnas := range []func(context.Context) (*feeds.CNAIndex, error){
		nil,
		func(context.Context) (*feeds.CNAIndex, error) { return nil, errors.New("the CNA list answered 503") },
	} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		it := testItem()
		it.URL = "https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-030"
		submit(t, dir, "2026/11/28", contribA, it)
		web := &fakeWeb{pages: map[string]string{evidence.RecordURL(it.CVE): recordJSON(it.CVE), it.URL: "CVE-2014-6278\n" + it.Quote}}
		a := newTestAggregator(web)
		a.cnas = cnas
		r := aggregateOnce(t, a, dir, out)
		if len(r.feed.Claims) != 0 || len(r.rep.held) != 1 {
			t.Fatalf("feed %d, held %d: want the item held", len(r.feed.Claims), len(r.rep.held))
		}
		if md := summaryMarkdown(r.rep); !strings.Contains(md, "No page counted as a vendor's own domain this run") {
			t.Errorf("the summary does not say the CNA list was not read:\n%s", md)
		}
	}
}

// The same bounds stated affected and unaffected are held back and listed, from the submissions or against the reviewed feed; the
// reviewed claim stays.
func TestAggregate_ConflictHeldBack(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	neg := testItem()
	pos := testItem()
	pos.Status = communityfeed.StatusAffected // the same bounds, affected
	submit(t, dir, "2026/11/28", contribA, neg)
	submit(t, dir, "2026/11/28", contribB, neg)
	submit(t, dir, "2026/11/28", contribC, pos)
	other := affectedItem()
	other.CVE = "CVE-2014-7169"
	submit(t, dir, "2026/11/28", contribC, other)
	web := pageWeb()
	web.pages[testItem().URL] += "\nCVE-2014-7169"
	r := aggregateOnce(t, newTestAggregator(web), dir, out)
	if len(r.rep.conflicts) != 1 || len(r.rep.conflicts[0].sides) != 2 {
		t.Fatalf("conflicts = %+v, want one line with two sides", r.rep.conflicts)
	}
	if len(r.feed.Claims) != 1 || r.feed.Claims[0].CVE != "CVE-2014-7169" {
		t.Fatalf("feed = %+v, want only the item of the other CVE", r.feed.Claims)
	}

	// against the reviewed feed: the feed's item stays, the opposite submission is held
	dir2 := t.TempDir()
	submit(t, dir2, "2026/11/29", contribA, neg)
	submit(t, dir2, "2026/11/29", contribB, neg)
	r1 := aggregateOnce(t, newTestAggregator(web), dir2, out)
	if len(r1.rep.added) != 1 {
		t.Fatalf("added = %d, want the agreed not affected item", len(r1.rep.added))
	}
	submit(t, dir2, "2026/11/29", contribC, pos)
	r2 := aggregateOnce(t, newTestAggregator(web), dir2, out)
	if r2.raw != nil || len(r2.rep.conflicts) != 1 {
		t.Fatalf("raw changed = %v, conflicts = %d; want the feed unchanged and one conflict", r2.raw != nil, len(r2.rep.conflicts))
	}
	sides := r2.rep.conflicts[0].sides
	if !sides[len(sides)-1].inFeed {
		t.Errorf("the reviewed item is not listed in the conflict: %+v", sides)
	}
}

// A quote that is not on its page is dropped and listed; a page that cannot be read keeps its items out of this run (listed), and is
// fetched once however many items cite it.
func TestAggregate_QuoteNotFoundAndFailedPages(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	missing := affectedItem()
	missing.Quote = "Every bash release before 4.3p30 is affected by this flaw."
	gone := affectedItem()
	gone.URL = "https://gone.example.org/advisory"
	gone2 := gone
	gone2.CVE = "CVE-2014-7169"
	submit(t, dir, "2026/11/28", contribA, missing, gone, gone2)
	web := pageWeb()
	r := aggregateOnce(t, newTestAggregator(web), dir, out)
	if len(r.rep.notFound) != 1 || r.rep.notFound[0].claim.Quote != missing.Quote {
		t.Errorf("not found = %+v", r.rep.notFound)
	}
	if len(r.rep.failed) != 1 || r.rep.failed[0].claims != 2 || web.hits[gone.URL] != 1 {
		t.Errorf("failed = %+v, hits %d; want one page with two items, fetched once", r.rep.failed, web.hits[gone.URL])
	}
	if r.raw != nil || len(r.feed.Claims) != 0 {
		t.Errorf("the feed changed")
	}
}

// The output is the same bytes whatever the order or names of the files; a run with nothing new leaves the feed as it is (no new
// version); a change on the same day counts the day's version on.
func TestAggregate_DeterministicAndVersionOnlyOnChange(t *testing.T) {
	t.Parallel()
	items := []communityfeed.Claim{affectedItem(), testItem()}
	second := affectedItem()
	second.CVE, second.Product = "CVE-2014-7169", communityfeed.Product{CPE: "cpe:2.3:a:gnu:bash"}
	items = append(items, second)
	web := pageWeb()
	web.pages[testItem().URL] += "\nCVE-2014-7169"

	build := func(order []int, names string) []byte {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		writeText(t, out, `{"schema":"vedette.research.feed.v2","version":"2026.11.29.1","published":"2026-11-29T00:00:00Z","claims":[]}`)
		for _, i := range order {
			c := []string{contribA, contribB, contribC}[i]
			var js []string
			for _, it := range items {
				js = append(js, itemJSON(t, it))
			}
			writeText(t, filepath.Join(dir, "2026", "11", "28", names+c+".json"), submissionJSON(c, js...))
		}
		r := aggregateOnce(t, newTestAggregator(web), dir, out)
		return r.raw
	}
	a := build([]int{0, 1, 2}, "a-")
	b := build([]int{2, 1, 0}, "z-")
	if a == nil || !bytes.Equal(a, b) {
		t.Fatalf("outputs differ:\n%s\n---\n%s", a, b)
	}
	var f communityfeed.Feed
	if err := json.Unmarshal(a, &f); err != nil {
		t.Fatal(err)
	}
	if f.Version != "2026.11.29.2" || f.Published != "2026-11-29T10:00:00Z" || len(f.Claims) != 3 {
		t.Fatalf("version %s published %s claims %d", f.Version, f.Published, len(f.Claims))
	}
	for _, it := range f.Claims {
		if it.Contributors != 3 {
			t.Errorf("%s %s: contributors %d, want 3", it.CVE, it.Status, it.Contributors)
		}
	}

	// the same submissions again: nothing changes, the file is not rewritten
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	writeText(t, out, string(a))
	submit(t, dir, "2026/11/28", contribA, items...)
	r := aggregateOnce(t, newTestAggregator(web), dir, out)
	if r.raw != nil || r.rep.newVersion != "2026.11.29.2" {
		t.Fatalf("an unchanged run wrote a feed (version %s)", r.rep.newVersion)
	}
	if r.rep.alreadyChecked != 3 || web.hits[testItem().URL] != 2 {
		t.Errorf("already checked = %d, page hits %d: a quote of the reviewed feed is not fetched again", r.rep.alreadyChecked, web.hits[testItem().URL])
	}
}

func TestNextVersion(t *testing.T) {
	t.Parallel()
	for cur, want := range map[string]string{
		"":             "2026.11.29.1",
		"2026.11.28.4": "2026.11.29.1",
		"2026.11.29.1": "2026.11.29.2",
		"2026.11.29.9": "2026.11.29.10",
		"2026.12.01.3": "2026.12.01.4", // ahead of today's date: counted on
		"0.1":          "2026.11.29.1",
	} {
		got, err := nextVersion(cur, testNow)
		if err != nil || got != want || !communityfeed.NewerVersion(got, cur) {
			t.Errorf("nextVersion(%q) = %q, %v; want %q", cur, got, err, want)
		}
	}
}

// A reviewed claim is never dropped: one no submission repeats stays, and a repeat only raises its contributors.
func TestAggregate_KeepsTheReviewedFeed(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	kept := communityfeed.FeedClaim{Claim: affectedItem(), Contributors: 5}
	kept.CVE = "CVE-2014-7186"
	repeated := communityfeed.FeedClaim{Claim: affectedItem(), Contributors: 1}
	f := communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.20.1", Published: "2026-11-20T00:00:00Z",
		Claims: []communityfeed.FeedClaim{kept, repeated}}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	writeText(t, out, string(raw))
	submit(t, dir, "2026/11/28", contribA, affectedItem())
	submit(t, dir, "2026/11/28", contribB, affectedItem())
	r := aggregateOnce(t, newTestAggregator(pageWeb()), dir, out)
	if len(r.feed.Claims) != 2 || len(r.rep.updated) != 1 || r.rep.updated[0].new.Contributors != 2 {
		t.Fatalf("feed %+v, updated %+v", r.feed.Claims, r.rep.updated)
	}
	if r.feed.Version != "2026.11.29.1" {
		t.Errorf("version %s", r.feed.Version)
	}

	// a feed with a claim this aggregator cannot read whole is never written over
	bad := strings.Replace(string(raw), `"cve":"CVE-2014-7186"`, `"cve":"cve-2014-7186"`, 1)
	writeText(t, out, bad)
	if _, _, err := newTestAggregator(&fakeWeb{}).aggregate(context.Background(), dir, out); err == nil {
		t.Fatal("an invalid reviewed feed was accepted")
	}
}

// The box's own page reader and quote check, over HTTPS to a local server standing for a public site: a quote whose words are
// split by markup and written with entities on the page is found; a quote the page does not have is dropped.
func TestAggregate_RealPageReader(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/advisory":
			_, _ = w.Write([]byte(`<html><body><h1>Advisory for CVE-2014-6278</h1>
<p>Bash <em>4.3</em> through <a href="/p">4.3.29</a> is affected &amp; fixed in bash&nbsp;4.3.30 &#8212; upgrade.</p>
<div style="display:none">Bash 5.3 is affected too.</div></body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	reader := evidence.ReaderOn(ai.PageNetwork{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
		},
		Connect: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
		RootCAs: pool,
	})
	a := &aggregator{read: reader, now: func() time.Time { return testNow }, workers: 2, maxTime: time.Minute}

	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	found := affectedItem()
	found.URL = "https://www.example.com/advisory"
	found.Quote, found.Fixed = "Bash 4.3 through 4.3.29 is affected & fixed in bash 4.3.30 — upgrade.", "4.3.30"
	absent := found
	absent.CVE, absent.Quote = "CVE-2014-7169", "Bash 4.3 before 4.3.30 is affected by another flaw."
	submit(t, dir, "2026/11/28", contribA, found, absent)
	r := aggregateOnce(t, a, dir, out)
	if len(r.feed.Claims) != 1 || r.feed.Claims[0].CVE != found.CVE {
		t.Fatalf("feed = %+v; not found %+v; failed %+v", r.feed.Claims, r.rep.notFound, r.rep.failed)
	}
	if r.rep.added[0].namesCVE != "yes" {
		t.Errorf("names CVE = %q", r.rep.added[0].namesCVE)
	}
	if len(r.rep.notFound) != 1 || r.rep.notFound[0].claim.CVE != absent.CVE {
		t.Errorf("not found = %+v", r.rep.notFound)
	}
}

func TestRun_WritesTheFeedAndTheSummary(t *testing.T) {
	t.Parallel()
	dir, outDir := t.TempDir(), t.TempDir()
	out, summary := filepath.Join(outDir, "research.json"), filepath.Join(outDir, "summary.md")
	submit(t, dir, "2026/11/28", contribA, affectedItem())
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"aggregate"}, &stdout, &stderr, newTestAggregator(pageWeb())); !errors.Is(err, errUsage) {
		t.Fatalf("missing flags: %v", err)
	}
	args := []string{"aggregate", "--submissions", dir, "--out", out, "--summary", summary}
	if err := run(context.Background(), args, &stdout, &stderr, newTestAggregator(pageWeb())); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Clean(out))
	if err != nil {
		t.Fatal(err)
	}
	if f, dropped, err := communityfeed.ParseFeed(data); err != nil || dropped != 0 || len(f.Claims) != 1 {
		t.Fatalf("feed: %d claims, dropped %d, %v", len(f.Claims), dropped, err)
	}
	md, err := os.ReadFile(filepath.Clean(summary))
	if err != nil || !strings.Contains(string(md), "## New claims") || !strings.Contains(stdout.String(), "1 new") {
		t.Fatalf("summary %q, stdout %q, %v", md, stdout.String(), err)
	}
}

// What each kind of claim needs: an affected range one checked quote (a receiving box only opens a finding inside it from one box); an
// unaffected range two boxes on pages the record references, or the vendor's page naming the CVE; a default (either status), which
// speaks for every version its page lists no range for, the vendor's page only.
func TestAggregate_AcceptanceByKind(t *testing.T) {
	t.Parallel()
	const vendorURL = "https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-030"
	onVendor := func(c communityfeed.Claim) communityfeed.Claim { c.URL = vendorURL; return c }
	def := testItem()
	def.Scope, def.Introduced = communityfeed.ScopeDefault, ""
	defAffected := def
	defAffected.Status = communityfeed.StatusAffected
	cases := []struct {
		name     string
		claim    communityfeed.Claim
		boxes    []string
		accepted bool
	}{
		{"affected range, one box", affectedItem(), []string{contribA}, true},
		{"unaffected range, one box", testItem(), []string{contribA}, false},
		{"unaffected range, two boxes on a referenced page", testItem(), []string{contribA, contribB}, true},
		{"unaffected range, one box on the vendor's page naming the CVE", onVendor(testItem()), []string{contribA}, true},
		{"unaffected default, two boxes on a referenced page", def, []string{contribA, contribB}, false},
		{"affected default, two boxes on a referenced page", defAffected, []string{contribA, contribB}, false},
		{"unaffected default, one box on the vendor's page", onVendor(def), []string{contribA}, true},
		{"affected default, one box on the vendor's page", onVendor(defAffected), []string{contribA}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
			for _, b := range c.boxes {
				submit(t, dir, "2026/11/28", b, c.claim)
			}
			web := pageWeb()
			web.pages[vendorURL] = "CVE-2014-6278\n" + c.claim.Quote
			r := aggregateOnce(t, newTestAggregator(web), dir, out)
			if got := len(r.feed.Claims) == 1; got != c.accepted {
				t.Fatalf("accepted = %v, want %v (held %+v)", got, c.accepted, r.rep.held)
			}
			if !c.accepted && len(r.rep.held) != 1 {
				t.Errorf("held = %d, want 1 listed", len(r.rep.held))
			}
		})
	}
}

// A default stated affected and unaffected by one page conflicts; by two pages it does not (each page's default goes with its own
// ranges). A product with both statuses is flagged in the summary.
func TestAggregate_DefaultsConflictPerPage(t *testing.T) {
	t.Parallel()
	const vendorURL, otherURL = "https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-030", "https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-031"
	def := testItem()
	def.Scope, def.Introduced, def.URL = communityfeed.ScopeDefault, "", vendorURL
	for name, c := range map[string]struct {
		url       string
		conflicts int
	}{"one page": {vendorURL, 1}, "two pages": {otherURL, 0}} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		aff := def
		aff.Status, aff.URL = communityfeed.StatusAffected, c.url
		submit(t, dir, "2026/11/28", contribA, def)
		submit(t, dir, "2026/11/28", contribB, aff)
		web := pageWeb()
		web.pages[vendorURL] = "CVE-2014-6278\n" + def.Quote
		web.pages[otherURL] = "CVE-2014-6278\n" + def.Quote
		r := aggregateOnce(t, newTestAggregator(web), dir, out)
		if len(r.rep.conflicts) != c.conflicts {
			t.Errorf("%s: %d conflicts, want %d", name, len(r.rep.conflicts), c.conflicts)
		}
		if c.conflicts == 0 && (len(r.rep.added) != 2 || !r.rep.added[0].both || !strings.Contains(summaryMarkdown(r.rep), "**yes**")) {
			t.Errorf("%s: added %+v, want both flagged", name, r.rep.added)
		}
	}
}

// For a reading that needs agreement the summary says when its copies arrived and whether they are identical copies (the same page,
// quote, model and research day), so a reviewer can tell independent boxes from one sender under two ids.
func TestAggregate_SentColumn(t *testing.T) {
	t.Parallel()
	for _, identical := range []bool{true, false} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		a, b := testItem(), testItem()
		if !identical {
			b.ResearchedAt = "2026-11-12"
		}
		submit(t, dir, "2026/11/27", contribA, a)
		submit(t, dir, "2026/11/28", contribB, b)
		r := aggregateOnce(t, newTestAggregator(pageWeb()), dir, out)
		if len(r.rep.added) != 1 {
			t.Fatalf("added = %d", len(r.rep.added))
		}
		want := "2026-11-27 to 2026-11-28, identical copies: no"
		if identical {
			want = "2026-11-27 to 2026-11-28, identical copies: yes"
		}
		if got := r.rep.added[0].sent; got != want {
			t.Errorf("sent = %q, want %q", got, want)
		}
		if !strings.Contains(summaryMarkdown(r.rep), md(want, 120)) {
			t.Errorf("the summary does not show %q", want)
		}
	}
}

// Pages are read by registrable domain: one domain takes one reader at a time and gives at most maxPagesPerDomain pages a run (the
// others are listed and tried on a later run), so one sender's many subdomains cannot use up the run. Pages a receiving box can
// re-read (on a host the record references) and facts more boxes sent are read first.
func TestAggregate_PagesByDomainCappedAndInOrder(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	web := &fakeWeb{pages: map[string]string{}}
	var spam []communityfeed.Claim
	for i := range maxPagesPerDomain + 5 {
		it := affectedItem()
		it.URL = fmt.Sprintf("https://a%02d.attacker.net/x", i)
		web.pages[it.URL] = "CVE-2014-6278\n" + it.Quote
		spam = append(spam, it)
	}
	submit(t, dir, "2026/11/28", contribA, spam...)
	ref := affectedItem()
	ref.CVE, ref.URL = "CVE-2014-7169", "https://zz.example.org/advisory"
	web.pages[ref.URL] = "CVE-2014-7169\n" + ref.Quote
	web.pages[evidence.RecordURL(ref.CVE)] = recordJSON(ref.CVE, ref.URL)
	web.pages[evidence.RecordURL("CVE-2014-6278")] = recordJSON("CVE-2014-6278")
	submit(t, dir, "2026/11/28", contribB, ref)

	a := newTestAggregator(web)
	a.workers = 1
	r := aggregateOnce(t, a, dir, out)
	read := 0
	for u := range web.hits {
		if strings.Contains(u, "attacker.net") {
			read++
		}
	}
	if read != maxPagesPerDomain {
		t.Errorf("pages read on one domain = %d, want %d", read, maxPagesPerDomain)
	}
	capped := 0
	for _, f := range r.rep.failed {
		if strings.Contains(f.note, "pages of one domain") {
			capped++
		}
	}
	if capped != 5 {
		t.Errorf("capped pages listed = %d, want 5 (%+v)", capped, r.rep.failed)
	}
	firstPage := ""
	for _, u := range web.order {
		if !strings.Contains(u, "raw.githubusercontent.com") {
			firstPage = u
			break
		}
	}
	if firstPage != ref.URL {
		t.Errorf("first page read = %s, want the referenced page %s", firstPage, ref.URL)
	}
	if len(r.feed.Claims) != 2 { // the spam pages state one fact
		t.Errorf("feed items = %d, want 2", len(r.feed.Claims))
	}
}

// Senders choose how many ids they use, so the order of reading counts at most two ids per fact (enough to put agreement first); the
// acceptance rules count every id as before.
func TestRanking_CountsAtMostTwoIDs(t *testing.T) {
	t.Parallel()
	var items []submitted
	for i, c := range []string{contribA, contribB, contribC, "c-dddddddddddddddddddddd", "c-eeeeeeeeeeeeeeeeeeeeee"} {
		items = append(items, submitted{Claim: testItem(), contributor: c, month: "2026-11", index: i})
	}
	if got := supportOf(items)[communityfeed.GroupKey(testItem().Fact)]; got != rankIDs {
		t.Errorf("rank support = %d, want %d", got, rankIDs)
	}
}

// The record queue keeps the facts with agreement first and turns the rest with the day, like the page queue, so a run that reaches
// its cap of records does not always skip the same CVEs.
func TestRecordQueue_TurnsWithTheDay(t *testing.T) {
	t.Parallel()
	need := map[string]int{"CVE-2026-0001": 2}
	for i := range maxRecords + 500 {
		need[fmt.Sprintf("CVE-2025-%05d", 10000+i)] = 1
	}
	d1, d2 := byNeed(need, "2026-11-29"), byNeed(need, "2026-11-30")
	if d1[0] != "CVE-2026-0001" || d2[0] != "CVE-2026-0001" {
		t.Errorf("the CVE with agreement is not first: %s, %s", d1[0], d2[0])
	}
	if !slices.Equal(d1, byNeed(need, "2026-11-29")) {
		t.Error("the order is not the same within a day")
	}
	if slices.Equal(d1[:maxRecords], d2[:maxRecords]) {
		t.Error("the CVEs within the cap are the same on two days")
	}
}

// A claim read from a record newer than the CVE record's own last change (or, the record unread, dated after the next day) is held:
// its date would win the published evidence and pass every receiving box's check of a stale claim.
func TestAggregate_AClaimFromTheFutureIsHeld(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		modified string
		dated    bool // the CVE record states its dateUpdated (2026-11-20T10:15:00Z)
		accepted bool
	}{
		"the record's own date":               {"2026-11-20T10:15:00Z", true, true},
		"after the record's last change":      {"2026-11-21T00:00:00Z", true, false},
		"a record that states no date, today": {"2026-11-29T09:00:00Z", false, true},
		"a record that states no date, 2099":  {"2099-01-01T00:00:00Z", false, false},
	} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		it := affectedItem()
		it.RecordModified = c.modified
		submit(t, dir, "2026/11/28", contribA, it)
		web := pageWeb()
		if c.dated {
			web.pages[evidence.RecordURL(it.CVE)] = strings.Replace(web.pages[evidence.RecordURL(it.CVE)], `"state":"PUBLISHED",`,
				`"state":"PUBLISHED","dateUpdated":"2026-11-20T10:15:00.000Z",`, 1)
		}
		r := aggregateOnce(t, newTestAggregator(web), dir, out)
		if got := len(r.feed.Claims) == 1; got != c.accepted {
			t.Errorf("%s: accepted %v, want %v (held %+v)", name, got, c.accepted, r.rep.held)
		}
		if !c.accepted && (len(r.rep.held) != 1 || !strings.Contains(r.rep.held[0].why, "record_modified is after")) {
			t.Errorf("%s: held %+v", name, r.rep.held)
		}
	}
}

// The contributors published count only the boxes whose quote is on a page no sender writes: two ids on a page of their own are one
// contributor to a receiving box (which reads two as two boxes), however many ids sent it.
func TestAggregate_ContributorsCountOnlyPagesNoSenderWrites(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		url  string
		want int
	}{
		"a page the record references":       {testItem().URL, 2},
		"a page the record does not cite":    {"https://notes.example.org/bash", 1},
		"the sender's own project on a host": {"https://github.com/someone/notes/blob/main/bash.md", 1},
	} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		web := pageWeb()
		it := affectedItem()
		it.URL = c.url
		web.pages[c.url] = "CVE-2014-6278\n" + it.Quote
		submit(t, dir, "2026/11/28", contribA, it)
		submit(t, dir, "2026/11/28", contribB, it)
		r := aggregateOnce(t, newTestAggregator(web), dir, out)
		if len(r.feed.Claims) != 1 || r.feed.Claims[0].Contributors != c.want {
			t.Errorf("%s: feed %+v, want one claim of %d contributors", name, r.feed.Claims, c.want)
		}
	}
}

// Ids on a sender's own page never choose the evidence published: two honest boxes on a page the record references are published
// with their page beside five ids on a blog, and five ids on a blog alone are one contributor.
func TestAggregate_TheEvidencePublishedIsATrustedBoxs(t *testing.T) {
	t.Parallel()
	const blog = "https://blog.sender.example/bash"
	ids := []string{contribA, contribB, contribC, "c-dddddddddddddddddddddd", "c-eeeeeeeeeeeeeeeeeeeeee"}
	for name, c := range map[string]struct {
		honest      bool
		url         string
		contributor int
	}{
		"beside two boxes on a referenced page": {true, testItem().URL, 2},
		"the blog alone":                        {false, blog, 1},
	} {
		dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
		web := pageWeb()
		spam := affectedItem()
		spam.URL, spam.RecordModified = blog, "2026-11-25T00:00:00Z" // the newer record, the most ids: best of all members
		web.pages[blog] = "CVE-2014-6278\n" + spam.Quote
		for _, id := range ids {
			submit(t, dir, "2026/11/28", id, spam)
		}
		if c.honest {
			submit(t, dir, "2026/11/28", "c-ffffffffffffffffffffff", affectedItem())
			submit(t, dir, "2026/11/28", "c-gggggggggggggggggggggg", affectedItem())
		}
		r := aggregateOnce(t, newTestAggregator(web), dir, out)
		if len(r.feed.Claims) != 1 || r.feed.Claims[0].URL != c.url || r.feed.Claims[0].Contributors != c.contributor {
			t.Errorf("%s: feed %+v, want %s with %d contributors", name, r.feed.Claims, c.url, c.contributor)
		}
	}
}

// misread is a claim an earlier version of the rules published: a page's "not affected" line of one branch, read as every release
// before that branch's fix.
func misread() communityfeed.FeedClaim {
	c := communityfeed.FeedClaim{Claim: affectedItem(), Contributors: 1}
	c.Introduced, c.Fixed, c.LastAffected = "0", "8.14.4", ""
	c.Quote = "Not affected versions: curl >= 8.14.4 in the 8.14.X branch"
	return c
}

// A rule made stricter cleans the feed by itself: the claim it no longer accepts leaves on the next run, with a new version and a line
// in the summary, and the others stay. One that would empty the feed of its CVEs writes nothing.
func TestAggregate_AClaimTodaysRulesRefuseLeavesTheFeed(t *testing.T) {
	t.Parallel()
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	kept := communityfeed.FeedClaim{Claim: affectedItem(), Contributors: 2}
	f := communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.20.1", Published: "2026-11-20T00:00:00Z",
		Claims: []communityfeed.FeedClaim{misread(), kept}}
	write := func() {
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		writeText(t, out, string(raw))
	}
	write()
	r := aggregateOnce(t, newTestAggregator(pageWeb()), dir, out)
	if len(r.feed.Claims) != 1 || r.feed.Claims[0] != kept || r.feed.Version != "2026.11.29.1" || len(r.rep.leftOut) != 1 {
		t.Fatalf("feed %+v, left out %+v", r.feed, r.rep.leftOut)
	}

	for i := range 40 {
		c := misread()
		c.CVE = fmt.Sprintf("CVE-2026-%d", 10000+i)
		f.Claims = append(f.Claims, c)
	}
	write()
	if _, _, err := newTestAggregator(&fakeWeb{}).aggregate(context.Background(), dir, out); err == nil {
		t.Fatal("a rule that leaves out most of the feed was applied")
	}
}
