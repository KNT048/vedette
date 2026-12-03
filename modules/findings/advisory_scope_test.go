package findings

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/pagetext"
)

// scopePage is one page of several CVEs, shaped like a page vendors write, with each CVE's own range sentences as the page's author meant
// them (own[cve]: the sentences stating that CVE's affected versions; a CVE with none states no range of its own).
type scopePage struct {
	name    string
	url     string
	html    string
	product string
	own     map[string][]string
}

// The shapes of pages that name many CVEs: a project's list of every flaw (one entry per CVE, an entry naming an earlier CVE it
// completes), a quarterly patch table (one row per CVE, on a page whose address carries the advisory's id), a browser's release notes
// (one line per CVE) and a distribution's notice (the CVE id after its text).
var scopePages = []scopePage{
	{
		name: "project list of every flaw", url: "https://httpd.example.org/security/vulnerabilities_24.html", product: "apache|http server",
		html: `<h1>Apache HTTP Server 2.4 vulnerabilities</h1>
<h1>Fixed in Apache HTTP Server 2.4.64</h1>
<dl><dt><h3>moderate: mod_ssl access control bypass with session resumption (CVE-2099-0101)</h3></dt>
<dd><p>Improper access control in mod_ssl allows a client to bypass trusted-client authentication.</p>
<p>This issue affects Apache HTTP Server: from 2.4.35 through 2.4.63.</p></dd>
<dt><h3>low: HTTP response splitting in core (CVE-2099-0102)</h3></dt>
<dd><p>Applications that set headers from untrusted input may be split.</p>
<p>This issue affects Apache HTTP Server: from 2.4.30 through 2.4.70.</p></dd></dl>
<h1>Fixed in Apache HTTP Server 2.4.51</h1>
<dl><dt><h3>critical: Path Traversal and Remote Code Execution in Apache HTTP Server 2.4.49 and 2.4.50 (incomplete fix of CVE-2099-0104) (CVE-2099-0103)</h3></dt>
<dd><p>It was found that the fix for CVE-2099-0104 in Apache HTTP Server 2.4.50 was insufficient. An attacker could map URLs to files outside the directories configured by Alias-like directives.</p>
<p>This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.</p></dd></dl>
<h1>Fixed in Apache HTTP Server 2.4.50</h1>
<dl><dt><h3>important: Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49 (CVE-2099-0104)</h3></dt>
<dd><p>A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2099-0103.</p></dd></dl>`,
		own: map[string][]string{
			"CVE-2099-0101": {"This issue affects Apache HTTP Server: from 2.4.35 through 2.4.63."},
			"CVE-2099-0102": {"This issue affects Apache HTTP Server: from 2.4.30 through 2.4.70."},
			"CVE-2099-0103": nil, "CVE-2099-0104": nil,
		},
	},
	{
		name: "quarterly patch table", url: "https://www.oracle.example/security-alerts/cpuoct2099.html", product: "oracle|mysql server",
		html: `<h1>Oracle Critical Patch Update Advisory - October 2099</h1>
<h2>Oracle MySQL Risk Matrix</h2>
<p>This Critical Patch Update contains 3 new security patches for Oracle MySQL. 2 of these vulnerabilities may be remotely exploitable without authentication.</p>
<table><tr><th>CVE#</th><th>Product</th><th>Component</th><th>Base Score</th><th>Supported Versions Affected</th></tr>
<tr><td>CVE-2099-0201</td><td>MySQL Server</td><td>Server: Optimizer</td><td>6.5</td><td>versions 8.0.0 through 8.0.39</td></tr>
<tr><td>CVE-2099-0202</td><td>MySQL Server</td><td>InnoDB</td><td>4.9</td><td>versions 8.4.0 through 8.4.2</td></tr>
<tr><td>CVE-2099-0203</td><td>MySQL Server</td><td>Server: DDL</td><td>4.4</td><td>versions 9.0.0 through 9.0.1</td></tr></table>`,
		own: map[string][]string{
			"CVE-2099-0201": {"versions 8.0.0 through 8.0.39"},
			"CVE-2099-0202": {"versions 8.4.0 through 8.4.2"},
			"CVE-2099-0203": {"versions 9.0.0 through 9.0.1"},
		},
	},
	{
		name: "browser release notes", url: "https://chromereleases.example/2099/10/stable-channel-update-for-desktop.html", product: "google|chrome",
		html: `<h1>Stable Channel Update for Desktop</h1>
<p>The Stable channel has been updated to Chrome 130.0.6723.91 for Windows, Mac and Linux.</p>
<p>This update includes 3 security fixes.</p>
<p>[$NA][1111] High CVE-2099-0301: Use after free in Blink. Reported by a researcher.</p>
<p>[$NA][1112] High CVE-2099-0302: Type Confusion in V8. Affects versions 120.0.0.0 through 130.0.6723.90.</p>
<p>[$NA][1113] Medium CVE-2099-0303: Inappropriate implementation in Extensions.</p>`,
		own: map[string][]string{
			"CVE-2099-0301": nil,
			"CVE-2099-0302": {"Affects versions 120.0.0.0 through 130.0.6723.90."},
			"CVE-2099-0303": nil,
		},
	},
	{
		name: "distribution notice", url: "https://distro.example/security/notices/USN-9999-1", product: "apache|http server",
		html: `<h1>USN-9999-1: Apache HTTP Server vulnerabilities</h1>
<h2>Details</h2>
<p>It was discovered that the Apache HTTP Server mod_proxy module incorrectly handled certain requests. This issue affects versions from 2.4.30 through 2.4.70. (CVE-2099-0401)</p>
<p>It was discovered that the Apache HTTP Server could be made to crash by a malformed header. (CVE-2099-0402)</p>`,
		own: map[string][]string{
			"CVE-2099-0401": {"This issue affects versions from 2.4.30 through 2.4.70."},
			"CVE-2099-0402": nil,
		},
	},
}

// fetched is the page as the box reads it (pagetext blocks, their text), marked the vendor's as a reference tagged vendor-advisory is.
func (sp scopePage) fetched() FetchedPage {
	blocks, title := pagetext.HTML(sp.html)
	return FetchedPage{URL: sp.url, Title: title, Status: "ok", Text: pagetext.Text(blocks), Blocks: blocks, Vendor: true}
}

// insideVersion is a version inside a range sentence's range ("from 2.4.30 through 2.4.70": 2.4.62), "" when the sentence has none.
func insideVersion(sentence string) string {
	rs := textRanges(sentence)
	if len(rs) == 0 {
		return ""
	}
	return rs[0].end // every range here includes its end
}

// isOwn says a quote is one of the CVE's own range sentences (or inside one), as the page's author meant it.
func (sp scopePage) isOwn(cve, quote string) bool {
	q := foldSpace(pagetext.DropLabels(quote))
	return slices.ContainsFunc(sp.own[cve], func(s string) bool { f := foldSpace(s); return strings.Contains(q, f) || strings.Contains(f, q) })
}

// The class test: on every page of several CVEs, for every CVE it names and every range sentence it holds, none of the three readers
// takes another CVE's sentence for this CVE's: the box's own reading of the advisory never says "affected" from it, the AI's reading of
// the line quoting it decides nothing, and a shared claim quoting it is not used. Each CVE's own sentence still decides.
func TestReadAdvisory_RangesOfAnotherCVEOnTheSamePageAreNeverRead(t *testing.T) {
	t.Parallel()
	wrong, decided := 0, 0
	for _, sp := range scopePages {
		page := sp.fetched()
		var sentencesWithRanges []string
		for _, s := range sentences(page.Text) {
			if insideVersion(s) != "" {
				sentencesWithRanges = append(sentencesWithRanges, s)
			}
		}
		if len(sentencesWithRanges) == 0 {
			t.Fatalf("%s: the page states no range: the fixture tests nothing", sp.name)
		}
		for cve := range sp.own {
			for _, s := range sentencesWithRanges {
				version := insideVersion(s)
				id := CheckID{Product: sp.product, Line: version, Version: version}
				own := sp.isOwn(cve, s)

				// the box's own reading of the advisory
				v, ok, _ := readAdvisory([]FetchedPage{page}, id, cve, nil)
				switch {
				case ok && v.verdict == VerdictAffected && !sp.isOwn(cve, v.quote):
					wrong++
					t.Errorf("%s: %s read affected at %s from another CVE's sentence %q", sp.name, cve, version, v.quote)
				case own && (!ok || v.verdict != VerdictAffected):
					t.Errorf("%s: %s not read affected at %s from its own sentence %q", sp.name, cve, version, s)
				case own:
					decided++
				}

				// the AI's reading of the line, quoting the sentence from the page
				pv := ProposeVerdict{Status: StatementAffected, Quote: s, Source: 1, Line: version}
				st := readingOfAnswer(cve, id, pv, []FetchedPage{page}, "", nil, ProposeAnswer{}, "system", time.Now())
				switch {
				case !own && st.Status != StatementUnsure:
					wrong++
					t.Errorf("%s: the AI's reading of %s quoting another CVE's sentence %q stands as %s", sp.name, cve, s, st.Status)
				case own && st.Status != StatementAffected:
					t.Errorf("%s: the AI's reading of %s quoting its own sentence %q is %s (%s)", sp.name, cve, s, st.Status, st.Reason)
				}

				// a shared claim quoting the sentence on the page
				claim := communityfeed.FeedClaim{Claim: communityfeed.Claim{Fact: communityfeed.Fact{CVE: cve,
					Product: communityfeed.Product{CPE: "cpe:2.3:a:" + strings.ReplaceAll(sp.product, "|", ":")}, Scheme: communityfeed.SchemeDotted,
					Status: communityfeed.StatusAffected, Scope: communityfeed.ScopeRange, Introduced: "0", LastAffected: version},
					URL: sp.url, Quote: s, QuoteCheck: communityfeed.QuoteLive, Model: "model", ResearchedAt: "2099-10-01"}, Contributors: 2}
				_, used := sharedClaimOf(cve, id, claim, CVERecordText{Refs: []RefLink{{URL: sp.url}}}, []FetchedPage{page}, "", nil, nil, time.Now())
				switch {
				case !own && used:
					wrong++
					t.Errorf("%s: a shared claim of %s quoting another CVE's sentence %q was used", sp.name, cve, s)
				case own && !used:
					t.Errorf("%s: a shared claim of %s quoting its own sentence %q was not used", sp.name, cve, s)
				}
			}
		}
	}
	if wrong != 0 || decided == 0 {
		t.Fatalf("%d readings took another CVE's range; %d own ranges decided", wrong, decided)
	}
}

// A page of several CVEs whose ranges all stand under other CVEs leaves this one undecided with its own reason, for the audit; the
// AI is asked instead (never "affected" from the page).
func TestReadAdvisory_OtherCVEsRangesAreTheReason(t *testing.T) {
	t.Parallel()
	page := scopePages[0].fetched()
	id := CheckID{Product: "apache|http server", Line: "2.4.62", Version: "2.4.62"}
	for _, cve := range []string{"CVE-2099-0103", "CVE-2099-0104"} {
		_, ok, why := readAdvisory([]FetchedPage{page}, id, cve, nil)
		if ok || why == nil || why.Reason != UndecidedOtherCVEsRanges || why.URL != page.URL || why.Text == "" {
			t.Errorf("%s: decided %v, undecided %+v; want %s with the page and its text", cve, ok, why, UndecidedOtherCVEsRanges)
		}
	}
}

// A sentence that names several CVEs states its range for each of them; a page about one CVE alone is read whole, its ranges in any
// sentence (TestReadAdvisory_TextRangesOnlyFromAPageAboutThisCVE).
func TestReadAdvisory_ASentenceNamingSeveralCVEsSpeaksForEach(t *testing.T) {
	t.Parallel()
	html := `<h1>Security bulletin</h1><p>CVE-2099-0501 and CVE-2099-0502 affect Example Server versions 3.0.0 through 3.2.4.</p>
<p>CVE-2099-0503 affects Example Server versions 4.0.0 through 4.0.9.</p>`
	blocks, _ := pagetext.HTML(html)
	page := FetchedPage{URL: "https://example.test/bulletin", Status: "ok", Text: pagetext.Text(blocks), Blocks: blocks}
	id := CheckID{Product: "example|example server", Line: "3.2", Version: "3.2.1"}
	for cve, want := range map[string]bool{"CVE-2099-0501": true, "CVE-2099-0502": true, "CVE-2099-0503": false} {
		v, ok, _ := readAdvisory([]FetchedPage{page}, id, cve, nil)
		if got := ok && v.verdict == VerdictAffected; got != want {
			t.Errorf("%s at 3.2.1: affected %v, want %v (quote %q)", cve, got, want, v.quote)
		}
	}
}

// The shapes around the rule: a bulletin of several CVEs stating its affected versions once (in a section under no CVE) speaks for each
// of them, to the box and to the AI; a page about one CVE that mentions another is still read whole; a sentence naming this CVE inside
// another CVE's entry is that entry's; a list entry's label carries its own "Affects" line after a few paragraphs.
func TestReadAdvisory_SharedTextAndOtherEntries(t *testing.T) {
	t.Parallel()
	page := func(html string) FetchedPage {
		blocks, _ := pagetext.HTML(html)
		return FetchedPage{URL: "https://vendor.example/advisory", Status: "ok", Text: pagetext.Text(blocks), Blocks: blocks, Vendor: true}
	}
	id := CheckID{Product: "example|example server", Line: "3.2", Version: "3.2.1"}
	for _, tc := range []struct {
		name, html, cve, quote string
		affected, quoteHolds   bool
	}{
		{name: "bulletin with one affected section", cve: "CVE-2099-1001", affected: true, quoteHolds: true,
			quote: "These issues affect Example Server versions 3.0.0 through 3.2.4.",
			html: `<h1>Security bulletin: Example Server: multiple vulnerabilities</h1><h2>Problem</h2>
<table><tr><th>CVE</th><th>Summary</th></tr><tr><td>CVE-2099-1001</td><td>Path traversal in the web UI</td></tr>
<tr><td>CVE-2099-1002</td><td>Missing authentication in the API</td></tr></table>
<h2>Affected products</h2><p>These issues affect Example Server versions 3.0.0 through 3.2.4.</p>`},
		{name: "bulletin naming its CVEs in prose", cve: "CVE-2099-1102", quoteHolds: true,
			quote: "Example Server 3.2 before 3.2.5",
			html: `<h1>Example Server security bulletin</h1><p>Vulnerabilities have been discovered in Example Server; they are tracked as CVE-2099-1101 and CVE-2099-1102.</p>
<h2>Affected versions</h2><ul><li>Example Server 3.2 before 3.2.5</li><li>Example Server 3.1 before 3.1.9</li></ul>`},
		{name: "one CVE's page mentioning another", cve: "CVE-2099-1201", affected: true, quoteHolds: true,
			quote: "This issue affects Example Server versions 3.0.0 through 3.2.4.",
			html: `<h1>CVE-2099-1201: request smuggling</h1><p>This issue is a variant of CVE-2099-1200.</p>
<p>This issue affects Example Server versions 3.0.0 through 3.2.4.</p>`},
		{name: "this CVE named in another CVE's entry", cve: "CVE-2099-1301",
			quote: "The fix for CVE-2099-1301 was incomplete, and this issue affects Example Server versions 3.0.0 through 3.2.4.",
			html: `<h1>Example Server vulnerabilities</h1><h2>CVE-2099-1302</h2>
<p>The fix for CVE-2099-1301 was incomplete, and this issue affects Example Server versions 3.0.0 through 3.2.4.</p>
<h2>CVE-2099-1301</h2><p>A flaw in the parser affects Example Server versions 3.0.0 through 3.1.9.</p>`},
		{name: "label entries with their text after", cve: "CVE-2099-1401", affected: true, quoteHolds: true,
			quote: "Affects: Example Server versions 3.0.0 to 3.2.4",
			html: `<h1>Fixed in Example Server 3.2.5</h1><p><strong>Important: request smuggling</strong> CVE-2099-1401</p>
<p>A client could smuggle a request past the proxy.</p><p>This was reported to the security team on 1 May.</p>
<p>The issue was made public on 2 June.</p><p>A second paragraph of the description.</p>
<p>Affects: Example Server versions 3.0.0 to 3.2.4</p>
<p><strong>Low: denial of service</strong> CVE-2099-1402</p><p>Affects: Example Server versions 2.0.0 to 2.9.9</p>`},
		{name: "a label does not carry the next entry", cve: "CVE-2099-1402",
			quote: "Affects: Example Server versions 3.0.0 to 3.2.4",
			html: `<h1>Fixed in Example Server 3.2.5</h1><p><strong>Important: request smuggling</strong> CVE-2099-1401</p>
<p>Affects: Example Server versions 3.0.0 to 3.2.4</p>
<p><strong>Low: denial of service</strong> CVE-2099-1402</p><p>Affects: Example Server versions 2.0.0 to 2.9.9</p>`},
		{name: "a mention inside another label's entry", cve: "CVE-2099-1501",
			quote: "The fix for CVE-2099-1501 was incomplete; this issue affects Example Server versions 3.0.0 through 3.2.4.",
			html: `<h1>Fixed in Example Server 3.3.0</h1><p><strong>Important: request smuggling</strong> CVE-2099-1502</p>
<p>The fix for CVE-2099-1501 was incomplete; this issue affects Example Server versions 3.0.0 through 3.2.4.</p>
<p><strong>Low: parser flaw</strong> CVE-2099-1501</p><p>A flaw affects Example Server versions 3.0.0 through 3.1.9.</p>`},
		{name: "a short mention does not open an entry", cve: "CVE-2099-1601",
			quote: "This issue affects Example Server versions 3.0.0 through 3.2.4.",
			html: `<h1>Fixed in Example Server 3.3.0</h1><p><strong>Important: request smuggling</strong> CVE-2099-1602</p>
<p>A follow-up to CVE-2099-1601.</p><p>This issue affects Example Server versions 3.0.0 through 3.2.4.</p>
<p><strong>Low: parser flaw</strong> CVE-2099-1601</p><p>A flaw affects Example Server versions 3.0.0 through 3.1.9.</p>`},
		{name: "the owner of that entry keeps it", cve: "CVE-2099-1602", affected: true, quoteHolds: true,
			quote: "This issue affects Example Server versions 3.0.0 through 3.2.4.",
			html: `<h1>Fixed in Example Server 3.3.0</h1><p><strong>Important: request smuggling</strong> CVE-2099-1602</p>
<p>A follow-up to CVE-2099-1601.</p><p>This issue affects Example Server versions 3.0.0 through 3.2.4.</p>
<p><strong>Low: parser flaw</strong> CVE-2099-1601</p><p>A flaw affects Example Server versions 3.0.0 through 3.1.9.</p>`},
		{name: "another CVE's paragraph under this CVE's heading", cve: "CVE-2099-1701",
			quote: "CVE-2099-1702, a different flaw, affects Example Server versions 3.0.0 through 3.2.4.",
			html: `<h1>CVE-2099-1701: request smuggling</h1><p>This issue affects Example Server versions 3.0.0 through 3.1.9.</p>
<h2>Related issues</h2><p>CVE-2099-1702, a different flaw, affects Example Server versions 3.0.0 through 3.2.4.</p>`},
		{name: "a notice's paragraph ending with another CVE", cve: "CVE-2099-1801",
			quote: "This issue affects versions from 3.0.0 through 3.2.4.",
			html: `<h1>Notice: Example Server vulnerabilities</h1>
<p>It was discovered that the fix for CVE-2099-1801 was incomplete. This issue affects versions from 3.0.0 through 3.2.4. (CVE-2099-1802)</p>
<p>It was discovered that the parser could crash. This issue affects versions from 3.0.0 through 3.1.9. (CVE-2099-1801)</p>`},
		{name: "an entry longer than a label carries", cve: "CVE-2099-1902",
			quote: "Affects: Example Server versions 3.0.0 to 3.2.4",
			html: `<h1>Fixed in Example Server 3.3.0</h1><p><strong>Important: request smuggling</strong> CVE-2099-1901</p><p>` + strings.Repeat("A request could be smuggled past the proxy in some configurations. ", 320) + `</p>
<p>Affects: Example Server versions 3.0.0 to 3.2.4</p><p><strong>Low: parser flaw</strong> CVE-2099-1902</p><p>No version is affected by default.</p>`},
		{name: "a list of labels then the affected versions under a title", cve: "CVE-2099-2001", affected: true, quoteHolds: true,
			quote: "Example Server versions 3.0.0 through 3.2.4 are affected.",
			html: `<h1>Example Server security bulletin</h1><ul><li>CVE-2099-2001: Sensitive information disclosure</li><li>CVE-2099-2002: Denial of service</li></ul>
<p><strong>Affected versions</strong></p><p>Example Server versions 3.0.0 through 3.2.4 are affected.</p>`},
		{name: "a page stating ranges per CVE does not lend its shared text", cve: "CVE-2099-2101", quoteHolds: true,
			quote: "Releases from 3.0.0 through 3.2.4 received security fixes this year.",
			html: `<h1>Example Server security fixes</h1><p>Releases from 3.0.0 through 3.2.4 received security fixes this year.</p>
<p>CVE-2099-2101: denial of service in the cache.</p><p>CVE-2099-2102: request smuggling. Affects Example Server versions 2.0.0 through 2.9.9.</p>`},
	} {
		p := page(tc.html)
		v, ok, _ := readAdvisory([]FetchedPage{p}, id, tc.cve, nil)
		if got := ok && v.verdict == VerdictAffected; got != tc.affected {
			t.Errorf("%s: %s affected %v, want %v (quote %q)", tc.name, tc.cve, got, tc.affected, v.quote)
		}
		pv := ProposeVerdict{Status: StatementAffected, Quote: tc.quote, Source: 1, Line: "3.2"}
		st := readingOfAnswer(tc.cve, id, pv, []FetchedPage{p}, "", nil, ProposeAnswer{}, "system", time.Now())
		if holds := st.Status == StatementAffected; holds != tc.quoteHolds {
			t.Errorf("%s: the AI's quote of %s stands %v, want %v (%s)", tc.name, tc.cve, holds, tc.quoteHolds, st.Reason)
		}
	}
}
