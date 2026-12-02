package main

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
)

// Everything from a submission or a page reaches the summary (a pull request body) as plain text: no table cell break, HTML tag,
// link, image, code span, emphasis, mention or issue reference survives.
func TestSummary_EscapesUntrustedText(t *testing.T) {
	t.Parallel()
	evil := "x | y <img src=x onerror=alert(1)> [click](https://evil.example) ![i](https://evil.example/i.png) `code` **b** _i_ @maintainer #12 \\ <!-- c --> &amp;\n## heading"
	got := md(evil, 1000)
	for _, bad := range []string{"|", "<", ">", "[", "]", "(", ")", "`", "*", "_", "\\", "\n", "&amp;", "!", "https://", "@maintainer", " #12"} {
		if strings.Contains(got, bad) {
			t.Errorf("md kept %q: %s", bad, got)
		}
	}
	if !strings.Contains(got, "&#64;&#8288;maintainer") || !strings.Contains(got, "&#35;&#8288;12") {
		t.Errorf("a mention or an issue reference is not broken: %s", got)
	}
	if n := md(strings.Repeat("a", 500), 100); len([]rune(n)) != 100 {
		t.Errorf("not clipped: %d", len([]rune(n)))
	}

	it := affectedItem()
	it.Quote = "Fixed in 4.3.30 | see <script>alert(1)</script> @someone"
	it.URL = "https://evil.example/a_b?(x)=[y]"
	sub := submitted{Claim: it, file: "2026/11/28/<b>name</b>.json"}
	rep := &report{
		added:    []entry{{claim: communityfeed.FeedClaim{Claim: it, Contributors: 1}, why: "a checked quote", namesCVE: "yes"}},
		notFound: []notFound{{claim: sub, where: "not on the page"}},
		failed:   []failedPage{{url: it.URL, note: "the site answered 500 <b>", claims: 1}},
		subs:     submissions{rejected: []rejection{{file: "x|y.json", index: -1, reason: "unknown field \"<i>\""}}},
	}
	out := summaryMarkdown(rep)
	for _, bad := range []string{"<script>", "<b>", "<i>", "@someone", "x|y", "https://evil", "a_b", "[y]"} {
		if strings.Contains(out, bad) {
			t.Errorf("the summary kept %q", bad)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "| ") && strings.Count(line, "|") != strings.Count(firstHeader(out, line), "|") {
			t.Errorf("a row has extra cells: %s", line)
		}
	}
}

// firstHeader is the header row of the table row's table (the nearest line above it that starts a table).
func firstHeader(out, row string) string {
	lines := strings.Split(out, "\n")
	header := ""
	for _, l := range lines {
		if strings.HasPrefix(l, "| ") && header == "" {
			header = l
		}
		if !strings.HasPrefix(l, "|") {
			header = ""
		}
		if l == row {
			return header
		}
	}
	return row
}

// The workflow keeps the first 60,000 bytes of the summary: a run with many new claims must still show, within them, every section
// (conflicts, held claims, what failed); claims are listed by CVE, then product, and within a product the unaffected claims first,
// the ones a reviewer must open.
func TestSummary_FitsAndPutsWhatNeedsALookFirst(t *testing.T) {
	t.Parallel()
	rep := &report{newVersion: "2026.11.29.1"}
	for i := range 90 {
		it := affectedItem()
		it.CVE = "CVE-2014-" + itoa(1000+i)
		it.Quote = strings.Repeat("(x); ", 60)
		rep.added = append(rep.added, entry{claim: communityfeed.FeedClaim{Claim: it, Contributors: 1}, why: "a checked quote", namesCVE: "yes"})
	}
	neg := testItem()
	neg.CVE = "CVE-2014-1000"
	neg.URL = "https://late.example.org/a"
	rep.added = append(rep.added, entry{claim: communityfeed.FeedClaim{Claim: neg, Contributors: 2}, why: "2 boxes agree", namesCVE: "no", both: true})
	rep.conflicts = []conflict{{cve: "CVE-2014-7777", product: "cpe:2.3:a:gnu:bash", what: "unaffected range 4.3p30 and later",
		sides: []entry{{claim: communityfeed.FeedClaim{Claim: neg, Contributors: 1}, why: "submitted"}}}}
	rep.held = []entry{{claim: communityfeed.FeedClaim{Claim: neg, Contributors: 1}, why: "held"}}
	out := summaryMarkdown(rep)
	if len(out) > maxSummaryBytes {
		t.Fatalf("summary is %d bytes, over %d", len(out), maxSummaryBytes)
	}
	for _, want := range []string{"## Held back: conflicts", "CVE-2014-7777", "## Held back: needs a second box or the vendor's page", "## Rejected files and claims", "more not shown"} {
		if !strings.Contains(out, want) {
			t.Errorf("the summary lacks %q", want)
		}
	}
	news := out[strings.Index(out, "## New claims"):]
	if i, j := strings.Index(news, "unaffected range"), strings.Index(news, "affected range 0"); i < 0 || j < 0 || i > j {
		t.Errorf("the unaffected claim is not listed first within its product (%d, %d)", i, j)
	}
	if !strings.Contains(news, "**yes**") {
		t.Error("the product with both statuses is not flagged")
	}
}
