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
	sub := submitted{Item: it, file: "2026/11/28/<b>name</b>.json"}
	rep := &report{
		added:    []entry{{item: communityfeed.FeedItem{Item: it, Contributors: 1}, why: "a checked quote", namesCVE: "yes"}},
		notFound: []notFound{{item: sub, where: "not on the page"}},
		failed:   []failedPage{{url: it.URL, note: "the site answered 500 <b>", items: 1}},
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
