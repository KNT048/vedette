package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/advisoryfacts"
	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/openjdkfacts"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/mitigation"
)

func st(cve, product, affected, fixed, status, quote string) readStatement {
	return readStatement{CVE: cve, Product: product, Affected: affected, Fixed: fixed, Status: status, Quote: quote}
}

// writeReading saves a reading of the page's current text.
func writeReading(t *testing.T, dir, source, id string, stmts ...readStatement) {
	t.Helper()
	m := mustMeta(t, filepath.Join(dir, source, id+".meta.json"))
	if stmts == nil {
		stmts = []readStatement{}
	}
	rd := pageReading{SHA256: m.SHA256, Model: brModel, ReadAt: "2026-12-19T09:00:00Z", Tokens: readingTokens{Input: 1000, Output: 100}, USD: 0.00015, Statements: stmts}
	if err := saveReading(dir, savedPage{source: source, id: id}, rd); err != nil {
		t.Fatal(err)
	}
}

// rosKey is the catalogue key of RouterOS.
var rosKey = productid.Key("MikroTik", "RouterOS")

// The page of CVE-2026-90016: a sentence that names the CVE and another release, one that names the fixed release, and one that
// names both (with a "|" a table cell must escape).
const quotePage = "CVE-2026-90016\nA cross-site scripting (XSS) flaw in the example hotspot, CVE-2026-90016, affects versions below 7.19.2. " +
	"Users are advised to upgrade to RouterOS 7.20 or any later version.\nCVE-2026-90016 is fixed in 7.20 | see the table.\n"

// bulletinsDir is a made-up directory of saved pages and readings: notices and a changelog, with statements the aggregate keeps and
// statements it must not.
func bulletinsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	n := "mikrotik-notices"
	savedText(t, dir, n, "cve-2026-90011", "2026-11-03", noticeText)
	writeReading(t, dir, n, "cve-2026-90011",
		st("CVE-2026-90011", "v7 stable", "", "7.25.1", stFixed, "v7 stable - fixed, since 7.25.1"),
		st("cve-2026-90011", "v7 long-term", "", "since 7.24.6", stAffected, "v7 long-term - fixed, since 7.24.6"),
		st("CVE-2026-90011", "RouterOS", "", "7.26beta5", stFixed, "made up"),
		st("CVE-2026-90011", "RouterOS", "", "7.25.9", stFixed, "made up"),
		st("CVE-2026-90011", "RouterOS", "", "7.25.1", stAffected, "made up"),
		st("CVE-2026-90077", "RouterOS", "", "7.25.1", stFixed, "made up"),
		st("CVE-2026-90011", "v6", "", "", stNotAffected, "v6 - not affected"),
		st("CVE-2026-90011", "Example tool", "", "7.25.1", stFixed, "made up"))
	savedText(t, dir, n, "cve-2026-90013", "2026-11-04", "CVE-2026-90013\nProduct: RouterOS\nAffected: 7.20 - 7.25\nFixed in 7.25.1 (stable) and 7.24.6 (long-term).\n")
	writeReading(t, dir, n, "cve-2026-90013",
		st("CVE-2026-90013", "RouterOS", "7.20 - 7.25", "7.25.1", stAffected, "Fixed in 7.25.1 (stable) and 7.24.6 (long-term)."),
		st("CVE-2026-90013", "RouterOS", "", "7.24.6", stAffected, "Fixed in 7.25.1 (stable) and 7.24.6 (long-term)."))
	savedText(t, dir, n, "cve-2026-90014", "2026-11-05", "CVE-2026-90014\nProduct: RouterOS\nAffected: 7.25.1 - 7.25.2\nFixed in 7.25.3.\n")
	writeReading(t, dir, n, "cve-2026-90014", st("CVE-2026-90014", "RouterOS", "7.25.1 - 7.25.2", "7.25.3", stAffected, "Fixed in 7.25.3."))
	savedText(t, dir, n, "cve-2026-90016", "2026-11-08", quotePage)
	writeReading(t, dir, n, "cve-2026-90016",
		st("CVE-2026-90016", "RouterOS", "", "7.20", stAffected, "A cross-site scripting (XSS) flaw in the example hotspot, CVE-2026-90016, affects versions below 7.19.2."))
	savedText(t, dir, n, "example-tool", "2026-11-02", "Example tool notice\nThe example management tool 4.0.1 for RouterOS fixes CVE-2026-90012.\n")
	writeReading(t, dir, n, "example-tool", st("CVE-2026-90012", "RouterOS", "", "4.0.1", stFixed, "made up"))
	savedText(t, dir, n, "no-cve", "2026-11-06", "A notice that names no CVE.\n")
	savedText(t, dir, n, "unread", "2026-11-07", "CVE-2026-90015 fixed in 7.25.3\n")

	c := "mikrotik-changelog"
	savedText(t, dir, c, "7.25.3", "2026-12-07", "What's new in 7.25.3 (2026-12-07):\n*) system - improve security measures (includes CVE-2026-90031, CVE-2026-90032);\n*) console - fix print (introduced in v7.24);\n")
	writeReading(t, dir, c, "7.25.3",
		st("CVE-2026-90031", "RouterOS", "", "7.25.3", stFixed, "*) system - improve security measures (includes CVE-2026-90031, CVE-2026-90032);"),
		st("CVE-2026-90032", "RouterOS", "", "7.24", stFixed, "made up"))
	return dir
}

func kevFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kev.json")
	data := `{"catalogVersion": "2026.12.19", "vulnerabilities": [{"cveID": "CVE-2026-90031", "vendorProject": "MikroTik", "product": "RouterOS", "dateAdded": "2026-12-01"}]}`
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func readFacts(t *testing.T, path string) bulletinfacts.Facts {
	t.Helper()
	f, err := bulletinfacts.Parse([]byte(mustRead(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func factLine(f bulletinfacts.Fact) string {
	s := f.CVE + " " + f.Product + " " + f.Fixed + " " + f.Source
	if f.From != "" {
		s += " from " + f.From
	}
	return s
}

func TestBulletinsAggregateKeepsOnlyWhatThePageStates(t *testing.T) {
	t.Parallel()
	dir := bulletinsDir(t)
	srcPath := bfSources(t, "https://vendor.example")
	outDir := t.TempDir()
	run := bulletinsRun{sources: srcPath, dir: dir, out: filepath.Join(outDir, "bulletins.json"), summary: filepath.Join(outDir, "summary.md"), kev: kevFile(t)}
	day := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	var stdout, stderr bytes.Buffer
	if err := runBulletins(run, day, &stdout, &stderr); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	f := readFacts(t, run.out)
	var got []string
	for _, x := range f.Facts {
		got = append(got, factLine(x))
	}
	want := []string{
		"CVE-2026-90011 " + rosKey + " 7.24.6 mikrotik-notices",
		"CVE-2026-90011 " + rosKey + " 7.25.1 mikrotik-notices", // stated twice: one fact
		"CVE-2026-90013 " + rosKey + " 7.24.6 mikrotik-notices",
		"CVE-2026-90013 " + rosKey + " 7.25.1 mikrotik-notices", // 7.20 - 7.25 reaches over the long-term line's fix: no first affected release
		"CVE-2026-90014 " + rosKey + " 7.25.3 mikrotik-notices from 7.25.1",
		"CVE-2026-90016 " + rosKey + " 7.20 mikrotik-notices",
		"CVE-2026-90031 " + rosKey + " 7.25.3 mikrotik-changelog",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("facts:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if f.Version != "2026.12.19.1" || f.Facts[0].URL != "https://vendor.example/mikrotik-notices/cve-2026-90011" || f.Facts[0].Date != "2026-11-03" {
		t.Fatalf("file %+v", f.Facts[0])
	}
	sum := mustRead(t, run.summary)
	newRows := "| Vendor | Product | CVE | KEV | Fixed in | Quote | Page |\n|---|---|---|---|---|---|---|\n" +
		// the KEV row first; the changelog's header (its release) with the line that names the CVE, as the page writes them
		"| MikroTik | MikroTik RouterOS | CVE-2026-90031 | **yes** | 7.25.3 | What's new in 7.25.3 (2026-12-07): … *) system - improve security measures (includes CVE-2026-90031, CVE-2026-90032); | vendor.example/mikrotik-changelog/7.25.3 |\n" +
		// one row per CVE, its fixed releases in release order, the shorter of two sentences that each name one
		"| MikroTik | MikroTik RouterOS | CVE-2026-90011 | no | 7.24.6, 7.25.1 | CVE-2026-90011 … v7 stable - fixed, since 7.25.1 | vendor.example/mikrotik-notices/cve-2026-90011 |\n" +
		// the sentence that names both
		"| MikroTik | MikroTik RouterOS | CVE-2026-90013 | no | 7.24.6, 7.25.1 | CVE-2026-90013 … Fixed in 7.25.1 (stable) and 7.24.6 (long-term). | vendor.example/mikrotik-notices/cve-2026-90013 |\n" +
		"| MikroTik | MikroTik RouterOS | CVE-2026-90014 | no | 7.25.3 (from 7.25.1) | CVE-2026-90014 … Fixed in 7.25.3. | vendor.example/mikrotik-notices/cve-2026-90014 |\n" +
		// not the reader's quote, which names another release: the line that names the CVE and the fixed release, "|" escaped
		"| MikroTik | MikroTik RouterOS | CVE-2026-90016 | no | 7.20 | CVE-2026-90016 is fixed in 7.20 \\| see the table. | vendor.example/mikrotik-notices/cve-2026-90016 |\n"
	for _, w := range []string{
		"Version 2026.12.19.1, after none: 7 new, 0 changed and 0 withdrawn facts, 7 in all.",
		newRows,
		"Pages: 8 saved, 6 read, 1 waiting for a reading, 1 name no CVE. Statements: 15 read, 7 facts (0 kept from pages waiting for a reading, 1 first affected releases left out), 7 not shipped.",
		"7 statements: a changelog fixes in its own release only: 1; not a product of this source: 1; not affected: only affected releases with a fix are shipped: 1; " +
			"the CVE id is not on the page: 1; the fixed release is not a release of the product: 1; the fixed release is not on the page: 1; the fixed release is of a major release the product does not have: 1.",
		"## Pages waiting for a reading\n\n- vendor.example/mikrotik-notices/unread\n",
	} {
		if !strings.Contains(sum, w) {
			t.Errorf("the summary lacks %q\n%s", w, sum)
		}
	}
	if strings.Contains(sum, "&#") {
		t.Error("the summary holds character references")
	}
	if !strings.Contains(stdout.String(), "7 facts (7 new, 0 changed, 0 withdrawn") {
		t.Fatalf("stdout %s", stdout.String())
	}

	// the same directory again: the same facts, the version kept, the file not rewritten
	before := mustRead(t, run.out)
	stdout.Reset()
	if err := runBulletins(run, day.Add(time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if mustRead(t, run.out) != before || !strings.Contains(mustRead(t, run.summary), "The facts are unchanged (version 2026.12.19.1, 7 facts).") {
		t.Fatalf("second run rewrote the file:\n%s", stdout.String())
	}

	// a reading that names another fix in the same line changes its fact; a page no longer saved withdraws its facts
	writeReading(t, dir, "mikrotik-notices", "cve-2026-90014", st("CVE-2026-90014", "RouterOS", "", "7.25.2", stAffected, "Affected: 7.25.1 - 7.25.2"))
	for _, ext := range []string{".meta.json", ".txt", ".reading.json"} {
		if err := os.Remove(filepath.Join(dir, "mikrotik-changelog", "7.25.3"+ext)); err != nil {
			t.Fatal(err)
		}
	}
	if err := runBulletins(run, day.Add(time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	sum = mustRead(t, run.summary)
	if f := readFacts(t, run.out); f.Version != "2026.12.19.2" || len(f.Facts) != 6 ||
		!strings.Contains(sum, "| MikroTik | MikroTik RouterOS | CVE-2026-90014 | no | 7.25.3 (from 7.25.1) | 7.25.2 | CVE-2026-90014 … Affected: 7.25.1 - 7.25.2 | vendor.example/mikrotik-notices/cve-2026-90014 |") ||
		!strings.Contains(sum, "## Withdrawn\n\nThe page no longer states these") || !strings.Contains(sum, "| MikroTik | MikroTik RouterOS | CVE-2026-90031 | **yes** | 7.25.3 | vendor.example/mikrotik-changelog/7.25.3 |") {
		t.Fatalf("third run: %+v\n%s", f, sum)
	}

	// a page whose text changed and waits for a reading keeps its facts until it is read
	savedText(t, dir, "mikrotik-notices", "cve-2026-90013", "2026-11-04", "CVE-2026-90013\nProduct: RouterOS\nAffected: 7.20 - 7.25\nFixed in 7.25.1 (stable) and 7.24.6 (long-term), as of today.\n")
	stdout.Reset()
	if err := runBulletins(run, day.Add(2*time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if f := readFacts(t, run.out); f.Version != "2026.12.19.2" || len(f.Facts) != 6 || !strings.Contains(stdout.String(), "2 kept from pages not read again") {
		t.Fatalf("fourth run: %+v\n%s", f, stdout.String())
	}

	// a text that is not the one its meta records writes no facts file
	if err := os.WriteFile(filepath.Join(dir, "mikrotik-notices", "cve-2026-90014.txt"), []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before = mustRead(t, run.out)
	stderr.Reset()
	if err := runBulletins(run, day.Add(3*time.Hour), &stdout, &stderr); !errors.Is(err, errBulletins) || !strings.Contains(stderr.String(), "cve-2026-90014.meta.json: its text is not the one its meta records") {
		t.Fatalf("err %v\n%s", err, stderr.String())
	}
	if mustRead(t, run.out) != before {
		t.Fatal("the facts file changed after an error")
	}
}

func TestReviewQuoteNamesTheShippedRelease(t *testing.T) {
	t.Parallel()
	const u, u2 = "https://vendor.example/a", "https://vendor.example/b"
	fact := func(url, fixed string) bulletinfacts.Fact {
		return bulletinfacts.Fact{Source: "s", URL: url, Date: "2026-01-01", CVE: "CVE-2026-90016", Product: rosKey, Fixed: fixed}
	}
	long := "RouterOS " + strings.Repeat("is an example of a long sentence ", 8) + "and the fix is in 7.20 for everyone " + strings.Repeat("who reads on ", 10) + "here."
	for name, c := range map[string]struct {
		texts  map[string]string
		facts  []bulletinfacts.Fact
		reader string
		want   bQuote
	}{
		"fixed and CVE before fixed only": {map[string]string{u: quotePage}, []bulletinfacts.Fact{fact(u, "7.20")}, "",
			bQuote{"CVE-2026-90016 is fixed in 7.20 | see the table.", u, 1}},
		"a sentence of the fixed release, not the reader's": {map[string]string{u: "CVE-2026-90016 affects versions below 7.19.2. Users are advised to upgrade to RouterOS 7.20 or any later version."},
			[]bulletinfacts.Fact{fact(u, "7.20")}, "CVE-2026-90016 affects versions below 7.19.2.",
			bQuote{"CVE-2026-90016 affects versions below 7.19.2. … Users are advised to upgrade to RouterOS 7.20 or any later version.", u, 1}},
		"not inside a longer release": {map[string]string{u: "Fixed in 7.20.1.\nCVE-2026-90016: upgrade to 7.20."}, []bulletinfacts.Fact{fact(u, "7.20")}, "",
			bQuote{"CVE-2026-90016: upgrade to 7.20.", u, 1}},
		"the most releases": {map[string]string{u: "CVE-2026-90016 is fixed in 7.24.2.\nFixed in 7.24.2, 7.23.4 and 6.49.21."},
			[]bulletinfacts.Fact{fact(u, "7.24.2"), fact(u, "7.23.4"), fact(u, "6.49.21")}, "", bQuote{"CVE-2026-90016 is fixed in 7.24.2. … Fixed in 7.24.2, 7.23.4 and 6.49.21.", u, 1}},
		"two pages": {map[string]string{u: "x 7.24.7 y", u2: "*) system - improve stability (includes CVE-2026-90016);\nWhat's new in 7.25.2:"},
			[]bulletinfacts.Fact{fact(u, "7.24.7"), fact(u2, "7.25.2")}, "", bQuote{"x 7.24.7 y", u, 2}},
		"no sentence: the reader's quote": {map[string]string{}, []bulletinfacts.Fact{fact(u, "7.20")}, "the reader's words", bQuote{"the reader's words", u, 1}},
		"a long sentence cut around the release": {map[string]string{u: long}, []bulletinfacts.Fact{fact(u, "7.20")}, "",
			bQuote{around(long, "7.20"), u, 1}},
	} {
		r := &bReport{texts: c.texts, quotes: map[bulletinfacts.Fact]string{}}
		if c.reader != "" {
			r.quotes[quoteKey(c.facts[0])] = c.reader
		}
		if got := r.quoteFor(c.facts); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	cut := around(long, "7.20")
	if n := len([]rune(cut)); n > bQuoteRunes || !strings.Contains(cut, "7.20") || !strings.HasPrefix(cut, "…") || !strings.HasSuffix(cut, "…") {
		t.Fatalf("cut %d runes: %q", n, cut)
	}
}

func TestReviewCellsKeepTheTextReadable(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"*) system - improve stability (includes CVE-2026-1);": "*) system - improve stability (includes CVE-2026-1);",
		`a \| b`:                          `a \\\| b`,
		"a | b\nc":                        `a \| b c`,
		"bell\x07 and \x1b[31mred\x1b[0m": "bell and [31mred [0m",
		"right\u202eto left":              "right to left",
	} {
		if got := cell(in, 160); got != want {
			t.Errorf("cell(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cell(strings.Repeat("x", 200), 10); got != "xxxxxxxxx…" {
		t.Fatalf("clip %q", got)
	}
	r := &bReport{vendors: map[string]string{}, quotes: map[bulletinfacts.Fact]string{}, texts: map[string]string{}}
	for i := range 25 {
		r.unread = append(r.unread, bUnread{vendor: "MikroTik", url: "https://vendor.example/p", cve: "CVE-2026-9" + strings.Repeat("0", 3) + string(rune('0'+i%10)), why: "made up"})
	}
	if sum := bulletinsSummary(r); !strings.Contains(sum, "25 statements: made up: 25.") || !strings.Contains(sum, "\nAnd 5 more.\n") || strings.Count(sum, "| MikroTik | CVE-") != 20 {
		t.Fatalf("not shipped:\n%s", sum)
	}
}

func TestBulletinsAggregateCommandLine(t *testing.T) {
	t.Parallel()
	dir := bulletinsDir(t)
	srcPath := bfSources(t, "https://vendor.example")
	outDir := t.TempDir()
	a := newAggregator()
	a.now = func() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) }
	var stdout, stderr bytes.Buffer
	args := []string{"aggregate", "--bulletins-dir", dir, "--bulletins-sources", srcPath, "--bulletins-out", filepath.Join(outDir, "b.json"),
		"--bulletins-summary", filepath.Join(outDir, "b.md")}
	if err := run(t.Context(), args, &stdout, &stderr, a); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	if f := readFacts(t, filepath.Join(outDir, "b.json")); len(f.Facts) != 7 || !strings.Contains(mustRead(t, filepath.Join(outDir, "b.md")), "| not read |") {
		t.Fatalf("facts %d", len(f.Facts))
	}
	for _, bad := range [][]string{
		{"aggregate", "--bulletins-dir", dir, "--bulletins-sources", srcPath, "--bulletins-out", "x.json"},
		{"aggregate", "--bulletins-dir", dir, "--bulletins-sources", srcPath, "--bulletins-summary", "x.md"},
		{"aggregate", "--openjdk-dir", dir, "--openjdk-out", "x.json", "--kev", "k.json"},
		{"bulletins-fetch"},
		{"bulletins-read", "--cap-usd", "1"},
		{"bulletins-fetch", "--sources", srcPath, "--dir", dir, "--max-pages", "0"},
		{"bulletins-fetch", "--sources", srcPath, "--dir", dir, "--refresh-days", "3"},
	} {
		if err := run(t.Context(), bad, &stdout, &stderr, a); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// builtIn is a source of the sources built into the tool.
func builtIn(t *testing.T, id string) bulletinSource {
	t.Helper()
	srcs, err := loadBulletinSources("")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range srcs {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no source %s", id)
	return bulletinSource{}
}

func TestJudgeStatementRules(t *testing.T) {
	t.Parallel()
	notices, changelog := builtIn(t, "mikrotik-notices"), builtIn(t, "mikrotik-changelog")
	page := func(id, text string) savedPage {
		return savedPage{source: "x", id: id, meta: pageMeta{URL: "https://vendor.example/" + id, Date: "2026-12-01"}, text: text}
	}
	for name, c := range map[string]struct {
		src            bulletinSource
		page           savedPage
		stmt           readStatement
		why, from, fix string
	}{
		"a release continued by .x is not on the page": {notices, page("a", "RouterOS: all 7.25.x releases are affected by CVE-2026-90020; fixed in 7.26.2."),
			st("CVE-2026-90020", "RouterOS", "", "7.25", stAffected, "q"), "the fixed release is not on the page", "", ""},
		"the release that is on it": {notices, page("a", "RouterOS: all 7.25.x releases are affected by CVE-2026-90020; fixed in 7.26.2."),
			st("CVE-2026-90020", "RouterOS", "", "7.26.2", stAffected, "q"), "", "", "7.26.2"},
		"a notice that does not name the product": {notices, page("b", "The example boot loader 7.19 fixes CVE-2026-90021."),
			st("CVE-2026-90021", "RouterOS", "", "7.19", stFixed, "q"), "the page does not name the product", "", ""},
		"a release label is no product name on the page": {notices, page("b", "v7 stable: the example boot loader 7.19 fixes CVE-2026-90021."),
			st("CVE-2026-90021", "v7 stable", "", "7.19", stFixed, "q"), "the page does not name the product", "", ""},
		"a changelog names no product": {changelog, page("7.19", "What's new in 7.19 (2026-01-01):\n*) ssh - fix CVE-2026-90021;"),
			st("CVE-2026-90021", "RouterOS", "", "7.19", stFixed, "q"), "", "", "7.19"},
		"an affected release not on the page": {notices, page("c", "RouterOS: CVE-2026-90022 is fixed in 7.25.1."),
			st("CVE-2026-90022", "RouterOS", "7.20 - 7.25", "7.25.1", stAffected, "q"), "an affected release is not on the page", "", ""},
		"no fix": {notices, page("d", "RouterOS: CVE-2026-90023 affects 7.25; no fix will be provided."),
			st("CVE-2026-90023", "RouterOS", "7.25", "", stNoFix, "q"), "no fix: only affected releases with a fix are shipped", "", ""},
		"a range gives the first affected release": {notices, page("e", "RouterOS: CVE-2026-90024 affects 7.20 - 7.25; fixed in 7.25.1."),
			st("CVE-2026-90024", "RouterOS", "7.20 - 7.25", "7.25.1", stAffected, "q"), "", "7.20", "7.25.1"},
	} {
		f, why := judgeStatement(c.src, c.page, c.stmt)
		if why != c.why || why == "" && (f.From != c.from || f.Fixed != c.fix || f.Product != rosKey || f.URL != c.page.meta.URL) {
			t.Errorf("%s: %+v, %q", name, f, why)
		}
	}
}

func TestFromOfGuards(t *testing.T) {
	t.Parallel()
	text := "RouterOS: affected 7.18, 7.20 - 7.25 and 7.26; fixed in 7.25.1.\n"
	fixed, _ := bulletinfacts.Release(rosKey, "7.25.1")
	for affected, want := range map[string]string{
		"7.20 - 7.25":       "7.20",
		"from 7.20 to 7.25": "7.20",
		"7.20 and later":    "7.20",
		"7.19 - 7.25":       "", // the first release is not on the page
		"7.26 and later":    "", // not before the fix
		"7.20 - 7.26":       "", // the range ends past the fix
		"7.25.1 - 7.25.2":   "", // the first release is the fix itself
		"7.20, 7.18":        "", // not a range
		"7.26beta1 - 7.25":  "", // not a release
		"7.18 through 7.20": "7.18",
	} {
		if got := fromOf(affected, rosKey, fixed, text); got != want {
			t.Errorf("fromOf(%q) = %q, want %q", affected, got, want)
		}
	}
}

func TestPagesReadWithANoteComeFirstAndKeepTheirFacts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	n := "mikrotik-notices"
	savedText(t, dir, n, "a", "2026-11-03", "RouterOS: CVE-2026-90011 is fixed in 7.25.1.\n")
	writeReading(t, dir, n, "a", st("CVE-2026-90011", "RouterOS", "", "7.25.1", stAffected, "q"))
	outDir := t.TempDir()
	run := bulletinsRun{sources: bfSources(t, "https://vendor.example"), dir: dir, out: filepath.Join(outDir, "b.json"), summary: filepath.Join(outDir, "s.md")}
	day := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	var stdout, stderr bytes.Buffer
	if err := runBulletins(run, day, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	// the next reading was cut: the page is read again, its fact stays, and the review says so first
	m := mustMeta(t, filepath.Join(dir, n, "a.meta.json"))
	rd := pageReading{SHA256: m.SHA256, Model: brModel, ReadAt: "2026-12-19T09:00:00Z", Note: "the answer was cut at the token limit", Statements: []readStatement{}}
	if err := saveReading(dir, savedPage{source: n, id: "a"}, rd); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := runBulletins(run, day, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	sum := mustRead(t, run.summary)
	at, nw := strings.Index(sum, "## Read again on the next run"), strings.Index(sum, "## New")
	if f := readFacts(t, run.out); len(f.Facts) != 1 || f.Version != "2026.12.19.1" || at < 0 || at > nw ||
		!strings.Contains(sum, "- vendor.example/mikrotik-notices/a: the answer was cut at the token limit") {
		t.Fatalf("facts %+v\n%s", f, sum)
	}
}

func TestReviewWrittenBeforeTheFacts(t *testing.T) {
	t.Parallel()
	dir := bulletinsDir(t)
	outDir := t.TempDir()
	run := bulletinsRun{sources: bfSources(t, "https://vendor.example"), dir: dir, out: filepath.Join(outDir, "missing", "b.json"), summary: filepath.Join(outDir, "s.md")}
	var stdout, stderr bytes.Buffer
	if err := runBulletins(run, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), &stdout, &stderr); err == nil {
		t.Fatal("the facts were written into a directory that does not exist")
	}
	if !strings.Contains(mustRead(t, run.summary), "Version 2026.12.19.1, after none") {
		t.Fatal("no review of the version that failed to write")
	}
}

func TestStatementHeadersAreDistinct(t *testing.T) {
	t.Parallel()
	// every header the release key signs a statement under; the index and the release manifest are signed over their JSON bytes,
	// which start with "{"
	headers := map[string]string{
		"bulletins": bulletinfacts.StatementHeader, "openjdk": openjdkfacts.StatementHeader, "identity": communityfeed.IdentityStatementHeader,
		"research": communityfeed.FeedStatementHeader, "mitigation": mitigation.StatementHeader, "advisories": advisoryfacts.StatementHeader,
	}
	for a, ha := range headers {
		for b, hb := range headers {
			if a != b && (ha == hb || strings.HasPrefix(ha+"\n", hb+"\n") || strings.HasPrefix(ha, hb)) {
				t.Errorf("the %s header %q and the %s header %q", a, ha, b, hb)
			}
		}
		if strings.HasPrefix(ha, "{") || strings.Contains(ha, "\n") {
			t.Errorf("the %s header %q", a, ha)
		}
	}
}
