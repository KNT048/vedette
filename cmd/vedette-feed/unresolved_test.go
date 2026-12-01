package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
)

func openQuestion(cve, cpe, line string, contributors int, exploited bool, causes map[string]int, lastAsked string) OpenQuestion {
	return OpenQuestion{CVE: cve, Product: communityfeed.Product{CPE: cpe}, Line: line, LineRule: 1, Contributors: contributors, Causes: causes,
		RecordModified: "2026-11-20T10:15:00Z", Exploited: exploited, LastAsked: lastAsked}
}

func testQuestions() questionsReport {
	const panos, widget = "cpe:2.3:o:paloaltonetworks:pan-os", "cpe:2.3:a:example:widget"
	return questionsReport{
		file: &QuestionsFile{Schema: QuestionsSchema, KEVVersion: "2026.11.30", Questions: []OpenQuestion{
			openQuestion("CVE-2024-3400", panos, "10.2", 2, true, map[string]int{"vendor_silent": 1, "ai_unsure": 1}, "2026-11-28"),
			openQuestion("CVE-2023-1111", widget, "1.0", 3, false, map[string]int{"ai_unsure": 3}, "2026-11-28"),
			openQuestion("CVE-2024-3400", panos, "11.1", 1, true, map[string]int{"page_unreadable": 1}, "2026-11-27"),
			{CVE: "CVE-2024-3400", Product: communityfeed.Product{Purl: "pkg:generic/pan-os%2bcloud"}, LineRule: 1, Contributors: 1,
				Causes: map[string]int{"pending_nvd": 1}, RecordModified: "2026-11-21T00:00:00Z", Exploited: true, LastAsked: "2026-11-26"},
			openQuestion("CVE-2022-3333", widget, "2.0", 1, false, map[string]int{"pending_nvd": 1}, "2026-11-26"),
		}},
		boxes: map[string]int{"CVE-2024-3400": 2, "CVE-2023-1111": 3, "CVE-2022-3333": 1},
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The directory of unresolved CVEs: an index with the known exploited CVEs first, then the most asked; a folder per year with its
// own index and a page per CVE; the machine-readable list as feed/questions.json has it; the pages of CVEs no longer unresolved are
// deleted and nothing else is.
func TestWriteUnresolved(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "unresolved")
	writeText(t, filepath.Join(dir, "2020", "CVE-2020-0001.md"), "answered since")
	writeText(t, filepath.Join(dir, "2020", "README.md"), "old index")
	writeText(t, filepath.Join(dir, "2021", "CVE-2021-0001.md"), "answered since")
	writeText(t, filepath.Join(dir, "2021", "notes.txt"), "not this command's")
	writeText(t, filepath.Join(dir, "notes.md"), "not this command's")
	q := testQuestions()
	if err := writeUnresolved(dir, q); err != nil {
		t.Fatal(err)
	}

	want, err := encodeQuestions(q.file)
	if err != nil {
		t.Fatal(err)
	}
	if got := readText(t, filepath.Join(dir, "unresolved.json")); got != string(want) {
		t.Errorf("unresolved.json = %s", got)
	}
	for _, gone := range []string{"2020", "2021/CVE-2021-0001.md"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", gone, err)
		}
	}
	for _, kept := range []string{"2021/notes.txt", "notes.md", "2024/CVE-2024-3400.md", "2023/CVE-2023-1111.md", "2022/CVE-2022-3333.md",
		"2024/README.md", "2023/README.md", "2022/README.md"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(kept))); err != nil {
			t.Errorf("%s: %v", kept, err)
		}
	}

	index := readText(t, filepath.Join(dir, "README.md"))
	rows := regexp.MustCompile(`(?m)^\| \[(CVE-[0-9-]+)\]\(([^)]+)\)`).FindAllStringSubmatch(index, -1)
	var order []string
	for _, r := range rows {
		order = append(order, r[1]+" "+r[2])
	}
	if strings.Join(order, "|") != "CVE-2024-3400 2024/CVE-2024-3400.md|CVE-2023-1111 2023/CVE-2023-1111.md|CVE-2022-3333 2022/CVE-2022-3333.md" {
		t.Errorf("index rows = %v", order)
	}
	for _, s := range []string{"3 CVEs, 1 of them known exploited, from 5 questions", "version 2026.11.30", "[unresolved.json](unresolved.json)",
		"| **yes** | `cpe:2.3:o:paloaltonetworks:pan-os`<br>`pkg:generic/pan-os%2bcloud` | 2 |",
		"no vendor statement (1), vendor page unreadable (1), pages unclear (1), awaiting NVD (1)",
		"[cve.org](https://www.cve.org/CVERecord?id=CVE-2024-3400) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3400)",
		"[CONTRIBUTING.md](../CONTRIBUTING.md)", "[2024](2024/README.md), [2023](2023/README.md), [2022](2022/README.md)"} {
		if !strings.Contains(index, s) {
			t.Errorf("index lacks %q:\n%s", s, index)
		}
	}
	if year := readText(t, filepath.Join(dir, "2023", "README.md")); !strings.Contains(year, "[CVE-2023-1111](CVE-2023-1111.md)") ||
		strings.Contains(year, "CVE-2024-3400") {
		t.Errorf("year index:\n%s", year)
	}

	page := readText(t, filepath.Join(dir, "2024", "CVE-2024-3400.md"))
	for _, s := range []string{"# CVE-2024-3400", "**Known exploited**", "2 boxes asked, last on 2026-11-28", "| `cpe:2.3:o:paloaltonetworks:pan-os` | `10.2` | 2 |",
		"| `pkg:generic/pan-os%2bcloud` | any | 1 |", "*vendor page unreadable*:", "`community/CVE-2024-3400/NAME.json`", "`vmware-esxi/1`",
		"[CONTRIBUTING.md](../../CONTRIBUTING.md)"} {
		if !strings.Contains(page, s) {
			t.Errorf("page lacks %q:\n%s", s, page)
		}
	}
	if p := readText(t, filepath.Join(dir, "2022", "CVE-2022-3333.md")); strings.Contains(p, "Known exploited") || !strings.Contains(p, "1 box asked") {
		t.Errorf("page of a CVE not exploited:\n%s", p)
	}

	// a second run with the same questions writes the same files
	before := readText(t, filepath.Join(dir, "README.md")) + page
	if err := writeUnresolved(dir, q); err != nil {
		t.Fatal(err)
	}
	if after := readText(t, filepath.Join(dir, "README.md")) + readText(t, filepath.Join(dir, "2024", "CVE-2024-3400.md")); after != before {
		t.Error("a second run changed the pages")
	}

	// no questions left: an index that says so, and no year folders of this command
	if err := writeUnresolved(dir, questionsReport{file: &QuestionsFile{Schema: QuestionsSchema, Questions: []OpenQuestion{}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readText(t, filepath.Join(dir, "README.md")), "None at the moment.") {
		t.Error("the empty index does not say so")
	}
	for _, gone := range []string{"2024", "2023", "2022"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", gone, err)
		}
	}
}

// The answer's template on a CVE page is a community file with one item per product asked: refused as it stands (its placeholders
// validate nowhere), accepted once the placeholders are filled in.
func TestCVEPage_AnswerTemplate(t *testing.T) {
	t.Parallel()
	cves := unresolvedCVEs(testQuestions())
	page := cvePage(cves[0])
	m := regexp.MustCompile("(?s)```json\n(.*)\n```").FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no template:\n%s", page)
	}
	dir := t.TempDir()
	writeText(t, filepath.Join(dir, "CVE-2024-3400", "template.json"), m[1])
	got, err := readCommunity(dir, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.items) != 0 || len(got.rejected) != 2 {
		t.Errorf("template as it stands: items %d, rejected %+v", len(got.items), got.rejected)
	}

	filled := strings.NewReplacer(`"`+fillURL+`"`, `"https://security.paloaltonetworks.com/CVE-2024-3400"`,
		`"`+fillQuote+`"`, `"This issue is fixed in PAN-OS 10.2.9."`, `"`+fillDay+`"`, `"2026-11-30"`, `"`+fillFixed+`"`, `"10.2.9"`).Replace(m[1])
	writeText(t, filepath.Join(dir, "CVE-2024-3400", "template.json"), filled)
	if got, err = readCommunity(dir, testNow); err != nil {
		t.Fatal(err)
	}
	if len(got.rejected) != 0 || len(got.items) != 2 {
		t.Fatalf("filled template: items %d, rejected %+v", len(got.items), got.rejected)
	}
	if p := got.items[1].Product; p.Purl != "pkg:generic/pan-os%2bcloud" || got.items[1].RecordModified != "2026-11-21T00:00:00Z" {
		t.Errorf("second item = %+v", got.items[1].Item)
	}
	var f map[string]json.RawMessage
	if err := json.Unmarshal([]byte(m[1]), &f); err != nil || string(f["schema"]) != `"`+CommunitySchema+`"` {
		t.Errorf("template schema %s, %v", f["schema"], err)
	}
}

// The command writes the directory with --unresolved; its list is byte for byte the questions file.
func TestRun_WritesTheUnresolvedDirectory(t *testing.T) {
	t.Parallel()
	subs, out := t.TempDir(), filepath.Join(t.TempDir(), "research.json")
	submitQuestions(t, subs, "2026/11/28", contribA, question("CVE-2024-3400", "cpe:2.3:o:paloaltonetworks:pan-os", "10.2",
		communityfeed.CauseVendorSilent, "2026-11-20T10:15:00Z", "2026-11-28"))
	submitQuestions(t, subs, "2026/11/28", contribB, question("CVE-2024-3400", "cpe:2.3:o:paloaltonetworks:pan-os", "11.1",
		communityfeed.CauseVendorSilent, "2026-11-20T10:15:00Z", "2026-11-28"))
	tmp := t.TempDir()
	qpath, udir, summary := filepath.Join(tmp, "questions.json"), filepath.Join(tmp, "unresolved"), filepath.Join(tmp, "summary.md")
	var stdout, stderr bytes.Buffer
	args := []string{"aggregate", "--submissions", subs, "--out", out, "--questions", qpath, "--unresolved", udir, "--summary", summary}
	if err := run(context.Background(), args, &stdout, &stderr, newTestAggregator(&fakeWeb{})); err != nil {
		t.Fatal(err)
	}
	if readText(t, qpath) != readText(t, filepath.Join(udir, "unresolved.json")) {
		t.Error("unresolved.json differs from the questions file")
	}
	// two boxes asked two lines of one CVE: the CVE counts both
	if index := readText(t, filepath.Join(udir, "README.md")); !strings.Contains(index, "| `cpe:2.3:o:paloaltonetworks:pan-os` | 2 |") {
		t.Errorf("index:\n%s", index)
	}
}

func TestCode(t *testing.T) {
	t.Parallel()
	if got := code("cpe:2.3:a:gnu:bash"); got != "`cpe:2.3:a:gnu:bash`" {
		t.Errorf("code = %s", got)
	}
	if got := code("a`b|c"); strings.ContainsAny(got, "`|") {
		t.Errorf("code kept markup: %s", got)
	}
}
