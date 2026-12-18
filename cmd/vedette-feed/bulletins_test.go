package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/pagetext"
	"github.com/knt048/vedette/core/productid"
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

// rosKey and dsmKey are the catalogue keys of RouterOS and DSM.
var (
	rosKey = productid.Key("MikroTik", "RouterOS")
	dsmKey = productid.Key("Synology", "DiskStation Manager")
)

// bulletinsDir is a made-up directory of saved pages and readings: notices, a changelog and an advisory, with statements the
// aggregate keeps and statements it must not.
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
	savedText(t, dir, n, "cve-2026-90013", "2026-11-04", "CVE-2026-90013\nAffected: 7.20 - 7.25\nFixed in 7.25.1 (stable) and 7.24.6 (long-term).\n")
	writeReading(t, dir, n, "cve-2026-90013",
		st("CVE-2026-90013", "RouterOS", "7.20 - 7.25", "7.25.1", stAffected, "Fixed in 7.25.1 (stable) and 7.24.6 (long-term)."),
		st("CVE-2026-90013", "RouterOS", "", "7.24.6", stAffected, "Fixed in 7.25.1 (stable) and 7.24.6 (long-term)."))
	savedText(t, dir, n, "cve-2026-90014", "2026-11-05", "CVE-2026-90014\nAffected: 7.25.1 - 7.25.2\nFixed in 7.25.3.\n")
	writeReading(t, dir, n, "cve-2026-90014", st("CVE-2026-90014", "RouterOS", "7.25.1 - 7.25.2", "7.25.3", stAffected, "Fixed in 7.25.3."))
	savedText(t, dir, n, "no-cve", "2026-11-06", "A notice that names no CVE.\n")
	savedText(t, dir, n, "unread", "2026-11-07", "CVE-2026-90015 fixed in 7.25.3\n")

	c := "mikrotik-changelog"
	savedText(t, dir, c, "7.25.3", "2026-12-07", "What's new in 7.25.3 (2026-12-07):\n*) system - improve security measures (includes CVE-2026-90031, CVE-2026-90032);\n*) console - fix print (introduced in v7.24);\n")
	writeReading(t, dir, c, "7.25.3",
		st("CVE-2026-90031", "RouterOS", "", "7.25.3", stFixed, "*) system - improve security measures (includes CVE-2026-90031, CVE-2026-90032);"),
		st("CVE-2026-90032", "RouterOS", "", "7.24", stFixed, "made up"))

	s := "synology"
	blocks, _ := pagetext.HTML(mustRead(t, "testdata/bulletins/advisory.html"))
	savedText(t, dir, s, "example_sa_26_01", "2026-03-19", pagetext.Text(blocks))
	writeReading(t, dir, s, "example_sa_26_01",
		st("CVE-2026-90021", "DSM 7.2.1", "DSM 7.2.1", "7.2.1-69057-11", stAffected, "DSM 7.2.1 | Critical | Upgrade to 7.2.1-69057-11 or above."),
		st("CVE-2026-90021", "DSM", "", "7.3.2-86009-3", stAffected, "not on the page at all"),
		st("CVE-2026-90021", "DSM", "", "3.1.5-23082", stAffected, "made up"),
		st("CVE-2026-90021", "DSM", "", "2.5.3-10915", stAffected, "made up"),
		st("CVE-2026-90021", "DSM", "", "7.2.2-72806-1", stAffected, "made up"),
		st("CVE-2026-90021", "Example Router OS", "", "", stNotAffected, "made up"))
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
	srcPath := bfSources(t, "https://vendor.example", false)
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
		"CVE-2026-90031 " + rosKey + " 7.25.3 mikrotik-changelog",
		"CVE-2026-90021 " + dsmKey + " 7.2.1-69057-11 synology",
		"CVE-2026-90021 " + dsmKey + " 7.3.2-86009-3 synology",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("facts:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if f.Version != "2026.12.19.1" || f.Facts[0].URL != "https://vendor.example/mikrotik-notices/cve-2026-90011" || f.Facts[0].Date != "2026-11-03" {
		t.Fatalf("file %+v", f.Facts[0])
	}
	sum := mustRead(t, run.summary)
	for _, w := range []string{
		"Version 2026.12.19.1, after none: 8 new, 0 changed and 0 withdrawn facts, 8 in all.",
		"| MikroTik | MikroTik RouterOS | CVE-2026-90031 | **yes** | 7.25.3 |",
		"| MikroTik | MikroTik RouterOS | CVE-2026-90011 | no | 7.25.1 | v7 stable - fixed, since 7.25.1 | vendor.example/mikrotik-notices/cve-2026-90011 |",
		"| MikroTik | MikroTik RouterOS | CVE-2026-90014 | no | 7.25.1 to before 7.25.3 |",
		"page&#41; DSM 7.3 &#124; Critical &#124; Upgrade to 7.3.2-86009-3 or above.", // the reader's quote is not on the page: the page's line instead
		"| Not shipped: the fixed release is not a release of the product | 1 |",
		"| Not shipped: the fixed release is not on the page | 1 |",
		"| Not shipped: the CVE id is not on the page | 1 |",
		"| Not shipped: not a product of this source | 1 |",
		"| Not shipped: not affected: only affected releases with a fix are shipped | 2 |",
		"| Not shipped: a changelog fixes in its own release only | 1 |",
		"| Not shipped: the fixed release is of a major release the product does not have | 2 |",
		"| Not shipped: no line of the page names the product with the fixed release | 1 |",
		"| Pages waiting for a reading | 1 |",
		"| Pages that name no CVE (not read) | 1 |",
		"| First affected releases left out (another line's fix in their range) | 1 |",
		"waiting for a reading: vendor.example/mikrotik-notices/unread",
	} {
		if !strings.Contains(sum, w) {
			t.Errorf("the summary lacks %q", w)
		}
	}
	if !strings.Contains(stdout.String(), "8 facts (8 new, 0 changed, 0 withdrawn") {
		t.Fatalf("stdout %s", stdout.String())
	}

	// the same directory again: the same facts, the version kept, the file not rewritten
	before := mustRead(t, run.out)
	stdout.Reset()
	if err := runBulletins(run, day.Add(time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if mustRead(t, run.out) != before || !strings.Contains(mustRead(t, run.summary), "The facts are unchanged (version 2026.12.19.1, 8 facts).") {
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
	if f := readFacts(t, run.out); f.Version != "2026.12.19.2" || len(f.Facts) != 7 ||
		!strings.Contains(sum, "| MikroTik | MikroTik RouterOS | CVE-2026-90014 | no | 7.25.1 to before 7.25.3 (2026-11-05) | 7.25.2 (2026-11-05) |") ||
		!strings.Contains(sum, "## Withdrawn\n\nThe page no longer states these") || !strings.Contains(sum, "| MikroTik | MikroTik RouterOS | CVE-2026-90031 | **yes** | 7.25.3 | vendor.example/mikrotik-changelog/7.25.3 |") {
		t.Fatalf("third run: %+v\n%s", f, sum)
	}

	// a page whose text changed and waits for a reading keeps its facts until it is read
	blocks, _ := pagetext.HTML(strings.Replace(mustRead(t, "testdata/bulletins/advisory.html"), "Severity: Critical", "Severity: High", 1))
	savedText(t, dir, "synology", "example_sa_26_01", "2026-03-19", pagetext.Text(blocks))
	stdout.Reset()
	if err := runBulletins(run, day.Add(2*time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if f := readFacts(t, run.out); f.Version != "2026.12.19.2" || len(f.Facts) != 7 || !strings.Contains(stdout.String(), "2 kept from pages not read again") {
		t.Fatalf("fourth run: %+v\n%s", f, stdout.String())
	}

	// a text that is not the one its meta records writes no facts file
	if err := os.WriteFile(filepath.Join(dir, "mikrotik-notices", "cve-2026-90013.txt"), []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before = mustRead(t, run.out)
	stderr.Reset()
	if err := runBulletins(run, day.Add(3*time.Hour), &stdout, &stderr); !errors.Is(err, errBulletins) || !strings.Contains(stderr.String(), "cve-2026-90013.meta.json: its text is not the one its meta records") {
		t.Fatalf("err %v\n%s", err, stderr.String())
	}
	if mustRead(t, run.out) != before {
		t.Fatal("the facts file changed after an error")
	}
}

func TestBulletinsAggregateCommandLine(t *testing.T) {
	t.Parallel()
	dir := bulletinsDir(t)
	srcPath := bfSources(t, "https://vendor.example", false)
	outDir := t.TempDir()
	a := newAggregator()
	a.now = func() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) }
	var stdout, stderr bytes.Buffer
	args := []string{"aggregate", "--bulletins-dir", dir, "--bulletins-sources", srcPath, "--bulletins-out", filepath.Join(outDir, "b.json"),
		"--bulletins-summary", filepath.Join(outDir, "b.md")}
	if err := run(t.Context(), args, &stdout, &stderr, a); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	if f := readFacts(t, filepath.Join(outDir, "b.json")); len(f.Facts) != 8 || !strings.Contains(mustRead(t, filepath.Join(outDir, "b.md")), "| not read |") {
		t.Fatalf("facts %d", len(f.Facts))
	}
	for _, bad := range [][]string{
		{"aggregate", "--bulletins-dir", dir, "--bulletins-summary", "x.md", "--bulletins-out", "x.json"},
		{"aggregate", "--bulletins-dir", dir, "--bulletins-sources", srcPath, "--bulletins-out", "x.json"},
		{"aggregate", "--bulletins-dir", dir, "--bulletins-sources", srcPath, "--bulletins-summary", "x.md"},
		{"aggregate", "--openjdk-dir", dir, "--openjdk-out", "x.json", "--kev", "k.json"},
		{"bulletins-fetch", "--dir", dir},
		{"bulletins-fetch", "--sources", srcPath, "--dir", dir, "--max-pages", "0"},
	} {
		if err := run(t.Context(), bad, &stdout, &stderr, a); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
