package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/openjdkfacts"
)

var ojNow = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// ojDir copies the sample advisory pages (testdata/openjdk/good: made up, the structure of the saved pages) into a new directory.
func ojDir(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	src := filepath.Join("testdata", "openjdk", "good")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(src, e.Name())) //nolint:gosec // a sample page of this package's testdata
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600); err != nil { //nolint:gosec // a file this test made in its own temporary directory
			t.Fatal(err)
		}
	}
	return dst
}

func ojEdit(t *testing.T, dir, name, old, repl string) {
	t.Helper()
	p := filepath.Join(dir, name)
	b, err := os.ReadFile(p) //nolint:gosec // a file this test made in its own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(old)) {
		t.Fatalf("%s has no %q", name, old)
	}
	if err := os.WriteFile(p, bytes.Replace(b, []byte(old), []byte(repl), 1), 0o600); err != nil { //nolint:gosec // a file this test made in its own temporary directory
		t.Fatal(err)
	}
}

func ojRead(t *testing.T, path string) openjdkfacts.Facts {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file this test made in its own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	f, err := openjdkfacts.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func ojAdvisory(f openjdkfacts.Facts, date string) openjdkfacts.Advisory {
	for _, a := range f.Advisories {
		if a.Date == date {
			return a
		}
	}
	return openjdkfacts.Advisory{}
}

func ojAffected(a openjdkfacts.Advisory, cve string) (string, bool) {
	for _, c := range a.CVEs {
		if c.CVE == cve {
			return strings.Join(c.Affected, ","), true
		}
	}
	return "", false
}

// The sample pages: the 2019 layout ("Risk matrix", a 7u train), the later one (OpenJDK and OpenJFX matrices), an out-of-band advisory
// with five-number releases, a CVE two advisories list, and rows that mark no train.
func TestOpenJDK_Facts(t *testing.T) {
	t.Parallel()
	dir, out := ojDir(t), filepath.Join(t.TempDir(), "openjdk.json")
	var stdout, stderr bytes.Buffer
	if err := runOpenJDK(dir, out, ojNow, &stdout, &stderr); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	f := ojRead(t, out)
	if f.Version != "2026.12.14.1" || len(f.Advisories) != 4 {
		t.Fatalf("version %s, %d advisories", f.Version, len(f.Advisories))
	}
	old := ojAdvisory(f, "2019-04-16")
	if old.Trains["7"] != "7u901" || old.Trains["8"] != "8u901" || old.Trains["11"] != "11.0.9" || old.Trains["12"] != "12" || len(old.Trains) != 4 {
		t.Errorf("2019 trains %v", old.Trains)
	}
	for cve, want := range map[string]string{"CVE-2019-90001": "7,8", "CVE-2019-90002": "7,8,11,12", "CVE-2019-90003": "11,12"} {
		if got, _ := ojAffected(old, cve); got != want {
			t.Errorf("%s affects %q, want %q", cve, got, want)
		}
	}
	a2020 := ojAdvisory(f, "2020-04-14")
	if got, _ := ojAffected(a2020, "CVE-2020-90002"); got != "14" { // 8 and 11 are named and left empty: not affected
		t.Errorf("CVE-2020-90002 affects %q", got)
	}
	for _, a := range f.Advisories {
		for _, cve := range []string{"CVE-2020-90009", "CVE-2021-90002", "CVE-2020-90100"} { // in two advisories; no train marked; OpenJFX
			if _, ok := ojAffected(a, cve); ok {
				t.Errorf("%s is in the facts (%s)", cve, a.Date)
			}
		}
	}
	if a := ojAdvisory(f, "2021-01-19"); len(a.CVEs) != 1 || a.CVEs[0].CVE != "CVE-2021-90001" {
		t.Errorf("2021 CVEs %+v", a.CVEs)
	}
	oob := ojAdvisory(f, "2026-10-21")
	if oob.Trains["17"] != "17.0.9.0.3" || oob.Trains["27"] != "27.0.9.0.1" || oob.Trains["11"] != "11.0.99.1" || oob.Trains["8"] != "8u999" {
		t.Errorf("out-of-band trains %v", oob.Trains)
	}
	if got, _ := ojAffected(oob, "CVE-2026-900001"); got != "17,21,25,27" {
		t.Errorf("CVE-2026-900001 affects %q", got)
	}
	if oob.CVEs[0].CVE != "CVE-2026-90002" { // ordered by number: 90002 before 900001
		t.Errorf("CVEs out of order: %+v", oob.CVEs)
	}
	s := stdout.String()
	for _, want := range []string{"4 advisories, 11 rows, 10 CVEs; 1 in more than one advisory, 2 rows with no train marked and 0 rows that mark only unsure trains", "8 CVEs in the facts",
		"CVE-2020-90009 (2020-04-14, 2021-01-19)", "CVE-2021-90002 (2021-01-19)", "not read: notes.txt"} {
		if !strings.Contains(s, want) {
			t.Errorf("the report has no %q:\n%s", want, s)
		}
	}
	if bytes.Contains(must(os.ReadFile(out)), []byte("area")) || bytes.Contains(must(os.ReadFile(out)), []byte("XXXX")) { //nolint:gosec // a file this test made in its own temporary directory
		t.Error("page text reached the facts file")
	}

	// the same pages again: the file is not rewritten
	before := must(os.ReadFile(out)) //nolint:gosec // a file this test made in its own temporary directory
	stdout.Reset()
	if err := runOpenJDK(dir, out, ojNow.Add(time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, must(os.ReadFile(out))) || !strings.Contains(stdout.String(), "version 2026.12.14.1 (unchanged)") { //nolint:gosec // a file this test made in its own temporary directory
		t.Fatalf("unchanged pages rewrote the file:\n%s", stdout.String())
	}
	// a new row: a newer version
	ojEdit(t, dir, "2021-01-19.html", `<tr><td nowrap="nowrap"><a href="https://example.invalid/CVE-2021-90002">`,
		`<tr><td>CVE-2021-90003</td><td>x</td><td>y</td><td></td><td>&#8226;</td><td></td></tr><tr><td nowrap="nowrap"><a href="https://example.invalid/CVE-2021-90002">`)
	if err := runOpenJDK(dir, out, ojNow.Add(time.Hour), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	f2 := ojRead(t, out)
	if f2.Version != "2026.12.14.2" {
		t.Fatalf("version %s", f2.Version)
	}
	if got, _ := ojAffected(ojAdvisory(f2, "2021-01-19"), "CVE-2021-90003"); got != "11" {
		t.Fatalf("the new row affects %q", got)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// One page that does not read, or a directory the index shows incomplete, writes no facts: the current file stays, every error is
// printed, and the step fails.
func TestOpenJDK_AnyBadPageWritesNothing(t *testing.T) {
	t.Parallel()
	bullet := "<td>&#8226;</td>"
	cases := []struct {
		name string
		edit func(t *testing.T, dir string)
		want string
	}{
		{"no train shared", func(t *testing.T, d string) { ojEdit(t, d, "2020-04-14.html", "14, 11.0.9, 8u902,", "13, 12.0.1,") },
			"2020-04-14.html: the risk matrix's trains [8 11 14] share none"},
		{"odd cell", func(t *testing.T, d string) { ojEdit(t, d, "2026-10-21.html", bullet, "<td>x</td>") }, "not a bullet or empty"},
		{"missing cells", func(t *testing.T, d string) {
			ojEdit(t, d, "2019-04-16.html", "<td></td><td></td></tr>", "<td></td></tr>")
		}, "row 1 has 6 cells, not 7"},
		{"unknown heading", func(t *testing.T, d string) { ojEdit(t, d, "2020-04-14.html", "OpenJFX Risk matrix", "Other matrix") }, `under the heading "Other matrix"`},
		{"plain heading beside OpenJFX", func(t *testing.T, d string) { ojEdit(t, d, "2020-04-14.html", "OpenJDK Risk matrix", "Risk matrix") }, "not exactly one OpenJDK risk matrix"},
		{"two OpenJDK matrices", func(t *testing.T, d string) {
			ojEdit(t, d, "2021-01-19.html", `<h2 id="jfx-risk-matrix">OpenJFX Risk matrix</h2>`, `<h2 id="jfx-risk-matrix">OpenJDK Risk matrix</h2>`)
		}, "not exactly one OpenJDK risk matrix"},
		{"nested table", func(t *testing.T, d string) { ojEdit(t, d, "2019-04-16.html", bullet, "<td><table></table></td>") }, "a table inside a table"},
		{"oversized page", func(t *testing.T, d string) {
			p := filepath.Join(d, "2019-04-16.html")
			if err := os.WriteFile(p, append(must(os.ReadFile(p)), bytes.Repeat([]byte(" "), ojMaxPageBytes)...), 0o600); err != nil { //nolint:gosec // a file this test made in its own temporary directory
				t.Fatal(err)
			}
		}, "2019-04-16.html: larger than"},
		{"bad meta link", func(t *testing.T, d string) {
			ojEdit(t, d, "2021-01-19.meta", "advisories/2021-01-19", "advisories/2021-01-20")
		}, "2021-01-19.meta: the link"},
		{"meta of another page", func(t *testing.T, d string) {
			ojEdit(t, d, "2021-01-19.meta", "saved=", "sha256=0000000000000000000000000000000000000000000000000000000000000000\nsaved=")
		}, "SHA-256"},
		{"meta with an unknown key", func(t *testing.T, d string) { ojEdit(t, d, "2021-01-19.meta", "saved=", "by=me\nsaved=") }, `unknown key "by"`},
		{"index links a page not saved", func(t *testing.T, d string) {
			for _, n := range []string{"2021-01-19.html", "2021-01-19.meta"} {
				if err := os.Remove(filepath.Join(d, n)); err != nil {
					t.Fatal(err)
				}
			}
		}, "2021-01-19.html: the index links this advisory but it is not saved"},
		{"page the index does not link", func(t *testing.T, d string) {
			ojEdit(t, d, "index.html", `<li><a href="2020-04-14">2020-04-14</a></li>`, "")
		},
			"2020-04-14.html: saved, but the index does not link it"},
		{"no index", func(t *testing.T, d string) {
			if err := os.Remove(filepath.Join(d, "index.html")); err != nil {
				t.Fatal(err)
			}
		}, "index.html: missing"},
		{"title of another day", func(t *testing.T, d string) {
			ojEdit(t, d, "2019-04-16.html", "Advisory: 2019/4/16", "Advisory: 2019/4/17")
		}, "names the advisory of 2019-04-17"},
		{"no sentence", func(t *testing.T, d string) { ojEdit(t, d, "2020-04-14.html", "The affected versions are", "Versions") }, "0 sentences"},
		{"two sentences", func(t *testing.T, d string) {
			ojEdit(t, d, "2020-04-14.html", "<p>Thanks.</p>", "<p>The affected versions are 14, 11.0.9, 8u902, and earlier.</p>")
		}, "2 sentences"},
		{"release not readable", func(t *testing.T, d string) { ojEdit(t, d, "2020-04-14.html", "8u902,", "8u902b33,") }, `"8u902b33" is not a release`},
		{"a CVE twice in one matrix", func(t *testing.T, d string) { ojEdit(t, d, "2019-04-16.html", ">CVE-2019-90003<", ">CVE-2019-90001<") }, "in the risk matrix twice"},
		{"first row not over the trains", func(t *testing.T, d string) { ojEdit(t, d, "2019-04-16.html", "Affects ...", "Scores") }, "first row"},
		{"header without its columns", func(t *testing.T, d string) { ojEdit(t, d, "2019-04-16.html", "Component", "Part") }, "header"},
		{"symlink page", func(t *testing.T, d string) {
			p := filepath.Join(d, "2019-04-16.html")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(d, "2020-04-14.html"), p); err != nil {
				t.Fatal(err)
			}
		}, "2019-04-16.html: not a regular file"},
		{"two bad pages, both named", func(t *testing.T, d string) {
			ojEdit(t, d, "2019-04-16.html", bullet, "<td>?</td>")
			ojEdit(t, d, "2026-10-21.html", bullet, "<td>?</td>")
		}, "2026-10-21.html"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir, out := ojDir(t), filepath.Join(t.TempDir(), "openjdk.json")
			const current = "{\"schema\":\"vedette.openjdk.v1\",\"version\":\"2026.12.01.1\",\"advisories\":[]}\n"
			if err := os.WriteFile(out, []byte(current), 0o600); err != nil { //nolint:gosec // a file this test made in its own temporary directory
				t.Fatal(err)
			}
			c.edit(t, dir)
			var stdout, stderr bytes.Buffer
			if err := runOpenJDK(dir, out, ojNow, &stdout, &stderr); !errors.Is(err, errOpenJDK) {
				t.Fatalf("err %v, want errOpenJDK\n%s", err, stdout.String())
			}
			if got := string(must(os.ReadFile(out))); got != current { //nolint:gosec // a file this test made in its own temporary directory
				t.Fatalf("the facts file changed:\n%s", got)
			}
			if !strings.Contains(stderr.String(), c.want) {
				t.Fatalf("stderr has no %q:\n%s", c.want, stderr.String())
			}
		})
	}
	// two bad pages: each one's error is printed
	dir, out := ojDir(t), filepath.Join(t.TempDir(), "openjdk.json")
	ojEdit(t, dir, "2019-04-16.html", bullet, "<td>?</td>")
	ojEdit(t, dir, "2026-10-21.html", bullet, "<td>?</td>")
	var stdout, stderr bytes.Buffer
	_ = runOpenJDK(dir, out, ojNow, &stdout, &stderr)
	if !strings.Contains(stderr.String(), "2019-04-16.html") || !strings.Contains(stderr.String(), "2026-10-21.html") {
		t.Fatalf("not every page's error:\n%s", stderr.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a facts file was written")
	}
}

// A train only the sentence or only the risk matrix names states nothing (the real advisory of 2021-10-19 gives 16.0.2 and has a column
// of 17): neither a mark nor an empty cell of it is read, a row that marks only such trains states nothing, the other trains are read.
// The first row's colspan is not read (the real pages of 2022-04-19 to 2023-01-17 span six of seven trains).
func TestOpenJDK_TrainsOnlyOneSideNames(t *testing.T) {
	t.Parallel()
	dir, out := ojDir(t), filepath.Join(t.TempDir(), "openjdk.json")
	ojEdit(t, dir, "2020-04-14.html", "14, 11.0.9, 8u902,", "13.0.9, 11.0.9, 8u902,") // 13: no column; 14: no release
	ojEdit(t, dir, "2019-04-16.html", `colspan="4"`, `colspan="3"`)
	var stdout, stderr bytes.Buffer
	if err := runOpenJDK(dir, out, ojNow, &stdout, &stderr); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	a := ojAdvisory(ojRead(t, out), "2020-04-14")
	if len(a.Trains) != 2 || a.Trains["8"] != "8u902" || a.Trains["11"] != "11.0.9" {
		t.Fatalf("trains %v", a.Trains)
	}
	if got, _ := ojAffected(a, "CVE-2020-90001"); got != "8,11" {
		t.Errorf("CVE-2020-90001 affects %q", got)
	}
	if _, ok := ojAffected(a, "CVE-2020-90002"); ok { // marks only 14
		t.Error("a row that marks only a train with no release is in the facts")
	}
	for _, want := range []string{"not read: 2020-04-14: 13, 14", "a row that marks only such trains: CVE-2020-90002 (2020-04-14)"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the report has no %q:\n%s", want, stdout.String())
		}
	}
	if len(ojAdvisory(ojRead(t, out), "2019-04-16").CVEs) != 3 {
		t.Error("a first row over fewer columns stopped the page")
	}
}

// A current facts file that does not read is never written over; neither is one the step cannot count a newer version from.
func TestOpenJDK_CurrentFileUnreadable(t *testing.T) {
	t.Parallel()
	dir, out := ojDir(t), filepath.Join(t.TempDir(), "openjdk.json")
	if err := os.WriteFile(out, []byte("{not json"), 0o600); err != nil { //nolint:gosec // a file this test made in its own temporary directory
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := runOpenJDK(dir, out, ojNow, &stdout, &stderr); !errors.Is(err, errOpenJDK) || !strings.Contains(stderr.String(), "the current facts file does not read") {
		t.Fatalf("err %v\n%s", err, stderr.String())
	}
}

// The command: --openjdk-dir alone runs only the OpenJDK step; with nothing to do it is a usage error.
func TestRun_OpenJDKOnly(t *testing.T) {
	t.Parallel()
	dir, out := ojDir(t), filepath.Join(t.TempDir(), "facts.json")
	var stdout, stderr bytes.Buffer
	a := newTestAggregator(pageWeb())
	a.now = func() time.Time { return ojNow }
	if err := run(context.Background(), []string{"aggregate", "--openjdk-dir", dir, "--openjdk-out", out}, &stdout, &stderr, a); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	if f := ojRead(t, out); len(f.Advisories) != 4 {
		t.Fatalf("%d advisories", len(f.Advisories))
	}
	for _, args := range [][]string{{"aggregate", "--openjdk-out", out}, {"aggregate", "--openjdk-dir", dir}} {
		if err := run(context.Background(), args, &stdout, &stderr, a); !errors.Is(err, errUsage) {
			t.Errorf("%v: err %v, want usage", args, err)
		}
	}
	ojEdit(t, dir, "2019-04-16.html", "<td>&#8226;</td>", "<td>?</td>")
	if err := run(context.Background(), []string{"aggregate", "--openjdk-dir", dir, "--out", filepath.Join(filepath.Dir(out), "research.json")}, &stdout, &stderr, a); !errors.Is(err, errOpenJDK) {
		t.Fatalf("a bad page: err %v", err)
	}
}

// The page reader never panics, never runs past its caps, and what it returns always holds together.
func FuzzAdvisoryPage(f *testing.F) {
	for _, n := range []string{"2019-04-16.html", "2020-04-14.html", "2021-01-19.html", "2026-10-21.html"} {
		b, err := os.ReadFile(filepath.Join("testdata", "openjdk", "good", n)) //nolint:gosec // a sample page of this package's testdata
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b, strings.TrimSuffix(n, ".html"))
	}
	f.Add([]byte("<table><tr><td colspan=999>"), "2020-01-01")
	f.Add([]byte("<h1>OpenJDK Vulnerability Advisory: 2020/1/1</h1><p>The affected versions are 8u1, and earlier.</p>"), "2020-01-01")
	f.Fuzz(func(t *testing.T, data []byte, date string) {
		p, err := parseAdvisoryPage(data, date)
		if err != nil {
			return
		}
		if p.date != date || len(p.trains) == 0 || len(p.trains) > openjdkfacts.MaxTrains {
			t.Fatalf("page %+v", p)
		}
		for train, rel := range p.trains {
			if openjdkfacts.TrainOf(rel) != train {
				t.Fatalf("train %s release %s", train, rel)
			}
		}
		seen := map[string]bool{}
		for _, r := range p.rows {
			if !openjdkfacts.CVERE.MatchString(r.cve) || seen[r.cve] {
				t.Fatalf("row %+v", r)
			}
			seen[r.cve] = true
			for _, tr := range r.affected {
				if _, ok := p.trains[tr]; !ok {
					t.Fatalf("row %+v marks a train the page does not name", r)
				}
			}
			if !slices.IsSortedFunc(r.affected, openjdkfacts.CompareTrain) {
				t.Fatalf("row %+v", r)
			}
		}
	})
}
