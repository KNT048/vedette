package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestDiffPENListsAddedRemovedAndRenamed(t *testing.T) {
	t.Parallel()
	old := map[int]string{9: "ciscoSystems", 311: "Microsoft", 2636: "Juniper Networks, Inc."}
	fresh := map[int]string{9: "ciscoSystems", 311: "Microsoft Corporation", 14988: "MikroTik"}
	d := diffPEN(old, fresh)
	if !slices.Equal(d.added, []int{14988}) || !slices.Equal(d.removed, []int{2636}) || !slices.Equal(d.renamed, []int{311}) {
		t.Fatalf("diff %+v", d)
	}
	got := strings.Join(d.lines(20), "\n")
	for _, w := range []string{"+ 14988 MikroTik", "- 2636 Juniper Networks, Inc.", "~ 311 Microsoft -> Microsoft Corporation"} {
		if !strings.Contains(got, w) {
			t.Errorf("lines miss %q:\n%s", w, got)
		}
	}
	many := map[int]string{}
	for i := range 30 {
		many[i+1] = "x"
	}
	if l := diffPEN(nil, many).lines(20); len(l) != 21 || l[20] != "... 10 more added" {
		t.Errorf("a long list is cut at 20: %d lines, last %q", len(l), l[len(l)-1])
	}
}

func TestReadPENReadsWhatBuildWrites(t *testing.T) {
	t.Parallel()
	var reg strings.Builder
	for i := range 50001 {
		reg.WriteString(itoa(i+1) + "\n  Org " + itoa(i+1) + "\n    Contact\n")
	}
	table, n, err := buildPEN([]byte(reg.String()))
	if err != nil || n != 50001 {
		t.Fatalf("build: %d, %v", n, err)
	}
	m, err := readPEN(table)
	if err != nil || len(m) != 50001 || m[42] != "Org 42" {
		t.Fatalf("read: %d entries, 42=%q, %v", len(m), m[42], err)
	}
}

func TestRewriteSourceNoteReplacesOnlyTheEnterpriseNumberLines(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	before := "source: https://github.com/rapid7/recog\nsource_commit: abc\nCOPYING: sha256 1\n" +
		"source: " + penURL + "\nretrieved: 2026-12-16\nenterprise-numbers: sha256 old, 1 organisations (number and name only)\n" +
		"sysobjid.tsv: notes\nmib: x\n"
	if err := os.WriteFile(filepath.Join(dir, "recog.source"), []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	src := "source: " + penURL + "\nretrieved: 2026-12-18\nenterprise-numbers: sha256 new, 2 organisations (number and name only)\n"
	if err := rewriteSourceNote(dir, src); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "recog.source")) //nolint:gosec // a test file in the test's own temporary directory
	want := strings.Replace(before, "retrieved: 2026-12-16\nenterprise-numbers: sha256 old, 1 organisations", "retrieved: 2026-12-18\nenterprise-numbers: sha256 new, 2 organisations", 1)
	if string(b) != want {
		t.Errorf("recog.source:\n%s\nwant:\n%s", b, want)
	}
}

// The build reads the committed snapshot and its note, never IANA: the note in recog.source equals pen.source, and pen.tsv.gz is there.
func TestCommittedPENSnapshotMatchesItsNote(t *testing.T) {
	t.Parallel()
	dir := filepath.Join("..", "..", "content", "recog")
	src, err := os.ReadFile(filepath.Join(dir, penSource)) //nolint:gosec // the repository's own content folder
	if err != nil {
		t.Fatal(err)
	}
	note, err := os.ReadFile(filepath.Join(dir, "recog.source")) //nolint:gosec // the repository's own content folder
	if err != nil || !strings.Contains(string(note), string(src)) {
		t.Fatalf("recog.source does not carry %s as written (%v)", penSource, err)
	}
	gz, err := os.ReadFile(filepath.Join(dir, penOut)) //nolint:gosec // the repository's own content folder
	if err != nil {
		t.Fatal(err)
	}
	m, err := readPEN(gz)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), " "+itoa(len(m))+" organisations") {
		t.Errorf("%s names another count than the %d rows of %s", penSource, len(m), penOut)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
