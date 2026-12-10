package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The guard of skip-tests.txt: every line parses, a flaky line has an issue and is at most 7 days old, and every listed
// test still exists in its package, so a renamed or deleted test cannot leave a stale line behind.
func TestSkipListIsValidAndCurrent(t *testing.T) {
	t.Parallel()
	entries, err := skipEntries(skipTestsTXT)
	if err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC()
	for _, e := range entries {
		if e.expired(today) {
			t.Errorf("%s: quarantined since %s, over %d days: fix the test or delete the line", e.name, e.added.Format(time.DateOnly), flakyDays)
		}
		if e.added.After(today.Add(24 * time.Hour)) {
			t.Errorf("%s: added date %s is in the future", e.name, e.added.Format(time.DateOnly))
		}
		files, _ := filepath.Glob(filepath.Join(repoRoot, filepath.FromSlash(e.pkg), "*_test.go"))
		found := false
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // G304: test, the repo's own test files
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "func "+e.name+"(") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: no func %s( in %s/*_test.go: delete or fix the line", e.name, e.name, e.pkg)
		}
	}
}

func TestSkipListRejectsBadLines(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"slow TestA modules/a 2026-11-12",                                          // no reason
		"fast TestA modules/a why 2026-11-12",                                      // kind
		"slow TestA(x) modules/a why 2026-11-12",                                   // name
		"slow TestA ../a why 2026-11-12",                                           // package
		"slow TestA modules/a why 12/11/2026",                                      // date
		"flaky TestA modules/a it flakes 2026-11-12",                               // no issue
		"flaky TestA modules/a https://example.com/1 2026-11-12",                   // not our issue
		"slow TestA modules/a why 2026-11-12\nslow TestA modules/b why 2026-11-12", // twice
	} {
		if _, err := skipEntries(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	txt := "# c\nslow TestA modules/a slow: 9 s wall time; daily run 2026-11-12\n" +
		"flaky TestB modules/b https://github.com/KNT048/vedette/issues/7 2026-11-01\n" +
		"flaky TestC modules/c https://github.com/KNT048/vedette/issues/8 2026-11-10\n"
	var out, warn strings.Builder
	if err := printSkip(txt, time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC), &out, &warn); err != nil {
		t.Fatal(err)
	}
	if out.String() != "^(TestA|TestC)$\n" || !strings.Contains(warn.String(), "TestB") {
		t.Fatalf("pattern %q, warning %q: want TestA and TestC skipped, the expired TestB back in", out.String(), warn.String())
	}
}

// A test that reads the source of other packages guards every pull request (guardPackages): no skip line may take it out of the
// merge gate, or a change that breaks it reaches main and fails only the daily run.
func TestNoGuardTestIsSkipped(t *testing.T) {
	t.Parallel()
	entries, err := skipEntries(skipTestsTXT)
	if err != nil {
		t.Fatal(err)
	}
	dirs := repoPackageDirs(t)
	got, err := skippedGuards(repoRoot, dirs, entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range got {
		t.Errorf("skip-tests.txt skips %s, a test that reads other packages' source: the merge gate must run it: make it fast enough instead of skipping it", g)
	}
	// The check must see the test this rule was written for.
	if got, err := skippedGuards(repoRoot, dirs, []skipEntry{{kind: "slow", name: "TestContract_INV2_OnlyTheServiceWritesInvTables", pkg: "modules/inventory"}}); err != nil || len(got) != 1 {
		t.Errorf("guard is blind: TestContract_INV2_OnlyTheServiceWritesInvTables on the list gives %v, %v", got, err)
	}
}

// A skip line naming a test that walks the tree is found; one naming a test in the same file that reads only its own directory
// and holds an escape-attempt input is not.
func TestSkippedGuardsFindsATreeWalkerOnTheList(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("core/a/a.go", "package a\n")
	write("modules/x/x.go", "package x\n")
	write("modules/x/walk_test.go", "package x\nimport (\"io/fs\"; \"path/filepath\"; \"testing\")\n"+
		"func TestWalks(t *testing.T) { _ = filepath.WalkDir(filepath.Join(\"..\", \"..\"), func(string, fs.DirEntry, error) error { return nil }) }\n"+
		"func TestSlow(t *testing.T) { _, _ = filepath.Glob(\"*.json\"); _ = \"../../x\" == \"\" }\n")
	entries, err := skipEntries("slow TestWalks modules/x why 2026-11-12\nslow TestSlow modules/x why 2026-11-12\n")
	if err != nil {
		t.Fatal(err)
	}
	got, err := skippedGuards(root, []string{"core/a", "modules/x"}, entries)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"TestWalks (modules/x/walk_test.go)"}; !slices.Equal(got, want) {
		t.Errorf("skipped guards = %v, want %v", got, want)
	}
}
