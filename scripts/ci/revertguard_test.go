package main

import (
	"context"
	"fmt"
	"os"
	"os/exec" //nolint:depguard // test fixture repositories: fixed git argv, no shell
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fixtureRepo is a git repository in a temporary directory with a main branch.
type fixtureRepo struct {
	t   *testing.T
	dir string
}

func newFixtureRepo(t *testing.T) *fixtureRepo {
	t.Helper()
	r := &fixtureRepo{t, t.TempDir()}
	r.git("init", "-q", "-b", "main")
	r.git("config", "user.email", "ci@example.test")
	r.git("config", "user.name", "ci")
	r.git("config", "commit.gpgsign", "false")
	return r
}

func (r *fixtureRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // G204: fixed git argv of the test, no shell
	cmd.Dir = r.dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes files (an empty content deletes the file) and commits them; it gives back the commit's sha.
func (r *fixtureRepo) commit(msg string, files map[string]string) string {
	r.t.Helper()
	for name, body := range files {
		p := filepath.Join(r.dir, name)
		if body == "" {
			r.git("rm", "-q", name)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			r.t.Fatal(err)
		}
		r.git("add", name)
	}
	r.git("commit", "-q", "-m", msg)
	return r.git("rev-parse", "HEAD")
}

// lines are n numbered lines long enough to count: "<prefix> line 1\n"...
func lines(prefix string, n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "%s line number %d\n", prefix, i)
	}
	return b.String()
}

func TestRevertGuard(t *testing.T) {
	r := newFixtureRepo(t)
	r.commit("start", map[string]string{"a.go": lines("old", 12), "b.go": lines("b", 3), "web/src/lib/openapi.ts": "old\n",
		"x_test.go": lines("x", 2), "web/src/y.test.tsx": lines("y", 2)})
	work := r.commit("rework a.go and b.go, add c.go and Band.tsx (#1737)", map[string]string{"a.go": lines("new", 12), "b.go": lines("b", 4),
		"c.go": "package c\n", "web/src/Band.tsx": "export {}\n", "web/src/lib/openapi.ts": "new\n"})
	tests := r.commit("tests of the rework (#1681)", map[string]string{"x_test.go": lines("x", 3), "web/src/y.test.tsx": lines("y", 3)})
	base := r.commit("an unrelated change (#1738)", map[string]string{"d.go": "package d\n"})

	// branch onto base, change, and give back what the guard blocks and notes with these allowed reverts
	check := func(name string, files map[string]string, allow ...string) (blocks, notes []string) {
		t.Helper()
		r.git("checkout", "-q", "-B", name, base)
		r.commit(name, files)
		b, n, _, err := revertCheck(gitRepo{r.dir}, base, "HEAD", "7.days", allow)
		if err != nil {
			t.Fatal(err)
		}
		return whats(b), whats(n)
	}
	expect := func(name string, gotB, gotN, wantB, wantN []string) {
		t.Helper()
		if !slices.Equal(gotB, wantB) || !slices.Equal(gotN, wantN) {
			t.Errorf("%s: blocks %v notes %v; want blocks %v notes %v", name, gotB, gotN, wantB, wantN)
		}
	}
	back := ": puts the file back to its content before it"

	// files copied from an old checkout put several files of #1737 back: blocks (the generated file is never compared)
	b, n := check("copied", map[string]string{"a.go": lines("old", 12), "b.go": lines("b", 3), "c.go": "", "web/src/lib/openapi.ts": "old\n"})
	expect("copied from an old checkout", b, n, []string{"a.go" + back, "b.go" + back, "c.go: deletes the file it added"}, nil)

	// one file another pull request added is deleted (a replacement): a note
	b, n = check("replace", map[string]string{"web/src/Band.tsx": "", "web/src/Home.tsx": lines("home", 20)})
	expect("one file deleted", b, n, nil, []string{"web/src/Band.tsx: deletes the file it added"})
	// files another pull request added are moved: a move deletes nothing
	b, n = check("move", map[string]string{"web/src/Band.tsx": "", "web/src/Bands.tsx": "export {}\n", "c.go": "", "c/c.go": "package c\n"})
	expect("files moved", b, n, nil, nil)

	// two test files go back to before #1681: notes only
	b, n = check("old-tests", map[string]string{"x_test.go": lines("x", 2), "web/src/y.test.tsx": lines("y", 2)})
	expect("test files only", b, n, nil, []string{"web/src/y.test.tsx" + back, "x_test.go" + back})

	// a partial undo: the old lines back in a file that also changes otherwise
	b, n = check("partial", map[string]string{"a.go": lines("old", 12) + "one more line of its own\n"})
	expect("partial undo", b, n, []string{"a.go: re-adds 12 lines it removed and drops 12 it added"}, nil)

	// a normal change on top of the work, or one sharing a few lines with the old file, passes
	b, n = check("normal", map[string]string{"a.go": lines("new", 12) + "an added line here\n", "e.go": "package e\n", "x_test.go": lines("x", 4)})
	expect("normal change", b, n, nil, nil)
	b, n = check("few", map[string]string{"a.go": lines("old", 3) + lines("new", 12)[len(lines("new", 3)):]})
	expect("three old lines", b, n, nil, nil)

	// an intended revert names the commits
	b, n = check("revert", map[string]string{"a.go": lines("old", 12), "b.go": lines("b", 3), "c.go": "", "x_test.go": lines("x", 2)}, work[:9], tests[:7])
	expect("allowed revert", b, n, nil, nil)
}

// whats are the findings as "file: what", sorted.
func whats(found []revertFinding) []string {
	var out []string
	for _, f := range found {
		out = append(out, f.File+": "+f.What)
	}
	slices.Sort(out)
	return out
}

func TestAllowedReverts(t *testing.T) {
	body := "## Summary\nUndo the cache change.\n\nReverts: 8b4df9bb5, ABCDEF1234567\nreverts:   0123456\nNot Reverts: 1111111\nReverts: nothing\n"
	if got := allowedReverts(body); !slices.Equal(got, []string{"8b4df9bb5", "abcdef1234567", "0123456"}) {
		t.Errorf("allowedReverts = %v", got)
	}
}

func TestRevertSkipped(t *testing.T) {
	for p, want := range map[string]bool{
		"core/api/oas/oas_gen.go": true, "api/openapi.json": true, "api/route-modules.json": true, "core/api/routes/routes_gen.go": true,
		"core/store/coredb/models.go": true, "web/src/lib/openapi.ts": true, "docs/SCHEMA.sql": true, "go.sum": true, "web/pnpm-lock.yaml": true,
		"core/api/routes/routes.go": false, "api/openapi.json.bak": false, "tools/go.sum": false, "modules/ai/hooks.go": false,
	} {
		if got := revertSkipped(p); got != want {
			t.Errorf("revertSkipped(%q) = %v, want %v", p, got, want)
		}
	}
}

// numbered are n lines "func <p>N() { return value_<p>_N }", long enough to count.
func numbered(p string, from, n int) string {
	var b strings.Builder
	for i := from; i < from+n; i++ {
		fmt.Fprintf(&b, "func %s%d() { return value_%s_%d }\n", p, i, p, i)
	}
	return b.String()
}

func TestRevertGuardAfterFork(t *testing.T) {
	r := newFixtureRepo(t)
	aBase, bBase := numbered("base", 1, 30), numbered("bb", 1, 20)
	r.commit("start", map[string]string{"a.go": aBase, "b.go": bBase})
	start := r.git("rev-parse", "HEAD")
	// the branch forks here and does its own work in the middle of both files
	own := "func featOwn() { return own_work_here_1 }\n"
	ownB := "func featOwnB() { return own_work_here_2 }\n"
	r.git("checkout", "-q", "-b", "feat")
	r.commit("own work", map[string]string{"a.go": numbered("base", 1, 10) + own + numbered("base", 11, 20),
		"b.go": numbered("bb", 1, 15) + ownB + numbered("bb", 16, 5)})
	// main moves on: a feature adds 15 lines to a.go, a fix changes 5 lines of b.go
	r.git("checkout", "-q", "main")
	feature := numbered("p1feat", 1, 15)
	p1 := r.commit("add a feature (#1801)", map[string]string{"a.go": aBase + feature})
	fixed := strings.ReplaceAll(numbered("bb", 1, 5), "value_", "FIXED_") + numbered("bb", 6, 15)
	p2 := r.commit("a five-line fix (#1802)", map[string]string{"b.go": fixed})
	main := r.git("rev-parse", "HEAD")

	// merge main into the branch, edit, and give back what the after-fork rule blocks
	check := func(name string, edit func(a, b string) (string, string), allow ...string) []string {
		t.Helper()
		r.git("checkout", "-q", "-B", name, "feat")
		r.git("merge", "-q", "--no-edit", main)
		a, b := r.git("show", "HEAD:a.go")+"\n", r.git("show", "HEAD:b.go")+"\n"
		na, nb := edit(a, b)
		files := map[string]string{}
		if na != a {
			files["a.go"] = na
		}
		if nb != b {
			files["b.go"] = nb
		}
		if len(files) == 0 {
			files["c.go"] = "package c\n"
		}
		r.commit(name, files)
		got, err := afterForkLines(gitRepo{r.dir}, "", main, "", allow)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range got {
			out = append(out, fmt.Sprintf("%s %.9s: %s", f.File, f.SHA, f.What))
		}
		return out
	}
	dropLines := func(s, prefix string, n int) string {
		for i := 1; i <= n; i++ {
			s = strings.Replace(s, fmt.Sprintf("func %s%d() { return value_%s_%d }\n", prefix, i, prefix, i), "", 1)
		}
		return s
	}
	undoFix := func(s string, n int) string {
		for i := 1; i <= n; i++ {
			s = strings.Replace(s, fmt.Sprintf("FIXED_bb_%d", i), fmt.Sprintf("value_bb_%d", i), 1)
		}
		return s
	}
	of := func(file, sha string, drop, back int) string {
		return fmt.Sprintf("%s %.9s: drops %d and puts back %d lines of it, which reached main after this branch forked", file, sha, drop, back)
	}
	for i, c := range []struct {
		name  string
		edit  func(a, b string) (string, string)
		allow []string
		want  []string
	}{
		{"drops the feature", func(a, b string) (string, string) { return dropLines(a, "p1feat", 15), b }, nil, []string{of("a.go", p1, 15, 0)}},
		{"drops three of its lines", func(a, b string) (string, string) { return dropLines(a, "p1feat", 3), b }, nil, []string{of("a.go", p1, 3, 0)}},
		{"drops two: below the bar", func(a, b string) (string, string) { return dropLines(a, "p1feat", 2), b }, nil, nil},
		{"puts the fix back", func(a, b string) (string, string) { return a, undoFix(b, 5) }, nil, []string{of("b.go", p2, 0, 5)}},
		{"puts two lines of the fix back", func(a, b string) (string, string) { return a, undoFix(b, 2) }, nil, []string{of("b.go", p2, 0, 2)}},
		{"a.go copied from the branch's old checkout", func(_, b string) (string, string) {
			return numbered("base", 1, 10) + own + numbered("base", 11, 20), b
		}, nil, []string{of("a.go", p1, 15, 0)}},
		{"rewrites the feature", func(a, b string) (string, string) { return strings.ReplaceAll(a, "value_p1feat", "renamed_p1feat"), b }, nil, nil},
		{"moves the feature to b.go", func(a, b string) (string, string) { return dropLines(a, "p1feat", 15), b + feature }, nil, nil},
		{"own work only", func(a, b string) (string, string) { return a + "func more() { return more_own_work }\n", b }, nil, nil},
		{"an intended revert", func(a, b string) (string, string) { return dropLines(a, "p1feat", 15), b }, []string{p1[:9]}, nil},
	} {
		if got := check(fmt.Sprintf("case-%d", i), c.edit, c.allow...); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// a branch that forked after the feature and removes it on purpose: its author saw those lines
	r.git("checkout", "-q", "-B", "late", main)
	r.commit("remove the feature", map[string]string{"a.go": aBase})
	if got, err := afterForkLines(gitRepo{r.dir}, "", main, "", nil); err != nil || len(got) != 0 {
		t.Errorf("forked after the feature: got %v, %v; want nothing", whats(got), err)
	}
	// a branch with nothing of its own has no fork point
	if fork, err := forkPoint(gitRepo{r.dir}, main, main); err != nil || fork != "" {
		t.Errorf("forkPoint(main, main) = %q, %v", fork, err)
	}
	if fork, err := forkPoint(gitRepo{r.dir}, main, "feat"); err != nil || fork != start {
		t.Errorf("forkPoint(main, feat) = %q, %v; want %s", fork, err, start)
	}
}
