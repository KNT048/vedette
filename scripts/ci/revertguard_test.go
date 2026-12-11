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
		"core/store/coredb/models.go": true, "web/src/lib/openapi.ts": true, "docs/SCHEMA.sql": true, "content/nucleipack/index.json": true, "go.sum": true, "web/pnpm-lock.yaml": true,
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
		return afterForkReport(t, r, main, allow...)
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
		{"puts one line back: below the bar", func(a, b string) (string, string) { return a, undoFix(b, 1) }, nil, nil},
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
	if got := afterForkReport(t, r, main); got != nil {
		t.Errorf("forked after the feature: got %v; want nothing", got)
	}
	// a branch with nothing of its own has no fork point
	if fork, err := forkPoint(gitRepo{r.dir}, main, main); err != nil || fork != "" {
		t.Errorf("forkPoint(main, main) = %q, %v", fork, err)
	}
	for _, tip := range []string{"feat", "case-0"} { // before and after it merged main
		if fork, err := forkPoint(gitRepo{r.dir}, main, tip); err != nil || fork != start {
			t.Errorf("forkPoint(main, %s) = %q, %v; want %s", tip, fork, err, start)
		}
	}
}

// afterForkReport is what the after-fork rule reports for HEAD against base, run by hand: "file sha: what" for a block, the same
// after "note: " for a note.
func afterForkReport(t *testing.T, r *fixtureRepo, base string, allow ...string) []string {
	t.Helper()
	blocks, notes, err := afterForkLines(gitRepo{r.dir}, "", base, "", allow)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range blocks {
		out = append(out, fmt.Sprintf("%s %.9s: %s", f.File, f.SHA, f.What))
	}
	for _, f := range notes {
		out = append(out, fmt.Sprintf("note: %s %.9s: %s", f.File, f.SHA, f.What))
	}
	return out
}

// lateLines is the report of a block that drops lines which reached main after the branch forked (none put back).
func lateLines(file, sha string, drop int, more string) string {
	return fmt.Sprintf("%s %.9s: drops %d and puts back 0 lines of it, which reached main after this branch forked%s", file, sha, drop, more)
}

// The branch and another pull request both add lines at the same place; the branch merges main.
func TestAfterForkConflictSides(t *testing.T) {
	r := newFixtureRepo(t)
	list := func(tail string) string { return "var routes = []route{\n" + numbered("base", 1, 10) + tail + "}\n" }
	r.commit("start", map[string]string{"routes.go": list("")})
	r.git("checkout", "-q", "-b", "feat")
	r.commit("own routes", map[string]string{"routes.go": list(numbered("mine", 1, 4))})
	r.git("checkout", "-q", "main")
	other := r.commit("other PR adds routes (#1801)", map[string]string{"routes.go": list(numbered("theirs", 1, 4))})

	// the conflict resolved by keeping the branch's side: the other pull request's lines are gone, its own lines are no rewrite
	r.git("checkout", "-q", "-b", "ours", "feat")
	r.git("merge", "-q", "--no-edit", "-X", "ours", other)
	if strings.Contains(r.git("show", "HEAD:routes.go"), "theirs1") {
		t.Fatal("fixture: the other side was kept")
	}
	if got, want := afterForkReport(t, r, other), []string{lateLines("routes.go", other, 4, "")}; !slices.Equal(got, want) {
		t.Errorf("keeps its own side: got %v, want %v", got, want)
	}

	// the conflict resolved by new lines written in the merge itself, or rewritten after it: the author saw both sides
	r.git("checkout", "-q", "-b", "merged", "feat")
	if err := exec.CommandContext(context.Background(), "git", "-C", r.dir, "merge", "-q", "--no-edit", other).Run(); err == nil { //nolint:gosec // G204: fixed git argv
		t.Fatal("fixture: no conflict")
	}
	r.commit("merge main, both route lists in one", map[string]string{"routes.go": list(numbered("both", 1, 8))})
	if got := afterForkReport(t, r, other); got != nil {
		t.Errorf("resolved by new lines in the merge: got %v, want nothing", got)
	}
	r.git("checkout", "-q", "-b", "later", "feat")
	r.git("merge", "-q", "--no-edit", "-X", "theirs", other)
	r.commit("one route list", map[string]string{"routes.go": list(numbered("both", 1, 8))})
	if got := afterForkReport(t, r, other); got != nil {
		t.Errorf("rewritten after the merge: got %v, want nothing", got)
	}
}

// Rewrites that share common lines with what another pull request removed are no put back.
func TestAfterForkCommonLines(t *testing.T) {
	r := newFixtureRepo(t)
	fnA := "func doA() error {\n\terr := stepOne()\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn stepTwo()\n}\n"
	fnA2 := "func doA() error {\n\tmust(stepOne())\n\treturn stepTwo()\n}\n"
	fnB := "func doB() error {\n\tsetupTheThing()\n\treturn nil\n}\n"
	fnB2 := "func doB() error {\n\tsetupTheThing()\n\tvalue := computeSomething()\n\tuse(value)\n\treturn nil\n}\n"
	fnC := "func doC() error {\n\tif err := stepThree(); err != nil {\n\t\treturn err\n\t}\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n"
	r.commit("start", map[string]string{"a.go": "package a\n\n" + fnA + "\n" + fnB, "c.go": "package a\n\n" + fnA + "\n" + fnC})
	r.git("checkout", "-q", "-b", "feat")
	r.commit("own work", map[string]string{"d.go": "package a\n\nfunc ownWorkHere() {}\n"})
	r.git("checkout", "-q", "main")
	other := r.commit("refactor doA, compute in doB (#1802)", map[string]string{"a.go": "package a\n\n" + fnA2 + "\n" + fnB2,
		"c.go": "package a\n\n" + fnA2 + "\n" + fnC})
	r.git("checkout", "-q", "feat")
	r.git("merge", "-q", "--no-edit", other)

	// doB handles the error of a line the other pull request added: its error lines are those it removed from doA
	r.git("checkout", "-q", "-b", "handles", "feat")
	fnB3 := "func doB() error {\n\tsetupTheThing()\n\tvalue, err := computeSomething()\n\tif err != nil {\n\t\treturn err\n\t}\n\tuse(value)\n\treturn nil\n}\n"
	r.commit("doB handles the error of computeSomething", map[string]string{"a.go": "package a\n\n" + fnA2 + "\n" + fnB3})
	if got := afterForkReport(t, r, other); got != nil {
		t.Errorf("error handling on another line: got %v, want nothing", got)
	}
	// doA in c.go gets error handling back for a new step: the error lines the other pull request removed there, which the file
	// still has elsewhere
	r.git("checkout", "-q", "-b", "elsewhere", "feat")
	fnA3 := "func doA() error {\n\terr := stepOneChecked()\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn stepTwo()\n}\n"
	r.commit("doA checks the new step", map[string]string{"c.go": "package a\n\n" + fnA3 + "\n" + fnC})
	if got := afterForkReport(t, r, other); got != nil {
		t.Errorf("common lines the file still has: got %v, want nothing", got)
	}
}

// A renamed file is compared under its old name.
func TestAfterForkRename(t *testing.T) {
	r := newFixtureRepo(t)
	aBase := numbered("base", 1, 30)
	r.commit("start", map[string]string{"a.go": aBase})
	r.git("checkout", "-q", "-b", "feat")
	r.commit("own work", map[string]string{"c.go": "package c\n"})
	r.git("checkout", "-q", "main")
	other := r.commit("add a feature (#1801)", map[string]string{"a.go": aBase + numbered("p1feat", 1, 8)})
	r.git("checkout", "-q", "feat")
	r.git("merge", "-q", "--no-edit", other)
	r.git("mv", "a.go", "renamed.go")
	r.commit("rename a.go from the old checkout", map[string]string{"renamed.go": aBase + "func extra() { return own_extra_line }\n"})
	// the line written after the merge stands in for one
	want := []string{lateLines("renamed.go", other, 7, " (renamed from a.go)")}
	if got := afterForkReport(t, r, other); !slices.Equal(got, want) {
		t.Errorf("renamed old copy: got %v, want %v", got, want)
	}
}

// A pull request branch built from a fresh main by merging the older work branch, a.go copied from the work branch.
func TestAfterForkMergedOntoFreshMain(t *testing.T) {
	r := newFixtureRepo(t)
	aBase := numbered("base", 1, 30)
	start := r.commit("start", map[string]string{"a.go": aBase})
	r.git("checkout", "-q", "-b", "work")
	r.commit("own work", map[string]string{"a.go": numbered("base", 1, 10) + "func featOwn() { return own_work_here_1 }\n" + numbered("base", 11, 20)})
	r.git("checkout", "-q", "main")
	other := r.commit("add a feature (#1801)", map[string]string{"a.go": aBase + numbered("p1feat", 1, 15)})
	r.git("checkout", "-q", "-b", "pr", other)
	r.git("merge", "-q", "--no-commit", "work")
	r.git("checkout", "work", "--", "a.go")
	r.git("commit", "-q", "-m", "merge work")
	if fork, err := forkPoint(gitRepo{r.dir}, other, "HEAD"); err != nil || fork != start {
		t.Errorf("forkPoint = %q, %v; want %s", fork, err, start)
	}
	if got, want := afterForkReport(t, r, other), []string{lateLines("a.go", other, 15, "")}; !slices.Equal(got, want) {
		t.Errorf("merged onto fresh main: got %v, want %v", got, want)
	}
}

// The branch deletes a function another pull request moved within the file: the move is not that pull request's lines.
func TestAfterForkMovedByMain(t *testing.T) {
	r := newFixtureRepo(t)
	g, rest := numbered("gfunc", 1, 6), numbered("base", 1, 20)
	r.commit("start", map[string]string{"a.go": g + rest})
	r.git("checkout", "-q", "-b", "feat")
	r.commit("delete g", map[string]string{"a.go": rest})
	r.git("checkout", "-q", "main")
	other := r.commit("move g to the end (#1801)", map[string]string{"a.go": rest + g})
	r.git("checkout", "-q", "feat")
	r.git("merge", "-q", "--no-edit", other)
	r.commit("delete g again", map[string]string{"a.go": rest})
	if got := afterForkReport(t, r, other); got != nil {
		t.Errorf("deletes what main moved: got %v, want nothing", got)
	}

	// another pull request only re-indents lines the branch deletes
	r.git("checkout", "-q", "main")
	h := numbered("hfunc", 1, 4)
	r.commit("start h", map[string]string{"h.go": h + rest})
	r.git("checkout", "-q", "-b", "drop-h")
	r.commit("delete h", map[string]string{"h.go": rest})
	r.git("checkout", "-q", "main")
	indented := r.commit("indent h (#1802)", map[string]string{"h.go": strings.ReplaceAll(h, "func ", "\tfunc ") + rest})
	r.git("checkout", "-q", "drop-h")
	r.git("merge", "-q", "--no-edit", "-X", "ours", indented)
	if got := afterForkReport(t, r, indented); got != nil || strings.Contains(r.git("show", "HEAD:h.go"), "hfunc") {
		t.Errorf("deletes what main re-indented: got %v, want nothing", got)
	}
}

// A removed line starting with "--" is content: the lines after it keep their commits.
func TestAfterForkDashLine(t *testing.T) {
	r := newFixtureRepo(t)
	r.commit("start", map[string]string{"m.sql": "-- a pre-fork comment line here\n" + numbered("base", 1, 10)})
	r.git("checkout", "-q", "-b", "feat")
	r.commit("own work", map[string]string{"c.go": "package c\n"})
	r.git("checkout", "-q", "main")
	other := r.commit("add three statements (#1801)", map[string]string{"m.sql": "-- a pre-fork comment line here\n" + numbered("p1feat", 1, 3) + numbered("base", 1, 10)})
	r.git("checkout", "-q", "feat")
	r.git("merge", "-q", "--no-edit", other)
	r.commit("wrong resolution", map[string]string{"m.sql": numbered("base", 1, 10)})
	if got, want := afterForkReport(t, r, other), []string{lateLines("m.sql", other, 3, "")}; !slices.Equal(got, want) {
		t.Errorf("dash line: got %v, want %v", got, want)
	}
}

// A branch stacked on another pull request's branch, after that one was squashed onto main, changes the lines it holds itself;
// the same drop on a test file is a note.
func TestAfterForkStackedAndTests(t *testing.T) {
	r := newFixtureRepo(t)
	aBase := numbered("base", 1, 20)
	r.commit("start", map[string]string{"a.go": aBase, "a_test.go": aBase})
	r.git("checkout", "-q", "-b", "first")
	r.commit("first work", map[string]string{"a.go": aBase + numbered("first", 1, 6)})
	r.git("checkout", "-q", "-b", "second")
	r.commit("second work", map[string]string{"c.go": "package c\n"})
	r.git("checkout", "-q", "main")
	r.commit("first work (#1801)", map[string]string{"a.go": aBase + numbered("first", 1, 6)})
	tests := r.commit("more tests (#1802)", map[string]string{"a_test.go": aBase + numbered("tcase", 1, 5)})
	r.git("checkout", "-q", "second")
	r.git("merge", "-q", "--no-edit", tests)
	r.commit("drop part of the first work, and the new tests", map[string]string{"a.go": aBase + numbered("first", 5, 2), "a_test.go": aBase})
	want := []string{"note: " + lateLines("a_test.go", tests, 5, "")}
	if got := afterForkReport(t, r, tests); !slices.Equal(got, want) {
		t.Errorf("stacked branch: got %v, want %v (and no block on #1801's lines)", got, want)
	}
}

// Another pull request wraps three `return err` in context; the branch merges main and then copies the file from its old checkout:
// the wrapping is lost whether or not the file keeps another `return err` elsewhere.
func TestAfterForkCommonLinesPutBack(t *testing.T) {
	load := "package cfg\n\nfunc Load(p string) error {\n\tb, err := read(p)\n\tif err != nil {\n\t\treturn err\n\t}\n\tc, err := parse(b)\n\tif err != nil {\n\t\treturn err\n\t}\n\tif err := check(c); err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n"
	save := "\nfunc Save(p string) error {\n\tif err := write(p); err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n"
	wrap := func(s string) string {
		for _, w := range []string{"read", "parse", "check"} {
			s = strings.Replace(s, "\t\treturn err\n", "\t\treturn fmt.Errorf(\""+w+" config: %w\", err)\n", 1)
		}
		return s
	}
	for _, c := range []struct{ name, tail string }{{"the file keeps another return err", save}, {"no other return err", ""}} {
		r := newFixtureRepo(t)
		r.commit("start", map[string]string{"cfg.go": load + c.tail})
		r.git("checkout", "-q", "-b", "feat")
		r.commit("own work", map[string]string{"d.go": "package cfg\n"})
		r.git("checkout", "-q", "main")
		x := r.commit("wrap config errors (#1801)", map[string]string{"cfg.go": wrap(load) + c.tail})
		r.git("checkout", "-q", "feat")
		r.git("merge", "-q", "--no-edit", x)
		r.commit("cfg.go from the old checkout", map[string]string{"cfg.go": load + c.tail})
		want := []string{fmt.Sprintf("cfg.go %.9s: drops 0 and puts back 3 lines of it, which reached main after this branch forked", x)}
		if got := afterForkReport(t, r, x); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", c.name, got, want)
		}
	}
}
