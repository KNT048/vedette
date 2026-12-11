package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec" //nolint:depguard // CI helper outside the product: fixed argv (git), no shell
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The revert guard refuses a change that undoes work merged on main: a branch built from an old copy of some files puts them
// back to their old content, and its tests still pass. For every file the change differs on from base (main's tip it lands on),
// each main commit of the last days that touched the file is compared with the change's file:
//   - the change's file is byte-identical to the file before that commit (its work is undone), or the change deletes a file that
//     commit added. Undoing a pull request puts back several of its files at once: two or more files that are not tests, of one
//     commit, block. One such file, or test files only, is a note: a replacement often deletes or rewrites one file another
//     pull request added.
//   - the change re-adds revertMinLines or more lines that commit removed while dropping as many it added (a partial undo): blocks.
// With no time limit, lines that reached main after the branch forked (its author never wrote against them: they came in by
// merging main) and that the change drops with nothing in their place (revertForkDrop or more of one commit in one file), or
// replaces with lines that commit removed (revertForkBack or more), block: the shape of a conflict resolved the wrong way or a
// file copied from an older checkout. Rewriting such lines into new code, or moving them to another place, is not flagged.
// An intended revert names the commit on a line `Reverts: <sha>[, <sha>]` in the pull request's description (or a commit message).

const (
	revertMinLines = 10
	revertForkDrop = 3
	revertForkBack = 2
)

// revertGenerated are the generated paths: they follow their sources and are never compared.
var revertGenerated = []string{"core/api/oas/", "api/openapi.json", "api/route-modules.json", "core/store/coredb/",
	"web/src/lib/openapi.ts", "docs/SCHEMA.sql", "go.sum", "web/pnpm-lock.yaml"}

func revertSkipped(p string) bool {
	if strings.HasPrefix(p, "core/api/routes/") && strings.HasSuffix(p, "_gen.go") {
		return true
	}
	return slices.ContainsFunc(revertGenerated, func(g string) bool {
		return p == g || (strings.HasSuffix(g, "/") && strings.HasPrefix(p, g))
	})
}

// gitRepo runs git in dir (the working directory when empty).
type gitRepo struct{ dir string }

func (g gitRepo) run(args ...string) ([]byte, error) {
	cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // G204: fixed git argv, no shell
	cmd.Dir = g.dir
	return cmd.Output()
}

// show is the file at rev, and false when it does not exist there.
func (g gitRepo) show(rev, path string) ([]byte, bool) {
	out, err := g.run("show", rev+":"+path)
	return out, err == nil
}

// isTestFile is a test, its data or an end-to-end test.
func isTestFile(p string) bool {
	for _, suffix := range []string{"_test.go", ".test.ts", ".test.tsx", ".spec.ts"} {
		if strings.HasSuffix(p, suffix) {
			return true
		}
	}
	return strings.Contains(p, "/testdata/") || strings.Contains(p, "/e2e/")
}

// revertFinding is one main commit a change undoes, on one file.
type revertFinding struct {
	File, SHA, Subject, What string
}

func (f revertFinding) String() string {
	return fmt.Sprintf("%s: %s: %.9s %s", f.File, f.What, f.SHA, f.Subject)
}

// revertCheck lists what the change base..head undoes of the commits of base's history since `since` (a git date such as
// "7.days"), leaving out the commits allow names (by a prefix of their sha, at least 7 characters): what blocks, and the notes.
func revertCheck(g gitRepo, base, head, since string, allow []string) (blocks, notes []revertFinding, checked int, err error) {
	paths, err := changedPaths(g, base, head)
	if err != nil {
		return nil, nil, 0, err
	}
	var found []revertFinding             // blocks
	whole := map[string][]revertFinding{} // earlier commit -> its non-test files put back or deleted
	var order []string
	for _, f := range paths {
		now, exists := g.show(head, f)
		log, err := g.run("log", base, "--since="+since, "--format=%H %s", "--", f)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("git log %s: %w", f, err)
		}
		for line := range strings.Lines(string(log)) {
			sha, subject, _ := strings.Cut(strings.TrimSpace(line), " ")
			if sha == "" || slices.ContainsFunc(allow, func(a string) bool { return strings.HasPrefix(sha, a) }) {
				continue
			}
			before, hadBefore := g.show(sha+"^", f)
			after, hadAfter := g.show(sha, f)
			if hadBefore == hadAfter && bytes.Equal(before, after) {
				continue
			}
			if exists == hadBefore && bytes.Equal(now, before) {
				what := "puts the file back to its content before it"
				if !exists {
					what = "deletes the file it added"
				}
				r := revertFinding{f, sha, subject, what}
				switch {
				case isTestFile(f):
					notes = append(notes, r)
				default:
					if whole[sha] == nil {
						order = append(order, sha)
					}
					whole[sha] = append(whole[sha], r)
				}
				continue
			}
			if !exists || !hadBefore {
				continue
			}
			theirs, err := g.run("diff", "-U0", sha+"^", sha, "--", f)
			if err != nil {
				return nil, nil, 0, err
			}
			ours, err := g.run("diff", "-U0", base, head, "--", f)
			if err != nil {
				return nil, nil, 0, err
			}
			removed, added := diffLines(theirs, '-'), diffLines(theirs, '+')
			readd, drop := countIn(ours, '+', removed), countIn(ours, '-', added)
			if readd >= revertMinLines && drop >= revertMinLines {
				found = append(found, revertFinding{f, sha, subject, fmt.Sprintf("re-adds %d lines it removed and drops %d it added", readd, drop)})
			}
		}
	}
	for _, sha := range order {
		if len(whole[sha]) >= 2 {
			found = append(found, whole[sha]...)
		} else {
			notes = append(notes, whole[sha]...)
		}
	}
	return found, notes, len(paths), nil
}

// changedPaths are the files base..head changes, generated files left out; a renamed file is listed under its new name only (a move
// is not a deletion).
func changedPaths(g gitRepo, base, head string) ([]string, error) {
	out, err := g.run("diff", "--name-only", "-M", "-z", base, head)
	if err != nil {
		return nil, fmt.Errorf("git diff %s %s: %w", base, head, err)
	}
	var paths []string
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" && !revertSkipped(p) {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// forkPoint is where the branch whose tip is tip left base's history: the first parent of the oldest commit of tip's first-parent
// chain that base does not hold ("" when tip adds nothing to base or starts a history of its own).
func forkPoint(g gitRepo, base, tip string) (string, error) {
	out, err := g.run("rev-list", "--first-parent", tip, "--not", base)
	if err != nil {
		return "", fmt.Errorf("git rev-list %s --not %s: %w", tip, base, err)
	}
	own := strings.Fields(string(out))
	if len(own) == 0 {
		return "", nil
	}
	out, err = g.run("rev-parse", "--verify", "-q", own[len(own)-1]+"^1")
	if err != nil {
		return "", nil //nolint:nilerr // a root commit has no parent: no fork point
	}
	return strings.TrimSpace(string(out)), nil
}

// isAncestor reports whether commit a is in b's history.
func (g gitRepo) isAncestor(a, b string) (bool, error) {
	_, err := g.run("merge-base", "--is-ancestor", a, b)
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("git merge-base --is-ancestor %s %s: %w", a, b, err)
}

var (
	hunkHeader  = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@`)
	blameHeader = regexp.MustCompile(`^([0-9a-f]{40}) \d+ \d+`)
)

// diffHunk is one hunk of a -U0 diff: the first old line it removes, how many, and the lines it removes and adds.
type diffHunk struct {
	start, n  int
	rem, adds []string
}

func parseHunks(diff []byte) []diffHunk {
	var hs []diffHunk
	for l := range strings.Lines(string(diff)) {
		l = strings.TrimRight(l, "\n")
		if m := hunkHeader.FindStringSubmatch(l); m != nil {
			h := diffHunk{n: 1}
			h.start, _ = strconv.Atoi(m[1])
			if m[2] != "" {
				h.n, _ = strconv.Atoi(m[2])
			}
			hs = append(hs, h)
			continue
		}
		if len(hs) == 0 {
			continue
		}
		h := &hs[len(hs)-1]
		switch {
		case isDiffLine(l, '-'):
			h.rem = append(h.rem, l[1:])
		case isDiffLine(l, '+'):
			h.adds = append(h.adds, l[1:])
		}
	}
	return hs
}

// longLine is a line long enough to count (short lines such as `}` repeat everywhere).
func longLine(l string) bool { return len(strings.TrimSpace(l)) > 8 }

// afterForkCheck lists, per earlier commit and file, the lines of commits that reached base after fork (the branch's fork point)
// and that the change base..head drops with nothing in their place, or replaces with lines that commit removed. A removed line
// whose text the change adds anywhere moved; a hunk's new lines stand in for as many removed ones (a rewrite).
func afterForkCheck(g gitRepo, base, head, fork string, paths, allow []string) ([]revertFinding, error) {
	if fork == "" || len(paths) == 0 {
		return nil, nil
	}
	all, err := g.run(append([]string{"diff", "-U0", base, head, "--"}, paths...)...)
	if err != nil {
		return nil, fmt.Errorf("git diff %s %s: %w", base, head, err)
	}
	addedAnywhere := map[string]bool{}
	for l := range strings.Lines(string(all)) {
		if l = strings.TrimRight(l, "\n"); isDiffLine(l, '+') {
			addedAnywhere[strings.TrimSpace(l[1:])] = true
		}
	}
	after := map[string]bool{}
	afterFork := func(sha string) (bool, error) {
		if v, ok := after[sha]; ok {
			return v, nil
		}
		in, err := g.isAncestor(sha, fork)
		after[sha] = !in
		return !in, err
	}
	allowed := func(sha string) bool {
		return slices.ContainsFunc(allow, func(a string) bool { return strings.HasPrefix(sha, a) })
	}
	type key struct{ sha, file string }
	dropped, back := map[key]int{}, map[key]int{}
	for _, f := range paths {
		d, err := g.run("diff", "-U0", base, head, "--", f)
		if err != nil {
			return nil, err
		}
		removedBy := map[string]map[string]bool{} // commit -> the lines it removed from f
		for _, h := range parseHunks(d) {
			if h.n == 0 || len(h.rem) == 0 {
				continue
			}
			bl, err := g.run("blame", "--porcelain", "-L", fmt.Sprintf("%d,%d", h.start, h.start+h.n-1), base, "--", f)
			if err != nil {
				return nil, fmt.Errorf("git blame %s %s: %w", base, f, err)
			}
			var shas []string
			for l := range strings.Lines(string(bl)) {
				if m := blameHeader.FindStringSubmatch(l); m != nil {
					shas = append(shas, m[1])
				}
			}
			remText := map[string]bool{}
			for _, r := range h.rem {
				remText[strings.TrimSpace(r)] = true
			}
			fresh := 0
			for _, a := range h.adds {
				if longLine(a) && !remText[strings.TrimSpace(a)] {
					fresh++
				}
			}
			gone := map[string]int{}
			var seen []string
			for i, r := range h.rem {
				if i >= len(shas) {
					break
				}
				sha := shas[i]
				if !slices.Contains(seen, sha) {
					seen = append(seen, sha)
				}
				if !longLine(r) || addedAnywhere[strings.TrimSpace(r)] || allowed(sha) {
					continue
				}
				if ok, err := afterFork(sha); err != nil {
					return nil, err
				} else if ok {
					gone[sha]++
				}
			}
			// the hunk's new lines stand in for removed ones, the commit with the most lines first
			order := slices.Collect(maps.Keys(gone))
			slices.SortFunc(order, func(a, b string) int { return cmp.Or(gone[b]-gone[a], strings.Compare(a, b)) })
			for _, sha := range order {
				take := min(fresh, gone[sha])
				fresh -= take
				dropped[key{sha, f}] += gone[sha] - take
			}
			// new lines that are the very lines a commit after the fork removed: its change undone
			for _, sha := range seen {
				if allowed(sha) {
					continue
				}
				if ok, err := afterFork(sha); err != nil {
					return nil, err
				} else if !ok {
					continue
				}
				if removedBy[sha] == nil {
					theirs, _ := g.run("diff", "-U0", sha+"^", sha, "--", f) // a root commit removed nothing
					removedBy[sha] = diffLines(theirs, '-')
				}
				for _, a := range h.adds {
					if longLine(a) && removedBy[sha][strings.TrimSpace(a)] {
						back[key{sha, f}]++
					}
				}
			}
		}
	}
	keys := map[key]bool{}
	for k := range dropped {
		keys[k] = true
	}
	for k := range back {
		keys[k] = true
	}
	var found []revertFinding
	for k := range keys {
		dn, bn := dropped[k], back[k]
		if dn < revertForkDrop && bn < revertForkBack {
			continue
		}
		subject, _ := g.run("log", "-1", "--format=%s", k.sha)
		found = append(found, revertFinding{k.file, k.sha, strings.TrimSpace(string(subject)),
			fmt.Sprintf("drops %d and puts back %d lines of it, which reached main after this branch forked", dn, bn)})
	}
	slices.SortFunc(found, func(a, b revertFinding) int {
		return cmp.Or(strings.Compare(a.File, b.File), strings.Compare(a.SHA, b.SHA))
	})
	return found, nil
}

// diffLines are the trimmed lines a -U0 diff removes (sign '-') or adds ('+'), longer than a few characters (short lines such as
// `}` repeat everywhere).
func diffLines(diff []byte, sign byte) map[string]bool {
	set := map[string]bool{}
	for l := range strings.Lines(string(diff)) {
		l = strings.TrimRight(l, "\n")
		if isDiffLine(l, sign) && len(strings.TrimSpace(l)) > 8 {
			set[strings.TrimSpace(l[1:])] = true
		}
	}
	return set
}

// countIn counts the lines a diff removes or adds (sign) that are in set.
func countIn(diff []byte, sign byte, set map[string]bool) int {
	n := 0
	for l := range strings.Lines(string(diff)) {
		l = strings.TrimRight(l, "\n")
		if isDiffLine(l, sign) && set[strings.TrimSpace(l[1:])] {
			n++
		}
	}
	return n
}

func isDiffLine(l string, sign byte) bool {
	return len(l) > 0 && l[0] == sign && !strings.HasPrefix(l, string([]byte{sign, sign, sign}))
}

var (
	revertsLine = regexp.MustCompile(`(?mi)^[ \t]*Reverts:[ \t]*([0-9a-f]{7,40}(?:[ \t]*,[ \t]*[0-9a-f]{7,40})*)[ \t]*\r?$`)
	prNumberRef = regexp.MustCompile(`\(#([0-9]+)\)`)
	queuePR     = regexp.MustCompile(`/pr-([0-9]+)-[0-9a-f]+$`)
)

// allowedReverts are the commit shas named on `Reverts:` lines of text.
func allowedReverts(text string) []string {
	var out []string
	for _, m := range revertsLine.FindAllStringSubmatch(text, -1) {
		for s := range strings.SplitSeq(m[1], ",") {
			out = append(out, strings.ToLower(strings.TrimSpace(s)))
		}
	}
	return out
}

// revertGuard is `ci revert-guard [BASE]`: on a pull request base is the first parent of its merge commit, in the merge queue the
// base of the group; the allowed reverts come from the pull request descriptions and the commit messages of the change.
func revertGuard(args []string) error {
	event := os.Getenv("GITHUB_EVENT_NAME")
	var payload struct {
		PullRequest struct {
			Body string `json:"body"`
		} `json:"pull_request"`
		MergeGroup struct {
			BaseSHA string `json:"base_sha"`
			HeadRef string `json:"head_ref"`
		} `json:"merge_group"`
	}
	if p := os.Getenv("GITHUB_EVENT_PATH"); p != "" {
		b, err := os.ReadFile(p) //nolint:gosec // G304: the event file the runner writes
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &payload); err != nil {
			return fmt.Errorf("event payload: %w", err)
		}
	}
	base := "HEAD^1"
	switch {
	case len(args) == 1:
		base = args[0]
	case len(args) > 1:
		return fmt.Errorf("usage: ci revert-guard [BASE]")
	case event == "merge_group":
		base = payload.MergeGroup.BaseSHA
	case event != "pull_request":
		fmt.Println("revert-guard: runs on pull requests and in the merge queue only")
		return nil
	}
	g := gitRepo{}
	text := payload.PullRequest.Body
	msgs, err := g.run("log", "--format=%B", base+"..HEAD")
	if err != nil {
		return fmt.Errorf("git log %s..HEAD (is the history fetched?): %w", base, err)
	}
	text += "\n" + string(msgs)
	if event == "merge_group" { // the descriptions of every pull request of the group: this one and those queued before it
		prs := map[string]bool{}
		if m := queuePR.FindStringSubmatch(payload.MergeGroup.HeadRef); m != nil {
			prs[m[1]] = true
		}
		for _, m := range prNumberRef.FindAllStringSubmatch(string(msgs), -1) {
			prs[m[1]] = true
		}
		for n := range prs {
			var pr struct {
				Body string `json:"body"`
			}
			if err := githubGet(context.Background(), "pulls/"+n, &pr); err != nil {
				return fmt.Errorf("read pull request #%s: %w", n, err)
			}
			text += "\n" + pr.Body
		}
	}
	allow := allowedReverts(text)
	found, notes, files, err := revertCheck(g, base, "HEAD", "7.days", allow)
	if err != nil {
		return err
	}
	late, err := afterForkLines(g, event, base, payload.MergeGroup.HeadRef, allow)
	if err != nil {
		return err
	}
	found = append(found, late...)
	if len(notes) > 0 {
		fmt.Println("revert-guard: note (not blocking): these files go back to before a recent pull request; make sure that is meant:")
		for _, f := range notes {
			fmt.Printf("  %s\n", f)
			fmt.Printf("::warning file=%s::back to before %.9s (%s): %s\n", f.File, f.SHA, f.Subject, f.What)
		}
	}
	if len(found) == 0 {
		fmt.Printf("revert-guard: clean (%d changed files checked against 7 days of main; allowed reverts: %v)\n", files, allow)
		return nil
	}
	fmt.Println("revert-guard: this change would undo work merged on main:")
	for _, f := range found {
		fmt.Printf("  %s\n", f)
		fmt.Printf("::error file=%s::undoes %.9s (%s): %s\n", f.File, f.SHA, f.Subject, f.What)
	}
	fmt.Println("Merge origin/main into the branch again and keep main's side for these files. If the revert is intended, add a line")
	fmt.Println("`Reverts: <sha>[, <sha>]` naming the commits to the pull request description, with the reason.")
	return fmt.Errorf("%d changes undo work merged on main", len(found))
}

// afterForkLines runs afterForkCheck on the change this run lands: on a pull request the merge commit against its first parent,
// with the branch's own tip (the second parent) for the fork point; in the merge queue the group's last commit (the pull request of
// head_ref, squashed) against its parent, with that pull request's head fetched for the fork point; run by hand, HEAD against base.
// A fork point that cannot be read is a note, never a block.
func afterForkLines(g gitRepo, event, base, headRef string, allow []string) ([]revertFinding, error) {
	from, tip := base, "HEAD"
	switch event {
	case "pull_request":
		from, tip = "HEAD^1", "HEAD^2"
	case "merge_group":
		m := queuePR.FindStringSubmatch(headRef)
		if m == nil {
			fmt.Printf("revert-guard: note: no pull request in %q, lines that reached main after the branch forked are not checked\n", headRef)
			return nil, nil
		}
		var pr struct {
			Head struct {
				SHA string `json:"sha"`
			} `json:"head"`
		}
		if err := githubGet(context.Background(), "pulls/"+m[1], &pr); err != nil {
			return nil, fmt.Errorf("read pull request #%s: %w", m[1], err)
		}
		if _, err := g.run("fetch", "--no-tags", "-q", "origin", "refs/pull/"+m[1]+"/head"); err != nil {
			fmt.Printf("revert-guard: note: could not fetch #%s's branch (%v), lines that reached main after it forked are not checked\n", m[1], err)
			return nil, nil
		}
		from, tip = "HEAD^1", pr.Head.SHA
	}
	if _, err := g.run("rev-parse", "--verify", "-q", tip+"^{commit}"); err != nil {
		fmt.Printf("revert-guard: note: no branch tip %s, lines that reached main after the branch forked are not checked\n", tip)
		return nil, nil //nolint:nilerr // a note, not a block
	}
	fork, err := forkPoint(g, base, tip)
	if err != nil {
		return nil, err
	}
	paths, err := changedPaths(g, from, "HEAD")
	if err != nil {
		return nil, err
	}
	return afterForkCheck(g, from, "HEAD", fork, paths, allow)
}
