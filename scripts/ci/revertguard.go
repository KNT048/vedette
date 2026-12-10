package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec" //nolint:depguard // CI helper outside the product: fixed argv (git), no shell
	"regexp"
	"slices"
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
// An intended revert names the commit on a line `Reverts: <sha>[, <sha>]` in the pull request's description (or a commit message).

const revertMinLines = 10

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
	// a renamed file is listed under its new name only: a move is not a deletion
	out, err := g.run("diff", "--name-only", "-M", "-z", base, head)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("git diff %s %s: %w", base, head, err)
	}
	var paths []string
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" && !revertSkipped(p) {
			paths = append(paths, p)
		}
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
