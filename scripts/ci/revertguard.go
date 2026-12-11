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
// replaces with lines that commit removed (revertForkBack or more), block: the shape of a conflict resolved the wrong way (keeping
// the branch's own side), a file copied from an older checkout or renamed from one, a branch built by merging older work onto a
// fresh main. Rewriting such lines into new code after the branch has them, or moving them to another place, is not flagged; on
// test files it is a note.
// An intended revert names the commit on a line `Reverts: <sha>[, <sha>]` in the pull request's description (or a commit message).

const (
	revertMinLines = 10
	revertForkDrop = 3
	revertForkBack = 2
)

// revertGenerated are the generated paths: they follow their sources and are never compared.
var revertGenerated = []string{"core/api/oas/", "api/openapi.json", "api/route-modules.json", "core/store/coredb/",
	"web/src/lib/openapi.ts", "docs/SCHEMA.sql", "content/nucleipack/index.json", "go.sum", "web/pnpm-lock.yaml"}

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

// changedFile is a file the change touches: its path on base (from, "" when the change adds it) and on head (to, "" when the change
// deletes it); a renamed file has both.
type changedFile struct{ from, to string }

// paths are the file's paths on both sides, each once.
func (c changedFile) paths() []string {
	switch {
	case c.from == "":
		return []string{c.to}
	case c.to == "" || c.to == c.from:
		return []string{c.from}
	}
	return []string{c.from, c.to}
}

// changedFiles are the files base..head changes, generated files left out, a renamed file paired with its old path.
func changedFiles(g gitRepo, base, head string) ([]changedFile, error) {
	out, err := g.run("diff", "--name-status", "-M", "-z", base, head)
	if err != nil {
		return nil, fmt.Errorf("git diff %s %s: %w", base, head, err)
	}
	f := strings.Split(string(out), "\x00")
	var files []changedFile
	for i := 0; i+1 < len(f) && f[i] != ""; {
		status, p := f[i], f[i+1]
		c := changedFile{p, p}
		i += 2
		switch status[0] {
		case 'A':
			c.from = ""
		case 'D':
			c.to = ""
		case 'R', 'C':
			if i >= len(f) || f[i] == "" {
				return nil, fmt.Errorf("git diff --name-status: no new path after %s %q", status, p)
			}
			c.to = f[i]
			i++
			if status[0] == 'C' { // a copy leaves its source in place
				c.from = ""
			}
		}
		if !revertSkipped(cmp.Or(c.to, c.from)) {
			files = append(files, c)
		}
	}
	return files, nil
}

// changedPaths are the files base..head changes, generated files left out; a renamed file is listed under its new name only (a move
// is not a deletion).
func changedPaths(g gitRepo, base, head string) ([]string, error) {
	files, err := changedFiles(g, base, head)
	if err != nil {
		return nil, err
	}
	paths := make([]string, len(files))
	for i, c := range files {
		paths[i] = cmp.Or(c.to, c.from)
	}
	return paths, nil
}

// forkPoint is where the branch whose tip is tip left base's history: the oldest commit of base its own commits (those of tip that
// base lacks) grow from, over every parent, so a branch built by merging older work onto a fresh main forks where that work did.
// It is "" when tip adds nothing to base or has no history in common with it.
func forkPoint(g gitRepo, base, tip string) (string, error) {
	out, err := g.run("rev-list", "--boundary", tip, "--not", base)
	if err != nil {
		return "", fmt.Errorf("git rev-list --boundary %s --not %s: %w", tip, base, err)
	}
	var edge []string
	for _, l := range strings.Fields(string(out)) {
		if sha, ok := strings.CutPrefix(l, "-"); ok {
			edge = append(edge, sha)
		}
	}
	switch len(edge) {
	case 0:
		return "", nil
	case 1:
		return edge[0], nil
	}
	out, err = g.run(append([]string{"merge-base", "--octopus"}, edge...)...)
	if err != nil {
		return "", nil //nolint:nilerr // no common ancestor: no fork point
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
	hunkHeader  = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)
	blameHeader = regexp.MustCompile(`^([0-9a-f]{40}) (\d+) (\d+)`)
)

// diffHunk is one hunk of a -U0 diff: its old and new line ranges (first line, count) and the lines it removes and adds.
type diffHunk struct {
	start, n, newStart, newN int
	rem, adds                []string
}

// parseHunks reads the hunks of a -U0 diff by the line counts of their headers, so a removed line starting with "--" or an added one
// starting with "++" is content, not a file header.
func parseHunks(diff []byte) []diffHunk {
	var hs []diffHunk
	oldLeft, newLeft := 0, 0
	for l := range strings.Lines(string(diff)) {
		l = strings.TrimSuffix(l, "\n")
		if oldLeft > 0 || newLeft > 0 {
			h := &hs[len(hs)-1]
			switch {
			case strings.HasPrefix(l, "-") && oldLeft > 0:
				h.rem = append(h.rem, l[1:])
				oldLeft--
			case strings.HasPrefix(l, "+") && newLeft > 0:
				h.adds = append(h.adds, l[1:])
				newLeft--
			case strings.HasPrefix(l, " "): // context (none with -U0)
				oldLeft, newLeft = oldLeft-1, newLeft-1
			}
			continue // "\ No newline at end of file"
		}
		if m := hunkHeader.FindStringSubmatch(l); m != nil {
			h := diffHunk{start: hunkCount(m[1]), n: hunkCount(m[2]), newStart: hunkCount(m[3]), newN: hunkCount(m[4])}
			oldLeft, newLeft = h.n, h.newN
			hs = append(hs, h)
		}
	}
	return hs
}

// hunkCount is a number of a hunk header; a count left out is 1.
func hunkCount(s string) int {
	if s == "" {
		return 1
	}
	n, _ := strconv.Atoi(s)
	return n
}

// longLine is a line long enough to count (short lines such as `}` repeat everywhere).
func longLine(l string) bool { return len(strings.TrimSpace(l)) > 8 }

// blamed is where a line came from: the commit, the file's path in it and the line's number in that commit's version.
type blamed struct {
	sha, path string
	line      int
}

// blameRemoved blames, in one run, the lines of path at rev that the hunks remove, ignoring whitespace and following lines moved
// within the file (-w -M): line number at rev -> where it came from.
func blameRemoved(g gitRepo, rev, path string, hs []diffHunk) (map[int]blamed, error) {
	args := []string{"blame", "--porcelain", "-w", "-M"}
	for _, h := range hs {
		if h.n > 0 {
			args = append(args, "-L", fmt.Sprintf("%d,+%d", h.start, h.n))
		}
	}
	if !slices.Contains(args, "-L") {
		return nil, nil
	}
	out, err := g.run(append(args, rev, "--", path)...)
	if err != nil {
		return nil, fmt.Errorf("git blame %s %s: %w", rev, path, err)
	}
	got := map[int]blamed{}
	pathOf := map[string]string{} // the porcelain names a commit's path once, or on every group when it has several
	var cur blamed
	final := 0
	for l := range strings.Lines(string(out)) {
		l = strings.TrimSuffix(l, "\n")
		if strings.HasPrefix(l, "\t") { // the line's content ends its entry
			cur.path = pathOf[cur.sha]
			got[final] = cur
			continue
		}
		if m := blameHeader.FindStringSubmatch(l); m != nil {
			cur.sha = m[1]
			cur.line, _ = strconv.Atoi(m[2])
			final, _ = strconv.Atoi(m[3])
			continue
		}
		if name, ok := strings.CutPrefix(l, "filename "); ok {
			if u, err := strconv.Unquote(name); err == nil && strings.HasPrefix(name, `"`) { // core.quotePath
				name = u
			}
			pathOf[cur.sha] = name
		}
	}
	return got, nil
}

// forkedBranch is the branch a change lands: its tip, the main it lands on (its own commits are those of tip that main lacks) and
// its fork point.
type forkedBranch struct{ tip, main, fork string }

// afterForkCheck lists, per earlier commit and file, the lines of commits that reached base after the branch forked and that the
// change base..head drops with nothing in their place, or replaces with lines that commit removed where it wrote them:
//   - a removed line whose text the change adds anywhere moved;
//   - a removed line the branch's own commits wrote before they had that commit is the branch's (a stacked branch, a cherry-pick);
//   - a hunk's new lines stand in for as many removed ones (a rewrite), each once, the commit with the most lines first, except
//     lines the branch wrote before it had that commit: keeping its own side of a conflict is no rewrite of the other side;
//   - a new line that commit removed in the hunk that wrote the dropped line, and that base no longer has anywhere in the file,
//     puts its change back.
func afterForkCheck(g gitRepo, base, head string, br forkedBranch, files []changedFile, allow []string) ([]revertFinding, error) {
	if br.fork == "" || len(files) == 0 {
		return nil, nil
	}
	type fileDiff struct {
		changedFile
		hunks []diffHunk
	}
	var diffs []fileDiff
	addedAnywhere := map[string]bool{}
	for _, c := range files {
		d, err := g.run(append([]string{"diff", "-U0", "-M", base, head, "--"}, c.paths()...)...)
		if err != nil {
			return nil, fmt.Errorf("git diff %s %s -- %s: %w", base, head, strings.Join(c.paths(), " "), err)
		}
		hs := parseHunks(d)
		for _, h := range hs {
			for _, a := range h.adds {
				addedAnywhere[strings.TrimSpace(a)] = true
			}
		}
		diffs = append(diffs, fileDiff{c, hs})
	}
	after := map[string]bool{}
	afterFork := func(sha string) (bool, error) {
		if v, ok := after[sha]; ok {
			return v, nil
		}
		in, err := g.isAncestor(sha, br.fork)
		after[sha] = !in
		return !in, err
	}
	allowed := func(sha string) bool {
		return slices.ContainsFunc(allow, func(a string) bool { return strings.HasPrefix(sha, a) })
	}
	// the lines an own commit added to a file
	commitAdds := map[[2]string]map[string]bool{}
	addsOf := func(c string, paths []string) map[string]bool {
		k := [2]string{c, strings.Join(paths, "\x00")}
		if set, ok := commitAdds[k]; ok {
			return set
		}
		set := map[string]bool{}
		d, _ := g.run(append([]string{"diff", "-U0", "-M", c + "^1", c, "--"}, paths...)...) // a root commit: nothing
		for _, h := range parseHunks(d) {
			for _, a := range h.adds {
				set[strings.TrimSpace(a)] = true
			}
		}
		commitAdds[k] = set
		return set
	}
	// the branch's own commits that changed a file, and those that have commit sha (written after the branch had it)
	touching := map[string][]string{}
	hadIt := map[string]map[string]bool{}
	// the lines the branch's own commits wrote to a file before they had commit sha
	ownCache := map[[2]string]map[string]bool{}
	ownBefore := func(sha string, c changedFile) (map[string]bool, error) {
		paths := strings.Join(c.paths(), "\x00")
		if set, ok := ownCache[[2]string{sha, paths}]; ok {
			return set, nil
		}
		own, ok := touching[paths]
		if !ok {
			out, err := g.run(append([]string{"rev-list", "--no-merges", "--full-history", br.tip, "--not", br.main, "--"}, c.paths()...)...)
			if err != nil {
				return nil, fmt.Errorf("git rev-list %s --not %s: %w", br.tip, br.main, err)
			}
			own = strings.Fields(string(out))
			touching[paths] = own
		}
		if hadIt[sha] == nil {
			out, err := g.run("rev-list", "--ancestry-path", sha+".."+br.tip)
			if err != nil {
				return nil, fmt.Errorf("git rev-list --ancestry-path %s..%s: %w", sha, br.tip, err)
			}
			hadIt[sha] = map[string]bool{}
			for _, c := range strings.Fields(string(out)) {
				hadIt[sha][c] = true
			}
		}
		set := map[string]bool{}
		for _, o := range own {
			if !hadIt[sha][o] {
				maps.Copy(set, addsOf(o, c.paths()))
			}
		}
		ownCache[[2]string{sha, paths}] = set
		return set, nil
	}
	// the lines commit sha removed in the hunk that wrote line b.line of its version of b.path
	theirHunks := map[[2]string][]diffHunk{}
	removedWith := func(b blamed) []string {
		k := [2]string{b.sha, b.path}
		hs, ok := theirHunks[k]
		if !ok {
			d, _ := g.run("diff", "-U0", b.sha+"^1", b.sha, "--", b.path) // a root commit removed nothing
			hs = parseHunks(d)
			theirHunks[k] = hs
		}
		for _, h := range hs {
			if b.line >= h.newStart && b.line < h.newStart+h.newN {
				return h.rem
			}
		}
		return nil
	}
	type key struct{ sha, file string }
	dropped, back := map[key]int{}, map[key]int{}
	renamed := map[string]string{}
	for _, fd := range diffs {
		if fd.from == "" {
			continue
		}
		blame, err := blameRemoved(g, base, fd.from, fd.hunks)
		if err != nil {
			return nil, err
		}
		name := cmp.Or(fd.to, fd.from)
		if fd.to != "" && fd.to != fd.from {
			renamed[name] = fd.from
		}
		var inBase map[string]bool // the lines base still has in the file
		for _, h := range fd.hunks {
			if h.n == 0 {
				continue
			}
			gone := map[string]int{}
			var seen []string
			putBack := map[string]map[string]bool{}
			common := map[string]map[string]bool{} // lines the commit removed that base still has elsewhere in the file
			for i, r := range h.rem {
				b, ok := blame[h.start+i]
				if !ok || allowed(b.sha) {
					continue
				}
				if ok, err := afterFork(b.sha); err != nil {
					return nil, err
				} else if !ok {
					continue
				}
				mine, err := ownBefore(b.sha, fd.changedFile)
				if err != nil {
					return nil, err
				}
				text := strings.TrimSpace(r)
				if mine[text] {
					continue
				}
				if putBack[b.sha] == nil {
					seen = append(seen, b.sha)
					putBack[b.sha], common[b.sha] = map[string]bool{}, map[string]bool{}
				}
				for _, x := range removedWith(b) {
					if x = strings.TrimSpace(x); !longLine(x) {
						continue
					}
					if inBase == nil {
						inBase = map[string]bool{}
						if body, ok := g.show(base, fd.from); ok {
							for l := range strings.Lines(string(body)) {
								inBase[strings.TrimSpace(l)] = true
							}
						}
					}
					if inBase[x] {
						common[b.sha][x] = true
					} else {
						putBack[b.sha][x] = true
					}
				}
				if longLine(text) && !addedAnywhere[text] {
					gone[b.sha]++
				}
			}
			remText := map[string]bool{}
			for _, r := range h.rem {
				remText[strings.TrimSpace(r)] = true
			}
			used := make([]bool, len(h.adds))
			order := slices.Collect(maps.Keys(gone))
			slices.SortFunc(order, func(a, b string) int { return cmp.Or(gone[b]-gone[a], strings.Compare(a, b)) })
			for _, sha := range order {
				mine, err := ownBefore(sha, fd.changedFile)
				if err != nil {
					return nil, err
				}
				take := 0
				for j, a := range h.adds {
					if take == gone[sha] {
						break
					}
					if a = strings.TrimSpace(a); !used[j] && longLine(a) && !remText[a] && !mine[a] {
						used[j], take = true, take+1
					}
				}
				dropped[key{sha, name}] += gone[sha] - take
			}
			// a line base still has elsewhere counts as put back only when the hunk adds nothing new: then it is an old copy
			// (`return fmt.Errorf(…)` back to `return err`), not a rewrite that happens to repeat a common line
			for _, sha := range seen {
				pure := true
				for _, a := range h.adds {
					if a = strings.TrimSpace(a); longLine(a) && !putBack[sha][a] && !common[sha][a] && !remText[a] {
						pure = false
						break
					}
				}
				for _, a := range h.adds {
					if a = strings.TrimSpace(a); putBack[sha][a] || (pure && common[sha][a]) {
						back[key{sha, name}]++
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
		what := fmt.Sprintf("drops %d and puts back %d lines of it, which reached main after this branch forked", dn, bn)
		if old, ok := renamed[k.file]; ok {
			what += " (renamed from " + old + ")"
		}
		found = append(found, revertFinding{k.file, k.sha, strings.TrimSpace(string(subject)), what})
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
	for _, l := range hunkLines(diff, sign) {
		if longLine(l) {
			set[strings.TrimSpace(l)] = true
		}
	}
	return set
}

// countIn counts the lines a diff removes or adds (sign) that are in set.
func countIn(diff []byte, sign byte, set map[string]bool) int {
	n := 0
	for _, l := range hunkLines(diff, sign) {
		if set[strings.TrimSpace(l)] {
			n++
		}
	}
	return n
}

// hunkLines are the lines a -U0 diff removes (sign '-') or adds ('+').
func hunkLines(diff []byte, sign byte) []string {
	var out []string
	for _, h := range parseHunks(diff) {
		if sign == '-' {
			out = append(out, h.rem...)
		} else {
			out = append(out, h.adds...)
		}
	}
	return out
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
	late, lateNotes, err := afterForkLines(g, event, base, payload.MergeGroup.HeadRef, allow)
	if err != nil {
		return err
	}
	found, notes = append(found, late...), append(notes, lateNotes...)
	if len(notes) > 0 {
		fmt.Println("revert-guard: note (not blocking): this change undoes these files or lines of other pull requests; make sure that is meant:")
		for _, f := range notes {
			fmt.Printf("  %s\n", f)
			fmt.Printf("::warning file=%s::undoes %.9s (%s): %s\n", f.File, f.SHA, f.Subject, f.What)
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
// Findings on test files are notes. A branch tip that cannot be read is a note, never a block.
func afterForkLines(g gitRepo, event, base, headRef string, allow []string) (blocks, notes []revertFinding, err error) {
	from, tip := base, "HEAD"
	switch event {
	case "pull_request":
		from, tip = "HEAD^1", "HEAD^2"
	case "merge_group":
		m := queuePR.FindStringSubmatch(headRef)
		if m == nil {
			fmt.Printf("revert-guard: note: no pull request in %q, lines that reached main after the branch forked are not checked\n", headRef)
			return nil, nil, nil
		}
		if _, err := g.run("fetch", "--no-tags", "-q", "origin", "refs/pull/"+m[1]+"/head"); err != nil {
			fmt.Printf("revert-guard: note: could not fetch #%s's branch (%v), lines that reached main after it forked are not checked\n", m[1], err)
			return nil, nil, nil
		}
		from, tip = "HEAD^1", "FETCH_HEAD"
	}
	out, err := g.run("rev-parse", "--verify", "-q", tip+"^{commit}")
	if err != nil {
		fmt.Printf("revert-guard: note: no branch tip %s, lines that reached main after the branch forked are not checked\n", tip)
		return nil, nil, nil //nolint:nilerr // a note, not a block
	}
	tip = strings.TrimSpace(string(out))
	fork, err := forkPoint(g, base, tip)
	if err != nil {
		return nil, nil, err
	}
	files, err := changedFiles(g, from, "HEAD")
	if err != nil {
		return nil, nil, err
	}
	found, err := afterForkCheck(g, from, "HEAD", forkedBranch{tip, base, fork}, files, allow)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range found {
		if isTestFile(f.File) {
			notes = append(notes, f)
		} else {
			blocks = append(blocks, f)
		}
	}
	return blocks, notes, nil
}
