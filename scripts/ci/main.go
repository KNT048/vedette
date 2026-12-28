package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec" //nolint:depguard // CI helper outside the product: fixed argv (git, go), no shell
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ci:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: ci changes | ci revert-guard [BASE] | ci shard I N [cached|uncached|heavy] | ci splits [skip] | ci times LOG | ci flaky RUN_URL PKG_LIMIT JOB_LIMIT JOBS_TSV < LOGS | ci skip")
	}
	switch args[0] {
	case "changes":
		return changes()
	case "revert-guard":
		return revertGuard(args[1:])
	case "shard":
		if len(args) != 3 && (len(args) != 4 || (args[3] != "cached" && args[3] != "uncached" && args[3] != "heavy")) {
			return fmt.Errorf("usage: ci shard I N [cached|uncached|heavy]")
		}
		i, e1 := strconv.Atoi(args[1])
		n, e2 := strconv.Atoi(args[2])
		if e1 != nil || e2 != nil || n < 1 || i < 1 || i > n {
			return fmt.Errorf("shard: I and N must be integers with 1 <= I <= N")
		}
		mode := ""
		if len(args) == 4 {
			mode = args[3]
		}
		return shardCmd(i, n, mode)
	case "splits":
		return printSplits(os.Stdout, len(args) == 2 && args[1] == "skip")
	case "flaky":
		if len(args) != 6 {
			return fmt.Errorf("usage: ci flaky RUN_URL GO_TEST_RESULT PKG_LIMIT JOB_LIMIT JOBS_TSV < LOGS")
		}
		if r := args[2]; r != "success" && r != "failure" && r != "cancelled" {
			return fmt.Errorf("flaky: GO_TEST_RESULT must be success, failure or cancelled (needs.go-test.result), not %q", r)
		}
		pkgLimit, e1 := time.ParseDuration(args[3])
		jobLimit, e2 := time.ParseDuration(args[4])
		if e1 != nil || e2 != nil || pkgLimit <= 0 || jobLimit <= 0 {
			return fmt.Errorf("flaky: PKG_LIMIT and JOB_LIMIT must be durations such as 40m")
		}
		f, err := os.Open(args[5]) //nolint:gosec // G304: the jobs file ci-flaky writes
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return printReport(os.Stdin, f, os.Stdout, args[1], args[2], pkgLimit, jobLimit)
	case "skip":
		return printSkip(skipTestsTXT, time.Now().UTC(), os.Stdout, os.Stderr)
	case "times":
		if len(args) != 2 {
			return fmt.Errorf("usage: ci times LOG")
		}
		f, err := os.Open(args[1]) //nolint:gosec // G703: the CI log a maintainer names on the command line
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return printTimes(f, os.Stdout)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// changes prints the job switches as key=value lines to $GITHUB_OUTPUT (stdout when unset).
// On a pull request the checkout has fetch-depth 2, so HEAD^1 is the base tip of the PR merge commit.
func changes() error {
	event := os.Getenv("GITHUB_EVENT_NAME")
	var paths []string
	ok := false
	if event == "pull_request" {
		var err error
		if paths, err = changedSince("HEAD^1"); err == nil {
			ok = true
		} else {
			fmt.Fprintln(os.Stderr, "ci: git diff failed, running everything:", err)
		}
	}
	o := Decide(event, paths, ok)
	webtests := "changed"
	if o.WebAll {
		webtests = "all"
	}
	// A push to main does not run again the jobs the merge queue passed on this very commit and that keep no cache.
	queued := pushReuse(event)
	web := o.Web && (!queued["web-verify"] || !queued["web-test"]) // the queue ran vitest in its own shards (web-test)
	release := o.Go && !queued["go-release"]
	text := fmt.Sprintf("go=%t\ntests=%t\nweb=%t\nwebtests=%s\nrelease=%t\nvuln=%t\naudit=%t\n", o.Go, o.Tests, web, webtests, release, o.Vuln, o.Audit)
	fmt.Fprintf(os.Stderr, "ci: event=%q changed=%d\n%s", event, len(paths), text)
	if f := os.Getenv("GITHUB_OUTPUT"); f != "" {
		w, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // G304: $GITHUB_OUTPUT is set by the runner
		if err != nil {
			return err
		}
		if _, err = w.WriteString(text); err != nil {
			_ = w.Close()
			return err
		}
		return w.Close()
	}
	fmt.Print(text)
	return nil
}

// changedSince lists the repo paths changed between base and HEAD; a rename counts as a delete and an add.
func changedSince(base string) ([]string, error) {
	//nolint:gosec // G204: fixed argv, no shell; base is HEAD^1 from ci.yml or the maintainer's CHANGED_BASE
	out, err := exec.CommandContext(context.Background(), "git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD").Output()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, p := range bytes.Split(out, []byte{0}) {
		if len(p) > 0 {
			paths = append(paths, string(p))
		}
	}
	return paths, nil
}

type pkg struct {
	path   string
	weight int64
}

//go:embed testtime.tsv
var testTimeTSV string

const modulePath = "github.com/knt048/vedette"

// splitTests are tests that weigh as much as the rest of their package together (a package is the unit of a shard, so one such test
// fixes the shortest the slowest shard can be). Each runs in a shard of its own, as `go test PKG -run ^TEST$`, and the package's own
// run skips it. testtime.tsv holds a row for each ("cmd/vedette@TestX": its seconds, written by hand) and the package's row is what
// is left of it. The default shard split of `ci shard I N` lists the packages only; "heavy" lists the split tests of the shard.
var splitTests = map[string]string{
	modulePath + "/cmd/vedette": "TestRecogOnOffReplayIsByteIdentical",
}

// splitPath is the name a split test has in the weights: the package, an @, the test.
func splitPath(pkgPath, test string) string { return pkgPath + "@" + test }

// printSplits prints "package<TAB>test" for every split test, or with skip a regular expression that matches them all (what the
// runs of the packages pass to go test -skip, "^$" when there are none).
func printSplits(w io.Writer, skip bool) error {
	var names []string
	for _, p := range slices.Sorted(maps.Keys(splitTests)) {
		if !skip {
			if _, err := fmt.Fprintf(w, "%s\t%s\n", p, splitTests[p]); err != nil {
				return err
			}
		}
		names = append(names, splitTests[p])
	}
	if skip {
		if len(names) == 0 {
			_, err := fmt.Fprintln(w, "^$")
			return err
		}
		_, err := fmt.Fprintf(w, "^(%s)$\n", strings.Join(names, "|"))
		return err
	}
	return nil
}

// testTimes reads testtime.tsv: seconds of go test -race per package (path relative to the module, "." for the root).
func testTimes(tsv string) (map[string]float64, error) {
	out := map[string]float64{}
	for line := range strings.SplitSeq(tsv, "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		secs, rel, ok := strings.Cut(line, "\t")
		s, err := strconv.ParseFloat(secs, 64)
		if !ok || err != nil || s < 0 {
			return nil, fmt.Errorf("testtime.tsv: bad line %q", line)
		}
		out[pkgPath(rel)] = s
	}
	return out, nil
}

// pkgPath is the import path of a module-relative directory ("." is the module itself); relPath is the reverse.
func pkgPath(rel string) string {
	if rel == "." {
		return modulePath
	}
	return modulePath + "/" + rel
}

func relPath(path string) string {
	if path == modulePath {
		return "."
	}
	return strings.TrimPrefix(path, modulePath+"/")
}

// weigh turns measured seconds into shard weights (milliseconds); a package not in the table weighs its _test.go bytes at the
// table's average seconds per byte, so a new package is never free.
func weigh(paths []string, bytesOf map[string]int64, times map[string]float64) []pkg {
	var secs float64
	var known int64
	for _, p := range paths {
		if s, ok := times[p]; ok {
			secs += s
			known += bytesOf[p]
		}
	}
	rate := 0.0
	if known > 0 {
		rate = secs / float64(known)
	}
	out := make([]pkg, 0, len(paths))
	for _, p := range paths {
		s, ok := times[p]
		if !ok {
			s = float64(bytesOf[p]) * rate
		}
		out = append(out, pkg{p, int64(s * 1000)})
	}
	return out
}

// printTimes prints testtime.tsv rows from a CI log: every "ok <package> <seconds>s" line of go test, the last one per package.
func printTimes(r io.Reader, w io.Writer) error {
	times := map[string]float64{}
	cachedLines := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "\t(cached)") {
			cachedLines++
		}
		if rel, secs, ok := goTestTime(sc.Text()); ok {
			times[rel] = secs
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if cachedLines > 0 { // a cached package has no time: take the table from the daily run's log, which runs everything
		fmt.Fprintf(os.Stderr, "ci times: %d packages came from the test cache and are not in this table; use the log of a daily (schedule) run\n", cachedLines)
	}
	rels := slices.Sorted(maps.Keys(times))
	for _, rel := range rels {
		if _, err := fmt.Fprintf(w, "%.0f\t%s\n", times[rel], rel); err != nil {
			return err
		}
	}
	return nil
}

// uncached are the packages whose tests read files through a child process (go build, go list, a built helper): go test's cache
// only sees what the test process itself opens, so a change to those files could pass from the cache. CI always runs them.
var uncached = []string{
	modulePath + "/core/linesql",         // linesqltest.BuildChild builds the child with go build
	modulePath + "/core/pdftext",         // pdftexttest.BuildChild builds the child with go build
	modulePath + "/scripts/hostlicenses", // go list -deps and the license files of the module cache
}

// shardCmd prints the packages of shard i of n, one per line: all of them, or only those go test may take from its cache
// ("cached"), or only the ones it may not ("uncached"). With CI_CHANGED_BASE set (a pull request) it prints only the
// shard's packages that Affected names for the change since that ref.
func shardCmd(i, n int, mode string) error {
	out, err := exec.CommandContext(context.Background(), "go", "list", "-f",
		"{{.ImportPath}}\t{{.Dir}}\t{{join .Imports \" \"}} {{join .TestImports \" \"}} {{join .XTestImports \" \"}}", "./...").Output()
	if err != nil {
		return fmt.Errorf("go list: %w", err)
	}
	times, err := testTimes(testTimeTSV)
	if err != nil {
		return err
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	var paths []string
	bytesOf := map[string]int64{}
	dirs := map[string]string{}
	imports := map[string][]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			return fmt.Errorf("go list: unexpected line %q", line)
		}
		path, dir := f[0], f[1]
		paths = append(paths, path)
		bytesOf[path] = testBytes(dir)
		if rel, err := filepath.Rel(root, dir); err == nil {
			dirs[filepath.ToSlash(rel)] = path
		}
		imports[path] = strings.Fields(f[2])
	}
	for _, p := range slices.Sorted(maps.Keys(splitTests)) {
		v := splitPath(p, splitTests[p])
		if _, ok := times[v]; !ok || !slices.Contains(paths, p) {
			return fmt.Errorf("split test %s: testtime.tsv has no row %q or the package is gone", splitTests[p], relPath(v))
		}
		paths = append(paths, v)
	}
	pkgs := weigh(paths, bytesOf, times)
	mine := Shard(pkgs, i, n)
	if len(mine) == 0 {
		return fmt.Errorf("shard %d/%d is empty (%d packages)", i, n, len(pkgs))
	}
	if base := os.Getenv("CI_CHANGED_BASE"); base != "" {
		changed, err := changedSince(base)
		if err != nil {
			return fmt.Errorf("git diff %s: %w", base, err)
		}
		if affected, all := Affected(changed, dirs, imports); !all {
			mine = slices.DeleteFunc(mine, func(p string) bool { base, _, _ := strings.Cut(p, "@"); return !affected[base] })
			fmt.Fprintf(os.Stderr, "ci shard %d/%d: %d packages the change since %s reaches\n", i, n, len(mine), base)
		} else {
			fmt.Fprintf(os.Stderr, "ci shard %d/%d: a changed path lies in no package; every package runs\n", i, n)
		}
	}
	for _, p := range mine {
		if base, test, split := strings.Cut(p, "@"); split {
			if mode == "heavy" {
				fmt.Printf("%s\t%s\n", base, test)
			}
		} else if mode != "heavy" && (mode == "" || (mode == "uncached") == slices.Contains(uncached, p)) {
			fmt.Println(p)
		}
	}
	return nil
}

// testBytes is the size of the package's test files: the proxy for the test time of a package testtime.tsv does not list.
func testBytes(dir string) int64 {
	files, _ := filepath.Glob(filepath.Join(dir, "*_test.go"))
	var sum int64
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			sum += st.Size()
		}
	}
	return sum
}

// Shard splits pkgs into n shards (greedy: heaviest first into the lightest shard, ties by name) and returns
// shard i (1-based). Every package lands in exactly one shard, and the split depends only on the inputs.
func Shard(pkgs []pkg, i, n int) []string {
	sorted := slices.Clone(pkgs)
	slices.SortFunc(sorted, func(a, b pkg) int {
		return cmp.Or(cmp.Compare(b.weight, a.weight), cmp.Compare(a.path, b.path))
	})
	load := make([]int64, n)
	count := make([]int, n)
	var mine []string
	for _, p := range sorted {
		k := 0
		for j := 1; j < n; j++ {
			if load[j] < load[k] || (load[j] == load[k] && count[j] < count[k]) {
				k = j
			}
		}
		load[k] += p.weight
		count[k]++
		if k == i-1 {
			mine = append(mine, p.path)
		}
	}
	slices.Sort(mine)
	return mine
}
