package main

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	failTest  = regexp.MustCompile(`--- FAIL: (Test[^\s/]*) \(`)
	failPkg   = regexp.MustCompile(`(?:^|\s)FAIL\s+(github\.com/knt048/vedette\S*)\s`)
	timeoutAt = regexp.MustCompile(`panic: test timed out after (\S+)`)
	running   = regexp.MustCompile(`^\s+(Test\S*) \(\S+\)\s*$`) // under "panic: test timed out ... running tests:", subtests too
)

// failed is one package's failure in the daily run's logs.
type failed struct {
	tests   []string // failed top-level tests: the flaky candidates
	race    bool     // the race detector reported a data race in the package
	limit   string   // the -timeout the package passed, "" when it did not time out
	secs    float64  // the package's elapsed time
	running []string // the tests (subtests too) running when it timed out
}

// runLogs is what the go-test job logs of one run say: the failed packages and every package's elapsed time.
type runLogs struct {
	failed map[string]*failed
	secs   map[string]float64
}

// readLogs reads go test output (CI job logs one after the other, with or without the runner's prefixes). A package that failed
// with no test named (a build error, a panic outside a test) is listed with no tests.
func readLogs(r io.Reader) (runLogs, error) {
	out := runLogs{failed: map[string]*failed{}, secs: map[string]float64{}}
	var cur failed
	inTimeout := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "Z "); i > 0 && i < 40 {
			line = line[i+2:] // the runner's timestamp
		}
		if rel, secs, ok := goTestTime(line); ok {
			out.secs[rel] = max(out.secs[rel], secs)
		}
		switch {
		case strings.HasPrefix(line, "Current runner version:"): // the next job's log: nothing of a job cut short carries over
			cur, inTimeout = failed{}, false
		case timeoutAt.MatchString(line):
			cur.limit, inTimeout = timeoutAt.FindStringSubmatch(line)[1], true
		case inTimeout && running.MatchString(line):
			cur.running = append(cur.running, running.FindStringSubmatch(line)[1])
		case strings.Contains(line, "WARNING: DATA RACE"):
			cur.race = true
		case failTest.MatchString(line):
			if t := failTest.FindStringSubmatch(line)[1]; !slices.Contains(cur.tests, t) {
				cur.tests = append(cur.tests, t)
			}
		case failPkg.MatchString(line + " "):
			rel := relPath(failPkg.FindStringSubmatch(line + " ")[1])
			f := out.failed[rel]
			if f == nil {
				f = &failed{}
				out.failed[rel] = f
			}
			for _, t := range cur.tests {
				if !slices.Contains(f.tests, t) {
					f.tests = append(f.tests, t)
				}
			}
			f.race = f.race || cur.race
			if cur.limit != "" {
				f.limit, f.running = cur.limit, cur.running
			}
			f.secs = out.secs[rel]
			cur, inTimeout = failed{}, false
		default:
			if inTimeout && strings.HasPrefix(strings.TrimSpace(line), "goroutine ") {
				inTimeout = false
			}
		}
	}
	return out, sc.Err()
}

// goTestTime reads go test's summary line of a package, "ok <package> <seconds>s" or "FAIL <package> <seconds>s", anywhere in a
// CI log line: the package relative to the module and its seconds.
func goTestTime(line string) (string, float64, bool) {
	f := strings.Fields(line)
	for i := 0; i+2 < len(f); i++ {
		secs, isTime := strings.CutSuffix(f[i+2], "s")
		if f[i] != "ok" && f[i] != "FAIL" || !isTime || (f[i+1] != modulePath && !strings.HasPrefix(f[i+1], modulePath+"/")) {
			continue
		}
		if s, err := strconv.ParseFloat(secs, 64); err == nil {
			return relPath(f[i+1]), s, true
		}
		return "", 0, false
	}
	return "", 0, false
}

// job is one go-test job (shard) of the run, from the jobs API: its name, conclusion and length.
type job struct {
	name, conclusion string
	secs             float64
}

// readJobs reads the tab-separated lines id, name, conclusion, started_at, completed_at (RFC 3339) that ci-flaky writes.
func readJobs(r io.Reader) ([]job, error) {
	var jobs []job
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 5 {
			return nil, fmt.Errorf("jobs: want id, name, conclusion, started_at, completed_at: %q", sc.Text())
		}
		j := job{name: f[1], conclusion: f[2]}
		start, e1 := time.Parse(time.RFC3339, f[3])
		end, e2 := time.Parse(time.RFC3339, f[4])
		if e1 == nil && e2 == nil { // a job that never started has no times
			j.secs = end.Sub(start).Seconds()
		}
		jobs = append(jobs, j)
	}
	return jobs, sc.Err()
}

// listed names at most ten tests in backquotes, then how many more.
func listed(tests []string) string {
	s := "`" + strings.Join(tests[:min(len(tests), 10)], "`, `") + "`"
	if len(tests) > 10 {
		s += fmt.Sprintf(" and %d more", len(tests)-10)
	}
	return s
}

// printReport writes the daily run's report for the flaky issue: the failed packages with their failed tests (a timed-out package
// as a timeout, with the tests then running, which are not flaky candidates), then every package over half of its -timeout
// (pkgLimit) and every go-test job over half of its job limit, so a package or shard is seen before it is killed. Nothing when
// nothing failed and nothing is over half of its limit. goTest is the go-test job's result as the workflow saw it (needs.go-test.result):
// it, not the jobs API, says whether go-test failed, because the API can still show a shard that just finished without its
// conclusion when this report runs seconds later.
func printReport(logs, jobsTSV io.Reader, w io.Writer, runURL, goTest string, pkgLimit, jobLimit time.Duration) error {
	l, err := readLogs(logs)
	if err != nil {
		return err
	}
	jobs, err := readJobs(jobsTSV)
	if err != nil {
		return err
	}
	var b strings.Builder
	jobFailed := goTest != "success"
	head := fmt.Sprintf("The daily run (`go test -race -count=2 -shuffle=on`, %s)", runURL)
	switch {
	case len(l.failed) > 0:
		fmt.Fprintf(&b, "%s failed in:\n\n", head)
		for _, pkg := range slices.Sorted(maps.Keys(l.failed)) {
			f := l.failed[pkg]
			fmt.Fprintf(&b, "- `%s`", pkg)
			if f.race {
				b.WriteString(" (data race)")
			}
			b.WriteString(": ")
			var parts []string
			if f.limit != "" {
				t := fmt.Sprintf("passed the %s limit after %.0f s", f.limit, f.secs)
				if len(f.running) > 0 {
					t += "; tests running then: " + listed(f.running)
				}
				parts = append(parts, t)
			}
			if len(f.tests) > 0 {
				t := listed(f.tests)
				if f.limit != "" {
					t = "failed before: " + t
				}
				parts = append(parts, t)
			}
			if len(parts) == 0 {
				parts = append(parts, "(no test named: build error or a panic outside a test)")
			}
			b.WriteString(strings.Join(parts, "; ") + "\n")
		}
	case jobFailed:
		fmt.Fprintf(&b, "%s failed in go-test, but no failed test was found in its logs.\n", head)
	}

	type over struct {
		line  string
		share float64
	}
	var pkgs, shards []over
	for pkg, secs := range l.secs {
		if share := secs / pkgLimit.Seconds(); share > 0.5 && (l.failed[pkg] == nil || l.failed[pkg].limit == "") {
			pkgs = append(pkgs, over{fmt.Sprintf("- `%s`: %.0f s, %.0f %% of the %s limit per package", pkg, secs, math.Round(100*share), pkgLimit), share})
		}
	}
	slices.SortFunc(pkgs, func(a, b over) int { return cmp.Or(cmp.Compare(b.share, a.share), strings.Compare(a.line, b.line)) })
	for _, j := range jobs {
		if share := j.secs / jobLimit.Seconds(); share > 0.5 {
			t := fmt.Sprintf("- shard `%s`: %.0f min, %.0f %% of the %s job limit", j.name, j.secs/60, math.Round(100*share), jobLimit)
			if j.conclusion == "cancelled" && share >= 0.99 {
				t += ", cancelled at the limit"
			}
			shards = append(shards, over{t, share})
		}
	}
	if len(pkgs)+len(shards) > 0 {
		if b.Len() == 0 {
			fmt.Fprintf(&b, "%s passed, but these are over half of their time limit:\n\n", head)
		} else {
			b.WriteString("\nOver half of their time limit:\n\n")
		}
		for _, o := range append(pkgs, shards...) {
			b.WriteString(o.line + "\n")
		}
	}
	_, err = io.WriteString(w, b.String())
	return err
}
