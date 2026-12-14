package main

import (
	"strings"
	"testing"
	"time"
)

// report runs printReport on log lines and job lines with the daily run's limits (-timeout 40m, a 50-minute job); go-test's
// result is failure when a job line's conclusion is failure or cancelled, success otherwise.
func report(t *testing.T, logLines, jobLines []string) string {
	t.Helper()
	result := "success"
	for _, j := range jobLines {
		if strings.Contains(j, "\tfailure\t") || strings.Contains(j, "\tcancelled\t") {
			result = "failure"
		}
	}
	return reportAs(t, result, logLines, jobLines)
}

func reportAs(t *testing.T, goTest string, logLines, jobLines []string) string {
	t.Helper()
	var out strings.Builder
	logs, jobs := strings.Join(logLines, "\n")+"\n", strings.Join(jobLines, "\n")
	if err := printReport(strings.NewReader(logs), strings.NewReader(jobs), &out, "https://github.com/KNT048/vedette/actions/runs/1", goTest, 40*time.Minute, 50*time.Minute); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func wantLines(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}

// A job's line from the jobs API, as ci-flaky writes it: id, name, conclusion, started_at, completed_at.
func jobLine(name, conclusion string, minutes int) string {
	start := time.Date(2026, 12, 8, 2, 17, 0, 0, time.UTC)
	return "1\t" + name + "\t" + conclusion + "\t" + start.Format(time.RFC3339) + "\t" + start.Add(time.Duration(minutes)*time.Minute).Format(time.RFC3339)
}

// The failed jobs' logs become one line per package with its failed top-level tests; a build failure names the package alone, and
// a passing package is not listed.
func TestReportListsEachFailedTestByPackage(t *testing.T) {
	t.Parallel()
	got := report(t, []string{
		"2026-11-11T22:27:35.3195630Z --- FAIL: TestWazuh_ALongPassGoesOnAtTheNextTick (1.61s)",
		"2026-11-11T22:27:35.3276231Z     wazuh_test.go:675: after a pass cut by the budget",
		"2026-11-11T22:27:35.3294998Z FAIL",
		"2026-11-11T22:27:35.3375300Z FAIL\tgithub.com/knt048/vedette/modules/agent-intake\t59.572s",
		"2026-11-11T22:29:10.0935204Z ok  \tgithub.com/knt048/vedette/modules/core\t143.831s",
		"--- FAIL: TestA (0.1s)",
		"    --- FAIL: TestA/sub (0.0s)",
		"--- FAIL: TestA (0.1s)",
		"FAIL\tgithub.com/knt048/vedette/core/jobs\t2.0s",
		"FAIL\tgithub.com/knt048/vedette/cmd/vedette [build failed]",
	}, []string{jobLine("go-test (1)", "failure", 20)})
	wantLines(t, got,
		"The daily run (`go test -race -count=2 -shuffle=on`, https://github.com/KNT048/vedette/actions/runs/1) failed in:\n\n",
		"- `cmd/vedette`: (no test named",
		"- `core/jobs`: `TestA`\n",
		"- `modules/agent-intake`: `TestWazuh_ALongPassGoesOnAtTheNextTick`\n",
	)
	if strings.Contains(got, "modules/core`") || strings.Contains(got, "half") {
		t.Errorf("a passing package or a budget line is listed:\n%s", got)
	}
}

// A package killed by -timeout is a timeout with its time and the tests then running, subtests included (03 Dec: the panic named
// subtests only, and the report said "no test named"); those tests are not listed as failed tests. Trimmed from the runs of 03 and
// 08 Dec.
func TestReportNamesATimeoutWithTheTestsThenRunning(t *testing.T) {
	t.Parallel()
	subtests := []string{
		"\ufeff2026-12-03T00:34:26.1015777Z Current runner version: '2.338.2'",
		"2026-12-03T01:19:04.9135648Z 2026/12/03 01:18:45 INFO the self-signed certificate was re-issued",
		"2026-12-03T01:19:04.9136687Z panic: test timed out after 40m0s",
		"2026-12-03T01:19:04.9137281Z 	running tests:",
		"2026-12-03T01:19:04.9137795Z 		TestSelfcheck_EachInvariantCountsABreak/findings.line_on_its_device (3s)",
		"2026-12-03T01:19:04.9139134Z 		TestSelfcheck_EachInvariantCountsABreak/inventory.one_line_per_installation (8s)",
		"2026-12-03T01:19:04.9140790Z ",
		"2026-12-03T01:19:04.9141013Z goroutine 2189140 [running]:",
		"2026-12-03T01:19:04.9141386Z testing.(*M).startAlarm.func1()",
		"2026-12-03T01:19:04.9902112Z FAIL	github.com/knt048/vedette/cmd/vedette	2401.946s",
		"2026-12-03T01:19:04.9908791Z ok  	github.com/knt048/vedette/modules/ai	848.982s",
	}
	topLevel := []string{
		"\ufeff2026-12-08T13:17:38.9658074Z Current runner version: '2.338.2'",
		"2026-12-08T14:00:28.8531566Z panic: test timed out after 40m0s",
		"2026-12-08T14:00:28.8531965Z 	running tests:",
		"2026-12-08T14:00:28.8532309Z 		TestJSONColumnsAreTheAllowList (2s)",
		"2026-12-08T14:00:28.8532565Z ",
		"2026-12-08T14:00:28.8532691Z goroutine 1087674 [running]:",
		"2026-12-08T14:00:28.9228004Z FAIL	github.com/knt048/vedette/modules/exposure	2400.604s",
	}
	got := report(t, append(subtests, topLevel...), []string{jobLine("go-test (1)", "failure", 46), jobLine("go-test (2)", "failure", 44)})
	wantLines(t, got,
		"- `cmd/vedette`: passed the 40m0s limit after 2402 s; tests running then: `TestSelfcheck_EachInvariantCountsABreak/findings.line_on_its_device`, `TestSelfcheck_EachInvariantCountsABreak/inventory.one_line_per_installation`\n",
		"- `modules/exposure`: passed the 40m0s limit after 2401 s; tests running then: `TestJSONColumnsAreTheAllowList`\n",
		"\nOver half of their time limit:\n\n- shard `go-test (1)`: 46 min, 92 % of the 50m0s job limit\n- shard `go-test (2)`: 44 min, 88 % of the 50m0s job limit\n",
	)
	if strings.Contains(got, "no test named") || strings.Contains(got, "`cmd/vedette`: 2402 s") || strings.Contains(got, "modules/ai") {
		t.Errorf("a timeout is reported as no test, or again as a budget line, or a package under half is listed:\n%s", got)
	}
}

// A data race fails every test that ran while it happened (04 Dec: 23 tests for one race): the package says it was a race.
func TestReportMarksADataRace(t *testing.T) {
	t.Parallel()
	got := report(t, []string{
		"2026-12-04T03:31:53.0075387Z WARNING: DATA RACE",
		"2026-12-04T03:31:53.0075727Z Read at 0x00c0000d1688 by goroutine 30288:",
		"2026-12-04T03:31:53.0118037Z --- FAIL: TestHandle_BulkStillReportedIsOneShortConfirmation (3.07s)",
		"2026-12-04T03:31:53.0118544Z     testing.go:1712: race detected during execution of test",
		"2026-12-04T03:31:53.0119046Z --- FAIL: TestMatchAsset_SameResultsWithCPEsParsedOnce (5.34s)",
		"2026-12-04T03:31:53.0119870Z     testing.go:1712: race detected during execution of test",
		"2026-12-04T03:31:53.0137747Z FAIL",
		"2026-12-04T03:31:53.0138023Z FAIL	github.com/knt048/vedette/modules/findings	802.133s",
		"2026-12-04T03:31:53.0138426Z ok  	github.com/knt048/vedette/modules/findings/closinggate	8.541s",
	}, []string{jobLine("go-test (3)", "failure", 24)})
	wantLines(t, got, "- `modules/findings` (data race): `TestHandle_BulkStillReportedIsOneShortConfirmation`, `TestMatchAsset_SameResultsWithCPEsParsedOnce`\n")
	if strings.Contains(got, "closinggate") || strings.Contains(got, "half") {
		t.Errorf("a passing package or a budget line is listed:\n%s", got)
	}
}

// A green run lists every package and shard over half of its limit, the highest first, and says nothing when none is; a failed job
// with no failed test in its log (a shard cancelled at its job limit) is still reported.
func TestReportBudgetLines(t *testing.T) {
	t.Parallel()
	logs := []string{
		"2026-12-08T03:01:00.1Z ok  \tgithub.com/knt048/vedette/modules/exposure\t1197.000s",
		"2026-12-08T03:02:00.1Z ok  \tgithub.com/knt048/vedette/modules/feeds\t1617.402s",
		"2026-12-08T03:03:00.1Z ok  \tgithub.com/knt048/vedette/modules/findings\t1668.900s",
	}
	got := report(t, logs, []string{jobLine("go-test (1)", "success", 31), jobLine("go-test (2)", "success", 25)})
	want := "The daily run (`go test -race -count=2 -shuffle=on`, https://github.com/KNT048/vedette/actions/runs/1) passed, but these are over half of their time limit:\n\n" +
		"- `modules/findings`: 1669 s, 70 % of the 40m0s limit per package\n" +
		"- `modules/feeds`: 1617 s, 67 % of the 40m0s limit per package\n" +
		"- shard `go-test (1)`: 31 min, 62 % of the 50m0s job limit\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := report(t, logs[:1], []string{jobLine("go-test (1)", "success", 25)}); got != "" {
		t.Errorf("a green run with nothing over half of its limit printed:\n%s", got)
	}
	got = report(t, logs[:1], []string{jobLine("go-test (1)", "cancelled", 50)})
	wantLines(t, got,
		"failed in go-test, but no failed test was found in its logs.\n",
		"- shard `go-test (1)`: 50 min, 100 % of the 50m0s job limit, cancelled at the limit\n",
	)
}

// go-test's result from the workflow decides whether it failed, not the jobs API: a shard that finished seconds before the report
// can still lack its conclusion there, and a green run must not file a flaky issue for it.
func TestReportTrustsGoTestsResultOverTheJobsAPI(t *testing.T) {
	t.Parallel()
	logs := []string{"2026-12-10T17:15:00.1Z ok  \tgithub.com/knt048/vedette/cmd/vedette\t1018.521s"}
	lagging := []string{jobLine("go-test (1)", "", 20), jobLine("go-test (2)", "success", 15)}
	if got := reportAs(t, "success", logs, lagging); got != "" {
		t.Errorf("a green run whose shard the API had not concluded yet printed:\n%s", got)
	}
	wantLines(t, reportAs(t, "failure", logs, []string{jobLine("go-test (1)", "success", 20)}),
		"failed in go-test, but no failed test was found in its logs.\n")
}

// The jobs file holds exactly the five columns ci-flaky asks the API for.
func TestReadJobsRejectsAnotherShape(t *testing.T) {
	t.Parallel()
	if _, err := readJobs(strings.NewReader("1\tgo-test (1)\tsuccess\n")); err == nil {
		t.Fatal("a line of three columns was accepted")
	}
	j, err := readJobs(strings.NewReader("1\tgo-test (1)\tcancelled\t\t\n"))
	if err != nil || len(j) != 1 || j[0].secs != 0 {
		t.Fatalf("a job that never started: %+v, %v", j, err)
	}
}
