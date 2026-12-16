package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
)

// fakeAPI answers getJSON from a map of path prefixes to JSON bodies.
func fakeAPI(bodies map[string]string) getJSON {
	return func(_ context.Context, path string, v any) error {
		for prefix, body := range bodies {
			if strings.HasPrefix(path, prefix) {
				return json.Unmarshal([]byte(body), v)
			}
		}
		return errors.New("404 " + path)
	}
}

func TestQueueTestedListsOnlyTheJobsTheQueuePassedOnThisCommit(t *testing.T) {
	const sha, wf = "abc123", ".github/workflows/ci.yml"
	runs := `{"workflow_runs":[
		{"id":1,"path":".github/workflows/other.yml","head_sha":"abc123"},
		{"id":2,"path":".github/workflows/ci.yml","head_sha":"def456"},
		{"id":3,"path":".github/workflows/ci.yml","head_sha":"abc123","html_url":"https://example.test/runs/3"}]}`
	for _, c := range []struct {
		name string
		jobs string // of run 3
		want map[string]bool
	}{
		{"both passed", `{"jobs":[{"name":"web-verify","conclusion":"success"},{"name":"go-release","conclusion":"success"},{"name":"go-test (1)","conclusion":"success"}]}`,
			map[string]bool{"web-verify": true, "go-release": true}},
		{"every web shard passed", `{"jobs":[{"name":"web-verify","conclusion":"success"},{"name":"web-test (1)","conclusion":"success"},{"name":"web-test (2)","conclusion":"success"}]}`,
			map[string]bool{"web-verify": true, "web-test": true}},
		{"one web shard failed", `{"jobs":[{"name":"web-verify","conclusion":"success"},{"name":"web-test (1)","conclusion":"success"},{"name":"web-test (2)","conclusion":"failure"}]}`,
			map[string]bool{"web-verify": true}},
		{"a job named like a shard of another", `{"jobs":[{"name":"web-tests (1)","conclusion":"success"},{"name":"web-test (1) extra","conclusion":"success"}]}`,
			map[string]bool{}},
		{"web failed", `{"jobs":[{"name":"web-verify","conclusion":"failure"},{"name":"go-release","conclusion":"success"}]}`,
			map[string]bool{"go-release": true}},
		{"web skipped", `{"jobs":[{"name":"web-verify","conclusion":"skipped"},{"name":"go-release","conclusion":"success"}]}`,
			map[string]bool{"go-release": true}},
		{"still running", `{"jobs":[{"name":"web-verify","conclusion":null},{"name":"go-release","conclusion":"cancelled"}]}`,
			map[string]bool{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, _, err := queueTested(t.Context(), fakeAPI(map[string]string{"actions/runs?": runs, "actions/runs/3/jobs": c.jobs}), wf, sha)
			if err != nil || !maps.Equal(got, c.want) {
				t.Errorf("queueTested = %v, %v; want %v", got, err, c.want)
			}
		})
	}
	// Runs of another workflow or another commit are never read: their jobs would answer 404 here.
	if _, _, err := queueTested(t.Context(), fakeAPI(map[string]string{"actions/runs?": runs, "actions/runs/3/jobs": `{"jobs":[]}`}), wf, sha); err != nil {
		t.Errorf("read a run of another workflow or commit: %v", err)
	}
	// No merge queue run (a direct push): nothing is taken over.
	if got, _, err := queueTested(t.Context(), fakeAPI(map[string]string{"actions/runs?": `{"workflow_runs":[]}`}), wf, sha); err != nil || len(got) != 0 {
		t.Errorf("no queue run: %v, %v", got, err)
	}
	// An API error is an error: the caller then runs everything.
	if _, _, err := queueTested(t.Context(), fakeAPI(nil), wf, sha); err == nil {
		t.Error("an API error was not returned")
	}
}

func TestPushReuseRunsEverythingOffAPush(t *testing.T) {
	t.Setenv("GITHUB_SHA", "abc123")
	t.Setenv("GITHUB_WORKFLOW_REF", "o/r/.github/workflows/ci.yml@refs/heads/main")
	t.Setenv("GH_TOKEN", "") // a push without a token cannot ask, and runs everything
	for _, event := range []string{"pull_request", "merge_group", "schedule", "workflow_dispatch", "push"} {
		if got := pushReuse(event); len(got) != 0 {
			t.Errorf("%s: took over %v", event, got)
		}
	}
}

func TestWorkflowPathOf(t *testing.T) {
	if got := workflowPathOf("KNT048/vedette/.github/workflows/ci.yml@refs/heads/main"); got != ".github/workflows/ci.yml" {
		t.Errorf("got %q", got)
	}
}
