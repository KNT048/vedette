package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// The jobs a push to main may take over from the merge queue: they keep no cache, so running them again on the commit the queue
// already tested proves nothing new. go-static, go-lint and go-test run again all the same: they save main's Go caches, the only
// ones pull requests and the merge queue can restore. A matrix job ("web-test (1)" … "web-test (4)") counts as passed only when
// every one of its jobs passed.
var queueReusable = []string{"web-verify", "web-test", "go-release"}

// reusableName is the queueReusable job a job of the run is: its own name, or a matrix job's name without " (N)"; "" for any other.
func reusableName(job string) string {
	for _, name := range queueReusable {
		if job == name || strings.HasPrefix(job, name+" (") && strings.HasSuffix(job, ")") {
			return name
		}
	}
	return ""
}

// getJSON decodes the GitHub REST API answer for path (relative to the API root) into v.
type getJSON func(ctx context.Context, path string, v any) error

// queueTested lists the jobs of queueReusable that a merge queue run of this workflow ran and passed on exactly commit sha (the
// queue pushes to main the very commit it tested, so the tree is the same). A job is listed only when it ran and succeeded, never
// when it was skipped; any error lists nothing, so the push then runs everything.
func queueTested(ctx context.Context, get getJSON, workflowPath, sha string) (map[string]bool, string, error) {
	var runs struct {
		WorkflowRuns []struct {
			ID      int64  `json:"id"`
			Path    string `json:"path"`
			HeadSHA string `json:"head_sha"`
			HTMLURL string `json:"html_url"`
		} `json:"workflow_runs"`
	}
	q := url.Values{"event": {"merge_group"}, "head_sha": {sha}, "per_page": {"20"}}
	if err := get(ctx, "actions/runs?"+q.Encode(), &runs); err != nil {
		return nil, "", err
	}
	for _, r := range runs.WorkflowRuns {
		if r.HeadSHA != sha || r.Path != workflowPath {
			continue
		}
		var jobs struct {
			Jobs []struct {
				Name       string `json:"name"`
				Conclusion string `json:"conclusion"`
			} `json:"jobs"`
		}
		if err := get(ctx, fmt.Sprintf("actions/runs/%d/jobs?filter=latest&per_page=100", r.ID), &jobs); err != nil {
			return nil, "", err
		}
		done, failed := map[string]bool{}, map[string]bool{}
		for _, j := range jobs.Jobs {
			if name := reusableName(j.Name); name != "" {
				if j.Conclusion == "success" {
					done[name] = true
				} else {
					failed[name] = true
				}
			}
		}
		for name := range failed {
			delete(done, name)
		}
		if len(done) > 0 {
			return done, r.HTMLURL, nil
		}
	}
	return map[string]bool{}, "", nil
}

// githubGet is getJSON for the repository of this run ($GITHUB_API_URL, $GITHUB_REPOSITORY, token $GH_TOKEN).
func githubGet(ctx context.Context, path string, v any) error {
	api, repo, token := os.Getenv("GITHUB_API_URL"), os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GH_TOKEN")
	if api == "" {
		api = "https://api.github.com"
	}
	if repo == "" || token == "" {
		return fmt.Errorf("GITHUB_REPOSITORY or GH_TOKEN is not set")
	}
	//nolint:gosec // G704: the API root and repository come from the runner's environment, the path from this program
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+"/repos/"+repo+"/"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := (&http.Client{Timeout: 30 * time.Second}).Do(req) //nolint:gosec // G704: as above
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", path, res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(v)
}

// pushReuse is queueTested for the push to main of this run; on any other event, or on an error, it lists nothing.
func pushReuse(event string) map[string]bool {
	sha, wf := os.Getenv("GITHUB_SHA"), os.Getenv("GITHUB_WORKFLOW_REF") // owner/repo/.github/workflows/ci.yml@refs/heads/main
	if event != "push" || sha == "" || wf == "" {
		return map[string]bool{}
	}
	path := workflowPathOf(wf)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, runURL, err := queueTested(ctx, githubGet, path, sha)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ci: could not read the merge queue run of this commit, running everything:", err)
		return map[string]bool{}
	}
	if len(done) > 0 {
		fmt.Fprintf(os.Stderr, "ci: the merge queue already passed %v on this commit (%s)\n", done, runURL)
	}
	return done
}

// workflowPathOf turns $GITHUB_WORKFLOW_REF (owner/repo/.github/workflows/ci.yml@refs/heads/main) into the run's `path`
// (.github/workflows/ci.yml).
func workflowPathOf(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	for range 2 { // drop owner/ and repo/
		_, ref, _ = strings.Cut(ref, "/")
	}
	return ref
}
