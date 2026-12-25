package ai

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

// The tool loop under the limits of its job (loglimits.go).

// lookups makes n turns that each ask for per lookups, then an answer.
func lookups(n, per int) []reply {
	var out []reply
	for i := range n {
		var calls []provider.ToolCall
		for j := range per {
			calls = append(calls, toolCall("log_lines", fmt.Sprintf(`{"any":["%d-%d"]}`, i, j)))
		}
		out = append(out, reply{calls: calls})
	}
	return append(out, reply{text: "done"})
}

// ranLookups runs the job over turns and returns how many lookups ran and how many were refused.
func ranLookups(t *testing.T, job Job, turns []reply, answer string) (ran, refused int) {
	t.Helper()
	permitLogLines(t, job)
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	e.play(turns...)
	var args map[string]any
	ts := linesSession(e, job, &args, answer)
	spec := JobSpec{Job: job, Actor: "system", LogRun: true, Task: "Look.", Question: "What is there?", tools: ts, MaxTokens: 100, Summary: "Looked"}
	if job == JobAskMyData {
		spec.Actor, spec.LogRun = "op@acme.example", false
	}
	if _, err := e.RunJob(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	for _, c := range ts.calls {
		if c.Result == "20 lines" {
			ran++
		} else {
			refused++
		}
	}
	return ran, refused
}

func TestTheLoopRunsAsManyLookupsAsItsJobAllows(t *testing.T) {
	for _, tc := range []struct {
		name         string
		job          Job
		turns, per   int
		ran, refused int
	}{
		{"watch rounds", JobLogDigest, 7, 1, 6, 1},
		{"watch calls", JobLogDigest, 3, 4, 10, 2},
		{"check rounds", JobLogInvestigate, 11, 1, 10, 1},
		{"check calls", JobLogInvestigate, 5, 4, 16, 4},
		{"ask rounds", JobAskMyData, 7, 1, 6, 1},
		{"ask calls", JobAskMyData, 4, 4, 12, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ran, refused := ranLookups(t, tc.job, lookups(tc.turns, tc.per), "one line"); ran != tc.ran || refused != tc.refused {
				t.Fatalf("%d ran and %d refused, want %d and %d", ran, refused, tc.ran, tc.refused)
			}
		})
	}
}

func TestTheLoopStopsLookupsAtTheInputOfItsJob(t *testing.T) {
	// 30,000 tokens a turn: the watch (120,000) looks in the first two turns; after the third, one more would not leave room to answer
	turns := lookups(5, 1)
	for i := range turns {
		turns[i].in = 30_000
	}
	if ran, refused := ranLookups(t, JobLogDigest, turns, "one line"); ran != 2 || refused != 3 {
		t.Fatalf("%d ran, %d refused", ran, refused)
	}
}

func TestTheResultsOfARunAreBoundByItsJob(t *testing.T) {
	// 20,000 bytes a result: the watch takes 96 KiB, four results
	if ran, refused := ranLookups(t, JobLogDigest, lookups(6, 1), strings.Repeat("x", 20_000)); ran != 4 || refused != 2 {
		t.Fatalf("%d ran, %d refused", ran, refused)
	}
}

func TestALogRunOnAModelInsideTheNetworkWaitsLonger(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		where Location
		job   Job
		logs  bool
		want  time.Duration
	}{
		{LocationInternal, JobLogDigest, true, 8 * time.Minute},
		{LocationInternal, JobLogInvestigate, true, 8 * time.Minute},
		{LocationCloud, JobLogDigest, true, 90 * time.Second},
		{LocationInternal, JobAskMyData, false, 90 * time.Second},
	} {
		e := newEngine(t)
		e.add("Model", tc.where)
		spec := watchSpec()
		spec.Job, spec.LogRun = tc.job, tc.logs
		if !tc.logs {
			spec.Actor = "op@acme.example"
		}
		if _, err := e.RunJob(context.Background(), spec); err != nil {
			t.Fatal(err)
		}
		if got := e.requests()[0].Timeout; got != tc.want {
			t.Errorf("%s %s: one request may take %v, want %v", tc.where, tc.job, got, tc.want)
		}
	}
}

func TestARunMayTakeLongerWhenAModelInsideTheNetworkMayAnswerIt(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	e.add("Cloud", LocationCloud)
	e.add("Box", LocationInternal)
	if e.mayRunInside(JobLogDigest) {
		t.Fatal("no model of the job is inside")
	}
	sn := e.snap.Load()
	slot := func(primary, fallback int) {
		a := cloneAssign(sn.assign)
		s := Slot{Primary: sn.profiles[primary].ID}
		if fallback >= 0 {
			s.Fallback = sn.profiles[fallback].ID
		}
		a.Jobs[JobLogDigest] = s
		if err := e.router.SetConfig(sn.libProfiles(), a); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ primary, fallback int }{{1, -1}, {0, 1}, {1, 0}} {
		slot(tc.primary, tc.fallback)
		if !e.mayRunInside(JobLogDigest) {
			t.Errorf("primary %d fallback %d", tc.primary, tc.fallback)
		}
	}
}
