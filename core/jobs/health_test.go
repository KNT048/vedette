package jobs

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
)

type onGate map[string]bool

func (g onGate) Enabled(id string) bool { return !g[id] } // every module is on unless listed

type pastRuns struct {
	n     int
	since time.Time
}

func (p pastRuns) Record(context.Context, Run) error { return nil }
func (p pastRuns) Streak(context.Context, string, string) (int, time.Time, error) {
	return p.n, p.since, nil
}

func problems(t *testing.T, s *Scheduler) map[string]health.Code {
	t.Helper()
	got, known, err := s.HealthChecks()[0].Run(t.Context())
	if err != nil || !known {
		t.Fatalf("known = %v, err = %v", known, err)
	}
	out := map[string]health.Code{}
	for _, p := range got {
		if !p.Unknown {
			out[p.ObjectID] = p.Code
		}
	}
	return out
}

func TestHealthJobFailing(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	gate := onGate{}
	s := New(slog.New(slog.DiscardHandler), gate, func() time.Time { return now })
	fail := error(errors.New("signature refused"))
	for _, name := range []string{"community-feed", "urgency"} {
		if err := s.Add(Job{Module: "findings", Name: name, Every: time.Hour, Run: func(context.Context) error { return fail }}); err != nil {
			t.Fatal(err)
		}
	}
	run := func(name string) { s.runOnce(t.Context(), s.jobs["findings/"+name]) }
	for range 4 {
		run("community-feed")
		run("urgency")
		now = now.Add(20 * time.Minute)
	}
	if got := problems(t, s); len(got) != 0 {
		t.Fatalf("four failures: %v", got)
	}
	run("community-feed")
	run("urgency") // told by matching.stopped, not here
	if got := problems(t, s); len(got) != 1 || got["findings/community-feed"] != "job.failing" {
		t.Fatalf("five failures over an hour: %v", got)
	}
	gate["findings"] = true
	if got := problems(t, s); len(got) != 0 {
		t.Fatalf("module off: %v", got)
	}
	if r, _ := s.HealthChecks()[0].Ended(t.Context(), "job.failing", "findings/community-feed"); r != health.EndTurnedOff {
		t.Fatalf("ended = %s", r)
	}
	delete(gate, "findings")
	fail = nil
	run("community-feed")
	if got := problems(t, s); len(got) != 0 {
		t.Fatalf("a good run: %v", got)
	}
}

// A job that runs every few seconds is not reported for a short fault, a cancelled run neither counts nor resets, and the row of
// failures goes on across a restart.
func TestHealthJobStreakRules(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	s := New(slog.New(slog.DiscardHandler), onGate{}, func() time.Time { return now })
	if err := s.Add(Job{Module: "ids", Name: "flush", Every: time.Second, Run: func(context.Context) error { return errors.New("busy") }}); err != nil {
		t.Fatal(err)
	}
	jb := s.jobs["ids/flush"]
	for range 20 {
		s.runOnce(t.Context(), jb)
		now = now.Add(time.Second)
	}
	if got := problems(t, s); len(got) != 0 {
		t.Fatalf("twenty failures in twenty seconds: %v", got)
	}
	jb.count(StatusCancelled, now)
	if jb.failures != 20 {
		t.Fatalf("failures = %d after a cancel", jb.failures)
	}

	s = New(slog.New(slog.DiscardHandler), onGate{}, func() time.Time { return now }, WithRecorder(pastRuns{n: 7, since: now.Add(-48 * time.Hour)}))
	if err := s.Add(Job{Module: "mitigation", Name: "load-packs", Every: time.Hour, Run: func(context.Context) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.HealthChecks()[0].Run(t.Context()); len(got) != 2 || !got[0].Unknown || !got[1].Unknown {
		t.Fatalf("before the history is read: %+v", got)
	}
	s.seed(t.Context(), s.jobs["mitigation/load-packs"])
	if got := problems(t, s); got["mitigation/load-packs"] != "job.failing" {
		t.Fatalf("after a restart: %v", got)
	}
}

func TestHealthJobStuck(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	s := New(slog.New(slog.DiscardHandler), onGate{}, func() time.Time { return now })
	run := func(context.Context) error { return nil }
	for _, j := range []Job{{Module: "scan", Name: "rescan"}, {Module: "logs", Name: "syslog", LongLived: "listens"}, {Module: "feeds", Name: "pull-heavy", Limit: 24 * time.Hour}} {
		j.Every, j.Run = time.Hour, run
		if err := s.Add(j); err != nil {
			t.Fatal(err)
		}
	}
	for _, jb := range s.jobs {
		jb.seeded, jb.since, jb.cancel = true, now, func() {}
	}
	now = now.Add(2 * time.Hour)
	if got := problems(t, s); len(got) != 1 || got["scan/rescan"] != "job.stuck" {
		t.Fatalf("two hours in: %v", got)
	}
}

// A job that says its run lasts is never stuck; after a row of failures, a run that is up again ends the report though it
// does not end; one that keeps ending with an error is told.
func TestHealthLongLivedJobs(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	s := New(slog.New(slog.DiscardHandler), onGate{}, func() time.Time { return now })
	if err := s.Add(Job{Module: "logs", Name: "siem", Every: time.Minute, LongLived: "forwards", Run: func(context.Context) error { return errors.New("refused") }}); err != nil {
		t.Fatal(err)
	}
	jb := s.jobs["logs/siem"]
	for range 5 {
		s.runOnce(t.Context(), jb)
		now = now.Add(20 * time.Minute)
	}
	if got := problems(t, s); got["logs/siem"] != "job.failing" {
		t.Fatalf("it keeps ending with an error: %v", got)
	}
	up := func(since time.Time) {
		jb.mu.Lock()
		defer jb.mu.Unlock()
		jb.cancel, jb.since = func() {}, since
	}
	up(now)
	if got := problems(t, s); got["logs/siem"] != "job.failing" {
		t.Fatalf("just started again: %v", got)
	}
	up(now.Add(-48 * time.Hour))
	if got := problems(t, s); len(got) != 0 {
		t.Fatalf("running for two days: %v", got)
	}
}
