package jobs

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/health"
)

// A job fails for good when this many runs in a row failed and the first of them started at least this long ago, so a job that
// runs every few seconds is not reported for a short fault.
const (
	failingRuns = 5
	failingFor  = time.Hour
)

// settled is how long a long-lived run is up before the failures before it are over.
const settled = 10 * time.Minute

// limitOf is how long a run of j may take; 0: no limit.
func limitOf(j *Job) time.Duration {
	switch {
	case j.LongLived != "":
		return 0
	case j.Limit > 0:
		return j.Limit
	}
	return DefaultLimit
}

// covered are the jobs another condition of the catalogue reports, so job.failing and job.stuck leave them out: matching.stopped
// (modules/findings) tells that the two match jobs no longer finish.
var covered = map[string]bool{"findings/reconcile": true, "findings/urgency": true}

type streakReader interface {
	Streak(ctx context.Context, module, job string) (int, time.Time, error)
}

// seed reads the job's row of failures from the history, once.
func (s *Scheduler) seed(ctx context.Context, jb *job) {
	r, ok := s.rec.(streakReader)
	jb.mu.Lock()
	done := jb.seeded
	jb.mu.Unlock()
	if done {
		return
	}
	var n int
	var since time.Time
	if ok {
		var err error
		if n, since, err = r.Streak(ctx, jb.Module, jb.Name); err != nil {
			if ctx.Err() == nil {
				s.log.WarnContext(ctx, "reading a job's history failed", "module", jb.Module, "job", jb.Name, "error", err)
			}
			return
		}
	}
	jb.mu.Lock()
	jb.seeded, jb.failures, jb.failingSince = true, n, since
	jb.mu.Unlock()
}

// count keeps the job's row of failures after a run.
func (jb *job) count(st Status, started time.Time) {
	jb.mu.Lock()
	defer jb.mu.Unlock()
	jb.finished = jb.finished || st != StatusCancelled
	switch st {
	case StatusOK:
		jb.failures, jb.failingSince = 0, time.Time{}
	case StatusError:
		if jb.failures == 0 {
			jb.failingSince = started
		}
		jb.failures++
	case StatusCancelled:
	}
}

// HealthChecks reports the jobs that keep failing (job.failing) and the runs past their limit (job.stuck), for every job that
// no other condition covers. It reads only memory.
func (s *Scheduler) HealthChecks() []health.Check {
	return []health.Check{{
		Name: "core/jobs", Area: health.AreaBox, Module: "core", Codes: []health.Code{"job.failing", "job.stuck"},
		Run: s.healthProblems,
		Ended: func(_ context.Context, _ health.Code, id string) (health.EndReason, error) {
			s.mu.Lock()
			jb := s.jobs[id]
			s.mu.Unlock()
			switch {
			case jb == nil:
				return health.EndRemoved, nil
			case !s.active(jb):
				return health.EndTurnedOff, nil
			}
			return health.EndRecovered, nil
		},
	}}
}

func (s *Scheduler) healthProblems(context.Context) ([]health.Problem, bool, error) {
	now := s.now()
	s.mu.Lock()
	jobs := make([]*job, 0, len(s.jobs))
	for _, jb := range s.jobs {
		jobs = append(jobs, jb)
	}
	s.mu.Unlock()
	var out []health.Problem
	for _, jb := range jobs {
		key := jb.Module + "/" + jb.Name
		if covered[key] || !s.active(jb) {
			continue
		}
		p := health.Problem{ObjectID: key, Object: key}
		jb.mu.Lock()
		seeded, n, since, finished := jb.seeded, jb.failures, jb.failingSince, jb.finished
		running, began := jb.cancel != nil && !jb.since.IsZero(), jb.since
		jb.mu.Unlock()
		switch {
		case !seeded: // the history is not read yet: what is open stays
			p.Code, p.Unknown = "job.failing", true
			out = append(out, p)
		case jb.LongLived != "" && running && now.Sub(began) >= settled: // it runs again, and no run of it ends to say so
		case n >= failingRuns && now.Sub(since) >= failingFor:
			p.Code, p.Detail = "job.failing", fmt.Sprintf("Its last %d or more runs failed.", failingRuns)
			out = append(out, p)
		}
		switch limit := limitOf(&jb.Job); {
		case limit <= 0:
		case running && now.Sub(began) > limit:
			p.Code, p.Unknown, p.Detail = "job.stuck", false, "It has been running for more than "+limitWords(limit)+"."
			out = append(out, p)
		case !finished: // no run has ended since the start
			out = append(out, health.Problem{Code: "job.stuck", ObjectID: key, Unknown: true})
		}
	}
	slices.SortFunc(out, func(a, b health.Problem) int {
		return strings.Compare(a.ObjectID+string(a.Code), b.ObjectID+string(b.Code))
	})
	return out, true, nil
}

func limitWords(d time.Duration) string {
	if d%time.Hour == 0 {
		if d == time.Hour {
			return "an hour"
		}
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	return d.String()
}
