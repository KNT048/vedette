package main

import (
	"context"
	"time"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/modules/findings"
)

// The findings lists (By device, By fix, Review, Needs your input, a finding's view) answer from kept answers the findings handlers
// compute in the background (modules/findings keptreads.go). Those computations rest on kept data of the catalogue port
// (findingsFeeds) and the possible checker: the exploited list read under feeds' MatchStamp, the entries of the CVEs the fix blocks
// name and the records of the possible CVEs, both kept until a write names their CVE and for at most pinnedTTL (cveKept). The
// warm-reads job, checked every warmEvery:
//   - at the start, reads the list and starts the kept lists (StartKept: what a previous run kept, then a background pass);
//   - once the stamps moved and then stood still for one check (a pull moves PullStamp with every page it writes), reads the list
//     again and has every kept list computed again (FeedsMoved), whether or not anyone looks: a person's next read finds the new answer;
//   - while a signed-in person read findings in the last warmWatched (a match pass, an event or a job does not count), warmAhead
//     before the kept entries or records expire (not once they have), reads those read since the last renewal again (cveKept.renew);
//   - at every check, also while a pull is writing (a new box's first pulls write for hours), has what the pages share computed
//     (KeepDisplay): only the devices a write concerned are computed again.

const (
	warmEvery   = time.Minute
	warmWatched = 15 * time.Minute
	warmAhead   = 2 * warmEvery
)

// warmReadsJob runs readWarmer on the service's port and checker.
func warmReadsJob(d deps) jobs.Job {
	w := &readWarmer{}
	return jobs.Job{Module: "findings", Name: "warm-reads", Every: warmEvery, Run: func(ctx context.Context) error {
		if d.Findings == nil || d.FindingsFeeds == nil || d.FindingsFeeds.cache == nil {
			return nil
		}
		keep := func(context.Context) error { return nil }
		if d.FindingHandlers != nil {
			keep = d.FindingHandlers.KeepDisplay
		}
		return w.run(ctx, *d.FindingsFeeds, d.FindingsChecker, d.FindingHandlers, keep)
	}}
}

// readWarmer remembers the stamps of its last reading, the stamps of its last check, and whether it ran at all.
type readWarmer struct {
	stamp, seen string
	started     bool
}

// run is one check; keep computes what the pages share (KeepDisplay) before a person asks. It gets the job's own context, without
// warmKey: the entries it reads are in use, so renew keeps them.
func (w *readWarmer) run(ctx context.Context, feed findingsFeeds, checker *possibleChecker, lists *findings.FindingHandlers, keep func(ctx context.Context) error) error {
	feed.cache.dropIdleMatch(feed.cache.clock()) // the match entries of a quiet box give their memory back
	if feed.on != nil && !feed.on() {
		return nil
	}
	job := ctx
	ctx = context.WithValue(ctx, warmKey{}, true) // not a person's read
	stamp, err := feedsStamps(ctx, feed.st)
	if err != nil {
		return err
	}
	seen := w.seen
	w.seen = stamp
	c := feed.cache
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	c.mu.Lock()
	asked := c.askedAt
	c.mu.Unlock()
	aging := c.pinned.aging(now)
	if checker != nil && checker.records != nil {
		aging = checker.records.aging(now) || aging
	}
	watched := !asked.IsZero() && now.Sub(asked) <= warmWatched
	settled := stamp != w.stamp && stamp == seen // moved since the last reading, the same at the last check
	if watched && aging {
		if err := c.pinned.renew(ctx, feed.st, now, feed.pinnedEntries); err != nil {
			return err
		}
		if checker != nil && checker.records != nil {
			if err := checker.records.renew(ctx, feed.st, now, checker.readRecords); err != nil {
				return err
			}
		}
	}
	if w.started && !settled {
		return keep(job)
	}
	if _, err := feed.Vulns(ctx); err != nil { // the exploited list, once (its readers wait for this read)
		return err
	}
	// the kept lists read what is still missing as they are computed: the entries and records of CVEs not kept yet
	switch {
	case lists == nil:
	case !w.started:
		lists.StartKept(ctx)
	case settled:
		lists.FeedsMoved(ctx)
	}
	w.stamp, w.started = stamp, true
	return keep(job)
}
