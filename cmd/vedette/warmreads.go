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
// name and the records of the possible CVEs, both under MatchStamp and PullStamp for at most pinnedTTL. The warm-reads job, checked
// every warmEvery:
//   - at the start, reads them and starts the kept lists (StartKept: what a previous run kept, then a background pass);
//   - once the stamps moved and then stood still for one check (a pull moves PullStamp with every page it writes), reads them again
//     and has every kept list computed again (FeedsMoved), whether or not anyone looks: a person's next read finds the new answer;
//   - while a signed-in person read findings in the last warmWatched (a match pass, an event or a job does not count), warmAhead
//     before the kept entries or records expire (not once they have). The kept entries and records read since the last renewal are
//     read again and put in at once, so a reader never finds them missing; the others leave the kept set.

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
		return w.run(ctx, *d.FindingsFeeds, d.FindingsChecker, d.FindingHandlers)
	}}
}

// readWarmer remembers the stamps of its last reading, the stamps of its last check, and whether it ran at all.
type readWarmer struct {
	stamp, seen string
	started     bool
}

func (w *readWarmer) run(ctx context.Context, feed findingsFeeds, checker *possibleChecker, lists *findings.FindingHandlers) error {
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
	// about to expire, not expired yet: what expired unread is left to the next person's read
	due := func(n int, at time.Time) bool {
		age := now.Sub(at)
		return n > 0 && age >= pinnedTTL-warmAhead && age < pinnedTTL
	}
	c.mu.Lock()
	asked, aging := c.askedAt, due(len(c.pinned), c.pinnedAt)
	c.mu.Unlock()
	if checker != nil && checker.records != nil {
		checker.records.mu.Lock()
		aging = aging || due(len(checker.records.m), checker.records.at)
		checker.records.mu.Unlock()
	}
	watched := !asked.IsZero() && now.Sub(asked) <= warmWatched
	settled := stamp != w.stamp && stamp == seen // moved since the last reading, the same at the last check
	keep := func() error {                       // what the pages share, computed before a person asks
		if lists == nil {
			return nil
		}
		return lists.KeepDisplay(job) // without warmKey: the entries it reads are in use, refreshPinned keeps them
	}
	if due := !w.started || settled || watched && aging; !due {
		if stamp != seen { // a pull is writing: what is computed now is out of date with its next page
			return nil
		}
		return keep()
	}
	if _, err := feed.Vulns(ctx); err != nil { // the exploited list, once (its readers wait for this read)
		return err
	}
	if err := feed.refreshPinned(ctx, stamp, now); err != nil {
		return err
	}
	if checker != nil {
		if err := checker.refreshRecords(ctx, stamp, now); err != nil {
			return err
		}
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
	return keep()
}
