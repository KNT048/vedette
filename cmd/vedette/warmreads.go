package main

import (
	"context"
	"strconv"
	"time"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/modules/findings"
)

// The findings reads (By device, By fix, Review, Home, a CVE's page) rest on kept data of the catalogue port (findingsFeeds) and the
// possible checker: the exploited list read under feeds' MatchStamp, the entries of the CVEs the fix blocks name and the records of
// the possible CVEs, both under MatchStamp and PullStamp for at most pinnedTTL. Reading them is the cost of a cold read: a person's
// first click after a start, a pull or pinnedTTL waited 5 to 20 s on a small box while the warm one answers in under a second. The
// warm-reads job reads them before anyone asks, checked every warmEvery:
//   - at the start, always;
//   - while a signed-in person read findings in the last warmWatched (a match pass, an event or a job does not count): once the
//     stamps moved and then stood still for one check (a pull moves PullStamp with every page it writes), and warmAhead before the
//     kept entries or records expire (not once they have). The kept entries and records read since the last renewal are read again
//     and put in at once, so a reader never finds them missing; the others leave the kept set.
// Nobody looking at findings, nothing read: the next person's first read reads what it misses.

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
		return w.run(ctx, *d.FindingsFeeds, d.FindingsChecker, d.Findings)
	}}
}

// readWarmer remembers the stamps of its last reading, the stamps of its last check, and whether it ran at all.
type readWarmer struct {
	stamp, seen string
	started     bool
}

func (w *readWarmer) run(ctx context.Context, feed findingsFeeds, checker *possibleChecker, svc *findings.Service) error {
	if feed.on != nil && !feed.on() {
		return nil
	}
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
	if due := !w.started || watched && (settled || aging); !due {
		return nil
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
	// one page of By device reads what is still missing: the entries and records of CVEs not kept yet (all of them at the start)
	if _, err := svc.ByDevice(ctx, findings.ListFilter{}, findings.ParsePage("", strconv.Itoa(findings.PageDefault))); err != nil {
		return err
	}
	w.stamp, w.started = stamp, true
	return nil
}
