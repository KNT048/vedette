package main

import (
	"context"
	"strconv"
	"time"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/modules/findings"
)

// The findings reads (By device, By fix, Review, Home, a CVE's page) rest on kept data of the catalogue port (findingsFeeds): the
// exploited list read under feeds' MatchStamp, the entries of the CVEs the fix blocks name under MatchStamp and PullStamp for at most
// pinnedTTL, and the records of the possible CVEs. Reading them is the cost of a cold read: a person's first click after a start, a
// pull or pinnedTTL waited 5 to 20 s on a small box while the warm one answers in under a second. The warm-reads job reads them
// before anyone asks: at the start and whenever a stamp moved or the kept entries expired, checked every warmEvery.

const warmEvery = time.Minute

// warmReadsJob reads what the findings lists rest on when it is due (warmReads.due), with one page of By device.
func warmReadsJob(d deps) jobs.Job {
	w := &readWarmer{}
	return jobs.Job{Module: "findings", Name: "warm-reads", Every: warmEvery, Run: func(ctx context.Context) error {
		if d.Findings == nil || d.FindingsFeeds == nil || d.FindingsFeeds.cache == nil {
			return nil
		}
		return w.run(ctx, *d.FindingsFeeds, d.Findings)
	}}
}

// readWarmer remembers the stamps and the time of its last reading.
type readWarmer struct {
	stamp string
	at    time.Time
}

func (w *readWarmer) run(ctx context.Context, feed findingsFeeds, svc *findings.Service) error {
	if feed.on != nil && !feed.on() {
		return nil
	}
	ms, err := feed.st.MatchStamp(ctx)
	if err != nil {
		return err
	}
	ps, err := feed.st.PullStamp(ctx)
	if err != nil {
		return err
	}
	stamp := ms + "\x00" + ps
	now := time.Now()
	if feed.cache.now != nil {
		now = feed.cache.now()
	}
	// the kept entries go pinnedTTL after they were read: read again once that passed since this job's last reading
	if stamp == w.stamp && now.Sub(w.at) < pinnedTTL && !now.Before(w.at) {
		return nil
	}
	if _, err := feed.Vulns(ctx); err != nil { // the exploited list, once (its readers wait for this read)
		return err
	}
	// one page of By device reads what the lists add: the entries of the CVEs every fix block names and the possible CVEs' records
	if _, err := svc.ByDevice(ctx, findings.ListFilter{}, findings.ParsePage("", strconv.Itoa(findings.PageDefault))); err != nil {
		return err
	}
	w.stamp, w.at = stamp, now
	return nil
}
