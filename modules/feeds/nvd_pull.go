package feeds

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// NVD pull robustness. Measured from a test box on 2026-11-13: one page answered in 3.1 s, the next
// only started its answer after 20.6 s, an earlier one after more than 30 s, and NVD answers 503 when it is busy (its
// documentation asks clients to retry with a back-off). So one page waits longer, is tried again, and a pull that
// could not finish keeps its pages and goes on from there at the next tick instead of starting over.
const (
	// nvdPageTimeout bounds one request; nvdHeaderTimeout is how long NVD may take before it starts to answer.
	nvdPageTimeout   = 3 * time.Minute
	nvdHeaderTimeout = 2 * time.Minute
	// nvdMaxRetryAfter caps a Retry-After NVD sends: a longer one is waited only this long before the page is tried
	// again (or, when the pull's budget ends first, the pull pauses and goes on after that wait).
	nvdMaxRetryAfter = 15 * time.Minute
	// nvdResumeKeep: pages kept longer than this without a new page are dropped, and the next pull starts again.
	nvdResumeKeep = 24 * time.Hour
	// nvdIncrementalStale: an update (lastMod window) resumed later than this after its window ended starts again with
	// a new window, so the next update, which asks from one day before this one finished, leaves no gap (review LOW).
	nvdIncrementalStale = 12 * time.Hour
)

// nvdFeedID is the built-in feed of the NVD affected versions.
const nvdFeedID = "nvd-kev"

// nvdRetryWaits are the waits before the second, third and fourth try of one page; a longer Retry-After wins.
var nvdRetryWaits = []time.Duration{6 * time.Second, 30 * time.Second, 2 * time.Minute}

// errNVDPaused ends a pull of nvd-kev that kept its pages to go on later (nvdRun): nothing is written, it is not a
// failure of the feed (no error status, no back-off), and the feed row tells how far it got.
var errNVDPaused = errors.New("feeds: the NVD pull is paused and goes on later")

// nvdRun is one pull of the NVD affected versions, kept between ticks while it is not finished. Only the pulling
// goroutine (it holds the feed lock) touches the pages; the progress fields are read by the handlers under nvdMu.
type nvdRun struct {
	url      string
	full     bool
	from, to time.Time
	records  map[string]NVDRecord // the records of the pages so far, by CVE (a later page's copy wins)
	st       Stats
	bytes    int

	start, total, pages int       // records and pages done; total is NVD's count (0 until the first page)
	running             bool      // a pull is working on it now
	busy                string    // why the last try failed ("NVD was busy (HTTP 503)"), "" after a good page
	retryAt             time.Time // the next try of the page (running) or the next pull (paused)
	stalls              int       // pulls in a row that ended without a new page
	updated             time.Time // the last good page
}

// nvdState is the run of the Service (one NVD feed per box).
func (s *Service) nvdState() *nvdRun {
	s.nvdMu.Lock()
	defer s.nvdMu.Unlock()
	return s.nvd
}

// dropNVDRun forgets the pages of an unfinished NVD pull: the feed was turned off, so its row stops saying how far
// the pull got and when it goes on, and turning it on again starts a new pull (review LOW). A pull still running
// finishes on its own; what it found is not written, since the feed is off (stale in pullOne).
func (s *Service) dropNVDRun() {
	s.nvdMu.Lock()
	defer s.nvdMu.Unlock()
	s.nvd = nil
}

// nvdResumeAt says when a paused pull of nvd-kev goes on (ok false: none is paused). RunPull uses it instead of the
// feed's stored state, which still says what the last finished pull did.
func (s *Service) nvdResumeAt() (time.Time, bool) {
	s.nvdMu.Lock()
	defer s.nvdMu.Unlock()
	if s.nvd == nil || s.nvd.running {
		return time.Time{}, false
	}
	return s.nvd.retryAt, true
}

// live is the feed row as the GUI shows it: while the NVD versions load (or wait to go on), the row says how far
// the pull got and why it waits, instead of the last error or "not fetched yet" alone. A feed that never
// finished a pull stays "never": its versions are not loaded yet. A distribution feed no device needs says so; one whose last pull
// kept no row of the catalogue's last 12 months while they and the devices' packages are there now is an error (distroPartial).
// nvd-recent between pulls of an unfinished fill (after a restart, or a migration that reset its cursor) says where the
// next pull goes on, read from its cursor, while it is loading. A feed of heldNotes whose last pull was good
// starts with what it holds now (heldNow), then what the row says.
func (s *Service) live(ctx context.Context, r sourceRow) sourceRow {
	return s.withPackNote(ctx, s.liveRow(ctx, r))
}

// liveRow is live without what the CVE pack says (withPackNote).
func (s *Service) liveRow(ctx context.Context, r sourceRow) sourceRow {
	held := ""
	if r.Status == "ok" {
		held = s.heldNow(ctx, r.ID)
	}
	if held != "" {
		note := withHeld(held, orEmpty(r.Error))
		r.Error = &note
	}
	if distroFeeds[r.ID] && r.Enabled {
		if r.Status == "ok" && s.distroPartial(ctx, r) { // an error until the next check pulls it again (distroBehind)
			note := distroPartialNote
			if held != "" {
				note = held + " " + note
			}
			r.Status, r.Error = "error", &note
			return r
		}
		if r.Status == "ok" && s.distroWindowWaits(ctx, r) { // kept for the catalogue as it is; pulled again in full once the window loads
			note := distroWindowNote
			if held != "" {
				note = held + " " + note
			}
			r.Error = &note
			return r
		}
		if r.ID == redhatVEXFeedID && r.Status == "ok" && s.distroNote(r.ID) == "" { // documents still to read go on at the next check
			if n := s.st.vexOwed(ctx, r); n > 0 {
				note := withHeld(orEmpty(r.Error), vexOwedNote(n)) // what it holds and the pull's own note come first
				r.Error = &note
				return r
			}
		}
		if note := s.distroNote(r.ID); note != "" { // The rows of an earlier pull stay; a real error keeps its text, then says why it waits
			switch {
			case r.Status == "error" && r.Error != nil:
				note = *r.Error + " " + note
			case held != "": // what the rows of the earlier pull hold
				note = held + " " + note
			}
			r.Error = &note
		}
		return r
	}
	if deviceLineFeeds[r.ID] && r.Enabled { // fetched only while a device runs a product it is read for
		if note := s.distroNote(r.ID); note != "" {
			switch {
			case r.Status == "error" && r.Error != nil:
				note = *r.Error + " " + note
			case held != "":
				note = held + " " + note
			}
			r.Error = &note
		}
		return r
	}
	if r.ID == recentFeedID { // How far the paged pull of the last 12 months got
		s.nvdMu.Lock()
		text := ""
		p := s.recent
		if p != nil { // the busy reason and retry time read now, not copied when the page started
			text = p.text(s.now())
		}
		s.nvdMu.Unlock()
		if p == nil && r.Enabled { // after a restart too, an old failure shows with how far the data got (review 1 #3 of #805);
			text = s.recentIdleText(ctx, r.URL, r.Failures == 0) // during a back-off the line promises no 5-minute check
		}
		switch {
		case text == "" || !r.Enabled:
		case r.Status == "error" && r.Error != nil: // the last failure stays visible, with how far the pull got since (review r1 #4)
			text = *r.Error + " " + text
			r.Error = &text
		default:
			r.Error = &text
			if r.Records == nil {
				r.Status = "never"
			}
		}
		return r
	}
	if r.ID != nvdFeedID {
		return r
	}
	s.nvdMu.Lock()
	defer s.nvdMu.Unlock()
	run := s.nvd
	if run == nil || run.url != r.URL {
		return r
	}
	text := withHeld(held, run.text(s.now())) // what the versions loaded before hold, then how far this pull got
	r.Error = &text
	if r.Records == nil {
		r.Status = "never"
	}
	return r
}

// text is the progress line: "Loading version ranges from NVD: page 8 of 18. NVD was busy (HTTP 503); trying page 8
// again in 30 s." Called under nvdMu.
func (r *nvdRun) text(now time.Time) string {
	verb := "Updating"
	if r.full {
		verb = "Loading"
	}
	of := ""
	if r.total > 0 {
		of = fmt.Sprintf(" of %d", (r.total+NVDPageSize-1)/NVDPageSize)
	}
	if !r.running {
		t := fmt.Sprintf("%s version ranges from NVD: %d%s pages done.", verb, r.pages, of)
		if r.busy != "" {
			t += " " + r.busy + "."
		}
		if wait := r.retryAt.Sub(now); wait > 0 {
			return t + " Vedette goes on in " + roughly(wait) + "."
		}
		return t + " Vedette goes on at the next check (every 5 minutes)."
	}
	t := fmt.Sprintf("%s version ranges from NVD: page %d%s.", verb, r.pages+1, of)
	if r.busy != "" {
		t += fmt.Sprintf(" %s; trying page %d again", r.busy, r.pages+1)
		if wait := r.retryAt.Sub(now); wait > 0 {
			t += " in " + roughly(wait)
		}
		t += "."
	}
	return t
}

// roughly writes a wait as people say it: "30 s", "2 min".
func roughly(d time.Duration) string {
	if d < 90*time.Second {
		return fmt.Sprintf("%d s", int(d.Round(time.Second)/time.Second))
	}
	return fmt.Sprintf("%d min", int(d.Round(time.Minute)/time.Minute))
}

// nvdBusy is the reason of a failed try as the feed row says it.
func nvdBusy(err error) string {
	var se *StatusError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("NVD was busy (HTTP %d)", se.Code)
	case errors.Is(err, context.DeadlineExceeded):
		return "NVD did not answer in time"
	}
	return "NVD could not be reached"
}

// nvdRetryable says whether a failed request is worth trying again: NVD busy or slow, or the connection broke. An
// answer Vedette refuses (too large, unreadable, a refused address or redirect) is not.
func nvdRetryable(err error) bool {
	var se *StatusError
	if errors.As(err, &se) {
		switch se.Code {
		case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests, http.StatusInternalServerError,
			http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		}
		return false
	}
	var fe *Error
	return !errors.As(err, &fe) && !errors.Is(err, ErrBlockedAddress) && !errors.Is(err, ErrBoxAddrsUnknown) &&
		!errors.Is(err, ErrRedirect) && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrInvalidURL)
}

// sleep waits d or until ctx ends; tests replace it (Service.wait) so no test waits for real.
func (s *Service) sleep(ctx context.Context, d time.Duration) error {
	if s.wait != nil {
		return s.wait(ctx, d)
	}
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// nvdSlot waits for this feed's turn to ask NVD: every NVD request of nvd-kev and nvd-recent goes through it, at least
// nvdPause apart, so the two feeds together stay within NVD's 5 requests in 30 s without a key (review r1 #5; a "Fetch
// now" of one while the job pulls the other). Each caller books the next slot before it waits. A clock read earlier than the one
// the last slot was booked at means the clock was stepped back: the wait starts again from now instead of lasting as long as the
// step (review r2 #7 of #802).
func (s *Service) nvdSlot(ctx context.Context) error {
	s.nvdGateMu.Lock()
	now := s.now()
	at := s.nvdNext
	if at.Before(now) || now.Before(s.nvdBookedAt) {
		at = now
	}
	s.nvdNext, s.nvdBookedAt = at.Add(nvdPause), now
	s.nvdGateMu.Unlock()
	return s.sleep(ctx, at.Sub(now))
}

// nvdPage fetches one page, trying again after nvdRetryWaits (or NVD's Retry-After when longer) while NVD is busy or
// slow. A wait that would not end before the pull's deadline is not started: the pull pauses and goes on later.
// maxBytes caps the answer (0: MaxBodyBytes); nvd-recent's pages of 1,000 records need more. start is the record
// number the page starts at, for the log (review r2 #12 of #802).
func (s *Service) nvdPage(ctx context.Context, run *nvdRun, u string, start int, maxBytes int64) (*Response, error) {
	for try := 0; ; try++ {
		if err := s.nvdSlot(ctx); err != nil {
			return nil, err
		}
		rctx, cancel := context.WithTimeout(ctx, nvdPageTimeout)
		resp, err := s.Fetcher.Fetch(rctx, Request{URL: u, HeaderTimeout: nvdHeaderTimeout, MaxBytes: maxBytes})
		cancel()
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil || !nvdRetryable(err) {
			return nil, err
		}
		wait := time.Duration(0)
		if try < len(nvdRetryWaits) {
			wait = nvdRetryWaits[try]
		}
		var se *StatusError
		if errors.As(err, &se) && se.RetryAfter > wait {
			wait = min(se.RetryAfter, nvdMaxRetryAfter)
		}
		s.nvdMu.Lock()
		run.busy, run.retryAt = nvdBusy(err), s.now().Add(wait)
		if se != nil && se.Code == http.StatusTooManyRequests {
			s.nvd429At = s.now()
		}
		s.nvdMu.Unlock()
		if try >= len(nvdRetryWaits) {
			return nil, err
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < wait {
			return nil, err // the pull's budget ends first: pause here, go on after the wait
		}
		s.Log.InfoContext(ctx, "NVD is busy; trying the page again", "start_index", start, "wait", wait, "error", err)
		if err := s.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// buildNVD asks the NVD CVE API 2.0 for the records of the CVEs NVD marks as exploited (?hasKev, the exploited-list selector),
// NVDPageSize per request with nvdPause between requests, for the catalogue. After a good pull less than nvdIncrementalDays old, only
// the CVEs NVD changed since one day before that pull are asked for; otherwise everything. The records go into the catalogue like any
// other NVD record (writeNVDRecords, the retention rule).
//
// Nothing is written until every page is in, so a pull that never finished never half updates anything.
// A pull that got some pages and then stopped (NVD busy after every try, its Retry-After, the pull budget) keeps
// them and returns errNVDPaused; the next pull goes on from the next page. One that got no page fails.
func (s *Service) buildNVD(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	now := s.now()
	run := s.nvdState()
	if run != nil && (run.url != src.URL || now.Sub(run.updated) > nvdResumeKeep || !run.full && now.Sub(run.to) > nvdIncrementalStale) {
		// the address changed, the pages are too old to finish with, or an update asked up to a time so long ago that
		// the next update's one-day overlap would leave a gap: start again
		run = nil
	}
	if run == nil {
		have, err := s.st.kevNVDCount(ctx)
		if err != nil {
			return p, err
		}
		var from, to time.Time
		if have > 0 && !s.packReloads(ctx, src) && src.Status == "ok" && src.LastSuccess != nil && now.Sub(*src.LastSuccess) < nvdIncrementalDays*24*time.Hour {
			from, to = src.LastSuccess.Add(-24*time.Hour), now
		} else if pack, ok := s.st.packImported(ctx); ok && !s.packReloads(ctx, src) && src.LastSuccess == nil && now.Sub(pack.Until) < nvdIncrementalDays*24*time.Hour {
			from, to = pack.Until.Add(-24*time.Hour), now // the pack brought these records: only what NVD changed since
		}
		run = &nvdRun{url: src.URL, full: from.IsZero(), from: from, to: to, records: map[string]NVDRecord{}, updated: now}
	}
	s.nvdMu.Lock()
	run.running, run.busy, s.nvd = true, "", run
	s.nvdMu.Unlock()
	pagesBefore := run.pages
	locked := false
	defer func() { // also after a panic: the row must not say "page N" until the next pull (review LOW)
		if !locked {
			s.nvdMu.Lock()
		}
		run.running = false
		s.nvdMu.Unlock()
	}()

	err := s.nvdPages(ctx, run)
	// the exploited-list CVEs NVD's selector did not bring (an entry older than this update's window): asked for by id
	if err == nil {
		more, n, ferr := s.fetchMissing(ctx, run, src.URL, s.now(), func() bool { return true }, missingPerPull, true, func(c string) bool { _, ok := run.records[c]; return ok })
		if ferr != nil && ctx.Err() != nil {
			err = ferr
		}
		for _, r := range more {
			if _, ok := run.records[r.CVE]; !ok {
				run.records[r.CVE] = r
				run.st.Accepted++
			}
		}
		run.bytes += n
	}
	s.nvdMu.Lock()
	locked = true
	switch {
	case err == nil:
		s.nvd = nil
	case run.pages == 0:
		s.nvd = nil // nothing to go on from: a plain failure, recorded on the feed
		if nvdRetryable(err) && ctx.Err() == nil {
			why := run.busy
			if why == "" {
				why = nvdBusy(err)
			}
			return p, &Error{Err: err, Detail: why + " for the first page, after every try. Vedette tries again later; the versions loaded before are kept."}
		}
		return p, err
	default:
		if run.pages > pagesBefore {
			run.stalls = 0
		} else {
			run.stalls++
		}
		switch now := s.now(); {
		case run.busy == "": // the pull's budget ran out between good pages: go on at the next tick
			run.retryAt = now
		case run.retryAt.Before(now.Add(BackoffBase)): // NVD stayed busy: wait at least 5 min, longer while no page comes
			run.retryAt = now.Add(max(Backoff(run.stalls), BackoffBase))
		}
		s.Log.InfoContext(ctx, "the NVD pull paused; it goes on later", "pages", run.pages, "total", run.total, "at", run.retryAt, "error", err)
		return p, errNVDPaused
	}

	p.out = outcome{OK: true, Bytes: run.bytes}
	p.nvd, p.hasNVD = make([]NVDRecord, 0, len(run.records)), true
	for _, r := range run.records {
		p.nvd = append(p.nvd, r)
	}
	slices.SortFunc(p.nvd, func(a, b NVDRecord) int { return strings.Compare(a.CVE, b.CVE) })
	st := run.st
	if len(st.Reasons) > 3 {
		st.Reasons = st.Reasons[:3]
	}
	if run.full && len(run.records) == 0 {
		return p, accepted(st) // a full pull with nothing is not an answer
	}
	p.out.fill(st, len(run.records))
	return p, nil
}

// nvdPages fetches the pages of run from run.start on.
func (s *Service) nvdPages(ctx context.Context, run *nvdRun) error {
	for first := true; ; first = false {
		if run.pages >= nvdMaxPages {
			return fail(ErrBadSample, "NVD answered more than %d pages; Vedette stopped and kept the versions it had.", nvdMaxPages)
		}
		if !first || run.pages > 0 {
			if err := s.sleep(ctx, nvdPause); err != nil {
				return err
			}
		}
		u, err := NVDPageURL(run.url, run.start, run.from, run.to)
		if err != nil {
			return err
		}
		resp, err := s.nvdPage(ctx, run, u, run.start, MaxBodyBytes)
		if err != nil {
			return err
		}
		d, err := ParseNVD(resp.Body)
		if err != nil {
			return err
		}
		if d.Returned == 0 && run.start < d.Total { // review M3: a short answer must not end a full pull (it would delete the rest)
			return fail(ErrBadSample, "NVD answered an empty page at record %d of %d; Vedette kept the versions it had.", run.start, d.Total)
		}
		run.bytes += len(resp.Body)
		run.st.Accepted += d.Accepted
		run.st.Rejected += d.Rejected
		if len(run.st.Reasons) < 3 {
			run.st.Reasons = append(run.st.Reasons, d.Reasons...)
		}
		for _, r := range d.Records {
			run.records[r.CVE] = r
		}
		s.nvdMu.Lock()
		run.start += d.Returned
		run.total = d.Total
		run.pages++
		run.busy, run.updated = "", s.now()
		s.nvdMu.Unlock()
		if run.start >= d.Total {
			return nil
		}
	}
}
