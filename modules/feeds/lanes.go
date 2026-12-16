package feeds

import (
	"context"
	"slices"
	"time"

	"github.com/knt048/vedette/core/events"
	coreschedule "github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store/coredb"
)

// The pull job runs in two lanes, each a job of its own, so the feeds that take minutes never hold back the ones that take seconds:
//   - the heavy lane pulls the NVD records of the exploited lists, the CVE records, the NVD catalogue of the last 12 months and
//     NVD's change histories, in a fixed order (heavyRank): on a new box each of them takes minutes (NVD's rate limits, a 650 MB
//     archive), and the exploited lists' versions come first;
//   - the light lane pulls every other feed, the CISA list first, then the distribution feeds (the findings of the packages they
//     build wait for them; one no device needs returns at once), then the rest in display order.
// Both lanes look for work again after every pull, so a feed someone asked for (Fetch all, the hand-off of a CISA list load) goes
// next even while a lane is busy, and each pull reads the feed's row and the clock when its turn comes, never what they were when the
// lane started.

// The two pull jobs (Jobs).
const (
	JobPull      = "pull"
	JobPullHeavy = "pull-heavy"
)

// heavyRank is the place of feed id in the heavy lane, ok false for a feed of the light lane. cve-org asked for its new entries'
// records by ID (a CISA list load) comes right after nvd-kev; its regular pull, which may download the whole list, comes last.
func heavyRank(id string, urgentOnly bool) (int, bool) {
	switch id {
	case nvdFeedID:
		return 1, true
	case cveOrgFeedID:
		if urgentOnly {
			return 2, true
		}
		return 5, true
	case recentFeedID:
		return 3, true
	case fixHistoryFeedID:
		return 4, true
	}
	return 0, false
}

func isHeavy(id string) bool {
	_, ok := heavyRank(id, false)
	return ok
}

// pullRequest is a pull someone asked for: it goes at the lane's next turn whatever the feed's schedule or back-off says (never
// sooner than a source allows, nor while NVD asked to wait).
type pullRequest struct{ at time.Time }

// requestKey names a request: the feed's id, or for cve-org's records of the new entries by ID, the id with byIDSuffix (it keeps its
// place right after nvd-kev even when the whole pull is asked for too).
func requestKey(id string, urgentOnly bool) string {
	if urgentOnly {
		return id + byIDSuffix
	}
	return id
}

const byIDSuffix = "#by-id"

// request asks for a pull of feed id at the lane's next turn; urgentOnly: cve-org's records of the new entries by ID only.
func (s *Service) request(id string, urgentOnly bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if s.requests == nil {
		s.requests = map[string]pullRequest{}
	}
	s.requests[requestKey(id, urgentOnly)] = pullRequest{at: s.now()}
}

// requestFor is the request named key (requestKey), if any.
func (s *Service) requestFor(key string) (pullRequest, bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	r, ok := s.requests[key]
	return r, ok
}

// clearRequest forgets the requests of feed id once a pull that started at started is over, whatever it did (pulled, failed, waited
// for NVD or the distribution's devices, was refused as too soon): a request made after that pull started stays for the next one. A
// pull of the records by ID answers only a request for them; a whole pull answers both.
func (s *Service) clearRequest(id string, started time.Time, urgentOnly bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	keys := []string{requestKey(id, true)}
	if !urgentOnly {
		keys = append(keys, id)
	}
	for _, k := range keys {
		if r, ok := s.requests[k]; ok && !r.at.After(started) {
			delete(s.requests, k)
		}
	}
}

// waitPull waits until no pull of feed id runs (a pull that holds its lock ends, or none ran).
func (s *Service) waitPull(ctx context.Context, id string) error {
	release, _, err := s.lockFeed(ctx, id)
	if release != nil {
		release()
	}
	return err
}

// Why a feed is not pulled at this check (turn.wait).
const (
	waitOff      = "off"      // turned off
	waitBusy     = "busy"     // a pull of it is running
	waitSetup    = "setup"    // Spamhaus DROP before first-run setup is complete
	waitFloor    = "floor"    // the source allows fewer downloads (Source.MinHours)
	waitNVD      = "nvd"      // NVD asked to wait; the paused pull goes on at turn.at
	waitBackoff  = "backoff"  // the last pull failed; tried again at turn.at
	waitSchedule = "schedule" // up to date; its schedule comes due at turn.at
)

// turn says whether a feed is pulled at this check, and when it is not, what it waits for and until when (zero: not known).
type turn struct {
	due        bool
	wait       string
	at         time.Time
	urgentOnly bool // cve-org asked for by a CISA list load: the new entries' records by ID only
}

// dueNow decides whether feed r is pulled now: the one place the pull lanes and the Feeds page read it from. sched is the feed's
// schedule (feeds.source:<id>), nil when it has none. behind memoizes distroBehind (which asks the inventory for every device) for a
// lane's run; nil skips it, for the readers that only show the decision (a distribution feed it would make due shows as up to date).
func (s *Service) dueNow(ctx context.Context, r sourceRow, now time.Time, sched *coreschedule.Entry, behind map[string]bool) turn {
	if !r.Enabled {
		return turn{wait: waitOff}
	}
	if s.busy(r.ID) { // a "Fetch now" or the other lane is pulling it: never a second pull
		return turn{wait: waitBusy}
	}
	var lastDue, nextDue *time.Time
	if sched != nil {
		lastDue, nextDue = sched.LastDueAt, sched.NextDueAt
	}
	st := r.state()
	due := st.Due(now, r.IntervalHours, lastDue)
	if r.ID == recentFeedID { // An unfinished fill or walk goes on now, not a day after the last success
		owed, err := s.st.recentOwed(ctx, r.URL)
		if err != nil { // the plain schedule this check
			s.Log.Log(ctx, failLevel(ctx), "reading where the NVD pull of the catalogue stands failed", "error", err)
		} else if owed {
			st.LastSuccess = time.Time{} // only the back-off after failures holds it back
			due = st.Due(now, r.IntervalHours, nil)
		}
	}
	if r.ID == fixHistoryFeedID && r.Failures == 0 && s.historyOwed(now) { // a backlog of CVEs goes on at the next check, not an hour later
		due = true
	}
	if r.ID == cveOrgFeedID && r.Failures == 0 { // The whole list is loading: it goes on at the next check
		if owed, err := s.st.recordsOwed(ctx, r.URL); err != nil {
			s.Log.Log(ctx, failLevel(ctx), "reading where the CVE records stand failed", "error", err)
		} else if owed {
			due = true
		}
	}
	if !due && distroFeeds[r.ID] && r.Failures == 0 && behind != nil {
		b, seen := behind[r.ID]
		if !seen {
			b = s.distroBehind(ctx, r)
			behind[r.ID] = b
		}
		due = b // A device runs a package its tier rows were not kept for (6 h floor); a failing feed keeps its back-off
	}
	// a request still here was made after the feed's last pull started (clearRequest); the records by ID go first
	_, byID := s.requestFor(requestKey(r.ID, true))
	_, whole := s.requestFor(r.ID)
	asked := byID || whole
	if asked {
		due = true // asked for: its schedule and back-off do not hold it back
	}
	if at, paused := s.nvdResumeAt(); paused && r.ID == nvdFeedID {
		if now.Before(at) {
			return turn{wait: waitNVD, at: at}
		}
		due = true // a paused NVD pull goes on when it said it would
	}
	if r.ID == recentFeedID {
		if at := s.recentResumeAt(); now.Before(at) {
			return turn{wait: waitNVD, at: at} // nvd-recent waits out NVD's busy answer as its progress line says
		}
	}
	if at, floor := r.fetchFloor(); floor && now.Before(at) {
		return turn{wait: waitFloor, at: at} // a source that allows fewer downloads waits whatever the schedule or a request says
	}
	if r.ID == dropFeedID && !s.setupDone(ctx) {
		return turn{wait: waitSetup} // the box contacts Spamhaus only once its administrator has finished first-run setup
	}
	if due {
		return turn{due: true, urgentOnly: byID}
	}
	if st.Failures > 0 {
		return turn{wait: waitBackoff, at: st.RetryAt(r.IntervalHours)}
	}
	t := turn{wait: waitSchedule}
	if nextDue != nil {
		t.at = *nextDue
	}
	return t
}

// setupDone says whether the box's first-run setup is complete (core_org.setup_complete). A read error says no: the feed that waits
// for it waits one more check.
func (s *Service) setupDone(ctx context.Context) bool {
	org, err := coredb.New(s.DB.Reader()).GetOrg(ctx)
	return err == nil && org.SetupComplete != 0
}

// candidate is a feed a lane may pull at this turn.
type candidate struct {
	row  sourceRow
	key  string // the feed's id; cve-org's records by ID count apart from its regular pull
	rank int
	turn turn
}

// nextPull picks the feed lane heavy pulls next, ok false when none is due. done is what this run of the lane has pulled, by key, and
// when: each feed once a run, unless someone asked for it again after that pull started.
func (s *Service) nextPull(ctx context.Context, heavy bool, done map[string]time.Time, behind map[string]bool) (candidate, bool, error) {
	rows, err := s.sources(ctx)
	if err != nil {
		return candidate{}, false, err
	}
	scheds, err := coreschedule.LookupAll(ctx, s.DB.Reader(), scheduleKeyPrefix)
	if err != nil {
		return candidate{}, false, err
	}
	var picks []candidate
	for i, r := range rows {
		if isHeavy(r.ID) != heavy {
			continue
		}
		var sched *coreschedule.Entry
		if e, ok := scheds[scheduleKey(r.ID)]; ok {
			sched = &e
		}
		t := s.dueNow(ctx, r, s.now(), sched, behind)
		if !t.due {
			continue
		}
		key := requestKey(r.ID, t.urgentOnly)
		if at, pulled := done[key]; pulled {
			if req, asked := s.requestFor(key); !asked || !req.at.After(at) {
				continue
			}
		}
		c := candidate{row: r, key: key, turn: t, rank: 100 + i}
		if heavy {
			c.rank, _ = heavyRank(r.ID, t.urgentOnly)
		} else {
			switch _, asked := s.requestFor(r.ID); {
			case r.ID == kevFeedID:
				c.rank = 0 // the distribution feeds and the exploited-list hand-off wait for the CISA list
			case asked:
				c.rank = 10 + i
			case distroFeeds[r.ID]: // a feed no device needs is skipped by its pull at once, with nothing fetched
				c.rank = 50 + i
			}
		}
		picks = append(picks, c)
	}
	if len(picks) == 0 {
		return candidate{}, false, nil
	}
	return slices.MinFunc(picks, func(a, b candidate) int { return a.rank - b.rank }), true, nil
}

// hasEvent says whether a pull's events hold one named name.
func hasEvent(evs []events.Event, name string) bool {
	return slices.ContainsFunc(evs, func(e events.Event) bool { return e.Name == name })
}
