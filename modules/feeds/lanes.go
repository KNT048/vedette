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
// sooner than a source allows, nor while NVD asked to wait). urgentOnly: cve-org's records of the new entries by ID only.
type pullRequest struct {
	at         time.Time
	urgentOnly bool
}

// request asks for a pull of feed id at the lane's next turn. A request for the whole pull wins over one for the records by ID only.
func (s *Service) request(id string, urgentOnly bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if s.requests == nil {
		s.requests = map[string]pullRequest{}
	}
	if prev, ok := s.requests[id]; ok && !prev.urgentOnly {
		urgentOnly = false
	}
	s.requests[id] = pullRequest{at: s.now(), urgentOnly: urgentOnly}
}

// requestOf is the pull asked for feed id, if any.
func (s *Service) requestOf(id string) (pullRequest, bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	r, ok := s.requests[id]
	return r, ok
}

// clearRequest forgets the request of feed id once a pull that started at started is over, whatever it did (pulled, failed, waited
// for NVD or the distribution's devices, was refused as too soon): a request made after that pull started stays for the next one.
func (s *Service) clearRequest(id string, started time.Time) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if r, ok := s.requests[id]; ok && !r.at.After(started) {
		delete(s.requests, id)
	}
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
// schedule (feeds.source:<id>), nil when it has none.
func (s *Service) dueNow(ctx context.Context, r sourceRow, now time.Time, sched *coreschedule.Entry) turn {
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
	if r.ID == cveOrgFeedID && r.Failures == 0 { // The whole list is loading: it goes on at the next check
		if owed, err := s.st.recordsOwed(ctx, r.URL); err != nil {
			s.Log.Log(ctx, failLevel(ctx), "reading where the CVE records stand failed", "error", err)
		} else if owed {
			due = true
		}
	}
	if !due && distroFeeds[r.ID] && r.Failures == 0 && s.distroBehind(ctx, r) {
		due = true // A device runs a package its tier rows were not kept for (6 h floor); a failing feed keeps its back-off
	}
	req, asked := s.requestOf(r.ID) // a request still here was made after the feed's last pull started (clearRequest)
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
		return turn{due: true, urgentOnly: asked && req.urgentOnly}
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
func (s *Service) nextPull(ctx context.Context, heavy bool, done map[string]time.Time) (candidate, bool, error) {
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
		t := s.dueNow(ctx, r, s.now(), sched)
		if !t.due {
			continue
		}
		key := r.ID
		if t.urgentOnly {
			key += "#by-id"
		}
		if at, pulled := done[key]; pulled {
			if req, asked := s.requestOf(r.ID); !asked || !req.at.After(at) {
				continue
			}
		}
		c := candidate{row: r, key: key, turn: t, rank: 100 + i}
		if heavy {
			c.rank, _ = heavyRank(r.ID, t.urgentOnly)
		} else {
			switch _, asked := s.requestOf(r.ID); {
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
