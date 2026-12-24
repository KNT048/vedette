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
//     archive), and the exploited lists' versions come first; a feed someone waits for (the first load, the older-CVE fill: waitedFor)
//     goes before the others and, when its pull paused, goes on at once (nextPull);
//   - the light lane pulls every other feed, the CISA list first, then the distribution feeds (the findings of the packages they
//     build wait for them; one no device needs returns at once), then the rest in display order.
// Both lanes look for work again after every pull, so a feed someone asked for (Fetch all, the hand-off of a CISA list load) goes
// next even while a lane is busy, and each pull reads the feed's row and the clock when its turn comes, never what they were when the
// lane started.

// The jobs of the module (Jobs): the two pull lanes, and the CVE pack's (RunPack).
const (
	JobPull      = "pull"
	JobPullHeavy = "pull-heavy"
	JobPack      = "cve-pack"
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
// sooner than a source allows, nor while NVD asked to wait). at is the latest ask; personAt the latest ask of a person (Fetch all, a
// feed turned on or given a new key), zero when only the box itself asked (a CISA list's hand-off, the older-CVE fill, a
// distribution's listing) or a pull since answered the person: only a person's request goes before a feed the first load or the fill
// waits for (nextPull). Each is answered by the first pull that starts after it (clearRequest).
type pullRequest struct {
	at, personAt time.Time
}

// byPerson says a person's ask is still waiting for its pull.
func (r pullRequest) byPerson() bool { return !r.personAt.IsZero() }

// requestKey names a request: the feed's id, or for cve-org's records of the new entries by ID, the id with byIDSuffix (it keeps its
// place right after nvd-kev even when the whole pull is asked for too).
func requestKey(id string, urgentOnly bool) string {
	if urgentOnly {
		return id + byIDSuffix
	}
	return id
}

const byIDSuffix = "#by-id"

// request asks, for the box itself, for a pull of feed id at the lane's next turn; urgentOnly: cve-org's records of the new entries
// by ID only.
func (s *Service) request(id string, urgentOnly bool) { s.ask(id, urgentOnly, false) }

// personRequest asks for a pull of feed id at the lane's next turn for a person (Fetch all, a feed turned on or given a new key).
func (s *Service) personRequest(id string) { s.ask(id, false, true) }

func (s *Service) ask(id string, urgentOnly, person bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if s.requests == nil {
		s.requests = map[string]pullRequest{}
	}
	key := requestKey(id, urgentOnly)
	r := s.requests[key] // a person's ask still waiting stays one when the box asks too
	r.at = s.now()
	if person {
		r.personAt = r.at
	}
	s.requests[key] = r
}

// requestFor is the request named key (requestKey), if any.
func (s *Service) requestFor(key string) (pullRequest, bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	r, ok := s.requests[key]
	return r, ok
}

// clearRequest forgets the requests of feed id once a pull that started at started is over, whatever it did (pulled, failed, waited
// for NVD or the distribution's devices, was refused as too soon): a request made after that pull started stays for the next one, and
// stays a person's only when a person made it after that start (the box asking while the pull a person asked for runs stays the
// box's). A pull of the records by ID answers only a request for them; a whole pull answers both.
func (s *Service) clearRequest(id string, started time.Time, urgentOnly bool) {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	keys := []string{requestKey(id, true)}
	if !urgentOnly {
		keys = append(keys, id)
	}
	for _, k := range keys {
		r, ok := s.requests[k]
		switch {
		case !ok:
		case !r.at.After(started):
			delete(s.requests, k)
		case !r.personAt.After(started):
			r.personAt = time.Time{}
			s.requests[k] = r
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
	waitPack     = "pack"     // a new box is loading the CVE pack: the feed goes on from its data (cvepack_load.go)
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
	if s.packHeld(ctx, r.ID) {
		return turn{wait: waitPack}
	}
	if s.busy(r.ID) { // a "Fetch now" or the other lane is pulling it: never a second pull
		return turn{wait: waitBusy}
	}
	var lastDue, nextDue *time.Time
	if sched != nil {
		lastDue, nextDue = sched.LastDueAt, sched.NextDueAt
	}
	st := r.state()
	st.Unanswered = r.Builtin && !s.answeredLast(r.ID)
	due := st.Due(now, r.IntervalHours, lastDue)
	if r.ID == recentFeedID { // An unfinished fill or walk goes on now, not a day after the last success
		owed, err := s.recentOwed(ctx, r.URL)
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
		if owed, err := s.recordsOwed(ctx, r.URL); err != nil {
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
	row    sourceRow
	key    string // the feed's id; cve-org's records by ID count apart from its regular pull
	rank   int
	turn   turn
	resume bool      // a feed someone waits for, pulled again in this run after a pull that paused
	asked  bool      // a person asked for it (a request made after its last pull in this run started)
	after  time.Time // a resume after a pull that ended within resumeAfter: not started before this
}

// laneRun is what one run of a lane knows: the pulls it made, the memo of distroBehind (which asks the inventory for every device),
// since when it pulls a feed someone waits for again (resumingSince), and how many of those pulls followed one that ended at once.
type laneRun struct {
	done          map[string]laneTurn // by key: each feed once a run, unless asked for again or waited for (nextPull)
	behind        map[string]bool
	resumingSince time.Time
	quick         int
}

// laneTurn is when a pull of the run started and ended.
type laneTurn struct{ start, end time.Time }

func newLaneRun() *laneRun {
	return &laneRun{done: map[string]laneTurn{}, behind: map[string]bool{}}
}

const (
	// waitedRank puts a heavy feed someone waits for before every other one; among them heavyRank's order stays.
	waitedRank = -10
	// resumeAfter spaces the pulls of a waited-for feed whose pull ended sooner than this (it waited for something: nvd-kev pulled by
	// the other lane, the box's addresses): the lane waits until that long after its end and pulls it again, still before the other
	// heavy feeds, so a quick end neither loops at once nor sends it behind them. NVD's own waits keep it from being due (dueNow).
	resumeAfter = time.Minute
	// waitedHold bounds how long one run pulls the waited-for feeds again: past it, they go back to once a run, so a heavy feed
	// passed over gets its turn and the run ends before the next one puts them first again. maxQuickResumes bounds the pulls again
	// after a pull that ended at once, whatever the clock says.
	waitedHold      = time.Hour
	maxQuickResumes = 60
)

// waitedFor is the heavy feeds someone waits for now: the sources the first load of the data still waits for (DataLoadState: the
// devices stay waiting_data until each ends a pull), and the feed of the older-CVE fill's phase (the CVE Program's list while a fill is
// owed or reads it, its record read first; nvd-recent while the fill reads NVD's copy). A read that fails says none: the plain order.
func (s *Service) waitedFor(ctx context.Context, now time.Time) map[string]bool {
	out := map[string]bool{}
	if d, err := s.st.DataLoadState(ctx, now); err == nil {
		for _, id := range d.Waiting {
			if isHeavy(id) {
				out[id] = true
			}
		}
	} else {
		s.Log.DebugContext(ctx, "reading which sources the first load waits for failed", "error", err)
	}
	if s.Reach == nil {
		return out
	}
	if on, err := s.oldFeedsOn(ctx); err != nil || !on {
		return out
	}
	switch mode, err := s.st.oldTierPhase(ctx); {
	case err != nil:
	case mode == modeFill:
		out[cveOrgFeedID] = true
	case mode == modeWalk:
		out[recentFeedID] = true
	default:
		if owed, err := s.oldTierOwed(ctx, now); err == nil && owed {
			out[cveOrgFeedID] = true
		}
	}
	return out
}

// nextPull picks the feed lane heavy pulls next, ok false when none is due. Each feed goes once a run (run.done), unless someone asked
// for it again after that pull started, or, in the heavy lane, someone waits for it (waitedFor) and it is still owed: then it goes on
// at once (after resumeAfter when its pull ended sooner: candidate.after), before the other heavy feeds, until waitedHold says they
// had to wait long enough. A feed a person asked for never waits behind such a resume: it goes first. The box's own requests (the
// older-CVE fill's, a CISA list's hand-off) rank as the feed's plain pull: on a new box the fill's request for the CVE Program's whole
// list went before nvd-recent's catch-up after NVD's copy, and the devices waited 9 more minutes.
func (s *Service) nextPull(ctx context.Context, heavy bool, run *laneRun) (candidate, bool, error) {
	rows, err := s.sources(ctx)
	if err != nil {
		return candidate{}, false, err
	}
	scheds, err := coreschedule.LookupAll(ctx, s.DB.Reader(), scheduleKeyPrefix)
	if err != nil {
		return candidate{}, false, err
	}
	now := s.now()
	var waited map[string]bool
	if heavy {
		waited = s.waitedFor(ctx, now)
	}
	held := !run.resumingSince.IsZero() && now.Sub(run.resumingSince) >= waitedHold
	var picks []candidate
	for i, r := range rows {
		if isHeavy(r.ID) != heavy {
			continue
		}
		var sched *coreschedule.Entry
		if e, ok := scheds[scheduleKey(r.ID)]; ok {
			sched = &e
		}
		t := s.dueNow(ctx, r, now, sched, run.behind)
		if !t.due {
			continue
		}
		key := requestKey(r.ID, t.urgentOnly)
		c := candidate{row: r, key: key, turn: t, rank: 100 + i}
		req, asked := s.requestFor(key)
		c.asked = asked && req.byPerson()
		if at, pulled := run.done[key]; pulled {
			switch {
			case asked && req.at.After(at.start):
			case waited[r.ID] && !held && (at.end.Sub(at.start) >= resumeAfter || run.quick < maxQuickResumes):
				c.resume, c.asked = true, false // still owed after its pull: it paused, and goes on now
				if at.end.Sub(at.start) < resumeAfter {
					c.after = at.end.Add(resumeAfter)
				}
			default:
				continue
			}
		}
		if heavy {
			c.rank, _ = heavyRank(r.ID, t.urgentOnly)
			if waited[r.ID] {
				c.rank += waitedRank
			}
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
	if slices.ContainsFunc(picks, func(c candidate) bool { return c.asked }) {
		for i := range picks {
			if picks[i].resume {
				picks[i].rank += 1000 // a person's request goes next, as Fetch all and a new key promise; the resume right after it
			}
		}
	}
	pick := slices.MinFunc(picks, func(a, b candidate) int { return a.rank - b.rank })
	if pick.resume && run.resumingSince.IsZero() {
		run.resumingSince = now // a due feed nobody waits for may be passed over from now on
	}
	return pick, true, nil
}

// hasEvent says whether a pull's events hold one named name.
func hasEvent(evs []events.Event, name string) bool {
	return slices.ContainsFunc(evs, func(e events.Event) bool { return e.Name == name })
}
