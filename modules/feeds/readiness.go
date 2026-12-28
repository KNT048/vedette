package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/knt048/vedette/core/audit"
	coreschedule "github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// Where each feed stands now (contract.ts FeedState), what Fetch all does, and whether the data findings need is on the box yet
// (S-FEED-1, S-FEED-4). Everything here reads dueNow (lanes.go), the one place the lanes decide from.

// The states of a feed (contract.ts FeedState).
const (
	StateOff       = "off"
	StateNotNeeded = "not_needed"
	StateQueued    = "queued"
	StatePulling   = "pulling"
	StatePaused    = "paused"
	StateWaiting   = "waiting"
	StateRetry     = "retry_wait"
	StateOK        = "ok"
	StateError     = "error"
)

// feedState is where feed r stands now and when its wait ends (nil: not known). r is the stored row, not the one live() rewrites.
func (s *Service) feedState(ctx context.Context, r sourceRow, now time.Time, sched *coreschedule.Entry) (string, *time.Time) {
	t := s.dueNow(ctx, r, now, sched, nil)
	at := func() *time.Time {
		if t.at.IsZero() {
			return nil
		}
		v := t.at.UTC()
		return &v
	}
	switch {
	case t.wait == waitOff:
		return StateOff, nil
	case t.wait == waitBusy, t.wait == waitPack: // the pack is the feed's first load
		return StatePulling, nil
	case deviceFeeds[r.ID] && s.distroNote(r.ID) != "":
		return StateNotNeeded, nil
	case t.due:
		return StateQueued, nil
	case t.wait == waitNVD:
		return StatePaused, at()
	case t.wait == waitFloor && r.Status == "ok": // up to date; its source allows the next download at t.at (Spamhaus DROP: once a day)
		return StateOK, at()
	case t.wait == waitFloor, t.wait == waitSetup:
		return StateWaiting, at()
	case t.wait == waitBackoff:
		return StateRetry, at()
	case r.Status == "ok":
		return StateOK, at()
	case r.Status == "error":
		return StateError, at()
	}
	return StateQueued, nil
}

// schedules is every source's schedule, by source id.
func (s *Service) schedules(ctx context.Context) (map[string]*coreschedule.Entry, error) {
	all, err := coreschedule.LookupAll(ctx, s.DB.Reader(), scheduleKeyPrefix)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*coreschedule.Entry, len(all))
	for key, e := range all {
		out[key[len(scheduleKeyPrefix):]] = &e
	}
	return out, nil
}

// The reasons Fetch all skips a feed (contract.ts FetchAllSkip).
const (
	SkipRecent    = "recent"
	SkipPulling   = "pulling"
	SkipTooSoon   = "too_soon"
	SkipNVDWaits  = "nvd_waits"
	SkipNotNeeded = "not_needed"
	SkipSetup     = "setup"
)

// FetchAllSkip is a feed Fetch all did not ask for, and why.
type FetchAllSkip struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	Reason string     `json:"reason"`
	At     *time.Time `json:"at"`
}

// FetchAll asks for a pull of every feed that is on and not up to date (never pulled, failed, or stale), and starts both lanes. A
// feed fetched and up to date is skipped, so pressing it twice downloads nothing twice; so is one whose source or NVD asked to wait,
// one being pulled, a distribution feed no device needs, and Spamhaus DROP before first-run setup.
func (s *Service) FetchAll(ctx context.Context, actor string) (int, []FetchAllSkip, error) {
	rows, err := s.sources(ctx)
	if err != nil {
		return 0, nil, err
	}
	scheds, err := s.schedules(ctx)
	if err != nil {
		return 0, nil, err
	}
	now := s.now()
	requested, skipped := 0, []FetchAllSkip{}
	for _, r := range rows {
		if !r.Enabled {
			continue
		}
		t := s.dueNow(ctx, r, now, scheds[r.ID], nil)
		skip := func(reason string) {
			k := FetchAllSkip{ID: r.ID, Name: r.Name, Reason: reason}
			if !t.at.IsZero() {
				at := t.at.UTC()
				k.At = &at
			}
			skipped = append(skipped, k)
		}
		switch {
		case t.wait == waitBusy:
			skip(SkipPulling)
		case deviceFeeds[r.ID] && s.distroNote(r.ID) != "":
			skip(SkipNotNeeded)
		case t.wait == waitSetup:
			skip(SkipSetup)
		case t.wait == waitFloor:
			skip(SkipTooSoon)
		case t.wait == waitNVD:
			skip(SkipNVDWaits)
		case !t.due && r.Status == "ok" && r.LastSuccess != nil && !IsStale(now, *r.LastSuccess, r.IntervalHours):
			skip(SkipRecent)
		default:
			s.personRequest(r.ID)
			requested++
		}
	}
	if err := writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		return s.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: "feeds.fetch_all", Target: "feeds",
			Detail: fmt.Sprintf("%d asked, %d skipped", requested, len(skipped))})
	}); err != nil {
		return 0, nil, err
	}
	if s.Wake != nil && requested > 0 {
		s.Wake(JobPull)
		s.Wake(JobPullHeavy)
	}
	return requested, skipped, nil
}

// firstLoadKey is the core_setting row that records when the first load was complete (Readiness.ReadyAt): once reached, a later
// failure is a stale feed (the Feeds page, the CISA list's watch), never "still loading" again.
const firstLoadKey = "feeds.first_load_done_at"

// deviceFeeds are the feeds fetched only while a device needs them (distroNeeds, osvNeeds): "not needed" otherwise (distroNote).
var deviceFeeds = func() map[string]bool {
	m := maps.Clone(deviceLineFeeds)
	for id := range distroFeeds {
		m[id] = true
	}
	return m
}()

// backgroundFeeds are the long loads that never hold findings back: the NVD catalogue of the last 12 months once its first load ended
// (until then the devices wait for it and Readiness lists it as waited for), NVD's fix dates and Red Hat's VEX documents (read up to
// vexDocsPerPull a check; Red Hat's fixed builds come with redhat-osv). cve-org belongs to the first load for its records by ID; its
// whole-list download shows here while it runs.
var backgroundFeeds = map[string]bool{recentFeedID: true, fixHistoryFeedID: true, redhatVEXFeedID: true}

// dataLoadSource says id is one of the sources Store.DataLoadState decides about: Readiness settles them as it does.
func dataLoadSource(id string) bool {
	return slices.Contains(exploitedSources, id) || slices.Contains(vulnerabilitySources, id)
}

// mustLoad are the feeds whose first good pull findings need: the exploited lists and their NVD and CVE records. The distribution
// feeds of the distributions the devices run join them (Readiness).
var mustLoad = map[string]bool{kevFeedID: true, nvdFeedID: true, cveOrgFeedID: true, vulnCheckFeedID: true}

// ReadinessFeed is a feed of the first load or a background load (contract.ts ReadinessFeed).
type ReadinessFeed struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	State  string     `json:"state"`
	Note   *string    `json:"note"`
	NextAt *time.Time `json:"next_at"`
}

// ReadinessLine is a finished pull (contract.ts ReadinessLine).
type ReadinessLine struct {
	At   time.Time `json:"at"`
	Feed string    `json:"feed"`
	OK   bool      `json:"ok"`
	Text string    `json:"text"`
}

// Readiness is contract.ts Readiness.
type Readiness struct {
	Ready      bool            `json:"ready"`
	ReadyAt    *time.Time      `json:"ready_at"`
	Total      int             `json:"total"`
	Settled    int             `json:"settled"`
	Waiting    []ReadinessFeed `json:"waiting"`
	Background []ReadinessFeed `json:"background"`
	Recent     []ReadinessLine `json:"recent"`
	// Internet is set while the box cannot reach the Internet: one cause for every source that waits (cutOff).
	Internet *InternetDown `json:"internet"`
}

// Readiness says whether the data findings need is on the box. The exploited lists and the vulnerability sources the match waits for
// (exploitedSources, vulnerabilitySources: nvd-recent among them) settle as Store.DataLoadState says, the one answer the devices' check
// state reads too: this page never says "ready" while a device still shows "waiting for data", nor "loading" once the box stopped
// waiting for a source it gave up on. Such a source, like one turned on after the first load, is listed with the background loads
// until it ends a pull. A distribution feed some device needs settles with its first good pull: findings without the distribution's
// word would be wrong, not just incomplete. One no longer waited for (distroPending: its window passed, or the CISA list cannot
// come) settles too: findings then fall back as with the feed off. Every other vulnerability feed that is on settles once one of its pulls finished, good or not: a
// failure is skipped and tried again on its schedule. The first time all are settled is recorded, and from then on the answer stays
// ready.
func (s *Service) Readiness(ctx context.Context) (Readiness, error) {
	rows, err := s.sources(ctx)
	if err != nil {
		return Readiness{}, err
	}
	scheds, err := s.schedules(ctx)
	if err != nil {
		return Readiness{}, err
	}
	now := s.now()
	dl, err := s.st.DataLoadState(ctx, now)
	if err != nil {
		return Readiness{}, err
	}
	at, err := s.firstLoadAt(ctx)
	if err != nil {
		return Readiness{}, err
	}
	pending, err := s.st.distroPending(ctx, now)
	if err != nil {
		return Readiness{}, err
	}
	needs := s.distroNeedSet(ctx, at == nil) // the mark below is for good: decided from the devices as they are now
	out := Readiness{Waiting: []ReadinessFeed{}, Background: []ReadinessFeed{}, Recent: []ReadinessLine{}}
	for _, r := range rows {
		if !r.Enabled || r.Kind != KindVulnerabilities || distroFeeds[r.ID] && !needs(r.ID) || deviceLineFeeds[r.ID] && s.distroNote(r.ID) != "" {
			continue // a distribution feed no device needs decides nothing yet (it is still pulled once on a new box), nor a line source no device needs
		}
		state, next := s.feedState(ctx, r, now, scheds[r.ID])
		item := func() ReadinessFeed {
			return ReadinessFeed{ID: r.ID, Name: r.Name, State: state, Note: s.live(ctx, r).Error, NextAt: next}
		}
		if backgroundFeeds[r.ID] && !slices.Contains(dl.Waiting, r.ID) {
			if r.LastSuccess == nil || state == StatePulling || state == StatePaused || s.loading(ctx, r) {
				out.Background = append(out.Background, item())
			}
			continue
		}
		var settled bool
		switch {
		case dataLoadSource(r.ID):
			settled = !slices.Contains(dl.Waiting, r.ID)
			if settled && r.LastSuccess == nil { // not waited for (given up, or turned on after the first load) and still missing: it loads on
				out.Background = append(out.Background, item())
			}
		case distroFeeds[r.ID]:
			settled = r.LastSuccess != nil || !pending[r.ID]
		case mustLoad[r.ID]:
			settled = r.LastSuccess != nil
		default:
			settled = r.LastFetch != nil
		}
		out.Total++
		if settled {
			out.Settled++
		} else {
			out.Waiting = append(out.Waiting, item())
		}
		if r.ID == cveOrgFeedID && settled && s.loading(ctx, r) { // its records by ID are in; the whole list goes on in the background
			out.Background = append(out.Background, item())
		}
	}
	if at == nil && (len(out.Waiting) == 0 || s.loadedBefore(rows, now)) {
		if at, err = s.markFirstLoad(ctx, now); err != nil {
			return Readiness{}, err
		}
	}
	out.Ready, out.ReadyAt = at != nil && dl.Ready(), at // a mark an earlier release set while a device still waited does not count
	if !out.Ready {
		out.ReadyAt = nil
	} else if loaded, err := s.st.dataLoadedAt(ctx); err != nil {
		return Readiness{}, err
	} else if loaded.After(*at) { // that early mark: ready when the devices stopped waiting
		out.ReadyAt = &loaded
	}
	out.Internet, _, _ = cutOff(rows)
	if out.Recent, err = s.st.recentPulls(ctx, 5); err != nil {
		return Readiness{}, err
	}
	return out, nil
}

// loadedBefore says whether the box held the exploited list and its NVD records a day ago already: a box that ran an earlier release,
// whose first load was long done before this answer existed.
func (s *Service) loadedBefore(rows []sourceRow, now time.Time) bool {
	held := 0
	for _, r := range rows {
		if (r.ID == kevFeedID || r.ID == nvdFeedID) && r.LastSuccess != nil && r.CreatedAt.Before(now.Add(-24*time.Hour)) {
			held++
		}
	}
	return held == 2
}

// distroNeedKeep is how long the readiness answer keeps which distributions the devices run: every page asks for it, and telling them
// reads every device. What a pull downloads is decided from a fresh read (distroNeeds).
const distroNeedKeep = time.Minute

// distroNeedSet says, for a distribution feed, whether some device runs its distribution; the inventory is asked once. An inventory
// that cannot say counts every distribution as needed but those of the statedOnly feeds (Alpine, RHEL), as distroNeeds does.
// fresh: asked now, whatever is kept.
func (s *Service) distroNeedSet(ctx context.Context, fresh bool) func(id string) bool {
	unknown := func(id string) bool { return !statedOnly[id] }
	l, ok := s.Inventory.(DistroLister)
	if !ok || !s.inventoryOn() {
		return unknown
	}
	s.needMu.Lock()
	defer s.needMu.Unlock()
	if at := s.now(); fresh || s.needSeen == nil || at.Sub(s.needAt) >= distroNeedKeep || at.Before(s.needAt) {
		got, err := l.Distros(ctx)
		if err != nil {
			return unknown
		}
		s.needSeen, s.needAt = make(map[string]bool, len(got)), at
		for d := range got {
			s.needSeen[d] = true
		}
	}
	got := s.needSeen // replaced whole, never changed
	return func(id string) bool { return got[distroOfFeed[id]] }
}

// loading says whether a background load of r is unfinished: nvd-recent's fill or walk, or the CVE Program's whole list.
func (s *Service) loading(ctx context.Context, r sourceRow) bool {
	var owed bool
	var err error
	switch r.ID {
	case recentFeedID:
		owed, err = s.recentOwed(ctx, r.URL)
	case cveOrgFeedID:
		owed, err = s.recordsOwed(ctx, r.URL)
	case redhatVEXFeedID:
		owed = s.st.vexOwed(ctx, r) > 0
	}
	return err == nil && owed
}

// firstLoadAt is when the first load was complete; nil when not yet.
func (s *Service) firstLoadAt(ctx context.Context) (*time.Time, error) {
	raw, err := coredb.New(s.DB.Reader()).GetSetting(ctx, firstLoadKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("feeds: read %s: %w", firstLoadKey, err)
	}
	var at time.Time
	if err := json.Unmarshal([]byte(raw), &at); err != nil {
		return nil, nil // the CHECK keeps the value JSON; one that is not a time is written again
	}
	return &at, nil
}

// markFirstLoad records now as the first load's completion, unless another request recorded it first; it returns the stored time.
func (s *Service) markFirstLoad(ctx context.Context, now time.Time) (*time.Time, error) {
	b, _ := json.Marshal(now.UTC())
	err := writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'system') ON CONFLICT(key) DO NOTHING`,
			firstLoadKey, string(b), store.FormatTS(now))
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("feeds: record the first load: %w", err)
	}
	return s.firstLoadAt(ctx)
}

// recentPulls is the latest n finished pulls, newest first, with what each found or why it failed.
func (st *Store) recentPulls(ctx context.Context, n int) ([]ReadinessLine, error) {
	rows, err := st.db.Reader().QueryContext(ctx, `SELECT l.finished_at, s.name, l.status, l.records_accepted, l.error FROM feeds_fetch_log l
JOIN feeds_source s ON s.id = l.source_id WHERE l.finished_at IS NOT NULL ORDER BY l.finished_at DESC LIMIT ?`, n)
	if err != nil {
		return nil, fmt.Errorf("feeds: recent pulls: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []ReadinessLine{}
	for rows.Next() {
		var fin, name, status string
		var accepted int
		var msg sql.NullString
		if err := rows.Scan(&fin, &name, &status, &accepted, &msg); err != nil {
			return nil, fmt.Errorf("feeds: recent pulls: %w", err)
		}
		at, err := parseTS(fin)
		if err != nil {
			return nil, fmt.Errorf("feeds: recent pulls: %w", err)
		}
		l := ReadinessLine{At: at, Feed: name, OK: status == "ok"}
		switch {
		case !l.OK:
			l.Text = msg.String
		case msg.Valid && msg.String != "":
			l.Text = fmt.Sprintf("%s records. %s", grouped(accepted), msg.String)
		default:
			l.Text = fmt.Sprintf("%s records.", grouped(accepted))
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
