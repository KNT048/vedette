package findings

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/store"
)

// GET /findings/overview: Home at a glance, from the same functions as the lists (open findings by status, device statuses, the Needs
// your input queue, the fix blocks). Computing it reads every finding of the box (about a second on a small box, many more while a
// match pass runs), so a person's request never waits for it once one answer exists: the last answer is kept (in memory and in
// fnd_overview_kept, across a restart) and served at once.
//   - After a change of the findings (Service.gen) or of notify, the kept answer is served with Stale set and a new one is computed in
//     the background, once the service's writes are quiet; Home and the nav ask again until it is there.
//   - An answer older than overviewTTL (counts other modules feed in) is served as it is and renewed in the background, silently,
//     while Home is watched; one older than overviewWatched (nobody looked for a while) is served with Stale set, like a change.
//   - The service's writes start a computation only while Home was asked for in the last overviewWatched: nobody looking, nothing
//     computed (the next request finds the answer stale and starts one).
//   - A failed computation is tried again after a growing wait; after overviewFailures in a row a request gets the error, as Home did
//     before it kept answers.
// Only a box that never computed one (or whose kept one is of another build's shape) waits for the first. notify's open incidents
// are read at every call.

// The sizes of Home's lists (contract.ts FIRST_TOP, TREND_DAYS).
const (
	FirstTop    = 5
	TrendDays   = 30
	overviewTTL = 60 * time.Second
	// overviewQuiet is how long the background waits after a write for the next one (a match pass writes device after device);
	// overviewMaxWait bounds that wait while writes keep coming.
	overviewQuiet   = 2 * time.Second
	overviewMaxWait = 30 * time.Second
	overviewTimeout = 5 * time.Minute // one background computation
	// overviewWatched: a write starts a background computation only if Home was asked for this recently.
	overviewWatched = 5 * time.Minute
	// overviewFailures failed computations in a row make a request return the error; the waits between tries start at
	// overviewBackoff and double up to overviewBackoffMax.
	overviewFailures   = 3
	overviewBackoff    = 5 * time.Second
	overviewBackoffMax = 5 * time.Minute
)

// DeviceStatusCounts is Overview.devices.by_status: devices by their badge.
type DeviceStatusCounts struct {
	StatusCounts
	Possible    int `json:"possible"`     // devices whose only open items are possible CVEs
	Checking    int `json:"checking"`     // devices whose match has not finished
	CannotCheck int `json:"cannot_check"` // devices matched with nothing that has a version to match
}

// DeviceCheckCounts is Overview.devices.check: the approved devices that are not ignored, by their check state; the four add up to them.
type DeviceCheckCounts struct {
	Checked     int `json:"checked"`
	Checking    int `json:"checking"`
	CannotCheck int `json:"cannot_check"` // not muted
	Muted       int `json:"muted"`
}

// HeldCount is one cause of Overview.held: the open findings the closing gate holds open for it (the data no longer detects them, and
// nothing proves them gone).
type HeldCount struct {
	Cause string `json:"cause"`
	Count int    `json:"count"`
}

// FirstItem is one block of Home's "Fix first".
type FirstItem struct {
	Device deviceRefJS `json:"device"`
	Block  FixBlockJS  `json:"block"`
}

// OverviewFixes is Overview.fixes: the cards of By fix with no filter (FixCards.total), and those whose status is under attack or
// exploited.
type OverviewFixes struct {
	Total     int `json:"total"`
	Exploited int `json:"exploited"`
}

// SourceCount is one source of Overview.exploited.by_source: the open findings under attack or exploited whose reasons name it.
type SourceCount struct {
	Name     string `json:"name"`
	Findings int    `json:"findings"`
}

// NewestSignal is Overview.exploited.newest: the newest reason of layer 1 or 2 among the open findings, and its finding.
type NewestSignal struct {
	FindingID string      `json:"finding_id"`
	CVE       string      `json:"cve"`
	Device    deviceRefJS `json:"device"`
	Source    string      `json:"source"` // the reason's name, as the finding's reasons line says it ("CISA KEV", "Intrusion alert")
	Date      string      `json:"date"`   // the reason's date (YYYY-MM-DD), as the reasons line gives it
}

// ExploitedEvidence is Overview.exploited: the open findings under attack or exploited and the evidence behind them, read from the
// reasons their rows show (urgencyOf), each source counted once per finding.
type ExploitedEvidence struct {
	Findings int           `json:"findings"`
	BySource []SourceCount `json:"by_source"` // the most findings first, then the name in any case
	Newest   *NewestSignal `json:"newest"`    // nil when no such finding has a dated reason
}

// Overview is contract.ts Overview.
type Overview struct {
	Open struct {
		Findings   int            `json:"findings"`
		ByStatus   StatusCounts   `json:"by_status"`
		BySeverity SeverityCounts `json:"by_severity"` // the bands add up to Findings
		NewsAt     *string        `json:"news_at"`     // openNews: the menu's mark
	} `json:"open"`
	Devices struct {
		Total    int                `json:"total"` // the added devices, as the Devices page lists them
		NotAdded int                `json:"not_added"`
		ByStatus DeviceStatusCounts `json:"by_status"`
		Check    DeviceCheckCounts  `json:"check"`
		// Affected: devices with an open finding by their most urgent status, the Vedette box included like any device.
		Affected StatusCounts `json:"affected"`
		// Of Affected, those By device lists and the Devices page (Total) does not: the devices nobody added yet and the public targets.
		AffectedNotAdded int `json:"affected_not_added"`
		AffectedPublic   int `json:"affected_public"`
	} `json:"devices"`
	Fixes     OverviewFixes     `json:"fixes"`
	Exploited ExploitedEvidence `json:"exploited"`
	Input     int               `json:"input"`
	Possible  PossibleCounts    `json:"possible"` // possible CVEs counted apart from the open findings
	// PublicReview: the public targets' CVEs whose evidence does not prove the flaw (publicset.go), listed in Needs review and counted
	// apart from the open findings, like Possible
	PublicReview int         `json:"public_review"`
	Held         []HeldCount `json:"held"` // of the open findings, those held open by the closing gate, by cause
	// Mitigations: the findings a person marked mitigated (still affected, not closed), and those that need their eyes
	Mitigations OverviewMitigations `json:"mitigations"`
	First       []FirstItem         `json:"first"`
	Trend       []int               `json:"trend"`
	TrendStart  string              `json:"trend_start"`
	Alerts      *SummaryAlerts      `json:"alerts"`
	Incidents   *SummaryIncidents   `json:"incidents"`
	GeneratedAt string              `json:"generated_at"`
	Stale       bool                `json:"stale"` // the findings changed since GeneratedAt: a newer answer is being computed
}

type overviewCache struct {
	val      *Overview
	gen      uint64 // ovGen when it was computed; staleGen: read back from fnd_overview_kept (another process's count)
	notifyOn bool
	at       time.Time
}

const staleGen = ^uint64(0)

// ovGen is what Home's answer counts, as one number: the findings' writes (Service.gen) and the changes of the public issues
// (PublicChanged). Both only grow, so their sum moves exactly when either does.
func (h *FindingHandlers) ovGen() uint64 { return h.svc.gen.Load() + h.pubGen.Load() }

// current says c counts what gen and notifyOn say now: no write of the findings since, notify not switched.
func (c overviewCache) current(gen uint64, notifyOn bool) bool {
	return c.val != nil && c.gen == gen && c.notifyOn == notifyOn
}

// fresh says c is current and within overviewTTL.
func (c overviewCache) fresh(gen uint64, notifyOn bool, now time.Time) bool {
	return c.current(gen, notifyOn) && now.Sub(c.at) < overviewTTL && !now.Before(c.at)
}

// Overview returns Home's answer: the kept one, at once (Stale when the findings changed since, renewed in the background when it is
// due); the first answer of a box that has none is computed now. The alert messages and the incidents are read now: a person who marks a failure as seen sees it gone at once.
func (h *FindingHandlers) Overview(ctx context.Context) (*Overview, error) {
	now := h.svc.now()
	gen := h.ovGen()
	notifyOn := h.gate == nil || h.gate.Enabled(NotifyModule)
	h.watchWrites()
	h.mu.Lock()
	if h.startCount {
		// counted at the start, for nobody yet: it can miss the devices a new box found since, which no write of the findings tells. The
		// first person gets it at once and a newer one is counted, as for the answer of a previous run.
		h.ov.gen, h.startCount = staleGen, false
	}
	h.lastAsked = now
	c, src, loaded, failures, lastErr := h.ov, h.home, h.ovLoaded, h.failures, h.lastErr
	h.mu.Unlock()
	if c.val == nil && !loaded {
		c = h.loadKept(ctx)
	}
	var o Overview
	switch {
	case c.val != nil && failures >= overviewFailures: // the counts cannot be renewed: say so, as before answers were kept
		h.wakeRefresher(ctx, false)
		return nil, fmt.Errorf("findings: overview: %d computations in a row failed: %w", failures, lastErr)
	case c.val == nil:
		var err error
		if c, err = h.firstOverview(ctx, src); err != nil {
			return nil, err
		}
		o = *c.val
		if !c.current(h.ovGen(), notifyOn) { // the findings changed while it was counted
			o.Stale = true
			h.wakeRefresher(ctx, false)
		}
	case c.fresh(gen, notifyOn, now):
		o = *c.val
	case c.current(gen, notifyOn) && now.Sub(c.at) < overviewWatched: // only older than overviewTTL while Home is watched: renewed silently
		o = *c.val
		h.wakeRefresher(ctx, false)
	default: // the findings or notify changed, or nobody looked for a while (other modules' counts may have moved)
		o = *c.val
		o.Stale = true
		h.wakeRefresher(ctx, false)
	}
	if !notifyOn { // a kept answer counted while notify was on carries its data: never shown once notify is off (INV-23)
		o.Alerts = nil
	}
	if src.Alerts != nil && notifyOn {
		sent, failed, seen, last, err := src.Alerts(ctx, now.Add(-alertDays*24*time.Hour))
		if err != nil {
			return nil, fmt.Errorf("findings: overview: counting alerts: %w", err)
		}
		o.Alerts = &SummaryAlerts{Sent: sent, Failed: failed, Seen: seen, Days: alertDays}
		if last != "" {
			o.Alerts.LastFailedAt = &last
		}
	}
	if src.Incidents != nil && notifyOn {
		open, urgent, news, err := src.Incidents(ctx)
		if err != nil {
			return nil, fmt.Errorf("findings: overview: counting incidents: %w", err)
		}
		o.Incidents = &SummaryIncidents{Open: open, Urgent: urgent}
		if news != "" {
			o.Incidents.NewsAt = &news
		}
	}
	return &o, nil
}

// refreshOverview computes a new answer unless the kept one is already fresh (another call computed it meanwhile), keeps it and
// writes it to fnd_overview_kept. sumMu runs one computation at a time.
func (h *FindingHandlers) refreshOverview(ctx context.Context, src HomeSources) error {
	h.sumMu.Lock()
	defer h.sumMu.Unlock()
	_, err := h.countOverview(ctx, src)
	return err
}

// firstOverview is a request's answer when none is kept: the one it counts, or the one another call (the start's, another person's)
// counted while this one waited, also when the findings changed since: a person waits for one count, never for two.
func (h *FindingHandlers) firstOverview(ctx context.Context, src HomeSources) (overviewCache, error) {
	h.sumMu.Lock()
	defer h.sumMu.Unlock()
	h.mu.RLock()
	c := h.ov
	h.mu.RUnlock()
	if c.val != nil {
		return c, nil
	}
	return h.countOverview(ctx, src)
}

// countOverview is refreshOverview for a caller that holds sumMu.
func (h *FindingHandlers) countOverview(ctx context.Context, src HomeSources) (overviewCache, error) {
	now := h.svc.now()
	gen := h.ovGen() // read before: a write during the computation leaves the answer stale
	notifyOn := h.gate == nil || h.gate.Enabled(NotifyModule)
	h.mu.RLock()
	c := h.ov
	h.mu.RUnlock()
	if c.fresh(gen, notifyOn, now) { // another call computed it meanwhile: a success like any
		h.mu.Lock()
		h.failures, h.lastErr, h.retryAt = 0, nil, time.Time{}
		h.mu.Unlock()
		return c, nil
	}
	pctx, partial := notePartial(ctx)
	o, err := h.computeOverview(pctx, src, now)
	h.mu.Lock()
	if err == nil && partial.Load() && h.failures < partialTries {
		if c.val == nil { // nothing kept before: this request's answer, kept for nobody
			h.mu.Unlock()
			return overviewCache{val: o, gen: gen, notifyOn: notifyOn, at: now}, nil
		}
		err = errPartial
	}
	if err != nil {
		h.failures++
		h.lastErr = err
		// the wait counts from the failure: a computation that hung until its timeout is not tried again at once
		h.retryAt = h.svc.now().Add(min(overviewBackoff<<min(h.failures-1, 16), overviewBackoffMax))
		h.mu.Unlock()
		return c, err
	}
	c = overviewCache{val: o, gen: gen, notifyOn: notifyOn, at: now}
	h.ov, h.ovLoaded = c, true
	h.failures, h.lastErr, h.retryAt = 0, nil, time.Time{}
	h.mu.Unlock()
	h.saveKept(ctx, c)
	return c, nil
}

// watchWrites makes the service's writes (Service.onChange) reach Home's overview and the kept lists, from the first request for
// either (or StartKept) on: a process that never serves them computes nothing.
func (h *FindingHandlers) watchWrites() {
	h.refreshOnce.Do(func() {
		wrote := h.afterWrite
		h.svc.onChange.Store(&wrote)
	})
}

// afterWrite counts a write of the service. For Home it starts a background computation only while someone looks at Home (asked for
// in the last overviewWatched); otherwise the next request finds the answer stale and starts one. The kept lists are computed again
// whether or not anyone looks (keptreads.go).
func (h *FindingHandlers) afterWrite(ctx context.Context) {
	h.kept.changed(ctx)
	h.refreshAsks.Add(1)
	h.mu.RLock()
	watched := !h.lastAsked.IsZero() && h.svc.now().Sub(h.lastAsked) <= overviewWatched
	h.mu.RUnlock()
	if watched {
		h.wakeRefresher(ctx, true)
	}
}

// wakeRefresher makes sure a refresher runs, unless the last computation failed and its wait is not over; a running one covers this
// call. afterWrite: wait for the writes to be quiet first (a request's wake computes at once). The refresher outlives the request or
// write that started it: it keeps ctx's values and ends with the service, as the kept lists' refresher does (keptReads.life).
func (h *FindingHandlers) wakeRefresher(ctx context.Context, afterWrite bool) {
	h.mu.RLock()
	wait := h.svc.now().Before(h.retryAt)
	h.mu.RUnlock()
	if !wait && h.refreshing.CompareAndSwap(false, true) {
		go h.refresher(h.kept.life(ctx), afterWrite)
	}
}

// refresher waits, after a write, until no write came for overviewQuiet (at most overviewMaxWait: a match pass writes device after
// device), computes the answer, and goes again while writes came during the computation; then it ends. A failure ends it too: the
// next request after the wait tries again. The service stopping (base) ends it at once: nothing is computed after it.
func (h *FindingHandlers) refresher(base context.Context, quiet bool) {
	for {
		seen, start := h.refreshAsks.Load(), time.Now()
		for quiet {
			select {
			case <-base.Done():
				h.refreshing.Store(false)
				return
			case <-time.After(overviewQuiet):
			}
			n := h.refreshAsks.Load()
			if n == seen || time.Since(start) >= overviewMaxWait {
				seen = n
				break
			}
			seen = n
		}
		if base.Err() != nil { // the service stopped before the computation: a stopping core reads nothing more
			h.refreshing.Store(false)
			return
		}
		h.mu.RLock()
		src := h.home
		h.mu.RUnlock()
		ctx, cancel := context.WithTimeout(base, overviewTimeout)
		err := h.refreshOverview(ctx, src)
		if err != nil && base.Err() == nil { // the service stopping is no failure to report
			h.svc.cfg.Log.WarnContext(ctx, "findings: computing Home's overview in the background failed", "error", err)
		}
		cancel()
		h.refreshing.Store(false)
		// a write after the Store started its own refresher; one between the computation's start and the Store is ours
		if err != nil || h.refreshAsks.Load() == seen || !h.refreshing.CompareAndSwap(false, true) {
			return
		}
		quiet = true
	}
}

// overviewShape is the field set of Overview, nested types included: a kept body written with another set (an older or newer build)
// is not read.
var overviewShape = shapeOf(reflect.TypeFor[Overview]())

// shapeOf is the field set of t, nested types included, as a short hash.
func shapeOf(t reflect.Type) string {
	var b strings.Builder
	seen := map[reflect.Type]bool{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
			b.WriteString(t.Kind().String() + ":")
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			b.WriteString(t.Kind().String())
			return
		}
		if seen[t] { // a type that holds itself (a tree): its fields are written once on the way down
			b.WriteString(t.String())
			return
		}
		seen[t] = true
		defer delete(seen, t)
		b.WriteString("{")
		for i := range t.NumField() {
			f := t.Field(i)
			b.WriteString(f.Name + "," + string(f.Tag.Get("json")) + ":")
			walk(f.Type)
			b.WriteString(";")
		}
		b.WriteString("}")
	}
	walk(t)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

// loadKept reads the answer a previous run kept (once per process). It counts as stale: Service.gen is this process's.
func (h *FindingHandlers) loadKept(ctx context.Context) overviewCache {
	var (
		c                 overviewCache
		shape, body, when string
		notifyOn          bool
	)
	err := h.svc.cfg.DB.Reader().QueryRowContext(ctx, `SELECT shape, notify_on, body, generated_at FROM fnd_overview_kept WHERE id = 1`).
		Scan(&shape, &notifyOn, &body, &when)
	if err == nil && shape == overviewShape {
		var o Overview
		at, perr := parseTS(when)
		if jerr := json.Unmarshal([]byte(body), &o); jerr == nil && perr == nil {
			c = overviewCache{val: &o, gen: staleGen, notifyOn: notifyOn, at: at}
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.svc.cfg.Log.WarnContext(ctx, "findings: reading Home's kept overview failed", "error", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ov.val == nil { // a computation that finished meanwhile wins
		h.ov = c
	}
	h.ovLoaded = true
	return h.ov
}

// saveKept writes c to fnd_overview_kept. It is not a change of the findings (no Service.gen). A failure only costs the next start
// its quick answer.
func (h *FindingHandlers) saveKept(ctx context.Context, c overviewCache) {
	body, err := json.Marshal(c.val)
	if err == nil {
		err = h.svc.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO fnd_overview_kept (id, shape, notify_on, body, generated_at) VALUES (1, ?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET shape = excluded.shape, notify_on = excluded.notify_on, body = excluded.body,
				generated_at = excluded.generated_at`, overviewShape, c.notifyOn, string(body), store.FormatTS(c.at))
			return err
		})
	}
	if err != nil {
		h.svc.cfg.Log.WarnContext(ctx, "findings: keeping Home's overview failed", "error", err)
	}
}

func (h *FindingHandlers) computeOverview(ctx context.Context, src HomeSources, now time.Time) (*Overview, error) {
	ctx = withPublic(ctx, h.kept.publicSource()) // one read of the public issues for the whole answer
	var out *Overview
	err := h.svc.displayTx(ctx, func(ctx context.Context) error {
		var err error
		out, err = h.overviewIn(ctx, src, now)
		return err
	})
	return out, err
}

func (h *FindingHandlers) overviewIn(ctx context.Context, src HomeSources, now time.Time) (*Overview, error) {
	s := h.svc
	o := &Overview{First: []FirstItem{}, GeneratedAt: store.FormatTS(now)}
	ignored, err := s.ignoredDevices(ctx)
	if err != nil {
		return nil, fmt.Errorf("findings: overview: %w", err)
	}
	gs, err := s.lineGroups(ctx, ListFilter{})
	if err != nil {
		return nil, err
	}
	for _, g := range gs {
		o.Open.Findings += g.All
	}
	if err := s.openByLayer(ctx, &o.Open.ByStatus); err != nil {
		return nil, err
	}
	if o.Open.BySeverity, err = s.openBySeverity(ctx); err != nil {
		return nil, err
	}
	if o.Open.NewsAt, err = s.openNews(ctx); err != nil {
		return nil, err
	}
	o.Fixes = fixTotals(gs)
	if o.Exploited, err = s.exploitedEvidence(ctx); err != nil {
		return nil, err
	}
	if o.Held, err = s.heldCounts(ctx); err != nil {
		return nil, err
	}
	if o.Mitigations, err = s.mitigationCounts(ctx); err != nil {
		return nil, err
	}
	statuses, err := s.deviceStatuses(ctx, nil)
	if err != nil {
		return nil, err
	}
	var affected []string // the inventory's devices with an open finding
	for id, st := range statuses {
		l, ok := layerOf(st.Code)
		if !ok || ignored[id] {
			continue
		}
		o.Devices.Affected.add(l, 1)
		if isPublic(id) { // one device of By device, as each of the inventory's
			o.Devices.AffectedPublic++
		} else {
			affected = append(affected, id)
		}
	}
	if o.Devices.AffectedNotAdded, err = s.notAdded(ctx, affected); err != nil {
		return nil, err
	}
	badges, checks, err := s.deviceBadges(ctx, nil)
	if err != nil {
		return nil, err
	}
	for id, st := range badges { // by_status is the Devices page's badges: a public target is not one of its devices
		if ignored[id] || isPublic(id) {
			continue
		}
		switch l, ok := layerOf(st.Code); {
		case ok:
			o.Devices.ByStatus.add(l, 1)
		case st.Code == CodeChecking:
			o.Devices.ByStatus.Checking++
		case st.Code == CodeCannotCheck:
			o.Devices.ByStatus.CannotCheck++
		default:
			o.Devices.ByStatus.Possible++
		}
	}
	for id, ck := range checks {
		if ignored[id] {
			continue
		}
		switch {
		case ck.State == CheckChecking || ck.State == CheckWaitingData:
			o.Devices.Check.Checking++
		case ck.State == CheckCannotCheck && ck.Muted:
			o.Devices.Check.Muted++
		case ck.State == CheckCannotCheck:
			o.Devices.Check.CannotCheck++
		default:
			o.Devices.Check.Checked++
		}
	}
	items, err := s.inputItems(ctx, "", false)
	if err != nil {
		return nil, err
	}
	for _, it := range items { // one item per device that waits for an answer; the card of devices not added with no finding is a review
		if it.Kind != KindDevicesNotAdded {
			o.Input++
		}
	}
	pi, err := s.possibleItems(ctx, "")
	if err != nil {
		return nil, err
	}
	rs := s.ReadState(ctx)
	s.markOlderBuilds(ctx, pi, rs)
	if o.Possible, err = s.possibleCounts(ctx, "", pi, rs); err != nil {
		return nil, err
	}
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	o.PublicReview = len(ps.weak())
	if o.First, err = s.firstBlocks(ctx, gs, FirstTop, nil, nil); err != nil {
		return nil, err
	}
	if o.Trend, err = s.trend(ctx, now, ignored); err != nil {
		return nil, err
	}
	if o.TrendStart, err = s.trendStart(ctx, now); err != nil {
		return nil, err
	}
	if src.Devices != nil {
		if o.Devices.Total, o.Devices.NotAdded, err = src.Devices(ctx); err != nil {
			return nil, fmt.Errorf("findings: overview: counting devices: %w", err)
		}
	} else {
		all, err := s.cfg.Inventory.AssetIDs(ctx)
		if err != nil {
			return nil, fmt.Errorf("findings: overview: counting devices: %w", err)
		}
		if o.Devices.NotAdded, err = s.notAdded(ctx, all); err != nil {
			return nil, err
		}
		o.Devices.Total = len(all) - o.Devices.NotAdded
	}
	return o, nil
}

// notAdded counts those of the devices ids that nobody added yet.
func (s *Service) notAdded(ctx context.Context, ids []string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	assets, err := s.cfg.Inventory.Assets(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("findings: overview: reading the devices not added: %w", err)
	}
	n := 0
	for _, id := range ids {
		if a := assets[id]; !a.Approved && !a.Box { // a device deleted meanwhile too: the Devices page does not list it either
			n++
		}
	}
	return n, nil
}

// openByLayer counts the open findings of devices nobody ignored by status.
func (s *Service) openByLayer(ctx context.Context, c *StatusCounts) error {
	rows, args, _, _, err := s.where(ctx, StateOpen, ListFilter{})
	if err != nil {
		return err
	}
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT urgency, count(*) FROM fnd_finding WHERE `+rows+` GROUP BY urgency`, args...)
	if err != nil {
		return fmt.Errorf("findings: overview: counting open findings: %w", err)
	}
	for r.Next() {
		var l, n int
		if err := r.Scan(&l, &n); err != nil {
			_ = r.Close()
			return fmt.Errorf("findings: overview: counting open findings: %w", err)
		}
		c.add(l, n)
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return err
	}
	ps, err := s.public(ctx)
	if err != nil {
		return err
	}
	for _, u := range ps.open() {
		c.add(u.f.Urgency, 1)
	}
	return nil
}

// openNews is when an open finding of the first four layers last became news, on a device nobody ignored; nil for none. News is a
// finding made at such a layer (its urgency is as old as it is: no rise says so), and what alerts tell of an older one (Tell): a rise told
// as news or in a first-run summary, and one that opened again, also because its risk acceptance ended. A rise under the Backlog mark is not. A public target's finding is news when it was first seen, or its reason began. The menu marks Findings when it is later than the
// person's last look at the list.
func (s *Service) openNews(ctx context.Context) (*string, error) {
	rows, args, _, _, err := s.where(ctx, StateOpen, ListFilter{})
	if err != nil {
		return nil, err
	}
	var news string
	if err := s.rd(ctx).QueryRowContext(ctx, `SELECT max(ifnull(max(CASE WHEN urgency_at = first_seen THEN first_seen END), ''), ifnull(max((SELECT max(e.ts) FROM fnd_finding_event e WHERE e.finding_id = fnd_finding.id
		AND (e.kind IN (?, ?) OR e.kind = ? AND json_extract(e.detail, '$.tell') IN (?, ?)))), '')) FROM fnd_finding WHERE urgency < ? AND `+rows,
		append([]any{string(EvReopened), string(EvAcceptanceExpire), string(EvUrgencyChanged), tellName(TellNews, false), tellName(TellFirstRun, false), UrgencyUpdate}, args...)...).Scan(&news); err != nil {
		return nil, fmt.Errorf("findings: overview: reading the newest urgent finding: %w", err)
	}
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range ps.open() {
		if u.f.Urgency >= UrgencyUpdate {
			continue
		}
		for _, at := range []time.Time{u.f.FirstSeen, u.f.UrgencyAt} {
			if !at.IsZero() {
				news = max(news, store.FormatTS(at))
			}
		}
	}
	if news == "" {
		return nil, nil
	}
	return &news, nil
}

// openBySeverity counts the open findings of devices nobody ignored by the band of their CVE's score, as By fix counts each card
// (SeverityCounts.add): one count per CVE and one read of the scores, no view of each finding.
func (s *Service) openBySeverity(ctx context.Context) (SeverityCounts, error) {
	var c SeverityCounts
	rows, args, _, _, err := s.where(ctx, StateOpen, ListFilter{})
	if err != nil {
		return c, err
	}
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT cve, count(*) FROM fnd_finding WHERE `+rows+` GROUP BY cve ORDER BY cve`, args...)
	if err != nil {
		return c, fmt.Errorf("findings: overview: counting open findings by severity: %w", err)
	}
	n := map[string]int{}
	var cves []string
	for r.Next() {
		var cve string
		var k int
		if err := r.Scan(&cve, &k); err != nil {
			_ = r.Close()
			return c, fmt.Errorf("findings: overview: counting open findings by severity: %w", err)
		}
		n[cve] += k
		cves = append(cves, cve)
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return c, fmt.Errorf("findings: overview: counting open findings by severity: %w", err)
	}
	ps, err := s.public(ctx)
	if err != nil {
		return c, err
	}
	for _, u := range ps.open() {
		if n[u.f.CVE] == 0 {
			cves = append(cves, u.f.CVE)
		}
		n[u.f.CVE]++
	}
	if len(cves) == 0 {
		return c, nil
	}
	scores, err := s.cfg.Feeds.CVSS(ctx, cves)
	if err != nil {
		return c, fmt.Errorf("findings: overview: reading CVSS scores: %w", err)
	}
	for _, cve := range cves {
		var sc *CVSS
		if v, ok := scores[cve]; ok {
			sc = &v
		}
		c.addN(sc, n[cve])
	}
	return c, nil
}

// fixTotals counts the cards of By fix with no filter from its line groups: one per combined fix with open findings, exploited when its
// most urgent finding is under attack or exploited (the card's status, byFix).
func fixTotals(gs []lineGroup) OverviewFixes {
	urgency := map[string]int{}
	for _, g := range gs {
		if g.All == 0 {
			continue
		}
		if u, ok := urgency[g.Step]; !ok || g.Urgency < u {
			urgency[g.Step] = g.Urgency
		}
	}
	out := OverviewFixes{Total: len(urgency)}
	for _, u := range urgency {
		if u <= UrgencyExploited {
			out.Exploited++
		}
	}
	return out
}

// exploitedEvidence reads the open findings under attack or exploited on devices nobody ignored, with the reasons of layer 1 or 2 their
// rows show: how many name each source (once per finding, the most first, then the name in any case) and the newest such reason.
func (s *Service) exploitedEvidence(ctx context.Context) (ExploitedEvidence, error) {
	out := ExploitedEvidence{BySource: []SourceCount{}}
	rows, args, _, _, err := s.where(ctx, StateOpen, ListFilter{})
	if err != nil {
		return out, err
	}
	fs, err := selectFindings(ctx, s.rd(ctx), rows+` AND urgency <= ? ORDER BY id`, append(args, UrgencyExploited)...)
	if err != nil {
		return out, fmt.Errorf("findings: overview: reading the exploited findings: %w", err)
	}
	ps, err := s.public(ctx)
	if err != nil {
		return out, err
	}
	for _, u := range ps.open() {
		if u.f.Urgency <= UrgencyExploited {
			fs = append(fs, u.f)
		}
	}
	out.Findings = len(fs)
	if len(fs) == 0 {
		return out, nil
	}
	rs, err := s.reasonsOf(ctx, fs)
	if err != nil { // never kept as "no source": the computation fails and is tried again like any count
		return out, fmt.Errorf("findings: overview: reading the reasons of the exploited findings: %w", err)
	}
	by := map[string]int{}
	var newest *Finding
	var reason ViewReason
	for i, f := range fs {
		seen := map[string]bool{}
		for _, r := range rs[f.ID] {
			if _, shown := shownSource(r); !shown || r.Layer > UrgencyExploited {
				continue // not on the row's reasons line (urgencyOf), or a less urgent layer's
			}
			if !seen[r.Name] {
				seen[r.Name] = true
				by[r.Name]++
			}
			if newest == nil || r.Since.After(reason.Since) {
				newest, reason = &fs[i], r
			}
		}
	}
	for name, n := range by {
		out.BySource = append(out.BySource, SourceCount{Name: name, Findings: n})
	}
	slices.SortFunc(out.BySource, func(a, b SourceCount) int {
		return cmp.Or(b.Findings-a.Findings, cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Name, b.Name))
	})
	if newest != nil {
		as, err := s.assetsOf(ctx, []string{newest.AssetID})
		if err != nil {
			return out, fmt.Errorf("findings: overview: reading the device of the newest signal: %w", err)
		}
		out.Newest = &NewestSignal{FindingID: newest.ID, CVE: newest.CVE, Device: deviceRef(refs{assets: as}.device(newest.AssetID)),
			Source: reason.Name, Date: reason.Since.UTC().Format(time.DateOnly)}
	}
	return out, nil
}

// OverviewMitigations counts the findings a person marked mitigated (devices not ignored): still affected, so never counted as closed.
// Check is those that need the person's eyes: a network reading after the mark still reached the flaw (NotSeen), or the review day
// came (ReviewDue); a finding with both counts once.
type OverviewMitigations struct {
	Total     int `json:"total"`
	NotSeen   int `json:"not_seen"`
	ReviewDue int `json:"review_due"`
	Check     int `json:"check"`
}

// mitigationCounts is Home's count of the mitigations (OverviewMitigations).
func (s *Service) mitigationCounts(ctx context.Context) (OverviewMitigations, error) {
	var out OverviewMitigations
	rows, args, _, _, err := s.where(ctx, StateHandled, ListFilter{})
	if err != nil {
		return out, err
	}
	err = s.rd(ctx).QueryRowContext(ctx, `SELECT count(*), ifnull(sum(mitigation_seen_at IS NOT NULL), 0), ifnull(sum(review_told = 1), 0),
		ifnull(sum(mitigation_seen_at IS NOT NULL OR review_told = 1), 0) FROM fnd_finding WHERE `+rows+` AND resolution = 'mitigated'`, args...).
		Scan(&out.Total, &out.NotSeen, &out.ReviewDue, &out.Check)
	if err != nil {
		return out, fmt.Errorf("findings: overview: counting mitigations: %w", err)
	}
	return out, nil
}

// heldCounts counts the open findings of devices nobody ignored that the closing gate holds open, by cause (heldCause), the most first.
func (s *Service) heldCounts(ctx context.Context) ([]HeldCount, error) {
	rows, args, _, _, err := s.where(ctx, StateOpen, ListFilter{})
	if err != nil {
		return nil, err
	}
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT json_extract(evidence, '$.held'), count(*) FROM fnd_finding WHERE `+rows+`
		AND json_extract(evidence, '$.held') IS NOT NULL GROUP BY 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("findings: overview: counting held findings: %w", err)
	}
	by := map[string]int{}
	for r.Next() {
		var c string
		var n int
		if err := r.Scan(&c, &n); err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("findings: overview: counting held findings: %w", err)
		}
		by[string(heldCause(GateCause(c)))] += n
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return nil, err
	}
	out := []HeldCount{}
	for c, n := range by {
		out = append(out, HeldCount{Cause: c, Count: n})
	}
	slices.SortFunc(out, func(a, b HeldCount) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Cause, b.Cause)) })
	return out, nil
}

// FirstSteps is Home's "Fix first" for another reader of it, the periodic report's "Do these first": the n most urgent steps of the
// devices keep accepts (nil: every device) that hold a finding open accepts (nil: any), in Home's order and with Home's blocks (each
// step's cause, its rest and the CVE rows most urgent first), made by the code that makes Home's list, so the two never name another
// fix or order for the same findings. The filters apply before the n are counted: a step left out makes room for the next. The
// public targets' steps are in with a read of the public issues in ctx (WithPublic), as Home counts them.
func (s *Service) FirstSteps(ctx context.Context, n int, keep, open func(id string) bool) ([]FirstItem, error) {
	var out []FirstItem
	err := s.displayTx(ctx, func(ctx context.Context) error {
		gs, err := s.lineGroups(ctx, ListFilter{})
		if err != nil {
			return err
		}
		out, err = s.firstBlocks(ctx, gs, n, keep, open)
		return err
	})
	return out, err
}

// firstBlocks is "Fix first": the n most urgent steps (one per device and software line, assignSteps) of the devices keep accepts
// (nil: every device), then those that clear the most findings; with open set, only steps that hold a finding it accepts count.
// A step is as urgent as its most urgent finding, its rest's too. The blocks are built a batch of steps at a time, so a filter that
// leaves many out reads further down the order and no more than that.
func (s *Service) firstBlocks(ctx context.Context, gs []lineGroup, n int, keep, open func(id string) bool) ([]FirstItem, error) {
	type bk struct{ asset, software, key string }
	type agg struct {
		k          bk
		n, urgency int
	}
	byKey := map[bk]*agg{}
	for _, g := range gs {
		if keep != nil && !keep(g.Asset) {
			continue
		}
		k := bk{g.Asset, g.Software, g.Step}
		a := byKey[k]
		if a == nil {
			a = &agg{k: k, urgency: g.Urgency}
			byKey[k] = a
		}
		a.urgency = min(a.urgency, g.Urgency) // as urgent as its most urgent finding, its rest's too (never buried)
		if g.Block == g.Step {
			a.n += g.All // what installing it clears
		}
	}
	all := make([]*agg, 0, len(byKey))
	for _, a := range byKey {
		all = append(all, a)
	}
	slices.SortFunc(all, func(a, b *agg) int {
		return cmp.Or(cmp.Compare(a.urgency, b.urgency), boolFirst(reachable(a.k.asset), reachable(b.k.asset)), cmp.Compare(b.n, a.n),
			cmp.Compare(a.k.asset, b.k.asset), cmp.Compare(a.k.key, b.k.key))
	})
	out := []FirstItem{}
	if n <= 0 {
		return out, nil
	}
	blocks := blocksOf(gs)
	for len(all) > 0 && len(out) < n {
		batch := all[:min(len(all), n)] // the first batch is Home's; with a filter, the next n while it leaves steps out
		all = all[len(batch):]
		assets := map[string]bool{}
		for _, a := range batch {
			assets[a.k.asset] = true
		}
		cards, err := s.deviceCards(ctx, ListFilter{}, keys(assets), blocks)
		if err != nil {
			return nil, err
		}
		of := make(map[string]int, len(cards)) // a reader that asks for every step (the report) must not walk every card for each
		for i, c := range cards {
			of[c.Device.ID] = i
		}
		for _, a := range batch {
			if i, ok := of[a.k.asset]; ok {
				c := cards[i]
				for _, b := range c.Blocks {
					sw := ""
					if b.Software != nil {
						sw = b.Software.ID
					}
					if b.Fix.Key != clipBytes(a.k.key, 400) || sw != a.k.software || len(out) == n {
						continue
					}
					if open != nil && !slices.ContainsFunc(b.Findings, func(f cveRowJS) bool { return open(f.ID) }) {
						continue
					}
					out = append(out, FirstItem{Device: c.Device, Block: b})
				}
			}
		}
		if open == nil {
			break // Home: its n steps, as they are
		}
	}
	return out, nil
}

// trendStart is the first day of the trend that holds data (YYYY-MM-DD in the organization's time zone): the first of its TrendDays
// days, or the day this box began keeping findings when that is later. A box installed today has no "was 0 on 25 Oct".
func (s *Service) trendStart(ctx context.Context, now time.Time) (string, error) {
	loc := orgtime.At(ctx, s.cfg.Zone)
	y, m, d := now.UTC().In(loc).Date()
	first := time.Date(y, m, d-(TrendDays-1), 0, 0, 0, 0, loc)
	since, err := s.cfg.DB.ModuleSince(ctx, "findings")
	if err != nil {
		return "", fmt.Errorf("findings: overview: trend start: %w", err)
	}
	if since.In(loc).After(first) {
		sy, sm, sd := since.In(loc).Date()
		first = time.Date(sy, sm, sd, 0, 0, 0, 0, loc)
	}
	return first.Format(time.DateOnly), nil
}

// trend is the open findings at the end of each of the last TrendDays days of the organization's time zone, the last one now: those
// first seen by then and not handled by then. A finding reopened after a handling counts as open since it was first seen (fnd_finding
// keeps one resolved_at): the line is a trend, the last point is exact.
func (s *Service) trend(ctx context.Context, now time.Time, ignored map[string]bool) ([]int, error) {
	loc := orgtime.At(ctx, s.cfg.Zone)
	now = now.UTC()
	y, m, d := now.In(loc).Date()
	start := time.Date(y, m, d-(TrendDays-1), 0, 0, 0, 0, loc)
	ends := make([]time.Time, TrendDays)
	for i := range ends {
		ends[i] = start.AddDate(0, 0, i+1)
	}
	ends[TrendDays-1] = now
	out := make([]int, TrendDays)
	ig, _ := json.Marshal(nonNilStrings(keysOf(ignored)))
	r, err := s.rd(ctx).QueryContext(ctx, `SELECT first_seen, ifnull(resolved_at, '') FROM fnd_finding
		WHERE asset_id NOT IN (SELECT value FROM json_each(?)) AND first_seen <= ? AND (state = 'open' OR resolved_at >= ?)`,
		string(ig), store.FormatTS(now), store.FormatTS(start))
	if err != nil {
		return nil, fmt.Errorf("findings: overview: trend: %w", err)
	}
	open := 0
	for r.Next() {
		var fs, rs string
		if err := r.Scan(&fs, &rs); err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("findings: overview: trend: %w", err)
		}
		first, err := parseTS(fs)
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("findings: overview: trend: %w", err)
		}
		var resolved time.Time
		if rs != "" {
			if resolved, err = parseTS(rs); err != nil {
				_ = r.Close()
				return nil, fmt.Errorf("findings: overview: trend: %w", err)
			}
			if resolved.After(now) {
				resolved = now
			}
		} else {
			open++
		}
		for i, e := range ends {
			if !first.After(e) && (resolved.IsZero() || resolved.After(e)) {
				out[i]++
			}
		}
	}
	if err := errors.Join(r.Err(), r.Close()); err != nil {
		return nil, fmt.Errorf("findings: overview: trend: %w", err)
	}
	// the public findings by exposure's dates: open since first seen, closed when handled, or when last seen for one a scan no longer
	// found (the closest time exposure keeps)
	ps, err := s.public(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range ps.units {
		if !u.strong || u.f.FirstSeen.After(now) {
			continue
		}
		var resolved time.Time
		if u.f.State == StateHandled {
			if resolved = u.f.ResolvedAt; resolved.Before(start) {
				continue
			}
			if resolved.After(now) {
				resolved = now
			}
		} else {
			open++
		}
		for i, e := range ends {
			if !u.f.FirstSeen.After(e) && (resolved.IsZero() || resolved.After(e)) {
				out[i]++
			}
		}
	}
	out[TrendDays-1] = open
	return out, nil
}
