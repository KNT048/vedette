package findings

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// The older CVEs of a new device's software (ServiceConfig.OlderAwaited). A box keeps the CVEs published before the reporting window
// only of the products its devices run, so the first device of a product comes before them: feeds loads them in about a minute, started by
// the question itself. A device no match has read anything of yet (unread) waits for that load, as one waits for the first load of the
// data (datawait.go): nothing is written, its state is waiting_data naming olderCVEs, and its first list is the full one. A device
// matched before never waits: it is matched now and again when the load ends.
//
// The wait ends when feeds says so (OlderLoaded), and at the latest when it stops saying the CVEs are on their way (feeds bounds each
// ask): watchOlder asks again every olderPoll, so a load that fails, or a lost call, leaves no device waiting. At most olderDirect
// devices are then matched on their own, the smallest first, before the pass runs: a new device never waits for a pass over a large one.
// More are left to the pass, which reads the catalogue once for all of them and matches them before every other device. Nothing here is
// stored: after a restart the first pass asks again.

// olderPoll is how often the waiting devices are asked about again; olderDirect how many are matched on their own when the wait ends.
// Vars for tests.
var (
	olderPoll   = 10 * time.Second
	olderDirect = 8
)

// olderCVEs is the source a device waiting for the older CVEs of its software names (DeviceCheck.MissingData). It is no feed's id.
const olderCVEs = "older-cves"

// olderWait is the devices that wait for the older CVEs of their software.
type olderWait struct {
	mu sync.Mutex
	// ids: true once the device's wait ended and its match was asked for; it leaves the list when that match is done.
	ids      map[string]bool
	watching bool
	loaded   bool          // OlderLoaded was called since the watch last looked
	kick     chan struct{} // wakes the watch
	at       time.Time     // when OlderLoaded was last called (RateUrgency)
}

// waits says device id waits for the older CVEs of its software, or for the match its wait's end asked for.
func (o *olderWait) waits(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.ids[id]
	return ok
}

// any says a device waits.
func (o *olderWait) any() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.ids) > 0
}

// open is the devices whose wait has not ended, sorted.
func (o *olderWait) open() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for id, released := range o.ids {
		if !released {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// done takes devices off the list: matched, or gone.
func (o *olderWait) done(ids ...string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, id := range ids {
		delete(o.ids, id)
	}
}

func (o *olderWait) release(ids []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, id := range ids {
		if _, ok := o.ids[id]; ok {
			o.ids[id] = true
		}
	}
}

// loadedAt is when a load of older CVEs last ended since the service started; zero when none has.
func (o *olderWait) loadedAt() time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.at
}

// awaitsOlder asks whether the older CVEs of the products of assets are on their way (and so starts their load). An error, or a scope
// that names no product, is no reason to wait.
func (s *Service) awaitsOlder(ctx context.Context, sc MatchScope) bool {
	if s.cfg.OlderAwaited == nil {
		return false
	}
	names := sc.Products()
	if !slices.ContainsFunc(names, func(n string) bool { return n != scopeRule }) {
		return false
	}
	wait, err := s.cfg.OlderAwaited(ctx, Reach{Keep: sc.KeepOld, Products: names})
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "findings: could not ask for the older CVEs of a device's software; it is matched without waiting", "error", err)
		}
		return false
	}
	return wait
}

// readDevices is the devices a match read something of: a software line it could compare, or a finding. A wait would hide what is known of
// them. A device whose matches read nothing (just discovered, no version known) is as new as one never matched.
func (s *Service) readDevices(ctx context.Context, assetID string) (map[string]bool, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT device_id FROM fnd_device_check WHERE readable = 1 AND `+eqOrAll("device_id", "?1", assetID)+`
		UNION SELECT asset_id FROM fnd_finding WHERE `+eqOrAll("asset_id", "?1", assetID), assetID)
	if err != nil {
		return nil, fmt.Errorf("findings: reading which devices were matched: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reading which devices were matched: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// holdForOlder says the match of one device must wait for the older CVEs of its software (scope: the device's own). It is asked before
// the catalogue is read, so a match that goes on reads a catalogue that has them. The question starts the load for a device matched before
// too; that one never waits.
func (s *Service) holdForOlder(ctx context.Context, assetID string, scope MatchScope) bool {
	if !s.awaitsOlder(ctx, scope) {
		return false
	}
	read, err := s.readDevices(ctx, assetID)
	if err != nil || read[assetID] {
		return false
	}
	s.waitOlder([]string{assetID}) //nolint:contextcheck // the watch outlives the match: it runs on the service's lifetime
	return true
}

// holdOlderInPass is holdForOlder for the devices of a pass: the ones it must leave out. It asks once for the products of all the new
// ones together, so a box with many new devices gets one load, then for each. A device that waits already is left to the watch, which
// matches it within seconds of the load's end. It puts the new devices first in assets, the smallest first.
func (s *Service) holdOlderInPass(ctx context.Context, assets []Asset) map[string]bool {
	if s.cfg.OlderAwaited == nil || len(assets) == 0 {
		return nil
	}
	read, err := s.readDevices(ctx, "")
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "findings: the pass waits for no older CVEs", "error", err)
		}
		return nil
	}
	slices.SortStableFunc(assets, func(a, b Asset) int {
		if ra, rb := read[a.ID], read[b.ID]; ra != rb {
			return cmp.Compare(b2i(ra), b2i(rb))
		} else if ra {
			return 0
		}
		return cmp.Compare(len(a.Software), len(b.Software))
	})
	held := map[string]bool{}
	for _, id := range s.olderWait.open() {
		held[id] = true
	}
	var fresh []Asset
	for _, a := range assets {
		if !read[a.ID] && !held[a.ID] {
			fresh = append(fresh, a)
		}
	}
	if len(fresh) == 0 || !s.awaitsOlder(ctx, NewMatchScope(fresh, nil)) {
		return held
	}
	var wait []string
	for _, a := range fresh {
		if s.awaitsOlder(ctx, NewMatchScope([]Asset{a}, nil)) {
			held[a.ID] = true
			wait = append(wait, a.ID)
		}
	}
	s.waitOlder(wait) //nolint:contextcheck // the watch outlives the match: it runs on the service's lifetime
	return held
}

// waitOlder puts devices on the list and starts the watch (one at a time).
func (s *Service) waitOlder(ids []string) {
	if len(ids) == 0 {
		return
	}
	o := &s.olderWait
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ids == nil {
		o.ids, o.kick = map[string]bool{}, make(chan struct{}, 1)
	}
	for _, id := range ids {
		o.ids[id] = false
	}
	if !o.watching {
		o.watching = true
		go s.watchOlder()
	}
}

// OlderLoaded says older CVEs came in: the devices that wait for them are matched now, then the pass runs for every other one. It
// returns at once.
func (s *Service) OlderLoaded() {
	o := &s.olderWait
	o.mu.Lock()
	o.at = s.now()
	watching := o.watching
	if watching {
		o.loaded = true
		select {
		case o.kick <- struct{}{}:
		default:
		}
	}
	o.mu.Unlock()
	if !watching {
		s.NoteNews()
	}
}

// watchOlder looks at the waiting devices when a load ended and every olderPoll, until none waits.
func (s *Service) watchOlder() {
	o, life := &s.olderWait, s.life()
	tick := time.NewTicker(olderPoll)
	defer tick.Stop()
	for {
		select {
		case <-life.Done():
			return
		case <-o.kick:
		case <-tick.C:
		}
		o.mu.Lock()
		loaded := o.loaded
		o.loaded = false
		o.mu.Unlock()
		s.endOlderWaits(life, loaded)
		o.mu.Lock()
		idle := !o.loaded
		for _, released := range o.ids {
			idle = idle && released
		}
		o.watching = !idle
		o.mu.Unlock()
		if idle {
			return
		}
	}
}

// endOlderWaits matches the devices whose older CVEs are no longer on their way, and asks for the pass when there are any or a load ended.
func (s *Service) endOlderWaits(ctx context.Context, loaded bool) {
	var ready []Asset
	for _, id := range s.olderWait.open() {
		a, ok, err := s.cfg.Inventory.MatchInput(ctx, id)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && !ok: // deleted or ignored meanwhile
			s.olderWait.done(id)
			continue
		case err == nil && s.awaitsOlder(ctx, NewMatchScope([]Asset{a}, nil)):
			continue
		}
		a.ID = id
		ready = append(ready, a) // one that cannot be read too: its match says why
	}
	if len(ready) == 0 && !loaded {
		return
	}
	slices.SortStableFunc(ready, func(a, b Asset) int {
		return cmp.Or(cmp.Compare(len(a.Software), len(b.Software)), strings.Compare(a.ID, b.ID))
	})
	ids := make([]string, len(ready))
	for i, a := range ready {
		ids[i] = a.ID
	}
	s.olderWait.release(ids)
	if len(ids) <= olderDirect {
		for _, id := range ids {
			if err := s.personMatch(ctx, id, matchCause{name: causeFindings}); err != nil && !errors.Is(err, ErrUnknownAsset) && ctx.Err() == nil {
				s.cfg.Log.WarnContext(ctx, "findings: matching a device once its older CVEs were in failed; the match pass matches it", "device", id, "error", err)
			}
		}
	}
	s.NoteNews()
}

// neverMatched says no match of the device was written.
func (s *Service) neverMatched(ctx context.Context, id string) (bool, error) {
	var at string
	err := s.rd(ctx).QueryRowContext(ctx, `SELECT checked_at FROM fnd_device_check WHERE device_id = ?`, id).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return false, err
}
