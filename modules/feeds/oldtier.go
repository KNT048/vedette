package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// The older CVEs of the devices' software (INV-34). The reporting window drops a CVE published more than 12 months ago that no
// exploited list, signal or recent public exploit keeps, so a version of a device's software that an older CVE names was never reported.
// The old tier keeps those CVEs, only for the products the devices run:
//   - membership: a catalogue CVE outside the window stays while a full pass over every device counted it in the last oldReachGrace
//     (feeds_cve_old.last_reached, written by the prune from Deps.Reach) and it was published within oldFloorYears;
//   - the fill reads the CVE Program's whole list and NVD's copy once for the products of Deps.Reach (oldTierOwed), and admits a
//     record only when one of its rows names a product the devices run (Reach.Keep): never every record of a vendor;
//   - the daily update admits a changed record of such a product the day it changes (retention.keeps, recordKeep.keeps).
//
// Nothing here ever asks a source for an old CVE by its ID (INV-34): the fill reads whole lists, the daily update reads the changes.

const (
	// oldReachGrace is how long after the last pass that counted a CVE the prune keeps it: a device deleted or re-identified for a
	// day costs no refill.
	oldReachGrace = 7 * 24 * time.Hour
	// oldFloorYears is the age past which an older CVE is not kept (findings INV-14z reads none older than that).
	oldFloorYears = 10
	// scopeRulePrefix starts the name Reach.Products gives the rule the devices' products are read by (findings scopeRule).
	scopeRulePrefix = "rule:"
	// selectorOldTier is the row of feeds_nvd_cursor of the fill: mode fill while the CVE Program's list is read, walk while NVD's copy
	// is, done at the end (win_from the start, win_to the end).
	selectorOldTier = "old_tier"
)

// oldTierMaxCVEs is the most older CVEs the tier keeps; above it the prune leaves out the oldest published first. A variable for tests.
var oldTierMaxCVEs = 60000

// Reach is what the last pass of the match over every device read, handed to feeds by findings (Deps.Reach).
type Reach struct {
	// CVEs is every catalogue CVE of the pass's match set, inside the window or not.
	CVEs []string
	// Keep says whether a catalogue row's product is one the devices run: vendor and product as the range names them, record true for
	// a CVE record's row without a CPE. Windows rows are kept only for the devices' own releases.
	Keep func(vendor, product string, record bool) bool
	// Products are the names of the products the devices run, one string each (CPE products, record names, firmware lines, Windows
	// releases), never a distribution's package: a package the devices gain starts no read of the lists. One name is the rule Keep reads
	// them by (findings scopeRule): a new rule asks every box for one fill.
	Products []string
}

// ErrNoReach is what Deps.Reach answers when no pass hook is active (findings is off): the old tier is off and the prune is the plain rule.
var ErrNoReach = errors.New("feeds: no pass reads what the devices run")

// reach is Deps.Reach: ok is false while no pass counted every device since the box started (nothing is dropped or read for the old
// tier then), and for a box that has no such hook (tests, no findings).
func (s *Service) reach(ctx context.Context) (r Reach, ok bool, err error) {
	if s.Reach == nil {
		return Reach{}, false, nil
	}
	r, ok, err = s.Reach(ctx)
	if errors.Is(err, ErrNoReach) {
		return Reach{}, false, nil
	}
	if err != nil {
		return Reach{}, false, fmt.Errorf("feeds: what the last pass reached: %w", err)
	}
	return r, ok && r.Keep != nil, nil
}

// oldAdmit decides which records older than the window the tier admits: a published record, within the floor, one of whose rows names a
// product the devices run. The zero value admits nothing.
type oldAdmit struct {
	keep   func(vendor, product string, record bool) bool
	floor  time.Time // published before this is never kept
	cutoff time.Time // published since this is inside the window (kept without the tier)
}

// oldAdmitOf reads Deps.Reach at now; off while it is not ok.
func (s *Service) oldAdmitOf(ctx context.Context, now time.Time) (oldAdmit, error) {
	r, ok, err := s.reach(ctx)
	if err != nil || !ok {
		return oldAdmit{}, err
	}
	return oldAdmit{keep: r.Keep, floor: now.AddDate(-oldFloorYears, 0, 0), cutoff: now.AddDate(0, 0, -windowDays)}, nil
}

// recordKeepOf is recordKeepOf with the old tier's admission (Deps.Reach).
func (s *Service) recordKeepOf(ctx context.Context, q coredb.DBTX, now time.Time, pinned []string) (recordKeep, error) {
	k, err := recordKeepOf(ctx, q, now, pinned)
	if err != nil {
		return k, err
	}
	return s.withOldTier(ctx, k, now)
}

// recordKeepIn is recordKeepIn with it.
func (s *Service) recordKeepIn(ctx context.Context, q coredb.DBTX, now time.Time, pinned, cves []string) (recordKeep, error) {
	k, err := recordKeepIn(ctx, q, now, pinned, cves)
	if err != nil {
		return k, err
	}
	return s.withOldTier(ctx, k, now)
}

func (s *Service) withOldTier(ctx context.Context, k recordKeep, now time.Time) (recordKeep, error) {
	// the whole list's records older than the window are read only while a fill reads it (phase one): any other read keeps the cheap skip
	if phase, err := s.st.oldTierPhase(ctx); err != nil || phase != modeFill {
		return k, err
	}
	var err error
	k.old, err = s.oldAdmitOf(ctx, now)
	return k, err
}

// nvd says whether the tier admits NVD's record r: not rejected, published within the floor, a row whose CPE names a product kept.
func (o oldAdmit) nvd(r NVDRecord) bool {
	if o.keep == nil || r.Published.IsZero() || r.Published.Before(o.floor) || strings.EqualFold(r.Status, "Rejected") {
		return false
	}
	for _, a := range r.Affected {
		if _, v, p := cpeParts(a.CPE); v != "" && p != "" && o.keep(v, p, false) {
			return true
		}
	}
	return false
}

// record says whether the tier admits the CVE record r: published, within the floor, a row of it names a product kept.
func (o oldAdmit) record(r CVERecord) bool {
	if o.keep == nil || r.State != RecordPublished || r.Published.IsZero() || r.Published.Before(o.floor) {
		return false
	}
	for _, g := range r.Ranges {
		if g.Vendor != "" && g.Product != "" && o.keep(g.Vendor, g.Product, g.CPE == "") {
			return true
		}
	}
	return false
}

// outside says the record published at t is outside the window: the tier, not the window, holds it.
func (o oldAdmit) outside(t time.Time) bool { return !t.IsZero() && t.Before(o.cutoff) }

// touchOld notes in the tier the CVEs of rows the fill or the daily update just stored (last_reached now), so the prune keeps them
// until a pass reaches them or the grace ends. The catalogue row must exist (foreign key).
func touchOld(ctx context.Context, tx *sql.Tx, cve string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_old (cve, last_reached) VALUES (?, ?) ON CONFLICT(cve) DO UPDATE SET last_reached = excluded.last_reached`,
		cve, store.FormatTS(now)); err != nil {
		return fmt.Errorf("feeds: old tier %s: %w", cve, err)
	}
	return nil
}

// pruneReach is what the catalogue prune knows of the tier: whether the box has the hook (tier), whether a pass has counted every device
// since the start (ok), and the CVEs it counted.
type pruneReach struct {
	tier, ok bool
	cves     []string
	products []string // the products the devices run: their names stay in the scope of the last load (feeds_old_scope)
}

// oldTierNoPassAfter is how long after the start a prune waits for a pass that counted every device before it is the plain rule again.
const oldTierNoPassAfter = 3 * 24 * time.Hour

// pruneReachOf reads Deps.Reach for the prune at now. A box with no pass hook, with findings off (ErrNoReach), or whose passes have not
// counted every device within oldTierNoPassAfter of the start prunes by the plain rule: the old tier is off and the catalogue never grows
// without bound for want of a reading. Service.oldTierFallback says it for the feed's note.
func (s *Service) pruneReachOf(ctx context.Context, now time.Time) (pruneReach, error) {
	s.oldTierFallback.Store(false)
	if s.Reach == nil {
		return pruneReach{}, nil
	}
	r, ok, err := s.Reach(ctx)
	switch {
	case errors.Is(err, ErrNoReach):
		s.oldTierFallback.Store(true)
		return pruneReach{}, nil
	case err != nil:
		return pruneReach{}, fmt.Errorf("feeds: what the last pass reached: %w", err)
	case !ok || r.Keep == nil:
		if now.Sub(s.started) >= oldTierNoPassAfter {
			s.oldTierFallback.Store(true)
			return pruneReach{}, nil
		}
		return pruneReach{tier: true}, nil
	}
	return pruneReach{tier: true, ok: true, cves: r.CVEs, products: r.Products}, nil
}

// pruneOldTier notes the outside CVEs the pass reached and drops the ones the tier keeps no longer: the rows not reached within
// oldReachGrace or published before the floor (the catalogue delete does it, through feeds_cve_old), then the oldest beyond
// oldTierMaxCVEs. kept is the JSON array of the CVEs the window itself keeps (exploited lists, signals): never noted in the tier.
func pruneOldTier(ctx context.Context, tx *sql.Tx, w Window, now time.Time, kept string, r pruneReach) error {
	if !r.tier || !r.ok {
		return nil
	}
	if err := pruneOldScope(ctx, tx, now, r.products); err != nil {
		return err
	}
	if !w.EveryAge && len(r.cves) > 0 {
		ids, err := json.Marshal(r.cves)
		if err != nil {
			return fmt.Errorf("feeds: prune old tier: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve_old (cve, last_reached)
SELECT c.cve, ?1 FROM feeds_cve c WHERE c.cve IN (SELECT value FROM json_each(?2)) AND c.published < ?3 AND c.nvd_status IS NOT 'Rejected'
AND c.cve NOT IN (SELECT value FROM json_each(?4))
ON CONFLICT(cve) DO UPDATE SET last_reached = excluded.last_reached`, store.FormatTS(now), string(ids), store.FormatTS(w.Cutoff), kept); err != nil {
			return fmt.Errorf("feeds: prune old tier: %w", err)
		}
	}
	return nil
}

// pruneOldScope keeps feeds_old_scope to the products whose older CVEs the tier still holds: filled_at becomes the last time a pass saw
// the product, and a product no device has run for oldReachGrace leaves with its CVEs, so a device that brings it back asks for them
// again. The names of the rules stay.
func pruneOldScope(ctx context.Context, tx *sql.Tx, now time.Time, products []string) error {
	names := make([]string, 0, len(products))
	for _, p := range products {
		names = append(names, clipScope(p))
	}
	ids, err := json.Marshal(names)
	if err != nil {
		return fmt.Errorf("feeds: old tier scope: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE feeds_old_scope SET filled_at = ? WHERE name IN (SELECT value FROM json_each(?))`, store.FormatTS(now), string(ids)); err != nil {
		return fmt.Errorf("feeds: old tier scope: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_old_scope WHERE filled_at < ? AND substr(name, 1, ?) <> ?`,
		store.FormatTS(now.Add(-oldReachGrace)), len(scopeRulePrefix), scopeRulePrefix); err != nil {
		return fmt.Errorf("feeds: old tier scope: %w", err)
	}
	return nil
}

// trimOldTier drops, after the catalogue delete, the oldest published CVEs of the tier beyond oldTierMaxCVEs that nothing else keeps.
func trimOldTier(ctx context.Context, tx *sql.Tx, held string, r pruneReach) error {
	if !r.tier || !r.ok {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve WHERE cve IN (
SELECT c.cve FROM feeds_cve_old o JOIN feeds_cve c ON c.cve = o.cve WHERE c.cve NOT IN (SELECT value FROM json_each(?1))
ORDER BY c.published DESC, c.cve LIMIT -1 OFFSET ?2)`, held, oldTierMaxCVEs); err != nil {
		return fmt.Errorf("feeds: prune old tier: %w", err)
	}
	return nil
}

// OldTierCount is how many older CVEs the tier holds now.
func (s *Store) OldTierCount(ctx context.Context) (int, error) {
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve_old`).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: old tier count: %w", err)
	}
	return n, nil
}

// OldTierFilled is the time the last fill of the tier ended (both lists read); zero while none has, or one is under way. findings tells
// the rises it finds beyond that day as one first-run summary (findings Loads.OldTier).
func (s *Store) OldTierFilled(ctx context.Context) (time.Time, error) {
	c, err := s.nvdCursor(ctx, selectorOldTier)
	if err != nil || c == nil || c.Mode != modeDone {
		return time.Time{}, err
	}
	return c.To, nil
}

// OldTierLoading says a fill of the tier is owed or under way, for the coverage's "older CVEs are loading" line. False for a box with
// no pass hook (no findings).
func (s *Service) OldTierLoading(ctx context.Context) (bool, error) {
	if s.Reach == nil {
		return false, nil
	}
	if on, err := s.oldFeedsOn(ctx); err != nil || !on {
		return false, err // a fill cannot finish while a feed it reads is off: nothing says it is loading
	}
	if s.olderAsked() {
		return true, nil // a load from the CVE pack is asked for or running
	}
	r, ok, err := s.reach(ctx)
	if err != nil || ok && len(productNames(r)) == 0 {
		return false, err // no device runs a product with older CVEs to load
	}
	c, err := s.st.nvdCursor(ctx, selectorOldTier)
	if err != nil || c == nil || c.Mode != modeDone {
		return err == nil, err
	}
	if ok && s.packCanOlder(ctx) {
		missing, err := s.olderMissing(ctx, r, true)
		return len(missing) > 0, err
	}
	return s.oldTierOwed(ctx, s.now())
}

// oldFeedsOn says both feeds the fill reads, the CVE records and nvd-recent, are on.
func (s *Service) oldFeedsOn(ctx context.Context) (bool, error) {
	for _, id := range []string{cveOrgFeedID, recentFeedID} {
		src, err := s.st.source(ctx, id)
		if err != nil || !src.Enabled {
			return false, err
		}
	}
	return true, nil
}

// oldTierOwed says a fill of the tier is due now: a pass counted every device since the start (Deps.Reach ok), no fill is under way, and
// the tier was never filled, or a product the devices run is not in the scope of the last fill (a package never is one), or the
// tier is empty though the last fill kept some (a rollback's prune emptied it through the foreign key). Not within everyAgeCooldown of the
// last fill's start, and never for a pass that names no product (no device yet) nor while the CVE pack's older part can bring them
// (olderFor: no whole list is read for a product then), except for a rule named by a release the last fill did not read under (scopeRulePrefix). A gap longer than recentMaxSpan has already dropped the tier and the fill's mark (dropOldTier).
func (s *Service) oldTierOwed(ctx context.Context, now time.Time) (bool, error) {
	r, ok, err := s.reach(ctx)
	if err != nil || !ok || len(productNames(r)) == 0 || s.packCanOlder(ctx) {
		return false, err
	}
	c, err := s.st.nvdCursor(ctx, selectorOldTier)
	if err != nil {
		return false, err
	}
	if c != nil && c.Mode != modeDone {
		return false, nil // under way: its own phases go on
	}
	cooling := c != nil && !now.Before(c.From) && now.Sub(c.From) < everyAgeCooldown
	if c == nil {
		return true, nil
	}
	scope, err := stringSet(ctx, s.DB.Reader(), `SELECT name FROM feeds_old_scope`)
	if err != nil {
		return false, err
	}
	// a new rule (findings scopeRule: the release reads older CVEs by other names) is owed at once: an upgrade within a day of the last
	// fill would otherwise show the new rule's CVEs only tomorrow. A product a device gained waits out the cooldown, as a flapping
	// device must not refill every pass.
	for _, p := range r.Products {
		if !scope[clipScope(p)] && (!cooling || strings.HasPrefix(p, scopeRulePrefix)) {
			return true, nil
		}
	}
	if cooling {
		return false, nil
	}
	if c.Total > 0 { // the last fill kept some, and none is left: a prune of an older release emptied the tier through the foreign key
		n, err := s.st.OldTierCount(ctx)
		return err == nil && n == 0, err
	}
	return false, nil
}

// oldTierAskAgain is the least time between two pulls askOldTier asks for: a pull that failed is not asked for again at every pass, the
// feed's back-off decides when it is tried again.
const oldTierAskAgain = 6 * time.Hour

// ReachMoved is told after each match pass that handed what the devices run (Deps.Reach). What their products miss of the older CVEs comes
// from the CVE pack's older part when the box can read it (olderFor), else from a fill of the whole lists (askOldTier).
func (s *Service) ReachMoved(ctx context.Context) {
	r, ok, err := s.reach(ctx)
	if err != nil {
		s.Log.WarnContext(ctx, "feeds: reading what the devices run failed", "error", err)
		return
	}
	if !ok {
		return
	}
	switch state, err := s.olderFor(ctx, r, true); {
	case err != nil:
		s.Log.WarnContext(ctx, "feeds: reading which older CVEs the devices' software misses failed", "error", err)
	case state == OlderUnavailable:
		s.askOldTier(ctx)
	}
}

// askOldTier asks for the pull that fills the old tier from the whole lists. When a fill of the old tier is owed (never
// filled, a rule a release names that the last fill did not read under, a product the devices gained) it asks for the CVE Program's
// pull now, as "Fetch now" does: the pull starts the fill (recordsOldTier) at the heavy lane's next run, whatever the feed's schedule
// or back-off says (never sooner than the source allows, nor while NVD asked to wait). Without it the fill waited for the feed's next
// due pull: on a box updated from a release without the tier, its older CVEs stayed out until then. One ask per oldTierAskAgain at
// most; a fill under way, or a feed the fill reads that is off, asks for nothing.
func (s *Service) askOldTier(ctx context.Context) {
	now := s.now()
	if last := s.oldTierAsked.Load(); last != 0 && now.Sub(time.Unix(0, last)) < oldTierAskAgain {
		return
	}
	on, err := s.oldFeedsOn(ctx)
	if err != nil || !on {
		return
	}
	owed, err := s.oldTierOwed(ctx, now)
	if err != nil {
		s.Log.WarnContext(ctx, "feeds: reading whether the older CVEs of the devices' software are owed failed", "error", err)
		return
	}
	if !owed {
		return
	}
	s.oldTierAsked.Store(now.UnixNano())
	s.request(cveOrgFeedID, false)
	s.Log.InfoContext(ctx, "feeds: the older CVEs of the devices' software are owed; the CVE Program's pull that reads them is asked for now")
	if s.Wake != nil {
		s.Wake(JobPullHeavy)
	}
}

// startOldTier notes the products the fill reads for and moves the fill to its first phase (the CVE Program's list, then NVD's copy).
func (s *Service) startOldTier(ctx context.Context, now time.Time) error {
	r, ok, err := s.reach(ctx)
	if err != nil || !ok {
		return err
	}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		for _, p := range r.Products {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_old_scope (name, filled_at) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET filled_at = excluded.filled_at`,
				clipScope(p), store.FormatTS(now)); err != nil {
				return fmt.Errorf("feeds: old tier scope: %w", err)
			}
		}
		return saveNVDCursor(ctx, tx, selectorOldTier, recentCursor{URL: "old", Mode: modeFill, From: now, To: now, Until: now})
	})
}

// clipScope is a product name as feeds_old_scope keeps it: at most 200 bytes, cut on a character boundary. Both the write and the
// comparison use it, so a long name is found again and owes no second fill.
func clipScope(p string) string {
	if len(p) <= 200 {
		return p
	}
	n := 200
	for n > 0 && !utf8.RuneStart(p[n]) {
		n--
	}
	return p[:n]
}

// oldTierPhase is where a fill stands: modeFill (the CVE Program's list), modeWalk (NVD's copy), modeDone or "" (none).
func (s *Store) oldTierPhase(ctx context.Context) (string, error) {
	c, err := s.nvdCursor(ctx, selectorOldTier)
	if err != nil || c == nil {
		return "", err
	}
	return c.Mode, nil
}

// recentOwed is Store.recentOwed and the second phase of a fill of the old tier.
func (s *Service) recentOwed(ctx context.Context, url string) (bool, error) {
	owed, err := s.st.recentOwed(ctx, url)
	if err != nil || owed {
		return owed, err
	}
	owed, _, err = s.oldNVDOwed(ctx)
	return owed, err
}

// recordsOwed is Store.recordsOwed, the look at the changes since a CVE pack's day, and a fill of the old tier that is owed now.
func (s *Service) recordsOwed(ctx context.Context, url string) (bool, error) {
	owed, err := s.st.recordsOwed(ctx, url)
	if err != nil || owed {
		return owed, err
	}
	if pack, err := s.st.packRecordsOwed(ctx); err != nil || pack != nil { // the changes since a CVE pack's day
		return pack != nil, err
	}
	if s.Reach == nil {
		return false, nil
	}
	cur, err := s.st.nvdCursor(ctx, selectorRecord)
	if err != nil || cur == nil || cur.Mode != modeDone {
		return false, err
	}
	return s.oldTierOwed(ctx, s.now())
}

// oldTierWaits says a fill of the old tier is at its first phase and no pass has counted every device since the box started: the
// read of the CVE Program's list waits for it (a batch stored before would leave the older records of the products out).
func (s *Service) oldTierWaits(ctx context.Context) bool {
	if s.Reach == nil {
		return false
	}
	mode, err := s.st.oldTierPhase(ctx)
	if err != nil || mode != modeFill {
		return false
	}
	_, ok, err := s.reach(ctx)
	return err == nil && !ok
}

// oldNVDOwed says the fill of the tier is at its second phase (NVD's copy), a pass having counted every device (Deps.Reach ok): the
// read of NVD's set the pull of nvd-recent makes then admits the records of the devices' products. since is when the fill began.
func (s *Service) oldNVDOwed(ctx context.Context) (owed bool, since time.Time, err error) {
	if s.Reach == nil {
		return false, time.Time{}, nil
	}
	c, err := s.st.nvdCursor(ctx, selectorOldTier)
	if err != nil || c == nil || c.Mode != modeWalk {
		return false, time.Time{}, err
	}
	_, ok, err := s.reach(ctx)
	if err != nil || !ok {
		return false, c.From, err
	}
	on, err := s.oldFeedsOn(ctx)
	return on, c.From, err
}

// oldTierRecordsDone moves a fill whose first phase (the CVE Program's list) just ended to the second (NVD's copy).
func (s *Service) oldTierRecordsDone(ctx context.Context) error {
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		c, err := nvdCursorTx(ctx, tx, selectorOldTier)
		if err != nil || c == nil || c.Mode != modeFill {
			return err
		}
		c.Mode = modeWalk
		return saveNVDCursor(ctx, tx, selectorOldTier, *c)
	})
}

// oldTierEnd ends a fill whose second phase (NVD's copy) ended at now.
func oldTierEnd(ctx context.Context, tx *sql.Tx, now time.Time) error {
	c, err := nvdCursorTx(ctx, tx, selectorOldTier)
	if err != nil || c == nil || c.Mode != modeWalk {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve_old`).Scan(&c.Total); err != nil {
		return fmt.Errorf("feeds: old tier count: %w", err)
	}
	c.Mode, c.To, c.Until = modeDone, now, now
	return saveNVDCursor(ctx, tx, selectorOldTier, *c)
}

// recentGap says nvd-recent's data is older than an update can bridge (recentMaxSpan): its next pull fills the window again, and the
// changes NVD and the CVE Program made to the tier's records meanwhile are not known.
func recentGap(cur *recentCursor, url string, now time.Time) bool {
	return cur != nil && cur.URL == url && cur.Mode == modeDone && now.Sub(cur.Until.Add(-24*time.Hour)) > recentMaxSpan
}

// dropOldTier empties the tier for a refill: the CVEs it alone keeps (none an exploited list, a signal or a finding keeps) and the mark
// of the last fill, so the fill is owed again. A pinned CVE keeps its rows (the daily update replaces them).
func (s *Service) dropOldTier(ctx context.Context, now time.Time) error {
	pinned, err := s.pinned(ctx)
	if err != nil {
		return err
	}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		w, err := windowOf(ctx, tx, now)
		if err != nil {
			return err
		}
		keep, err := stringSet(ctx, tx, w.keptSQL())
		if err != nil {
			return err
		}
		for _, c := range pinned {
			keep[c] = true
		}
		held, err := json.Marshal(append([]string{}, slices.Collect(maps.Keys(keep))...))
		if err != nil {
			return fmt.Errorf("feeds: drop old tier: %w", err)
		}
		if !w.EveryAge { // every age reported: the window keeps these rows by rule, only the mark of the fill goes
			if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve WHERE cve IN (SELECT cve FROM feeds_cve_old) AND cve NOT IN (SELECT value FROM json_each(?))`, string(held)); err != nil {
				return fmt.Errorf("feeds: drop old tier: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve_old`); err != nil {
				return fmt.Errorf("feeds: drop old tier: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_nvd_cursor WHERE selector = ?`, selectorOldTier); err != nil {
			return fmt.Errorf("feeds: drop old tier: %w", err)
		}
		return nil
	})
}
