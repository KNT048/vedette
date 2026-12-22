package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The older CVEs of a product from the CVE pack's older part (cvepack.go), for any box, new or old: about 60 MB read once in half a
// minute, where a fill of the old tier (oldtier.go) reads the CVE Program's whole list and NVD's copy (790 MB). findings asks for them
// when it matches a device (OlderFor) and after every pass (ReachMoved). One load runs at a time, in the pack's job (RunPack); what is
// asked for meanwhile joins the next one, which follows at once. A load:
//   - reads the part kept on the disk while its data is at most packKeep old, else the newest one, so new products cost at most one
//     download of each day's pack however many there are;
//   - stores what the old tier admits (oldAdmit: a row names a product asked for) and the box does not hold (packStore.gaps: never over a
//     record it read from a source), both sources' records of each CVE, and with them the kept CVEs a list, a signal or an advisory names that lack a record (packNamed);
//   - asks NVD for what it changed since the pack's day and stores the changes of the CVEs held: the daily update passed those by while
//     the box did not hold them. cve-org's next pull does the same from the CVE Program's change log (selectorPackRecords). No request
//     names a CVE or a product;
//   - then says the products are loaded (feeds_old_scope) and tells findings (Deps.OlderLoaded).
//
// When the part cannot be read, the whole-list fill takes over (askOldTier) and the pack is tried again after packRetry.

// OlderState is what OlderFor answers.
type OlderState string

const (
	// OlderReady means the older CVEs of every product asked for are in the catalogue (or it names no product).
	OlderReady OlderState = "ready"
	// OlderLoading means they are on their way: Deps.OlderLoaded is told when they are in.
	OlderLoading OlderState = "loading"
	// OlderUnavailable means the pack cannot bring them (now): match with what is there; a fill of the whole lists brings them later.
	OlderUnavailable OlderState = "unavailable"
)

const (
	// packRetry is how long after a failed read of the older part it is tried again.
	packRetry = time.Hour
	// packOlderWait is how long OlderFor says loading for one ask: a load takes about a minute, one that takes longer goes on, and the
	// devices are matched meanwhile.
	packOlderWait = 5 * time.Minute
	// packReaches is the most asks one load reads for: each is asked about every row of the part.
	packReaches = 16
	// packChangesWait bounds the wait for NVD's changes before findings is told; what is left goes on after it.
	packChangesWait = 45 * time.Second
	// packPrefetch: this long after an import the older part is downloaded ahead of the first device.
	packPrefetch = time.Hour
	// packNamedAgain is the least time between two loads for the named CVEs alone.
	packNamedAgain = time.Hour
)

// olderAsk is a set of products whose older CVEs were asked for.
type olderAsk struct {
	reach Reach
	names []string // the products missing
	full  bool     // everything the devices run (Deps.Reach): it may say a new rule was read
	at    time.Time
}

// productNames are the products of r, without the name of the rule they are read by.
func productNames(r Reach) []string {
	out := make([]string, 0, len(r.Products))
	for _, p := range r.Products {
		if p != "" && !strings.HasPrefix(p, scopeRulePrefix) {
			out = append(out, clipScope(p))
		}
	}
	return out
}

func ruleNames(r Reach) []string {
	var out []string
	for _, p := range r.Products {
		if strings.HasPrefix(p, scopeRulePrefix) {
			out = append(out, clipScope(p))
		}
	}
	return out
}

// OlderFor says whether the older CVEs of the products r names are in the catalogue, and starts their load from the CVE pack when they
// are not. findings asks it before it matches a device: loading means a match now would miss them. It never waits for a download. A Reach
// that names no product is ready: it starts and marks nothing.
func (s *Service) OlderFor(ctx context.Context, r Reach) (OlderState, error) {
	return s.olderFor(ctx, r, false)
}

func (s *Service) olderFor(ctx context.Context, r Reach, full bool) (OlderState, error) {
	if r.Keep == nil || len(productNames(r)) == 0 {
		return OlderReady, nil
	}
	missing, err := s.olderMissing(ctx, r, full)
	if err != nil {
		return OlderUnavailable, err
	}
	if len(missing) == 0 {
		return OlderReady, nil
	}
	if !s.packCanOlder(ctx) {
		return OlderUnavailable, nil
	}
	if phase, err := s.st.oldTierPhase(ctx); err != nil || phase == modeFill || phase == modeWalk {
		scope, serr := stringSet(ctx, s.DB.Reader(), `SELECT name FROM feeds_old_scope`)
		if err = errors.Join(err, serr); err != nil {
			return OlderUnavailable, err
		}
		if !slices.ContainsFunc(missing, func(p string) bool { return !scope[p] }) {
			return OlderUnavailable, nil // the whole-list fill under way reads for them
		}
	}
	state := s.olderAsk(r, missing, full)
	if s.Wake != nil {
		s.Wake(JobPack)
	}
	return state, nil
}

// olderMissing are the products of r whose older CVEs were not loaded. For everything the devices run (full), a rule the last load did
// not read under and a tier that was emptied (dropOldTier, a rollback's prune) miss them all.
func (s *Service) olderMissing(ctx context.Context, r Reach, full bool) ([]string, error) {
	names := productNames(r)
	c, err := s.st.nvdCursor(ctx, selectorOldTier)
	if err != nil || c == nil {
		return names, err
	}
	scope, err := stringSet(ctx, s.DB.Reader(), `SELECT name FROM feeds_old_scope`)
	if err != nil {
		return nil, err
	}
	if full && c.Mode == modeDone {
		if slices.ContainsFunc(ruleNames(r), func(p string) bool { return !scope[p] }) {
			return names, nil
		}
		if c.Total > 0 {
			if n, err := s.st.OldTierCount(ctx); err != nil || n == 0 {
				return names, err
			}
		}
	}
	if !full && (c.Mode == modeFill || c.Mode == modeWalk) {
		return names, nil // in the scope of a fill that has not ended
	}
	return slices.DeleteFunc(names, func(p string) bool { return scope[p] }), nil
}

// packCanOlder says the box can read the pack's older part: it may use the pack (packRows), the module is on, the CVEs of every age are
// not all kept already, no read of the part failed in the last packRetry, and no pack was refused by its check in the last packBadWait.
func (s *Service) packCanOlder(ctx context.Context) bool {
	s.pack.mu.Lock()
	failed := s.pack.failed
	s.pack.mu.Unlock()
	if bad, err := s.st.nvdCursor(ctx, selectorPackBad); err != nil || bad != nil && (bad.Mode != modeDone || s.now().Sub(bad.From) < packBadWait) {
		return false // the last pack did not agree with NVD: the whole lists are read
	}
	if now := s.now(); !failed.IsZero() && !now.Before(failed) && now.Sub(failed) < packRetry || !s.Modules.Enabled("feeds") {
		return false
	}
	if _, _, ok, err := s.packRows(ctx); err != nil || !ok {
		return false
	}
	w, err := s.st.Window(ctx, s.now())
	return err == nil && !w.EveryAge
}

// olderAsk joins the products names of r to the loads asked for, unless a load under way or waiting reads for them already.
func (s *Service) olderAsk(r Reach, names []string, full bool) OlderState {
	now := s.now()
	s.pack.mu.Lock()
	defer s.pack.mu.Unlock()
	first := now
	left := map[string]bool{}
	for _, n := range names {
		left[n] = true
	}
	for _, a := range slices.Concat(s.pack.running, s.pack.waiting) {
		if full && !a.full {
			continue // a rule or an emptied tier is read for as a whole
		}
		for _, n := range a.names {
			if left[n] {
				delete(left, n)
				if a.at.Before(first) {
					first = a.at
				}
			}
		}
	}
	if len(left) > 0 {
		s.pack.waiting = append(s.pack.waiting, olderAsk{reach: r, names: names, full: full, at: now})
	}
	if now.Sub(first) >= packOlderWait {
		return OlderUnavailable
	}
	return OlderLoading
}

// olderAsked says a load of a product's older CVEs waits or runs.
func (s *Service) olderAsked() bool {
	s.pack.mu.Lock()
	defer s.pack.mu.Unlock()
	return len(s.pack.waiting)+len(s.pack.running) > 0
}

// takeOlder makes the asks one load reads for the running ones: those of the most products first, one whose products another covers with
// it, at most packReaches.
func (s *Service) takeOlder() []olderAsk {
	s.pack.mu.Lock()
	defer s.pack.mu.Unlock()
	slices.SortStableFunc(s.pack.waiting, func(a, b olderAsk) int {
		if a.full != b.full {
			if a.full {
				return -1
			}
			return 1
		}
		return len(b.names) - len(a.names)
	})
	covered := map[string]bool{}
	var take, rest []olderAsk
	for _, a := range s.pack.waiting {
		switch {
		case !slices.ContainsFunc(a.names, func(n string) bool { return !covered[n] }): // read with the ones before
		case len(take) < packReaches:
			take = append(take, a)
			for _, n := range a.names {
				covered[n] = true
			}
		default:
			rest = append(rest, a)
		}
	}
	s.pack.waiting, s.pack.running = rest, take
	return take
}

func (s *Service) endOlder(failed bool) {
	s.pack.mu.Lock()
	defer s.pack.mu.Unlock()
	s.pack.running = nil
	if failed {
		s.pack.failed, s.pack.waiting = s.now(), nil // OlderFor says unavailable from here on, for every ask
	}
}

// packRest is the pack's job on a box whose data is in: the loads of older CVEs asked for, NVD's changes still owed, the named CVEs
// without a record, the older part downloaded ahead on a new box, and the files no load can use any more removed.
func (s *Service) packRest(ctx context.Context) error {
	if err := s.runAsked(ctx); err != nil {
		return err
	}
	if owed, err := s.st.nvdCursor(ctx, selectorPackNVD); err != nil {
		return err
	} else if owed != nil && owed.Mode != modeDone {
		s.olderCatchUp(ctx, nil, pullBudget)
	}
	named, err := s.packNamed(ctx)
	if err != nil {
		return err
	}
	if named {
		if err := s.runOlder(ctx, nil); err != nil {
			return err
		}
	}
	s.packPrefetch(ctx)
	s.packTidy(ctx)
	if err := s.packCleanUp(ctx); err != nil {
		return err
	}
	for more := true; more; { // the check against NVD comes last, and steps aside for a device's older CVEs after every question
		if err := s.runAsked(ctx); err != nil {
			return err
		}
		if more, err = s.packCheckStep(ctx); err != nil {
			return err
		}
	}
	if s.olderAsked() { // asked for during the last question
		return s.runAsked(ctx)
	}
	return ctx.Err()
}

// runAsked makes the loads asked for, until none waits.
func (s *Service) runAsked(ctx context.Context) error {
	for {
		asks := s.takeOlder()
		if len(asks) == 0 {
			return nil
		}
		if err := s.runOlder(ctx, asks); err != nil {
			return err
		}
	}
}

// runOlder makes one load and says what came of it. Only a stop of the job is an error: what was asked for waits for the next run then.
func (s *Service) runOlder(ctx context.Context, asks []olderAsk) error {
	err := s.loadOlder(ctx, asks)
	if ctx.Err() != nil {
		s.pack.mu.Lock()
		s.pack.waiting, s.pack.running = append(s.pack.running, s.pack.waiting...), nil
		s.pack.mu.Unlock()
		return ctx.Err()
	}
	s.endOlder(err != nil)
	if err != nil {
		s.Log.WarnContext(ctx, "the older CVEs could not be read from the CVE pack; Vedette reads them from their sources", "error", err)
		if len(asks) > 0 {
			s.askOldTier(ctx)
		}
	}
	return nil
}

// packNamed says a load is due for the older CVEs a public list, signal or advisory names that have no NVD record: at least
// missingPerPull more of them than the last load left (NVD may have none of those), once the box's data is loaded and every feed that
// names such CVEs was read once.
func (s *Service) packNamed(ctx context.Context) (bool, error) {
	if !s.packCanOlder(ctx) || s.packHolds(ctx) {
		return false, nil
	}
	now := s.now()
	last, err := s.st.nvdCursor(ctx, selectorPackOlder)
	if err != nil || last != nil && !now.Before(last.From) && now.Sub(last.From) < packNamedAgain {
		return false, err
	}
	loaded, err := s.st.dataLoadedAt(ctx)
	if err != nil || loaded.IsZero() {
		return false, err
	}
	if now.Sub(loaded) < packNamedAgain { // a feed that never answers is waited for an hour, not for good
		var unread bool
		if err := s.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feeds_source WHERE enabled = 1 AND last_fetch IS NULL AND id IN ('`+
			strings.Join(publicSignalSources, `', '`)+`'))`).Scan(&unread); err != nil || unread {
			return false, err
		}
	}
	w, err := s.st.Window(ctx, now)
	if err != nil {
		return false, err
	}
	n, err := s.st.missingCount(ctx, w)
	if err != nil {
		return false, err
	}
	if last != nil {
		n -= last.Total
	}
	return n >= missingPerPull, nil
}

// packOlderFile is the older part to read now: the one on the disk while its data is at most packKeep old, else the newest pack's; one the
// box holds serves until packMaxAge when the source cannot be reached.
// A pack of another reader is not read (packReadersMatch).
func (s *Service) packOlderFile(ctx context.Context) (PackManifest, string, error) {
	now := s.now()
	have, ok := s.packOnDisk(now)
	ok = ok && packReadersMatch(have)
	if ok && now.Sub(have.AsOf()) <= packKeep {
		path, err := s.packFile(ctx, have, PackOlder)
		if err == nil || ctx.Err() != nil {
			return have, path, err
		}
	}
	m, err := s.packAsk(ctx, 3)
	if err != nil {
		if ok && ctx.Err() == nil && errors.Is(err, errPackLater) {
			if path, ferr := s.packFile(ctx, have, PackOlder); ferr == nil {
				return have, path, nil
			}
		}
		return m, "", err
	}
	if !packReadersMatch(m) {
		return m, "", errPackReader
	}
	path, err := s.packFile(ctx, m, PackOlder)
	return m, path, err
}

// errPackReader is an older part read by other revisions of the readers than the box's.
var errPackReader = errors.New("feeds: the CVE pack's older part was read by another version of Vedette's readers")

// packReadersMatch says the pack's records were read by this build's readers. The older part of another pack is left alone and the whole
// lists are read instead: a box that has read every record with its own readers would never read the pack's again (INV-68). The import
// needs no such rule: it leaves the pack's reader on the cursor, and the re-read is owed by that.
func packReadersMatch(m PackManifest) bool {
	return m.Reader == recordReader && m.NVDReader == nvdReader
}

// errPackEnough ends the second read of the older part after its last line of NVD's.
var errPackEnough = errors.New("feeds: the lines wanted were read")

// loadOlder reads the older part for asks (none: the named CVEs only) and stores what they admit.
func (s *Service) loadOlder(ctx context.Context, asks []olderAsk) error {
	m, path, err := s.packOlderFile(ctx)
	if err != nil {
		return err
	}
	ps, err := s.newPackStore(ctx, m)
	if err != nil {
		return err
	}
	now := s.now()
	w, err := s.st.Window(ctx, now)
	if err != nil {
		return err
	}
	n, err := s.st.OldTierCount(ctx)
	if err != nil {
		return err
	}
	ps.room = oldTierMaxCVEs - n
	if ps.kept, err = stringSet(ctx, s.DB.Reader(), w.keptSQL()); err != nil {
		return err
	}
	// the kept CVEs without a record of one of the two sources: they are read here whatever their product
	wanted, err := stringSet(ctx, s.DB.Reader(), `SELECT i.cve FROM (`+w.keptSQL()+`) i LEFT JOIN feeds_cve c ON c.cve = i.cve WHERE c.nvd_at IS NULL OR c.record_at IS NULL`)
	if err != nil {
		return err
	}
	admit := oldAdmit{floor: now.AddDate(-oldFloorYears, 0, 0), cutoff: w.Cutoff}
	if len(asks) > 0 {
		admit.keep = func(vendor, product string, record bool) bool {
			for _, a := range asks {
				if a.reach.Keep(vendor, product, record) {
					return true
				}
			}
			return false
		}
	}
	add := func(l packLine) error {
		if ps.add(l) < packBatch {
			return nil
		}
		return ps.flush(ctx, nil)
	}
	// One read decides from NVD's lines, then from the CVE Program's. A CVE only its CVE record admits had its NVD line passed by: a
	// second read of NVD's lines brings those.
	check, err := s.packCheckOf(ctx, m, PackOlder)
	if err != nil {
		return err
	}
	f, late := m.Files[1], map[string]bool{}
	read := func() error {
		if err := readPackFile(ctx, path, f, 0, nil, func(l packLine, _ int) error {
			if err := packLineBad(m, l); err != nil {
				return err
			}
			if l.NVD != nil {
				if check != nil {
					check.draw(*l.NVD)
				}
				if !wanted[l.NVD.CVE] && !admit.nvd(*l.NVD) {
					return nil
				}
				wanted[l.NVD.CVE] = true
				return add(l)
			}
			if !wanted[l.Record.CVE] {
				if !admit.record(*l.Record) {
					return nil
				}
				wanted[l.Record.CVE], late[l.Record.CVE] = true, true
			}
			return add(l)
		}); err != nil {
			return err
		}
		if len(late) > 0 {
			err := readPackFile(ctx, path, f, 0, func(cve string) bool { return late[cve] }, func(l packLine, _ int) error {
				if l.Record != nil {
					return errPackEnough
				}
				return add(l)
			})
			if err != nil && !errors.Is(err, errPackEnough) {
				return err
			}
		}
		return ps.flush(ctx, nil)
	}
	if err := read(); err != nil {
		// signed, and not what it says, or not what the catalogue takes: what was stored of it is taken back (packCheckStep)
		if errors.Is(err, ErrPack) || strings.Contains(err.Error(), "constraint failed") {
			c := newPackCheck(m, PackOlder)
			c.Drawn, c.Verdict = true, packDiffers
			if serr := writeDB(ctx, s.DB, func(tx *sql.Tx) error { return savePackCheck(ctx, tx, *c, now) }); serr != nil {
				err = errors.Join(err, serr)
			}
		}
		return err
	}
	left, err := s.st.missingCount(ctx, w)
	if err != nil {
		return err
	}
	if err := ps.write(ctx, func(tx *sql.Tx) error {
		if check != nil {
			check.Drawn = true
			if err := savePackCheck(ctx, tx, *check, now); err != nil {
				return err
			}
		}
		return oweChanges(ctx, tx, m, now, left)
	}); err != nil {
		return err
	}
	changed := s.olderChanges(ctx, &admit, packChangesWait)
	if ctx.Err() != nil {
		return ctx.Err() // the products are not marked: the next run reads for them again
	}
	if len(asks) > 0 {
		if err := ps.write(ctx, func(tx *sql.Tx) error { return s.markOlder(ctx, tx, asks) }); err != nil {
			return err
		}
	}
	s.Log.InfoContext(ctx, "older CVEs loaded from the CVE pack", "version", m.Version, "asks", len(asks), "records", ps.wrote)
	s.endOlder(false) // whoever is told below and asks again hears ready
	if s.Wake != nil {
		s.Wake(JobPullHeavy) // cve-org's look at the changes since the pack's day
	}
	s.olderTell(ctx, append(ps.kevChanged, changed.kevChanged...))
	if owed, err := s.st.nvdCursor(ctx, selectorPackNVD); err == nil && owed != nil && owed.Mode != modeDone {
		s.olderCatchUp(ctx, &admit, pullBudget)
	}
	return ctx.Err()
}

// oweChanges notes a load of the older part and that NVD's and the CVE Program's changes since its day are to be looked at; a look an
// earlier load still owes from further back stays.
func oweChanges(ctx context.Context, tx *sql.Tx, m PackManifest, now time.Time, left int) error {
	since := func(selector string, t time.Time) (time.Time, error) {
		was, err := nvdCursorTx(ctx, tx, selector)
		if err != nil || was == nil || was.Mode == modeDone {
			return t, err
		}
		if selector == selectorPackRecords {
			return minTime(t, was.Until), nil
		}
		return minTime(t, was.From), nil
	}
	nvd, err := since(selectorPackNVD, m.NVDAsOf.Add(-24*time.Hour)) // a day back, as every update from NVD's copy: it may lack its last changes
	if err != nil {
		return err
	}
	records, err := since(selectorPackRecords, m.RecordsAsOf)
	if err != nil {
		return err
	}
	for _, c := range []struct {
		selector string
		row      recentCursor
	}{
		{selectorPackOlder, recentCursor{URL: packURL(PackOlder, m.Version), Mode: modeDone, From: now, To: m.RecordsAsOf, Until: m.NVDAsOf, Total: left}},
		{selectorPackNVD, recentCursor{URL: packURL("nvd", m.Version), Mode: modeUpdate, From: nvd, To: now, Until: now}},
		{selectorPackRecords, recentCursor{URL: packURL("records", m.Version), Mode: modeUpdate, From: now, To: now, Until: records}},
	} {
		if err := saveNVDCursor(ctx, tx, c.selector, c.row); err != nil {
			return err
		}
	}
	return nil
}

// markOlder says the products of asks are loaded, and that the tier is filled unless a fill of the whole lists is under way.
func (s *Service) markOlder(ctx context.Context, tx *sql.Tx, asks []olderAsk) error {
	now := s.now()
	c, err := nvdCursorTx(ctx, tx, selectorOldTier)
	if err != nil {
		return err
	}
	if c == nil { // never filled, or dropped since: no name of an earlier load holds
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_old_scope`); err != nil {
			return fmt.Errorf("feeds: old tier scope: %w", err)
		}
	}
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM feeds_old_scope`).Scan(&held); err != nil {
		return fmt.Errorf("feeds: old tier scope: %w", err)
	}
	for _, a := range asks {
		names := a.names
		if a.full || held == 0 { // no other product was read under another rule
			names = append(slices.Clone(names), ruleNames(a.reach)...)
		}
		for _, n := range names {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_old_scope (name, filled_at) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET filled_at = excluded.filled_at`,
				n, store.FormatTS(now)); err != nil {
				return fmt.Errorf("feeds: old tier scope: %w", err)
			}
		}
	}
	if c != nil && c.Mode != modeDone {
		return nil
	}
	end := recentCursor{URL: "old", Mode: modeDone, From: now.Add(-everyAgeCooldown), To: now, Until: now} // from: no whole read began, so none is held back
	if c != nil {
		end.From = c.From
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve_old`).Scan(&end.Total); err != nil {
		return fmt.Errorf("feeds: old tier count: %w", err)
	}
	return saveNVDCursor(ctx, tx, selectorOldTier, end)
}

// olderTell tells findings that older CVEs came in or changed: the hook for the match of every device, and the ranges' event for the
// exploited-list CVEs among them.
func (s *Service) olderTell(ctx context.Context, kev []string) {
	if len(kev) > 0 {
		slices.Sort(kev)
		s.publish(ctx, EventRangesUpdated, RangesUpdatedEvent{CVEs: slices.Compact(kev), Catalogue: true})
	}
	if s.OlderLoaded != nil {
		s.OlderLoaded(ctx)
	}
}

// olderCatchUp goes on with NVD's changes a load still owes and tells findings when they changed something.
func (s *Service) olderCatchUp(ctx context.Context, admit *oldAdmit, budget time.Duration) {
	if rp := s.olderChanges(ctx, admit, budget); rp.catalogue || len(rp.kevChanged) > 0 {
		s.olderTell(ctx, rp.kevChanged)
	}
}

// olderChanges asks NVD, for at most budget, for every record it changed since the pack's day and stores those of the CVEs held
// (selectorPackNVD says where it stands). What it cannot do now stays owed for the job's next run.
func (s *Service) olderChanges(ctx context.Context, admit *oldAdmit, budget time.Duration) *recentPull {
	rp := &recentPull{run: &nvdRun{}, old: admit}
	err := func() error {
		cur, err := s.st.nvdCursor(ctx, selectorPackNVD)
		if err != nil || cur == nil || cur.Mode == modeDone {
			return err
		}
		if rp.src, err = s.st.source(ctx, recentFeedID); err != nil || !rp.src.Enabled {
			return err
		}
		now := s.now()
		if at, paused := s.nvdResumeAt(); paused && now.Before(at) {
			return errNVDPaused // NVD asked the box to wait
		}
		if now.Sub(cur.To) > recentResumeStale {
			cur.To, cur.Until, cur.NextIndex = now, now, 0
		}
		cctx, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		for cur.To.Sub(cur.From) <= recentMaxSpan { // further back, nvd-recent fills again and drops the tier (recentGap)
			u, err := RecentPageURL(rp.src.URL, false, cur.From, cur.To, cur.NextIndex, RecentPageSize)
			if err != nil {
				return err
			}
			_, d, err := s.nvdParsedPage(cctx, rp.run, u, cur.NextIndex, recentMaxBytes)
			if err != nil {
				return err
			}
			if d.Returned == 0 && cur.NextIndex < d.Total || d.Returned > RecentPageSize {
				return fail(ErrBadSample, "NVD answered %d records at record %d of %d.", d.Returned, cur.NextIndex, d.Total)
			}
			next := *cur
			next.NextIndex, next.Total = cur.NextIndex+d.Returned, d.Total
			if next.NextIndex >= d.Total {
				next.Mode = modeDone
			}
			stale, err := s.storeNVDPage(ctx, rp, d.Records, selectorPackNVD, next, now)
			if err != nil || stale || next.Mode == modeDone {
				return err
			}
			cur = &next
		}
		return nil
	}()
	if err != nil && ctx.Err() == nil {
		s.Log.InfoContext(ctx, "NVD's changes since the CVE pack are not all read yet; Vedette goes on at a later check", "error", err)
	}
	return rp
}

// packPrefetch downloads the older part right after a new box's import, so the first device waits only for its read.
func (s *Service) packPrefetch(ctx context.Context) {
	pack, ok := s.st.packImported(ctx)
	if !ok || s.now().Sub(pack.From) >= packPrefetch || !s.packCanOlder(ctx) {
		return
	}
	m, ok := s.packOnDisk(s.now())
	if !ok || !packReadersMatch(m) {
		return
	}
	if _, err := s.packFile(ctx, m, PackOlder); err != nil && ctx.Err() == nil {
		s.Log.InfoContext(ctx, "the CVE pack's older part could not be downloaded ahead; it is fetched when a device needs it", "error", err)
	}
}

// packTidy removes the kept files once their download is older than packKeep, or the box may not use the pack any more.
func (s *Service) packTidy(ctx context.Context) {
	info, err := os.Stat(s.packWorkDir())
	if err != nil || s.packHolds(ctx) {
		return
	}
	if _, _, ok, err := s.packRows(ctx); err == nil && !ok || s.now().Sub(info.ModTime()) > packKeep {
		s.packClean()
	}
}
