package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/store"
)

// distroFetchTimeout bounds one download and parse of a distribution file: the VEX archive took 47 s to unpack
// and read on a desktop CPU on 2026-11-14, the whole pull stays inside pullBudget.
const distroFetchTimeout = 9 * time.Minute

// errDistroWaits: the CISA list is not on the box yet, so a distribution file would keep nothing. Nothing is recorded,
// the feed stays due and pulls at the next tick after the list (like ErrBoxAddrsUnknown).
var errDistroWaits = errors.New("feeds: the distribution feeds wait for the CISA list")

// errDistroNoDevice: no device needs this distribution feed (LEAN). Nothing is fetched or recorded, the stored rows
// stay, and the feed stays due, so it pulls at the next tick after such a device appears. A feed that never filled is pulled
// once whatever the inventory says, so the first device of that distribution is judged on its rows, not NVD's upstream
// ranges (no false alerts while the pull runs; review H1).
var errDistroNoDevice = errors.New("feeds: no device needs this distribution feed")

// distroOfFeed is the distribution each distribution feed answers for.
var distroOfFeed = map[string]string{ubuntuOSVFeedID: DistroUbuntu, ubuntuVEXFeedID: DistroUbuntu, debianTrackerFeedID: DistroDebian, alpineOSVFeedID: DistroAlpine,
	redhatOSVFeedID: DistroRHEL, almaOSVFeedID: DistroRHEL, redhatVEXFeedID: DistroRHEL}

// statedOnly are the distribution feeds fetched only while the inventory says a device states their distribution, never on a guess
// and with no first fill (PRIVACY flow 1 says "never"): OSV.dev's Alpine, Red Hat and AlmaLinux files, and Red Hat's VEX documents.
var statedOnly = map[string]bool{alpineOSVFeedID: true, redhatOSVFeedID: true, almaOSVFeedID: true, redhatVEXFeedID: true}

// distroNeeds says whether some device needs the distribution of feed id, with the source packages and releases those devices run as
// the security data names them. No lister, the inventory module off, or a read error: pull as before (a missed fix
// costs more than a download), with no package known, so the pull keeps no tier row (DistroWant). Except the statedOnly feeds (alpine-osv,
// redhat-osv, alma-osv): they are fetched only when the inventory says a device states their distribution, never on a guess (PRIVACY
// flow 1 says "never").
// ponytail: asks the inventory on each tick while a distribution feed is due (every PullEvery while no device needs it);
// upgrade: an inventory event that says a device's OS changed.
func (s *Service) distroNeeds(ctx context.Context, id string) (need bool, dev DistroDevices) {
	unknown := !statedOnly[id] // what an unknown inventory means: pull, except the statedOnly feeds
	l, ok := s.Inventory.(DistroLister)
	if !ok || !s.inventoryOn() {
		return unknown, DistroDevices{}
	}
	got, err := l.Distros(ctx)
	if err != nil {
		s.Log.WarnContext(ctx, "reading the distributions of the devices failed", "feed", id, "pull", unknown, "error", err)
		return unknown, DistroDevices{}
	}
	dev, need = got[distroOfFeed[id]]
	return need, dev
}

// setDistroIdle remembers whether the last check found no device for feed id, for the Feeds page.
func (s *Service) setDistroIdle(id string, idle bool) {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	if s.distroIdle == nil {
		s.distroIdle = map[string]bool{}
	}
	s.distroIdle[id] = idle
}

// distroBehindFloor is the shortest time between a feed's last good pull and a pull for a new package:
// a churny fleet, or an agent that reports a different made-up source name each time, costs at most four whole-file
// downloads a day per feed, and a device's new package waits at most this long instead of the feed's daily interval.
const distroBehindFloor = 6 * time.Hour

// distroReleaseRE is a release as the distribution feeds name it ("26.04", "12", "3.23"): a marker of distroKeep.
var distroReleaseRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4})?$`)

// distroKeep is the sorted list of what a pull of a feed of distro keeps tier rows for: the packages, only names a Debian or Alpine
// source package can have, or an rpm package for DistroRHEL (case kept: "NetworkManager"; the inventory's names come from agents:
// untrusted), and each release as "@<release>" (DistroDevices.Releases); nil when no package is known (no tier row is kept then).
func distroKeep(dev DistroDevices, distro string) []string {
	var out []string
	for p := range dev.Packages {
		if debPackageRE.MatchString(p) || apkPackageRE.MatchString(p) || distro == DistroRHEL && rpmPackageRE.MatchString(p) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	for r := range dev.Releases {
		if distroReleaseRE.MatchString(r) {
			out = append(out, "@"+r)
		}
	}
	slices.Sort(out)
	return out
}

// oldestRelease is the oldest of releases (releaseOrder), "" when there is none.
func oldestRelease(releases map[string]bool) string {
	out := ""
	for r := range releases {
		if _, ok := releaseNumbers(r); ok && (out == "" || releaseOrder(r, out) < 0) {
			out = r
		}
	}
	return out
}

// keepWant is the DistroWant of the tier rows of keep (distroKeep): its packages and its releases (nil when it names none: every
// release's rows are kept).
func keepWant(keep []string) (pkgs, releases map[string]bool) {
	pkgs = map[string]bool{}
	for _, k := range keep {
		if r, ok := strings.CutPrefix(k, "@"); ok {
			if releases == nil {
				releases = map[string]bool{}
			}
			releases[r] = true
			continue
		}
		pkgs[k] = true
	}
	return pkgs, releases
}

// Dependent pulls. A distribution feed keeps the rows of the catalogue's CVEs of the last 12 months (the tier CVEs) only for the
// packages and releases the devices run (DistroWant), so what it keeps depends on two other inputs: the catalogue's window (nvd-recent
// and the CVE records) and the inventory. On a new box the first distribution pulls come in its first minutes, before either is
// there, and keep the exploited-list CVEs alone. A feed whose last good pull kept no tier row while both inputs are there now
// (distroPartial) is pulled again at the next check, not a day later, and the Feeds page says it is partly loaded until then; a device's
// new package or release pulls it again at the next check after distroBehindFloor.

// distroBehind says whether RunPull pulls distribution feed src now although it is not due: its last good pull kept no tier row
// while the catalogue's window and the devices' packages are there now (distroPartial), or a device runs a package or release the
// stored tier rows were not kept for (a new device, a new package, a release upgrade) and the last good pull is distroBehindFloor
// old. A package that left (a removal, a deleted device) never counts: the stored rows are a superset. A read error says no (the
// daily pull stays). ponytail: asks the inventory on each check for each such feed; upgrade: an inventory event when a package
// appears.
func (s *Service) distroBehind(ctx context.Context, src sourceRow) bool {
	if src.LastSuccess == nil {
		return false
	}
	if src.ID == redhatVEXFeedID { // its rows are kept for no package: it goes on at the next check while documents are still to read
		return s.st.vexOwed(ctx, src) > 0
	}
	kept, err := s.st.distroKept(ctx, src.ID)
	if err != nil || kept != nil && s.now().Sub(*src.LastSuccess) < distroBehindFloor {
		return false
	}
	keep, ok := s.distroTierInputs(ctx, src.ID)
	return ok && !covers(kept, keep)
}

// distroPartial says whether distribution feed src holds the rows of a pull that kept no tier row while the catalogue's window and
// the devices' packages are there now: its findings of the catalogue's CVEs are not decided until the next pull.
func (s *Service) distroPartial(ctx context.Context, src sourceRow) bool {
	if src.LastSuccess == nil || !src.Enabled || src.ID == redhatVEXFeedID { // redhat-vex keeps no tier rows for packages (vexWanted)
		return false
	}
	kept, err := s.st.distroKept(ctx, src.ID)
	if err != nil || kept != nil {
		return false
	}
	_, ok := s.distroTierInputs(ctx, src.ID)
	return ok
}

// distroWindowWaits says whether distribution feed src's last good pull came while nvd-recent was not loaded (or is off): it kept the
// distribution's word for the CVEs the catalogue held then (tierCVEs, never fewer than the match pass reads) and no record of what it
// kept them for, so it runs again in full once the window is there (distroPartial, distroBehind).
func (s *Service) distroWindowWaits(ctx context.Context, src sourceRow) bool {
	if src.LastSuccess == nil || !src.Enabled || src.ID == redhatVEXFeedID { // redhat-vex reads the window's new CVEs as they come (vexWanted)
		return false
	}
	kept, err := s.st.distroKept(ctx, src.ID)
	if err != nil || kept != nil {
		return false
	}
	st, err := s.st.TierStatus(ctx, s.now())
	if err != nil || st.Recent == TierReady {
		return false
	}
	var tier bool // the pull kept rows of CVEs on no exploited list (tier rows) with no record of what for: it came before the window
	err = s.st.db.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feeds_distro_fix WHERE source_id = ? AND cve NOT IN (SELECT cve FROM feeds_kev WHERE list = 'cisa'))`,
		src.ID).Scan(&tier)
	return err == nil && tier
}

// distroWindowNote is the Feeds page line of a distribution feed distroWindowWaits is true of.
const distroWindowNote = "Partly loaded: the CVEs of the last 12 months are not loaded (their feed is still loading, or off), so the last pull kept the distribution's word for the CVEs Vedette holds now. Vedette pulls it again in full once they are loaded."

// distroPartialNote is the Feeds page line of a distribution feed distroPartial is true of.
const distroPartialNote = "Partly loaded: the last pull came before the CVEs of the last 12 months and the devices' packages were known, so it holds the exploited-list CVEs only and Vedette cannot judge the devices' packages for the others yet. Vedette pulls it again at the next check."

// distroTierInputs is what a pull of feed id would keep tier rows for now (distroKeep); ok is false when it would keep none (no
// device of the distribution, no package known, the catalogue's window not loaded yet, or a read error).
func (s *Service) distroTierInputs(ctx context.Context, id string) ([]string, bool) {
	has, err := s.st.hasTierCVEs(ctx, s.now())
	if err != nil || !has {
		return nil, false
	}
	need, dev := s.distroNeeds(ctx, id)
	keep := distroKeep(dev, distroOfFeed[id])
	return keep, need && keep != nil
}

// covers says whether every name of want is in kept (both sorted).
func covers(kept, want []string) bool {
	for _, p := range want {
		if _, ok := slices.BinarySearch(kept, p); !ok {
			return false
		}
	}
	return true
}

// distroKept is the sorted list of what feed id's stored tier rows were kept for (distroKeep), nil for none (no pull with tier rows yet).
func (s *Store) distroKept(ctx context.Context, id string) ([]string, error) {
	var raw sql.NullString
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT distro_packages FROM feeds_source WHERE id = ?`, id).Scan(&raw); err != nil {
		return nil, fmt.Errorf("feeds: distro packages: %w", err)
	}
	if !raw.Valid {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw.String), &out); err != nil {
		return nil, nil // the CHECK keeps this from happening; unreadable = none kept, the next pull rewrites it
	}
	slices.Sort(out)
	return out, nil
}

// distroNote is the Feeds page line of a distribution feed no device needs; "" when it is pulled.
func (s *Service) distroNote(id string) string {
	s.idleMu.Lock()
	idle := s.distroIdle[id]
	s.idleMu.Unlock()
	if !idle {
		return ""
	}
	if deviceLineFeeds[id] { // never fetched until then
		return s.lineIdleNote(id)
	}
	switch distroOfFeed[id] {
	case DistroDebian:
		return "Not updated: no Debian device now. Vedette updates it on the next check after an agent reports the packages of a Debian device."
	case DistroAlpine: // never fetched until then
		return "Not updated: no Alpine Linux device now. Vedette fetches it on the next check after a device's agent or SNMP answer, or a person, says it runs Alpine Linux."
	case DistroRHEL: // never fetched until then
		return "Not updated: no Red Hat Enterprise Linux, Rocky Linux or AlmaLinux device now. Vedette fetches it on the next check after a device's agent or SNMP answer, or a person, says it runs one of them."
	}
	return "Not updated: no Ubuntu device now. Vedette updates it on the next check after an agent reports the packages of an Ubuntu device."
}

var distroParsers = map[Decoder]func(io.Reader, DistroWant) (DistroResult, error){
	DecoderUbuntuOSV:     ParseUbuntuOSV,
	DecoderUbuntuVEX:     ParseUbuntuVEX,
	DecoderDebianTracker: ParseDebianTracker,
	DecoderAlpineOSV:     ParseAlpineOSV,
	DecoderRedHatOSV:     ParseRedHatOSV,
	DecoderAlmaOSV:       ParseAlmaOSV,
}

// distroZipBytes is the byte cap of the request of a distribution feed read as a zip archive (its zipLimits); the others are
// read as a stream under distroMaxBytes.
var distroZipBytes = map[Decoder]int64{DecoderAlpineOSV: alpineZipLimits.maxBytes, DecoderRedHatOSV: redhatZipLimits.maxBytes, DecoderAlmaOSV: almaZipLimits.maxBytes}

// buildDistro pulls one distribution file as a stream, conditional on the validators of the last good pull, and
// keeps the rows of the CVEs of the CISA list and of the tier CVEs (the catalogue's last 12 months) for the source packages and
// releases the devices run (DistroWant): what findings judges a package the distribution built by. A file that states rows of Ubuntu or
// Debian (ubuntu-osv, ubuntu-vex, debian-tracker) is also read whole for what it lists for each release (DistroResult.Listed), kept with
// the time of its content (contentAt), so findings knows which CVEs a release has at all. A pull that
// keeps no row fails, so the stored rows are never replaced with nothing. A file that did not change (304) keeps the rows: a
// CVE CISA added since gets its rows when the file changes, at most a day later. The validators are sent only when the stored
// rows were kept for every package and release needed now (distro_packages): a device's new package needs the whole file once, and
// so does a pull that kept no tier row because the catalogue's window or the devices' packages were not there yet (distroPartial).
func (s *Service) buildDistro(ctx context.Context, src sourceRow, p pullPlan, dec Decoder) (pullPlan, error) {
	started := s.now() // the content time of a file served with no Last-Modified (contentAt)
	cves, err := s.st.kevCVEs(ctx)
	if err != nil {
		return p, err
	}
	if len(cves) == 0 {
		return p, errDistroWaits
	}
	need, dev := s.distroNeeds(ctx, src.ID)
	// a feed that never filled is pulled whatever the inventory says (review H1), except the statedOnly feeds: without their rows
	// findings asks or keeps the finding (no word of the distribution is no proof either way), so a box with no device of that
	// distribution never contacts OSV.dev
	if src.LastSuccess != nil || statedOnly[src.ID] {
		s.setDistroIdle(src.ID, !need)
		if !need {
			return p, errDistroNoDevice
		}
	}
	want := DistroWant{KEV: make(map[string]bool, len(cves))}
	for _, c := range cves {
		want.KEV[c] = true
	}
	// every feed keeps the tier rows of the devices' packages, ubuntu-vex too: its "not affected" is Ubuntu's only word that a
	// release's package is not affected (Ubuntu's OSV file lists affected packages only). The files of fixed and affected rows keep
	// them in every release (EveryRelease: the rule of a release published after every fix reads each release the data lists);
	// ubuntu-vex keeps the devices' releases and the newer ones (Since), and the affected and triage words of every release (Unfixed):
	// the not-affected statements of every release cost
	// 561,161 rows and 485 MB of peak RSS on 2026-11-15.
	keep := distroKeep(dev, distroOfFeed[src.ID]) // the packages and releases the tier rows are kept for, stored with them
	ready := true                                 // nvd-recent is loaded: the stored record of what the tier rows were kept for is complete
	if keep != nil {
		if want.Tier, ready, err = s.st.tierCVEs(ctx, s.now()); err != nil {
			return p, err
		}
		// the CVEs a finding pins are read by the match pass on that finding's device whatever their age (findings M-15): their rows of
		// the devices' packages stay, so a package finding is still judged by the distribution's word once its CVE is older than the
		// window. A failure to learn them fails the pull, which keeps the rows it has (never drops them from under a finding).
		pins, err := s.pinned(ctx)
		if err != nil {
			return p, err
		}
		for _, c := range pins {
			if want.Tier == nil {
				want.Tier = map[string]bool{}
			}
			want.Tier[c] = true
		}
	}
	if len(want.Tier) == 0 {
		keep = nil
	} else {
		want.Packages, want.Releases = keepWant(keep)
		switch dec {
		case DecoderUbuntuOSV, DecoderDebianTracker:
			want.EveryRelease = true
		case DecoderUbuntuVEX:
			want.Since = oldestRelease(want.Releases)
		}
	}
	kept, err := s.st.distroKept(ctx, src.ID)
	if err != nil {
		return p, err
	}
	parse := distroParsers[dec]
	var res DistroResult
	maxBytes := cmp.Or(distroZipBytes[dec], distroMaxBytes)
	req := Request{URL: src.URL, MaxBytes: maxBytes, Stream: func(r io.Reader) error {
		var err error
		res, err = parse(r, want)
		return err
	}}
	// a 304 keeps the stored rows: only when they were kept for every package needed now (a removed package needs nothing)
	if src.Status == "ok" && (len(keep) == 0 || kept != nil && covers(kept, keep)) {
		req.ETag, req.LastModified = orEmpty(src.ETag), orEmpty(src.LastModified)
	}
	ctx, cancel := context.WithTimeout(ctx, distroFetchTimeout)
	defer cancel()
	resp, err := s.Fetcher.Fetch(ctx, req)
	if err != nil {
		return p, err
	}
	if resp.NotModified {
		p.out = outcome{OK: true, NotModified: true, ETag: req.ETag, LastModif: req.LastModified}
		return p, nil
	}
	if err := accepted(res.Stats); err != nil {
		return p, err
	}
	p.out = outcome{OK: true, ETag: resp.ETag, LastModif: resp.LastModified}
	p.out.fill(res.Stats, len(res.Rows))
	p.distro, p.hasDistro, p.distroKEV, p.distroKeep = res.Rows, true, want.KEV, keep
	if res.Listed != nil { // what the whole file lists for each release, stored with the rows (feeds_distro_listed)
		sets, err := res.Listed.sets()
		if err != nil {
			return p, err
		}
		if res.Listed.drift > 0 {
			// the scan read less than the decoder: what it read is not what the file lists, and the last listing may be as wrong now. The
			// source's listing is deleted in the pull's transaction (an empty one), so its distribution's silence decides nothing
			// (DistroFresh) until a pull reads the file cleanly, and the feed's status line says so with the count.
			p.distroListed, p.distroContentAt = map[string]cveset.Set{}, time.Time{}
			p.out.Note = strings.TrimSpace(p.out.Note + " " + driftNote(res.Listed.drift))
			s.Log.WarnContext(ctx, "feeds: distribution file names releases its listing scan missed; its listing is cleared", "feed", src.ID, "entries", res.Listed.drift)
		} else {
			p.distroListed, p.distroContentAt = sets, listedAt(src, resp.LastModified, started, res.Listed)
		}
	}
	if !ready { // kept for the catalogue as it is now: no record, so the pull after nvd-recent loads runs in full (distroWindowWaits)
		p.distroKeep = nil
	}
	var ms runtime.MemStats // The heap with the parsed rows still held, logged to measure peak memory (once a day a feed)
	runtime.ReadMemStats(&ms)
	s.Log.InfoContext(ctx, "feeds: distribution pull parsed", "feed", src.ID, "rows", len(res.Rows), "tier_cves", len(want.Tier), "packages", len(want.Packages), "releases", len(want.Releases), "heap_mb", ms.HeapInuse>>20)
	return p, nil
}

// distroFeeds are the feeds whose rows DistroFixes reads.
var distroFeeds = map[string]bool{ubuntuOSVFeedID: true, ubuntuVEXFeedID: true, debianTrackerFeedID: true, alpineOSVFeedID: true, redhatOSVFeedID: true,
	almaOSVFeedID: true, redhatVEXFeedID: true}

// distroCVEs lists the CVEs of the exploited lists (exploitedCVEsSQL) a distribution feed has rows for, sorted: the entries whose
// pairs turning the feed on or off changes now (the catalogue's are read again by the whole pass, RangesUpdatedEvent.Catalogue).
func distroCVEs(ctx context.Context, tx *sql.Tx, sourceID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT cve FROM feeds_distro_fix WHERE source_id = ?1 UNION SELECT cve FROM feeds_distro_triage WHERE source_id = ?1
INTERSECT `+exploitedCVEsSQL+` ORDER BY cve`, sourceID)
	if err != nil {
		return nil, fmt.Errorf("feeds: distro: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("feeds: distro: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// distroKey is one stored row of a distribution feed. A Red Hat family row is one fixed version (one CVE is fixed on several build lines
// of one rpm package: module streams, a rebase inside the release, AlmaLinux's own build beside Red Hat's), so its key holds the fixed
// version; the other distributions' parsers give one row per release, package and CVE, and their key holds none (fixed "").
type distroKey struct{ distro, release, pkg, cve, fixed string }

func distroKeyOf(distro, release, pkg, cve, fixed string) distroKey {
	if distro != DistroRHEL {
		fixed = ""
	}
	return distroKey{distro, release, pkg, cve, fixed}
}

type distroVal struct {
	status, fixed, reason string
	pro, almaOwn          bool
}

// distroStored is a stored row of a distribution feed: its rowid in its table (feeds_distro_triage for DistroTriage,
// feeds_distro_fix otherwise) and its values. taken: a row of the pull has its key (kept, updated or moved to the other table).
type distroStored struct {
	id    int64
	val   distroVal
	taken bool
}

// applyDistro replaces the rows of one distribution feed with rows, writing only the difference: a row stored as the pull states it
// again is not written at all (a write, even of the same values, tells the readers that watch the tables its CVE changed, and holds
// the database writer). changed lists the CVEs whose rows differ (added, removed or changed), for the rematch of their devices; first
// is true when the feed had no row before (its first fill is the baseline: findings it closes or raises send no alert).
func applyDistro(ctx context.Context, tx *sql.Tx, sourceID string, rows []DistroFix) (changed []string, first bool, err error) {
	old := map[distroKey]distroStored{}
	var extra []distroStored // a second stored row of one key (this function never writes one): removed
	q, err := tx.QueryContext(ctx, `SELECT rowid, distro, release, package, cve, status, COALESCE(fixed_version, ''), pro, reason, alma_own FROM feeds_distro_fix WHERE source_id = ?1
UNION ALL SELECT rowid, distro, release, package, cve, '`+DistroTriage+`', '', 0, '', 0 FROM feeds_distro_triage WHERE source_id = ?1`, sourceID)
	if err != nil {
		return nil, false, fmt.Errorf("feeds: distro: %w", err)
	}
	for q.Next() {
		var k distroKey
		var s distroStored
		if err := q.Scan(&s.id, &k.distro, &k.release, &k.pkg, &k.cve, &s.val.status, &s.val.fixed, &s.val.pro, &s.val.reason, &s.val.almaOwn); err != nil {
			_ = q.Close()
			return nil, false, fmt.Errorf("feeds: distro: %w", err)
		}
		k = distroKeyOf(k.distro, k.release, k.pkg, k.cve, s.val.fixed)
		if was, ok := old[k]; ok {
			extra = append(extra, was)
		}
		old[k] = s
	}
	if err := errors.Join(q.Err(), q.Close()); err != nil {
		return nil, false, fmt.Errorf("feeds: distro: %w", err)
	}
	stmts := map[string]*sql.Stmt{} // each write prepared once, on first use: an unchanged pull prepares none
	defer func() {
		for _, st := range stmts {
			_ = st.Close()
		}
	}()
	exec := func(query string, args ...any) error {
		st := stmts[query]
		if st == nil {
			var err error
			if st, err = tx.PrepareContext(ctx, query); err != nil {
				return fmt.Errorf("feeds: distro: %w", err)
			}
			stmts[query] = st
		}
		if _, err := st.ExecContext(ctx, args...); err != nil {
			return fmt.Errorf("feeds: distro: %w", err)
		}
		return nil
	}
	remove := func(s distroStored) error {
		if s.val.status == DistroTriage {
			return exec(`DELETE FROM feeds_distro_triage WHERE rowid = ?`, s.id)
		}
		return exec(`DELETE FROM feeds_distro_fix WHERE rowid = ?`, s.id)
	}
	for _, s := range extra { // first, so no row of the pull meets it in the unique index
		if err := remove(s); err != nil {
			return nil, false, err
		}
	}
	cves := map[string]bool{}
	seen := map[distroKey]bool{}
	for _, r := range rows {
		k := distroKeyOf(r.Distro, r.Release, r.Package, r.CVE, r.Fixed)
		if seen[k] { // the parsers give one row per key; a second is dropped rather than failing the pull
			continue
		}
		seen[k] = true
		v := distroVal{r.Status, r.Fixed, r.Reason, r.Pro, r.AlmaOwn}
		if r.Status == DistroTriage { // its own table (a release rolled back never reads it): no fix, reason or channel kept
			v = distroVal{status: DistroTriage}
		}
		if was, ok := old[k]; !ok || was.val != v {
			cves[r.CVE] = true
		}
		if v.status != DistroFixed { // stored with no fixed version (NULL)
			v.fixed = ""
		}
		sk := distroKeyOf(r.Distro, r.Release, r.Package, r.CVE, v.fixed) // the key the row reads back with
		s, ok := old[sk]
		if ok && s.taken { // two rows of the pull store as one row of the unique index
			return nil, false, fmt.Errorf("feeds: distro: %s %s %s %s is stated twice", r.Distro, r.Release, r.Package, r.CVE)
		}
		inTriage := v.status == DistroTriage
		var fixed any // fixed_version
		if v.status == DistroFixed {
			fixed = v.fixed
		}
		if ok {
			s.taken = true
			old[sk] = s
			if (s.val.status == DistroTriage) == inTriage {
				if s.val == v { // stored as stated: not written
					continue
				}
				if err := exec(`UPDATE feeds_distro_fix SET status = ?, fixed_version = ?, pro = ?, reason = ?, alma_own = ? WHERE rowid = ?`,
					v.status, fixed, v.pro, v.reason, v.almaOwn, s.id); err != nil {
					return nil, false, err
				}
				continue
			}
			if err := remove(s); err != nil { // the key moves between the fix and the triage table
				return nil, false, err
			}
		}
		if inTriage {
			if err := exec(`INSERT INTO feeds_distro_triage (source_id, distro, release, package, cve) VALUES (?, ?, ?, ?, ?)`,
				sourceID, r.Distro, r.Release, r.Package, r.CVE); err != nil {
				return nil, false, err
			}
			continue
		}
		if err := exec(`INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version, pro, reason, alma_own) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sourceID, r.Distro, r.Release, r.Package, r.CVE, v.status, fixed, v.pro, v.reason, v.almaOwn); err != nil {
			return nil, false, err
		}
	}
	for k, s := range old {
		if !seen[k] {
			cves[k.cve] = true
		}
		if !s.taken {
			if err := remove(s); err != nil {
				return nil, false, err
			}
		}
	}
	for c := range cves {
		changed = append(changed, c)
	}
	slices.Sort(changed)
	return changed, len(old) == 0 && len(rows) > 0, nil
}

// exploitedCVEsSQL is the CVEs of the exploited lists the match pass reads one entry for (KevVulns: the CISA list and VulnCheck KEV,
// kevSources), the same set the entries' ranges are read for (KevAffected). Every reader of the distributions' word on those entries
// reads this set: an entry without the distribution's rows leaves the distribution's own package of the CVE with no pair at all.
const exploitedCVEsSQL = `SELECT k.cve FROM feeds_kev k WHERE ` + kevSources

// DistroFixes returns what the distributions say about the CVEs of the exploited lists (exploitedCVEsSQL), by CVE, from the
// distribution feeds that are on: a feed an admin turned off is not used, its rows stay until it is on again. A CVE on no exploited
// list is read through DistroFixesFor: the entries of the lists carry only their own CVEs' rows.
func (s *Store) DistroFixes(ctx context.Context) (map[string][]DistroFix, error) {
	return s.distroFixes(ctx, "")
}

// KevDistroFixesOf is DistroFixes for these CVEs alone.
func (s *Store) KevDistroFixesOf(ctx context.Context, cves []string) (map[string][]DistroFix, error) {
	return s.distroFixes(ctx, "", nonNil(cves)...)
}

// DistroLoading lists the distributions one of whose feeds is on but holds no row while a first pull can still come: never
// completed, not yet failed DistroGiveUpFailures times in a row, and the CISA list it waits for on the box or still coming
// (kevCanArrive). findings then keeps an Alpine CVE of the platform list, or a RHEL package's CVE, a question ("not loaded yet")
// instead of letting NVD decide; a feed that is off is not loading (its distribution falls back to NVD), and one with rows from an
// earlier good pull decides with them. Red Hat's VEX documents (redhat-vex) are not waited for, as in DistroFirstLoad: their first
// load comes in parts over several checks, and redhat-osv carries Red Hat's fixed builds.
func (s *Store) DistroLoading(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM feeds_source s WHERE s.enabled = 1 AND s.builtin = 1 AND s.id IN ('alma-osv', 'alpine-osv', 'debian-tracker', 'redhat-osv', 'ubuntu-osv', 'ubuntu-vex')
AND NOT EXISTS (SELECT 1 FROM feeds_distro_fix d WHERE d.source_id = s.id) AND s.last_success IS NULL AND s.failures < ? AND `+kevCanArrive, DistroGiveUpFailures, DistroGiveUpFailures)
	if err != nil {
		return nil, fmt.Errorf("feeds: distro loading: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("feeds: distro loading: %w", err)
		}
		out[distroOfFeed[id]] = true
	}
	return out, rows.Err()
}

// DistroKept is, per distribution ("ubuntu", "debian", "alpine", "rhel"), what the stored rows of CVEs on no CISA list entry were kept for:
// the source packages and "@release" markers of the last good pull (distroKeep), sorted, and for a distribution of two feeds (Ubuntu, RHEL) only
// what both kept. A good pull of the fixed and affected rows that stored no such row at all (the catalogue's window or the devices'
// packages were not there yet: distroPartial pulls it again once the window is ready) counts as kept for nothing, an empty list, while
// the window is ready; before that, nothing narrows. A feed that is off, has no good pull, or was given up after
// DistroGiveUpFailures failures adds nothing. findings waits for the next pull of a package the list does not hold instead of deciding
// without its rows (distroWaits); the rows of the CISA list's CVEs are kept whatever the packages.
func (s *Store) DistroKept(ctx context.Context, now time.Time) (map[string][]string, error) {
	// a pull stores no list while the catalogue's window is not ready (buildDistro) and pulls again in full once it is (distroPartial):
	// only then does "no list, no row" mean the rows were kept for nothing
	ready, err := s.hasTierCVEs(ctx, now)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT s.id, s.distro_packages, EXISTS (SELECT 1 FROM feeds_distro_fix d WHERE d.source_id = s.id
AND d.cve NOT IN (SELECT cve FROM feeds_kev WHERE list = 'cisa')) FROM feeds_source s WHERE s.enabled = 1 AND s.builtin = 1
AND s.id IN ('alma-osv', 'alpine-osv', 'debian-tracker', 'redhat-osv', 'ubuntu-osv', 'ubuntu-vex') AND s.last_success IS NOT NULL AND s.failures < ?`, DistroGiveUpFailures)
	if err != nil {
		return nil, fmt.Errorf("feeds: distro kept: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var id string
		var raw sql.NullString
		var tier bool
		if err := rows.Scan(&id, &raw, &tier); err != nil {
			return nil, fmt.Errorf("feeds: distro kept: %w", err)
		}
		kept := []string{}
		switch {
		case raw.Valid:
			if err := json.Unmarshal([]byte(raw.String), &kept); err != nil {
				continue // the CHECK keeps this from happening; unreadable narrows nothing, the next pull rewrites it
			}
			slices.Sort(kept)
		case tier || id == ubuntuVEXFeedID || !ready:
			// rows of an older pull that kept every package: nothing narrows them; Ubuntu's statements may hold no row at all, so their
			// silence never says the rows were kept for nothing
			continue
		}
		d := distroOfFeed[id]
		if prev, ok := out[d]; ok {
			kept = slices.DeleteFunc(kept, func(k string) bool { _, has := slices.BinarySearch(prev, k); return !has })
		}
		out[d] = kept
	}
	return out, rows.Err()
}

// DistroFirstLoadWindow bounds how long findings waits for a distribution's first download (DistroFirstLoad): a feed that keeps
// failing, or a pull that never finished (the process stopped mid-download, so no failure was counted), stops holding anything back.
const DistroFirstLoadWindow = 3 * time.Hour

// DistroLoad is which of a distribution's feeds still owe their first download (DistroFirstLoad): Fixed, the feed of fixed and
// affected rows (ubuntu-osv, debian-tracker, alpine-osv, redhat-osv, alma-osv); Statements, Ubuntu's "not affected" statements (ubuntu-vex).
type DistroLoad struct{ Fixed, Statements bool }

// DistroFirstLoad lists the distributions whose first download is still to come on the box: a feed of it is on, holds no row, has
// never completed a pull, has not failed DistroGiveUpFailures times in a row, the CISA list it waits for can arrive, and it was created
// less than DistroFirstLoadWindow before now (a new box pulls every distribution feed within minutes of its start). findings judges no
// package such a distribution built until then (distroWaits): its data would close what NVD's ranges or part of its data opened.
func (s *Store) DistroFirstLoad(ctx context.Context, now time.Time) (map[string]DistroLoad, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM feeds_source s WHERE s.enabled = 1 AND s.builtin = 1 AND s.id IN ('alma-osv', 'alpine-osv', 'debian-tracker', 'redhat-osv', 'ubuntu-osv', 'ubuntu-vex')
AND s.last_success IS NULL AND NOT EXISTS (SELECT 1 FROM feeds_distro_fix d WHERE d.source_id = s.id) AND s.failures < ? AND s.created_at > ? AND `+kevCanArrive,
		DistroGiveUpFailures, store.FormatTS(now.Add(-DistroFirstLoadWindow)), DistroGiveUpFailures)
	if err != nil {
		return nil, fmt.Errorf("feeds: distro first load: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]DistroLoad{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("feeds: distro first load: %w", err)
		}
		d := distroOfFeed[id]
		l := out[d]
		if id == ubuntuVEXFeedID {
			l.Statements = true
		} else {
			l.Fixed = true
		}
		out[d] = l
	}
	return out, rows.Err()
}

// DistroOn lists the distributions ("ubuntu", "debian", "rhel") whose security data decides their own packages: a feed that says which
// packages are affected or fixed (debian-tracker, ubuntu-osv; redhat-osv, alma-osv or redhat-vex for "rhel") is on and has rows or a completed
// pull, or is loading (as DistroLoading counts it). findings judges a package such a distribution built by its word alone (for "rhel":
// a fix it lists, and its silence a question); a distribution whose feeds are off, or were given up after failing, falls back to NVD's
// ranges (an rpm distribution's package then stays a question: findings never judges a backported rpm build by NVD's ranges).
// ubuntu-vex does not count: it never gives a fixed version, so with ubuntu-osv off no row could ever say an Ubuntu package is fixed.
// alpine-osv does not either: Alpine's word only ever adds to NVD's ranges (findings' fixed-only rule).
func (s *Store) DistroOn(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM feeds_source s WHERE s.enabled = 1 AND s.builtin = 1 AND s.id IN ('alma-osv', 'debian-tracker', 'redhat-osv', 'redhat-vex', 'ubuntu-osv')
AND (s.last_success IS NOT NULL OR EXISTS (SELECT 1 FROM feeds_distro_fix d WHERE d.source_id = s.id) OR s.failures < ? AND `+kevCanArrive+`)`,
		DistroGiveUpFailures, DistroGiveUpFailures)
	if err != nil {
		return nil, fmt.Errorf("feeds: distro on: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("feeds: distro on: %w", err)
		}
		out[distroOfFeed[id]] = true
	}
	return out, rows.Err()
}

// DistroFreshAge is how old the last good pull of a distribution's feed may be for its silence to decide anything (findings INV-14):
// Grype refuses to scan with a vulnerability database built more than five days ago (max-allowed-built-age, 120 h).
const DistroFreshAge = 5 * 24 * time.Hour

// distroRowFeeds are, per distribution whose silence may decide its own build (findings INV-14), the feeds that state its rows: the
// fixed and affected rows (ubuntu-osv, debian-tracker) and Ubuntu's statements, the only feed that names a triage apart from "needed"
// (ubuntu-vex: without it every needs-triage row would read as no row at all).
var distroRowFeeds = map[string][]string{DistroUbuntu: {ubuntuOSVFeedID, ubuntuVEXFeedID}, DistroDebian: {debianTrackerFeedID}}

// FreshDistro is a distribution's data DistroFresh reads as fresh: the releases every feed of it lists (sorted), the oldest time of
// those feeds' files' content, and by release the CVEs any of the feeds lists for it, whatever the package and the status.
type FreshDistro struct {
	Releases  []string
	ContentAt time.Time
	Listed    map[string]cveset.Set
	// Docs and NamesAny are for DistroRHEL only: the CVEs whose Red Hat document the box holds at its current copy and read with the
	// releases it names (vexMemory.Named), and those of them whose document names some release of Red Hat Enterprise Linux
	// (any product family, any release). Listed then holds, for each of RHELFreshReleases, the CVEs whose document names it.
	Docs, NamesAny cveset.Set
}

// RHELFreshReleases are the releases of the Red Hat family DistroFresh answers for (FreshDistro.Releases of DistroRHEL).
var RHELFreshReleases = []string{"8", "9"}

// DistroFresh is, per distribution of distroRowFeeds every feed of which is on, not given up (fewer than DistroGiveUpFailures
// failures in a row) and had a good pull less than DistroFreshAge before now, what those feeds' files list (feeds_distro_listed, as
// the last pull that parsed each file stored it: a pull answered "not modified" keeps it): the releases every one of the files lists
// (Ubuntu's 24.10 that only ubuntu-osv lists is not one), the oldest of the files' content times, and for each such release the CVEs
// any of the files lists for it, the CVEs of each file's unread entries (DistroListedEvery) included. A distribution with a feed that
// is not fresh, or whose file was never parsed since the box kept this, has no entry. findings reads the silence of only such a
// distribution's data, about a release it lists, for a CVE published before the content (findings INV-14).
func (s *Store) DistroFresh(ctx context.Context, now time.Time) (map[string]FreshDistro, error) {
	type feedState struct {
		enabled  bool
		failures int
		success  sql.NullString
		url      string
	}
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id, enabled, failures, last_success, url FROM feeds_source WHERE builtin = 1 AND id IN (?, ?, ?, ?)`,
		ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID, redhatVEXFeedID)
	if err != nil {
		return nil, fmt.Errorf("feeds: distro fresh: %w", err)
	}
	state := map[string]feedState{}
	for rows.Next() {
		var id string
		var f feedState
		if err := rows.Scan(&id, &f.enabled, &f.failures, &f.success, &f.url); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: distro fresh: %w", err)
		}
		state[id] = f
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: distro fresh: %w", err)
	}
	fresh := func(id string) bool {
		f, ok := state[id]
		if !ok || !f.enabled || f.failures >= DistroGiveUpFailures || !f.success.Valid {
			return false
		}
		t, err := parseTS(f.success.String)
		return err == nil && now.Sub(t) < DistroFreshAge
	}
	out := map[string]FreshDistro{}
next:
	for _, d := range []string{DistroUbuntu, DistroDebian} {
		feeds := distroRowFeeds[d]
		for _, id := range feeds {
			if !fresh(id) {
				continue next
			}
		}
		var fd FreshDistro
		lists := make([]map[string]listedRow, len(feeds))
		for i, id := range feeds {
			if lists[i], err = s.listedRows(ctx, id, d); err != nil {
				return nil, err
			}
			if len(lists[i]) == 0 {
				continue next // never parsed since the box kept what it lists
			}
		}
		for r := range lists[0] { // the releases every file lists
			if r != DistroListedEvery && !slices.ContainsFunc(lists, func(l map[string]listedRow) bool { _, ok := l[r]; return !ok }) {
				fd.Releases = append(fd.Releases, r)
			}
		}
		slices.Sort(fd.Releases)
		fd.Listed = make(map[string]cveset.Set, len(fd.Releases))
		for _, r := range fd.Releases {
			var sets []cveset.Set
			for _, l := range lists {
				for _, key := range []string{r, DistroListedEvery} {
					row, ok := l[key]
					if !ok {
						continue
					}
					set, err := cveset.Decode(row.cves, distroListedMaxCVEs)
					if err != nil {
						return nil, fmt.Errorf("feeds: distro fresh: what %s lists for %s: %w", d, key, err)
					}
					sets = append(sets, set)
				}
			}
			fd.Listed[r] = cveset.Union(sets...)
		}
		first := true
		for _, l := range lists {
			for _, row := range l {
				if first || row.contentAt.Before(fd.ContentAt) {
					fd.ContentAt, first = row.contentAt, false // a zero time (listedAt) stays the oldest
				}
			}
		}
		out[d] = fd
	}
	if fresh(redhatVEXFeedID) {
		fd, ok, err := s.redhatFresh(ctx, state[redhatVEXFeedID].url)
		if err != nil {
			return nil, err
		}
		if ok {
			out[DistroRHEL] = fd
		}
	}
	return out, nil
}

// redhatFresh is the Red Hat family's entry of DistroFresh, read from what the redhat-vex feed remembers of its documents (vexMemory):
// the documents held at their current copy and read with the releases they name. ok is false when the memory is of another address
// or holds none. The content time is the earlier of the list's own (the newest change its last pull read, vexMemory.ListAt) and the
// latest change among the documents held: the list says nothing newer than its newest row, and a document is held no later than its
// own change, so no CVE is judged against a moment the box had not read up to.
func (s *Store) redhatFresh(ctx context.Context, url string) (FreshDistro, bool, error) {
	mem, err := vexMemoryOf(ctx, s.db.Reader())
	if err != nil {
		return FreshDistro{}, false, err
	}
	listAt, err := time.Parse(time.RFC3339, mem.ListAt)
	if mem.URL != url || len(mem.Named) == 0 || err != nil {
		return FreshDistro{}, false, nil
	}
	fd := FreshDistro{Releases: slices.Clone(RHELFreshReleases), ContentAt: listAt, Listed: map[string]cveset.Set{}}
	var docs, namesAny []uint64
	byRelease := map[string][]uint64{}
	for c, named := range mem.Named {
		key, ok := cveset.Key(c)
		if !ok {
			continue
		}
		docs = append(docs, key)
		if len(named) > 0 {
			namesAny = append(namesAny, key)
		}
		for _, r := range named {
			byRelease[r] = append(byRelease[r], key)
		}
	}
	var latest time.Time
	for c := range mem.Named {
		if t, err := time.Parse(time.RFC3339, mem.Read[c]); err == nil && t.After(latest) {
			latest = t
		}
	}
	if latest.IsZero() {
		return FreshDistro{}, false, nil
	}
	if latest.Before(fd.ContentAt) {
		fd.ContentAt = latest
	}
	fd.Docs, fd.NamesAny = cveset.Of(docs), cveset.Of(namesAny)
	for _, r := range fd.Releases {
		fd.Listed[r] = cveset.Of(byRelease[r])
	}
	return fd, true, nil
}

// listedRow is one row of feeds_distro_listed: the encoded CVEs and the file's content time.
type listedRow struct {
	cves      []byte
	contentAt time.Time
}

// listedRows is what feed id's file lists for distribution d, by release (DistroListedEvery included): one primary-key range read.
func (s *Store) listedRows(ctx context.Context, id, d string) (map[string]listedRow, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT release, cves, content_at FROM feeds_distro_listed WHERE source_id = ? AND distro = ?`, id, d)
	if err != nil {
		return nil, fmt.Errorf("feeds: what %s lists: %w", id, err)
	}
	out := map[string]listedRow{}
	for rows.Next() {
		var r string
		var row listedRow
		var at string
		if err := rows.Scan(&r, &row.cves, &at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: what %s lists: %w", id, err)
		}
		if row.contentAt, err = parseTS(at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: what %s lists: %w", id, err)
		}
		out[r] = row
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: what %s lists: %w", id, err)
	}
	return out, nil
}

// DistroFreshStamp changes whenever DistroFresh may answer otherwise, but for the clock: with any pull, failure, on/off or change of a
// feed of distroRowFeeds (its last fetch, failures, last good pull and revision). The wiring keeps DistroFresh's answer per stamp.
func (s *Store) DistroFreshStamp(ctx context.Context) (string, error) {
	var stamp sql.NullString
	err := s.db.Reader().QueryRowContext(ctx, `SELECT group_concat(id || '=' || enabled || '/' || failures || '/' || COALESCE(last_fetch, '') || '/' ||
COALESCE(last_success, '') || '/' || rev, ',') FROM (SELECT * FROM feeds_source WHERE id IN (?, ?, ?, ?) ORDER BY id)`, ubuntuOSVFeedID, ubuntuVEXFeedID,
		debianTrackerFeedID, redhatVEXFeedID).Scan(&stamp)
	if err != nil {
		return "", fmt.Errorf("feeds: distro fresh stamp: %w", err)
	}
	return stamp.String, nil
}

// writeDistroListed replaces what feed id's file lists (feeds_distro_listed) with sets, each with the file's content time: in the
// pull's transaction, beside the feed's rows.
func writeDistroListed(ctx context.Context, tx *sql.Tx, id, distro string, sets map[string]cveset.Set, contentAt time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_distro_listed WHERE source_id = ?`, id); err != nil {
		return fmt.Errorf("feeds: what %s lists: %w", id, err)
	}
	at := store.FormatTS(contentAt)
	for _, r := range slices.Sorted(maps.Keys(sets)) {
		set := sets[r]
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_distro_listed (source_id, distro, release, cves, cve_count, content_at) VALUES (?, ?, ?, ?, ?, ?)`,
			id, distro, r, set.Encode(), set.Len(), at); err != nil {
			return fmt.Errorf("feeds: what %s lists for %s: %w", id, r, err)
		}
	}
	return nil
}

// askListingParse asks, once per start, for a pull of each row-stating distribution feed (distroRowFeeds) that is on, pulled before
// and has neither a stored listing nor validators (migration 0017 clears them on the upgrade that brings the listing): its next pull
// downloads the file in full and writes what it lists at the lane's next turn, not when the schedule comes round up to a day later.
// Without the listing the distribution's silence decides nothing (findings INV-14). A failure to read is logged: the schedule pulls it.
func (s *Service) askListingParse(ctx context.Context) {
	ids, err := s.st.listingOwed(ctx)
	if err != nil {
		s.Log.WarnContext(ctx, "reading which distribution feeds owe their listing failed", "error", err)
		return
	}
	for _, id := range ids {
		s.request(id, false)
	}
}

// listingOwed is askListingParse's feeds.
func (s *Store) listingOwed(ctx context.Context) ([]string, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM feeds_source f WHERE builtin = 1 AND enabled = 1 AND id IN (?, ?, ?)
AND last_success IS NOT NULL AND etag IS NULL AND last_modified IS NULL AND NOT EXISTS (SELECT 1 FROM feeds_distro_listed l WHERE l.source_id = f.id)
ORDER BY id`, ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID)
	if err != nil {
		return nil, fmt.Errorf("feeds: listings owed: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("feeds: listings owed: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// driftNote is the status line's sentence of a pull whose scan of what the file lists missed releases in n decoded entries (drift).
func driftNote(n int) string {
	entries := "entries name releases"
	if n == 1 {
		entries = "entry names a release"
	}
	return fmt.Sprintf("%s %s Vedette's reading of what the file lists missed, so Vedette does not take a CVE missing from this file as a fact until a pull reads it cleanly.", grouped(n), entries)
}

// contentAt is when a distribution file's content was made: its Last-Modified, else the start of its download (started); a time after
// the start (a clock ahead) reads as the start.
func contentAt(lastModified string, started time.Time) time.Time {
	if t, err := http.ParseTime(lastModified); err == nil && !t.After(started) {
		return t.UTC()
	}
	return started
}

// listedAt is the content time stored with what a file lists (l): no later than contentAt, nor than the newest date its decoded entries
// were last changed (Ubuntu's files date every entry), so a server whose clock or Last-Modified runs ahead of its content makes no CVE
// look older than the file. A dated file none of whose decoded entries reads a date, and Debian's undated file at an address other than
// its built-in one served with no Last-Modified (a mirror can serve an old copy), get the zero time: their silence rules nothing out
// (findings INV-14 reads only CVEs published before the content).
func listedAt(src sourceRow, lastModified string, started time.Time, l *distroListed) time.Time {
	at := contentAt(lastModified, started)
	switch {
	case l.dated:
		return minTime(at, l.newest) // l.newest is zero when no decoded entry reads a date
	case lastModified == "" && (src.DefaultURL == nil || src.URL != *src.DefaultURL):
		return time.Time{}
	}
	return at
}

// kevCanArrive is true while the CISA list the distribution feeds wait for (errDistroWaits) is on the box or can still come: its
// feed is on and has either rows or not yet failed DistroGiveUpFailures times in a row with none completed. A distribution feed
// that waits on a list that cannot come (turned off, blocked) records nothing, so without this it would be loading for good.
// It takes one argument: DistroGiveUpFailures.
const kevCanArrive = `(EXISTS (SELECT 1 FROM feeds_kev WHERE list = 'cisa') OR EXISTS (SELECT 1 FROM feeds_source k WHERE k.id = 'cisa-kev'
AND k.enabled = 1 AND k.last_success IS NULL AND k.failures < ?))`

// DistroGiveUpFailures is how many pulls in a row may fail, with none ever completed, before the plan stops waiting for a
// distribution feed (KEVStaleChecks: the same count of checks after which the exploited list is called stale).
const DistroGiveUpFailures = KEVStaleChecks

// DistroPlanLoading lists the distributions the plan still waits for: a feed the plan reads (alpine-osv, debian-tracker, ubuntu-osv,
// redhat-osv, alma-osv; ubuntu-vex is not read by the plan) is on, has never completed a pull and has not failed DistroGiveUpFailures
// times in a row. A pull
// that completed is loaded even if it stored no row; a feed that keeps failing is given up, so the plan falls back to "Check <distro>'s
// security updates" for its devices instead of leaving them unchecked for good.
func (s *Store) DistroPlanLoading(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM feeds_source WHERE enabled = 1 AND builtin = 1 AND id IN ('alma-osv', 'alpine-osv', 'debian-tracker', 'redhat-osv', 'ubuntu-osv')
AND last_success IS NULL AND failures < ? AND `+kevCanArrive, DistroGiveUpFailures, DistroGiveUpFailures)
	if err != nil {
		return nil, fmt.Errorf("feeds: distro plan loading: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("feeds: distro plan loading: %w", err)
		}
		out[distroOfFeed[id]] = true
	}
	return out, rows.Err()
}

// DistroFixesOf is DistroFixes of one CVE (the CVE page's platform check); nil when none.
func (s *Store) DistroFixesOf(ctx context.Context, cve string) ([]DistroFix, error) {
	out, err := s.distroFixes(ctx, cve)
	return out[cve], err
}

// DistroFixesFor is DistroFixes for these CVEs, on an exploited list or not: what the distributions say about the catalogue CVEs the
// match pass compares (fixed, not affected, or affected with no fix yet).
func (s *Store) DistroFixesFor(ctx context.Context, cves []string) (map[string][]DistroFix, error) {
	out := map[string][]DistroFix{}
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: read distro: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT d.distro, d.release, d.package, d.cve, d.status, d.fixed, d.pro, d.reason, d.alma_own
FROM (`+distroRowsSQL+`) d JOIN feeds_source s ON s.id = d.source_id WHERE s.enabled = 1
AND d.cve IN (SELECT value FROM json_each(?)) ORDER BY d.cve, d.distro, d.release, d.package, d.source_id, d.fixed`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: read distro: %w", err)
		}
		for rows.Next() {
			var f DistroFix
			if err := rows.Scan(&f.Distro, &f.Release, &f.Package, &f.CVE, &f.Status, &f.Fixed, &f.Pro, &f.Reason, &f.AlmaOwn); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: read distro: %w", err)
			}
			out[f.CVE] = append(out[f.CVE], f)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: read distro: %w", err)
		}
	}
	return out, nil
}

// DistroPackage is a source package of one release as the distributions' security data names it ("ubuntu", "24.04", "openssl").
// Release "" asks for every release of the distribution.
type DistroPackage struct{ Distro, Release, Package string }

// DistroCVEs returns the CVEs the enabled distribution feeds state anything about for these packages, whatever the status: fixed,
// not affected, affected with no fix yet (open) and being triaged. Each such statement decides the pair of an installation of the
// distribution's own build, or names why it stays undecided, so every one reaches the match pass, before or without NVD naming the
// upstream product (a CVE only the distribution lists for its package is a pair all the same). Sorted.
func (s *Store) DistroCVEs(ctx context.Context, pkgs []DistroPackage) ([]string, error) {
	cves := map[string]bool{}
	if err := s.triageCVEs(ctx, pkgs, cves); err != nil {
		return nil, err
	}
	for chunk := range slices.Chunk(pkgs, 400) {
		triples := make([][3]string, len(chunk))
		for i, p := range chunk {
			triples[i] = [3]string{p.Distro, p.Release, p.Package}
		}
		part, err := json.Marshal(triples)
		if err != nil {
			return nil, fmt.Errorf("feeds: distribution CVEs: %w", err)
		}
		got, err := stringSet(ctx, s.db.Reader(), `SELECT DISTINCT d.cve FROM json_each(?) j
JOIN feeds_distro_fix d ON d.distro = json_extract(j.value, '$[0]') AND d.package = json_extract(j.value, '$[2]')
  AND (json_extract(j.value, '$[1]') = '' OR d.release = json_extract(j.value, '$[1]'))
JOIN feeds_source s ON s.id = d.source_id WHERE s.enabled = 1`, string(part))
		if err != nil {
			return nil, err
		}
		for c := range got {
			cves[c] = true
		}
	}
	return slices.Sorted(mapsKeys(cves)), nil
}

// triageCVEs adds to cves the CVEs an enabled feed states it is still triaging for one of pkgs (feeds_distro_triage). The table has no
// index on the package, and it holds the rows of the devices' packages only, so it is read once and filtered here.
func (s *Store) triageCVEs(ctx context.Context, pkgs []DistroPackage, cves map[string]bool) error {
	if len(pkgs) == 0 {
		return nil
	}
	want := make(map[DistroPackage]bool, len(pkgs))
	for _, p := range pkgs {
		want[p] = true
	}
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT d.distro, d.release, d.package, d.cve FROM feeds_distro_triage d
JOIN feeds_source s ON s.id = d.source_id WHERE s.enabled = 1`)
	if err != nil {
		return fmt.Errorf("feeds: distribution CVEs: %w", err)
	}
	for rows.Next() {
		var p DistroPackage
		var cve string
		if err := rows.Scan(&p.Distro, &p.Release, &p.Package, &cve); err != nil {
			_ = rows.Close()
			return fmt.Errorf("feeds: distribution CVEs: %w", err)
		}
		if want[p] || want[DistroPackage{Distro: p.Distro, Package: p.Package}] { // release "" asks for every release
			cves[cve] = true
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("feeds: distribution CVEs: %w", err)
	}
	return nil
}

// DistroCVEsOf is DistroCVEs of these CVEs alone: what a reader that keeps DistroCVEs of a set of packages reads again after a write
// changed these CVEs (the kept match reach of cmd/vedette). The same rule: a fix or triage row of an enabled feed whose distribution
// and package are a package's, of its release or of any release when it asks for every one (Release ""). Sorted.
func (s *Store) DistroCVEsOf(ctx context.Context, pkgs []DistroPackage, cves []string) ([]string, error) {
	if len(pkgs) == 0 || len(cves) == 0 {
		return nil, nil
	}
	want := make(map[DistroPackage]bool, len(pkgs))
	for _, p := range pkgs {
		want[p] = true
	}
	out := map[string]bool{}
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: distribution CVEs: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT d.distro, d.release, d.package, d.cve FROM feeds_distro_fix d JOIN feeds_source s ON s.id = d.source_id
WHERE s.enabled = 1 AND d.cve IN (SELECT value FROM json_each(?1))
UNION SELECT d.distro, d.release, d.package, d.cve FROM feeds_distro_triage d JOIN feeds_source s ON s.id = d.source_id
WHERE s.enabled = 1 AND d.cve IN (SELECT value FROM json_each(?1))`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: distribution CVEs: %w", err)
		}
		for rows.Next() {
			var p DistroPackage
			var cve string
			if err := rows.Scan(&p.Distro, &p.Release, &p.Package, &cve); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: distribution CVEs: %w", err)
			}
			if want[p] || want[DistroPackage{Distro: p.Distro, Package: p.Package}] {
				out[cve] = true
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: distribution CVEs: %w", err)
		}
	}
	return slices.Sorted(mapsKeys(out)), nil
}

// distroRowsSQL is every stored word of the distribution feeds as one row shape: feeds_distro_fix's statuses this release reads, and
// feeds_distro_triage's rows as the status DistroTriage.
const distroRowsSQL = `SELECT source_id, distro, release, package, cve, status, COALESCE(fixed_version, '') AS fixed, pro, reason, alma_own FROM feeds_distro_fix
WHERE status IN ('fixed', 'not_affected', 'open')
UNION ALL SELECT source_id, distro, release, package, cve, '` + DistroTriage + `', '', 0, '', 0 FROM feeds_distro_triage`

// distroFixes reads DistroFixes, of one CVE when cve is not "".
func (s *Store) distroFixes(ctx context.Context, cve string, only ...string) (map[string][]DistroFix, error) {
	filter, args := onlyCVEs("d.cve", only)
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT d.distro, d.release, d.package, d.cve, d.status, d.fixed, d.pro, d.reason, d.alma_own
FROM (`+distroRowsSQL+`) d JOIN feeds_source s ON s.id = d.source_id WHERE s.enabled = 1 AND d.cve IN (`+exploitedCVEsSQL+`)
AND (? = '' OR d.cve = ?)`+filter+` ORDER BY d.cve, d.distro, d.release, d.package, d.source_id, d.fixed`, append([]any{cve, cve}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("feeds: read distro: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]DistroFix{}
	for rows.Next() {
		var f DistroFix
		if err := rows.Scan(&f.Distro, &f.Release, &f.Package, &f.CVE, &f.Status, &f.Fixed, &f.Pro, &f.Reason, &f.AlmaOwn); err != nil {
			return nil, fmt.Errorf("feeds: read distro: %w", err)
		}
		out[f.CVE] = append(out[f.CVE], f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("feeds: read distro: %w", err)
	}
	return out, nil
}
