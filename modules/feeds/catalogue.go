package feeds

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/versionscheme"
	"github.com/knt048/vedette/core/winrel"
)

// The vulnerability catalogue: one row per CVE (feeds_cve) with its scores (feeds_cve_metric) and affected versions
// (feeds_cve_range), whichever pull brought it. Which CVEs it holds is the retention rule (retained, pruneCatalogue), not a table.

// windowDays is the catalogue's window: every CVE published in the last windowDays days is kept.
const windowDays = 365

// The origins of a range (feeds_cve_range.origin).
const (
	OriginNVD = "nvd"
	OriginCNA = "cna" // the CNA's affected[] list of the CVE record
	OriginADP = "adp" // an Authorized Data Publisher's (CISA) list of the CVE record
)

// epssHistKeep is how many days of EPSS scores feeds_epss_hist keeps (the "rising" display compares with a week before).
const epssHistKeep = 8

// retention decides which NVD records a pull stores: those published inside the reporting window (window.go), every one while every age
// is reported, and those of the keep set (Window.keptSQL and the pins).
type retention struct {
	cutoff   time.Time
	keep     map[string]bool
	everyAge bool // every record NVD did not reject
	all      bool // every record (a load of the CVE pack, which chose them; tests that write NVD answers directly)
	// gapsOnly: only a CVE that has no NVD record yet, is on no exploited list and is not rejected is written (the load from NVD's copy
	// on GitHub never replaces a record the box asked NVD's API for).
	gapsOnly bool
	// readAt, when set, is stored as the time NVD's records were read (nvd_at) instead of now: a load of the CVE pack stamps the pack's
	// time, which says of a row that it is the pack's until a pull of the box's own replaces it (packStore, forgetPack).
	readAt time.Time
	// old admits the older records of the devices' software (the old tier, oldtier.go); set by the pull from Deps.Reach, zero admits none.
	old oldAdmit
}

// retentionOf reads the window and the keep set inside tx (one read per page: a list entry or signal stored meanwhile counts from the
// next page).
func retentionOf(ctx context.Context, tx *sql.Tx, now time.Time, pinned []string) (retention, error) {
	w, err := windowOf(ctx, tx, now)
	if err != nil {
		return retention{}, err
	}
	keep, err := stringSet(ctx, tx, w.keptSQL()+` UNION SELECT cve FROM feeds_cve_old`) // the tier's CVEs are kept: a change of one is stored
	if err != nil {
		return retention{}, err
	}
	for _, c := range pinned {
		keep[c] = true
	}
	return retention{cutoff: w.Cutoff, keep: keep, everyAge: w.EveryAge}, nil
}

func (r retention) keeps(rec NVDRecord) bool {
	return r.all || r.keep[rec.CVE] || (r.everyAge || !rec.Published.Before(r.cutoff)) && !strings.EqualFold(rec.Status, "Rejected") || r.old.nvd(rec)
}

// nvdWrite is what writeNVDRecords did.
type nvdWrite struct {
	Stored     int      // records written
	KEVChanged []string // CVEs of the exploited lists whose NVD ranges changed (findings matches them again)
	Catalogue  bool     // the NVD ranges of a CVE on no exploited list changed: findings' match pass reads them again
}

// writeNVDRecords writes the NVD records the retention rule keeps into the catalogue, each record whole: its row (dates, NVD's status,
// description), its scores and its NVD ranges replace what the catalogue had (the CVE record's own rows stay; reads prefer NVD's when
// there are any). NVD's weaknesses replace the CVE's when NVD lists any (they carry the CNA's and CISA's too); NVD's references replace
// the CVE's, for every CVE it stores, once NVD has tagged them (nvdRefs). A record NVD rejected keeps only its
// status, so the retention rule drops it unless a list, a signal or a finding holds it. A record older than the stored one (NVD's lastModified) is skipped: a pull that collected its pages over several checks
// never puts back what a later pull already replaced.
func writeNVDRecords(ctx context.Context, tx *sql.Tx, recs []NVDRecord, ret retention, now time.Time) (nvdWrite, error) {
	var out nvdWrite
	stamp := store.FormatTS(now)
	readAt := stamp
	if !ret.readAt.IsZero() {
		readAt = store.FormatTS(ret.readAt)
	}
	kev, err := stringSet(ctx, tx, `SELECT cve FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev')`)
	if err != nil {
		return out, err
	}
	storedMod, err := tx.PrepareContext(ctx, `SELECT modified FROM feeds_cve WHERE cve = ? AND modified IS NOT NULL`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = storedMod.Close() }()
	upCVE, err := tx.PrepareContext(ctx, `INSERT INTO feeds_cve (cve, published, modified, nvd_status, nvd_at, description, cwe, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cve) DO UPDATE SET published = coalesce(excluded.published, published), modified = coalesce(excluded.modified, modified), nvd_status = excluded.nvd_status, nvd_at = excluded.nvd_at,
description = excluded.description, cwe = CASE WHEN excluded.cwe = '[]' THEN cwe ELSE excluded.cwe END, updated_at = excluded.updated_at`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = upCVE.Close() }()
	delMetric, err := tx.PrepareContext(ctx, `DELETE FROM feeds_cve_metric WHERE cve = ?`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = delMetric.Close() }()
	insMetric, err := tx.PrepareContext(ctx, `INSERT INTO feeds_cve_metric (cve, source, version, score, vector) VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = insMetric.Close() }()
	delRange, err := tx.PrepareContext(ctx, `DELETE FROM feeds_cve_range WHERE cve = ? AND origin = 'nvd'`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = delRange.Close() }()
	// platforms_read 1: this reader keeps the whole "running on" condition in platforms (PlatformsMore marks what is no system)
	insRange, err := tx.PrepareContext(ctx, `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, platforms, hardware, platforms_read)
VALUES (?, 'nvd', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = insRange.Close() }()
	delRef, err := tx.PrepareContext(ctx, `DELETE FROM feeds_cve_ref WHERE cve = ?`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = delRef.Close() }()
	insRef, err := tx.PrepareContext(ctx, `INSERT INTO feeds_cve_ref (cve, url, tags, source) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return out, fmt.Errorf("feeds: catalogue: %w", err)
	}
	defer func() { _ = insRef.Close() }()
	added := map[string]bool{} // CVEs whose description gains Apple's claim in this write (appleNoteAdded)
	for i, r := range recs {
		if i%ctxEvery == 0 {
			if err := ctx.Err(); err != nil {
				return out, err
			}
		}
		rejected := strings.EqualFold(r.Status, "Rejected")
		if ret.gapsOnly {
			// the load from NVD's copy: never an exploited-list CVE (its record always comes from NVD's API), never a record that says
			// "Rejected" (that status only comes from NVD's API), and never a CVE that already has an NVD record
			if kev[r.CVE] || rejected {
				continue
			}
			var has bool
			if err := tx.QueryRowContext(ctx, `SELECT nvd_at IS NOT NULL FROM feeds_cve WHERE cve = ?`, r.CVE).Scan(&has); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return out, fmt.Errorf("feeds: catalogue: %w", err)
			} else if has {
				continue
			}
		}
		if !ret.keeps(r) {
			if !rejected {
				continue
			}
			var n int // a rejected record of a CVE the catalogue holds: its status says so, and the retention rule takes it out
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve WHERE cve = ?`, r.CVE).Scan(&n); err != nil {
				return out, fmt.Errorf("feeds: catalogue: %w", err)
			}
			if n == 0 {
				continue
			}
		}
		if !r.LastModified.IsZero() {
			var mod string
			err := storedMod.QueryRowContext(ctx, r.CVE).Scan(&mod)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return out, fmt.Errorf("feeds: catalogue: %w", err)
			}
			if t, perr := parseTS(mod); err == nil && perr == nil && r.LastModified.Before(t) {
				continue // the catalogue holds a newer record of this CVE
			}
		}
		if !kev[r.CVE] && !out.Catalogue { // a catalogue CVE's ranges: one change is enough to say so
			same, err := sameNVDRanges(ctx, tx, r)
			if err != nil {
				return out, err
			}
			out.Catalogue = !same
		}
		if kev[r.CVE] {
			same, err := sameNVDRanges(ctx, tx, r)
			if err != nil {
				return out, err
			}
			var known bool
			if err := tx.QueryRowContext(ctx, `SELECT nvd_at IS NOT NULL FROM feeds_cve WHERE cve = ?`, r.CVE).Scan(&known); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return out, fmt.Errorf("feeds: catalogue: %w", err)
			}
			if !same || !known {
				out.KEVChanged = append(out.KEVChanged, r.CVE)
			}
		}
		cwe, err := json.Marshal(append([]string{}, r.CWE...))
		if err != nil {
			return out, err
		}
		if err := appleNoteAdded(ctx, tx, r.CVE, r.Description, added); err != nil {
			return out, err
		}
		if _, err := upCVE.ExecContext(ctx, r.CVE, tsOrNull(r.Published), tsOrNull(r.LastModified), r.Status, readAt, r.Description, string(cwe), stamp); err != nil {
			return out, fmt.Errorf("feeds: catalogue %s: %w", r.CVE, err)
		}
		if !rejected && !ret.keep[r.CVE] && ret.old.outside(r.Published) && ret.old.nvd(r) { // kept only for the devices' software
			if err := touchOld(ctx, tx, r.CVE, now); err != nil {
				return out, err
			}
		}
		if _, err := delMetric.ExecContext(ctx, r.CVE); err != nil {
			return out, fmt.Errorf("feeds: catalogue %s: %w", r.CVE, err)
		}
		if _, err := delRange.ExecContext(ctx, r.CVE); err != nil {
			return out, fmt.Errorf("feeds: catalogue %s: %w", r.CVE, err)
		}
		out.Stored++
		if rejected {
			continue
		}
		for _, m := range r.Metrics {
			if _, err := insMetric.ExecContext(ctx, r.CVE, m.Source, m.Version, m.Score, m.Vector); err != nil {
				return out, fmt.Errorf("feeds: catalogue %s: %w", r.CVE, err)
			}
		}
		if r.Tagged() {
			if err := nvdRefs(ctx, delRef, insRef, r); err != nil {
				return out, err
			}
		}
		for j, a := range r.Affected {
			plats := []string{}
			if j < len(r.Platforms) && r.Platforms[j] != nil {
				plats = r.Platforms[j]
			}
			pj, err := json.Marshal(plats)
			if err != nil {
				return out, err
			}
			hw := []string{} // stored "[]" for none: the row was read by a reader that keeps NVD's hardware (NULL: written before)
			if j < len(r.Hardware) && r.Hardware[j] != nil {
				hw = r.Hardware[j]
			}
			hj, err := json.Marshal(hw)
			if err != nil {
				return out, err
			}
			part, vendor, product := cpeParts(a.CPE)
			if _, err := insRange.ExecContext(ctx, r.CVE, part, clipBytes(vendor), clipBytes(product), a.CPE,
				a.StartIncl, a.StartExcl, a.EndIncl, a.EndExcl, string(pj), string(hj)); err != nil {
				return out, fmt.Errorf("feeds: catalogue %s: %w", r.CVE, err)
			}
		}
	}
	written := make([]string, len(recs))
	for i, r := range recs {
		written[i] = r.CVE
	}
	if err := applyAppleClaims(ctx, tx, now, added, written); err != nil { // the descriptions written may carry Apple's word on exploitation
		return out, err
	}
	return out, nil
}

// nvdRefs replaces the references of r's CVE by NVD's, which NVD has tagged: one vocabulary of tags (nvdTag), source "nvd". NVD
// lists the CNA's and the ADPs' references too, with an analyst's tags; while NVD has tagged none, the CVE record's stand
// (writeRecords), and once NVD has, the record's never replace them. One rule, so the stored references do not depend on which pull
// came first.
func nvdRefs(ctx context.Context, del, ins *sql.Stmt, r NVDRecord) error {
	if _, err := del.ExecContext(ctx, r.CVE); err != nil {
		return fmt.Errorf("feeds: catalogue %s: %w", r.CVE, err)
	}
	for _, ref := range r.Refs {
		tags, err := json.Marshal(ref.Tags)
		if err != nil {
			return err
		}
		if _, err := ins.ExecContext(ctx, r.CVE, ref.URL, string(tags), RefsNVD); err != nil {
			return fmt.Errorf("feeds: catalogue %s: %w", r.CVE, err)
		}
	}
	return nil
}

// tsOrNull is t as stored, NULL for the zero time (a record always has both dates; a test's record may not).
func tsOrNull(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return store.FormatTS(t)
}

// clipBytes cuts s to at most maxVendorProduct bytes at a rune boundary (a CPE vendor or product kept in a range row).
func clipBytes(s string) string {
	n := maxVendorProduct
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// sameNVDRanges reports whether the stored NVD ranges of r's CVE are exactly r's (a CVE NVD did not change is not news).
func sameNVDRanges(ctx context.Context, tx queryer, r NVDRecord) (bool, error) {
	have, err := readRanges(ctx, tx, `WHERE r.cve = ? AND r.origin = 'nvd'`, r.CVE)
	if err != nil {
		return false, err
	}
	if len(have) != len(r.Affected) {
		return false, nil
	}
	for i, h := range have {
		hw := []string{}
		if i < len(r.Hardware) && r.Hardware[i] != nil {
			hw = r.Hardware[i]
		}
		// the hardware NVD names decides whether a device may be affected (findings keeps an affected answer on it): news too
		if !h.AffectedRow().sameSpan(r.Affected[i]) || !slices.Equal(h.Hardware, hw) { // a row written before (NULL) is one with none
			return false, nil
		}
		// so do the systems of the "running on" condition (findings rules out a row of other systems only), and a row written
		// before this reader whose condition names some: read now, it may decide
		pl := []string{}
		if i < len(r.Platforms) && r.Platforms[i] != nil {
			pl = r.Platforms[i]
		}
		if !slices.Equal(h.Platforms, pl) || len(pl) > 0 && !h.PlatformsRead {
			return false, nil
		}
	}
	return true, nil
}

// pruneCatalogue applies the retention rule: a CVE stays while it was published inside the reporting window (window.go; any day while
// every age is reported) and NVD did not reject it, or the window keeps it whatever its age (an exploited-list entry, an exploited
// signal, a public exploit dated inside the window), or a finding pins it. A pin keeps the CVE's data, so nothing ages out from under
// a finding, its history or a report; it does not put the CVE inside the window (Store.OutsideWindow). It also drops the EPSS history
// older than epssHistKeep days and of CVEs no list or signal names.
func pruneCatalogue(ctx context.Context, tx *sql.Tx, now time.Time, pinned []string) error {
	return pruneCatalogueTier(ctx, tx, now, pinned, pruneReach{})
}

// pruneCatalogueTier is pruneCatalogue with the old tier (oldtier.go): the CVEs a pass counted in the last oldReachGrace stay, and
// while no pass has counted every device since the box started nothing outside the window is dropped.
func pruneCatalogueTier(ctx context.Context, tx *sql.Tx, now time.Time, pinned []string, reach pruneReach) error {
	w, err := windowOf(ctx, tx, now)
	if err != nil {
		return err
	}
	keep, err := stringSet(ctx, tx, w.keptSQL())
	if err != nil {
		return err
	}
	kept, err := json.Marshal(append([]string{}, slices.Collect(maps.Keys(keep))...)) // what the window itself keeps, before the pins
	if err != nil {
		return fmt.Errorf("feeds: prune catalogue: %w", err)
	}
	for _, c := range pinned {
		keep[c] = true
	}
	held, err := json.Marshal(append([]string{}, slices.Collect(maps.Keys(keep))...)) // never "null": NOT IN (NULL) keeps every row
	if err != nil {
		return fmt.Errorf("feeds: prune catalogue: %w", err)
	}
	if err := pruneOldTier(ctx, tx, w, now, string(kept), reach); err != nil {
		return err
	}
	// a CVE the tier holds (reached by a pass within oldReachGrace, published within the floor) stays; while the box has not yet had a
	// pass count every device, nothing outside the window goes
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve WHERE (nvd_status = 'Rejected' OR ?1 = 0 AND ?4 = 1 AND (published IS NULL OR published < ?2))
AND cve NOT IN (SELECT value FROM json_each(?3))
AND (nvd_status = 'Rejected' OR NOT EXISTS (SELECT 1 FROM feeds_cve_old o WHERE o.cve = feeds_cve.cve AND o.last_reached >= ?5 AND feeds_cve.published >= ?6))`,
		boolInt(w.EveryAge), store.FormatTS(w.Cutoff), string(held), boolInt(!reach.tier || reach.ok),
		store.FormatTS(now.Add(-oldReachGrace)), store.FormatTS(now.AddDate(-oldFloorYears, 0, 0))); err != nil {
		return fmt.Errorf("feeds: prune catalogue: %w", err)
	}
	if err := trimOldTier(ctx, tx, string(held), reach); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_epss_hist WHERE day < ? OR cve NOT IN (SELECT cve FROM feeds_kev UNION SELECT cve FROM feeds_signal)`,
		now.UTC().AddDate(0, 0, -epssHistKeep).Format(time.DateOnly)); err != nil {
		return fmt.Errorf("feeds: prune EPSS history: %w", err)
	}
	return nil
}

// Range is one affected-versions row of the catalogue.
type Range struct {
	CVE, Origin                            string
	Part, Vendor, Product, CPE             string
	StartIncl, StartExcl, EndIncl, EndExcl string
	Fixed, VersionType                     string
	// DefaultStatus is the CVE record entry's defaultStatus of a CNA or ADP row (DefaultAffected, DefaultUnaffected, DefaultUnknown);
	// "" for NVD's rows.
	DefaultStatus string
	// Platforms are NVD's "running on" operating systems ("microsoft:windows"), ending with PlatformsMore when the condition holds
	// more; empty for none. PlatformsRead: the row was written by a reader that keeps the whole condition (feeds_cve_range.platforms_read
	// 1); a row written before may lack the condition's applications. Never for a CVE record's row.
	Platforms     []string
	PlatformsRead bool
	// Hardware is NVD's "running on" hardware ("juniper:srx300"; HardwareMany for more than the reader keeps); empty for none.
	// HardwareRead: the row was written by a reader that keeps it (feeds_cve_range.hardware not NULL); never for a CVE record's row.
	Hardware     []string
	HardwareRead bool
	// AffectedOnly and VendorList are set by the readers for matching (matchRows), never stored. VendorList: a CNA row of a product
	// whose list in the record is complete (every row says what an unlisted version is: recordComplete), so a version outside every
	// row of it is not affected. AffectedOnly: a CNA row beside NVD's rows of the CVE whose product's list is not complete: it may
	// say a version is affected (the affected answer wins when the record and NVD disagree), never that one is not.
	AffectedOnly, VendorList bool
	// VendorBranch is set by matchRows on a row kept in the vendor's notation that may open a finding (OpensOnly); never stored.
	VendorBranch bool
	// VendorCNA: the CVE record's assigner is the row's vendor (ownCNA): its list is the vendor's own word on its releases, a third
	// party's lists the build it tested. Read with the rows (feeds_cve.assigner), never stored on them; false for an ADP row and while
	// the record's assigner is not known.
	VendorCNA bool
	// wholeLine: the row ends with the line a wildcard names ("6.2.*", kept as "before 6.3"), which names no release that fixes it. Only while
	// the reader closes release lines (cverecord_lines.go).
	wholeLine bool
}

// AffectedRow is the range as the matcher's CPE entry.
func (r Range) AffectedRow() AffectedRow {
	row := AffectedRow{CPE: r.CPE, StartIncl: r.StartIncl, StartExcl: r.StartExcl, EndIncl: r.EndIncl, EndExcl: r.EndExcl,
		AffectedOnly: r.AffectedOnly || r.Lost(), VendorList: r.VendorList && !r.Lost(), Lost: r.Lost(), VendorCNA: r.VendorCNA, LineFix: r.LineFix(),
		DefaultUnaffected: r.defaultUnaffected(), VendorBranch: r.VendorBranch}
	if r.Origin == OriginNVD && len(r.Platforms) > 0 { // a record row's platforms are the record's systems or models, not NVD's environment
		row.Platforms = r.Platforms
	}
	row.PlatformsRead = r.Origin == OriginNVD && r.PlatformsRead
	if r.Origin == OriginNVD && r.HardwareRead {
		row.Hardware, row.HardwareRead = r.Hardware, true
	}
	return row
}

// defaultUnaffected says the row is a CVE record row of an entry whose defaultStatus is "unaffected" as read (AffectedRow).
func (r Range) defaultUnaffected() bool {
	return r.Origin != OriginNVD && r.DefaultStatus == DefaultUnaffected && !r.Lost()
}

// LineFix is the fixed release a CVE record states above the row's end (a lone unaffected version above every affected row of the
// entry, on the release line the rows end on: entryVersions), "" when the row's fixed release is its own excluded end or there is none.
func (r Range) LineFix() string {
	if r.Origin == OriginNVD || r.Fixed == "" || r.Fixed == r.EndExcl {
		return ""
	}
	return r.Fixed
}

const rangeCols = `r.cve, r.origin, r.part, r.vendor, r.product, r.cpe, r.start_incl, r.start_excl, r.end_incl, r.end_excl, r.fixed, r.version_type, r.default_status, r.platforms, r.hardware,
	ifnull(r.platforms_read = 1, 0), ifnull((SELECT c.assigner FROM feeds_cve c WHERE c.cve = r.cve), ''), ` + cnaOrgSQL

// cnaOrgSQL is the organization of the record's CNA (alias r: a feeds_cve_range row) from the CNA list when the list holds the CNA as a
// possible vendor, else empty (ownCNA). A list is read only while its feed is on and the list is recent: its feed's last good pull is
// less than cnaListFreshDays before the newest pull of any feed (the box's own sense of now, as its data shows it: a box that pulls
// nothing ages nothing).
const cnaOrgSQL = `ifnull((SELECT n.organization FROM feeds_cve c JOIN feeds_cna n ON n.short_name = lower(c.assigner) AND n.may_be_vendor = 1
	JOIN feeds_source s ON s.id = n.source_id AND s.enabled = 1 AND ` + cnaFreshSQL + `
	WHERE c.cve = r.cve), '')`

// cnaFreshSQL says whether feed s (alias s: a feeds_source row) had a good pull less than cnaListFreshDays before the newest pull of any
// feed: 1 or 0. cnaOrgSQL reads the CNA list only while it is; MatchChanges carries it, so the kept match entries follow it.
const cnaFreshSQL = `ifnull(s.last_success >= strftime('%Y-%m-%dT%H:%M:%fZ', (SELECT max(f.last_fetch) FROM feeds_source f), '-` + cnaListFreshDays + ` days'), 0)`

// readRanges reads stored ranges as every matcher and page sees them: through trustRow.
func readRanges(ctx context.Context, q queryer, where string, args ...any) ([]Range, error) {
	return scanRanges(ctx, q, true, where, args...)
}

// readStoredRanges reads stored ranges as they are stored, for a writer that compares them with what it would store.
func readStoredRanges(ctx context.Context, q queryer, where string, args ...any) ([]Range, error) {
	return scanRanges(ctx, q, false, where, args...)
}

func scanRanges(ctx context.Context, q queryer, trusted bool, where string, args ...any) ([]Range, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+rangeCols+` FROM feeds_cve_range r `+where+` ORDER BY r.cve, r.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("feeds: read ranges: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Range
	for rows.Next() {
		var (
			r             Range
			pl, hw        sql.NullString
			assigner, org string
		)
		if err := rows.Scan(&r.CVE, &r.Origin, &r.Part, &r.Vendor, &r.Product, &r.CPE, &r.StartIncl, &r.StartExcl, &r.EndIncl, &r.EndExcl, &r.Fixed, &r.VersionType, &r.DefaultStatus, &pl, &hw,
			&r.PlatformsRead, &assigner, &org); err != nil {
			return nil, fmt.Errorf("feeds: read ranges: %w", err)
		}
		r.Platforms = storedPlatforms(pl, r.PlatformsRead)
		r.Hardware, r.HardwareRead = storedHardware(hw)
		if trusted {
			trustRow(&r, assigner, org)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// storedPlatforms reads feeds_cve_range.platforms: NVD's "running on" operating systems, never nil. A value that does not read is none
// for a row written before the reader kept the whole condition, and PlatformsMore for one written since (read: the condition is not
// known, so no system may be ruled out by it).
func storedPlatforms(pl sql.NullString, read bool) []string {
	out := []string{}
	if pl.Valid && json.Unmarshal([]byte(pl.String), &out) != nil {
		if read {
			return []string{PlatformsMore}
		}
		return []string{}
	}
	return out
}

// storedHardware reads feeds_cve_range.hardware: NVD's "running on" hardware and whether the row's reader kept it (NULL: not read).
// A value that does not read is HardwareMany: any device may be one of it.
func storedHardware(hw sql.NullString) ([]string, bool) {
	if !hw.Valid {
		return nil, false
	}
	out := []string{}
	if json.Unmarshal([]byte(hw.String), &out) != nil {
		return []string{HardwareMany}, true
	}
	return out, true
}

// rangeOrigin is the precedence of one CVE's ranges, applied when they are read: NVD's rows when NVD gives any, else the CVE record's
// (origin cna or adp) that the generic comparison reads (Range.Generic; a row kept in a vendor's notation never counts here, its
// product's version scheme reads it: RangeSpan). It returns the rows that count.
func rangeOrigin(rows []Range) []Range {
	rows = slices.DeleteFunc(rows, func(r Range) bool { return !r.Generic() })
	if slices.ContainsFunc(rows, func(r Range) bool { return r.Origin == OriginNVD }) {
		return slices.DeleteFunc(rows, func(r Range) bool { return r.Origin != OriginNVD })
	}
	return rows
}

// matchRows is one CVE's rows as the match reads them (Ranges, RangesOf): the rows rangeOrigin gives, and, when NVD gives rows, the
// CNA's rows of the CVE record beside them, so a version either calls affected is affected (CVE JSON 5: a version takes the status
// of the entry that names it; NVD's analysis can narrow or lag the CNA's word, as an exact release where the CNA states a range, or an
// edition only NVD pins). A CNA row of a product whose list is complete (recordComplete) is the vendor's whole word on the product and
// also decides "not affected" (VendorList); any other CNA row beside NVD's only ever says "affected" (AffectedOnly). An ADP row
// beside NVD's is read only for a product neither NVD nor the CNA names (adpBeside), and only ever says "affected"; without NVD's, an ADP
// row of a product the CNA names is read on the CNA's systems (onCNASystems).
func matchRows(rows []Range) []Range {
	nvd := hasNVD(rows)
	var adp map[string]Range
	if nvd {
		adp = adpBeside(rows)
		rows = describedAside(rows)
	} else {
		rows = onCNASystems(rows)
	}
	complete := recordComplete(rows)
	var out []Range
	for _, r := range rows {
		if !r.Generic() {
			if r.OpensOnly() { // the vendor's own range of one release line: it may say "affected", never anything else
				out = append(out, r.asOpening())
			}
			continue
		}
		switch {
		case r.Origin == OriginNVD:
		case r.Origin == OriginCNA:
			r.VendorList = complete[recordKey(r)]
			r.AffectedOnly = nvd && !r.VendorList
		case nvd: // an ADP row beside NVD's: kept (adpBeside) only for a product no other origin names
			if _, ok := adp[adpID(r)]; !ok {
				continue
			}
			delete(adp, adpID(r)) // the same row from two containers is one row
			r.AffectedOnly, r.VendorList, r.VendorCNA = true, false, false
			if r.DefaultStatus == DefaultUnaffected { // an ADP's "unaffected" is no word on a version it does not list
				r.DefaultStatus = DefaultUnknown
			}
		}
		if r.Lost() { // a product an entry of which the reader could not keep: only ever "affected"
			r.AffectedOnly, r.VendorList = true, false
		}
		out = append(out, r)
	}
	return out
}

// adpBeside is the ADP rows of one CVE that count beside NVD's rows (INV-35): the generic rows of a product that no NVD row and no CNA
// row of the CVE names, under the names a device is compared by (RecordProductKey, MatchName and productid.NameKeys: a record's "Siemens" "SIMATIC
// S7-1500" and NVD's siemens:simatic_s7-1500 are one product, and so are "DIR-600" and NVD's dir-600_firmware). The rule errs toward "same":
// a false "same" drops an ADP row that a second product of the vendor would have added, a false "different" would let an ADP row open a
// version NVD or the CNA closed. A product another origin names keeps that origin's word on it: an ADP row
// of it is never read, so it cannot call affected a version NVD or the CNA states fixed or not affected. The result is keyed by
// adpID, which also collapses the same row stated by two containers.
func adpBeside(rows []Range) map[string]Range {
	named := map[string]bool{}
	nameKeys := func(r Range) []string {
		v, p := MatchName(r.Vendor, r.Product, r.Origin != OriginNVD)
		k := RecordProductKey(r.Vendor, r.Product)
		return append(productid.NameKeys(r.Vendor, r.Product), productid.Key(k.Vendor, k.Product), productid.Key(v, p))
	}
	for _, r := range rows {
		if r.Origin == OriginADP {
			continue
		}
		for _, k := range nameKeys(r) {
			named[k] = true
		}
	}
	out := map[string]Range{}
	for _, r := range rows {
		if r.Origin != OriginADP || !r.Generic() || slices.ContainsFunc(nameKeys(r), func(k string) bool { return named[k] }) {
			continue
		}
		out[adpID(r)] = r
	}
	return out
}

// onCNASystems is one CVE's record rows with each ADP row that names no system limited to the systems every CNA row of its product is
// limited to, whoever each says makes the product: the CNA knows where the flaw is, and an ADP that writes the versions anew may leave the
// system out (a flaw of a language's runtime on Linux and macOS alone would be every Windows computer's).
func onCNASystems(rows []Range) []Range {
	if !slices.ContainsFunc(rows, func(r Range) bool { return r.Origin == OriginADP && len(r.Platforms) == 0 }) {
		return rows
	}
	out := make([]Range, 0, len(rows))
	for _, r := range rows {
		if r.Origin != OriginADP || len(r.Platforms) > 0 {
			out = append(out, r)
			continue
		}
		systems, name := []string{}, productid.ListedNameOf(r.Vendor, r.Product)
		for _, c := range rows {
			if n := productid.ListedNameOf(c.Vendor, c.Product); c.Origin != OriginCNA || !n.SameProduct(&name) {
				continue
			}
			sys := recordSystem(c)
			if sys == "" { // the CNA states versions of it on any system
				systems = nil
				break
			}
			if !slices.Contains(systems, sys) {
				systems = append(systems, sys)
			}
		}
		if len(systems) == 0 {
			out = append(out, r)
		}
		for _, sys := range systems {
			r.Platforms = []string{sys}
			out = append(out, r)
		}
	}
	return out
}

// adpID identifies an ADP row by what it states, whichever container wrote it.
func adpID(r Range) string {
	return fmt.Sprintf("%q", []any{r.Part, r.Vendor, r.Product, r.CPE, r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl, r.Fixed, r.VersionType, r.Platforms})
}

// describedAside is one CVE's record rows beside NVD's: the rows read from the CNA's "X lessThan X" (Range.Described, degenerateRead)
// are set aside, and NVD's analysis decides instead of that form (Node.js's "24.12.0" lessThan "24.12.0" read as every version before
// it would call 22.x affected where NVD reads [24.0.0, 24.12.0); Elastic's "9.2.0" lessThan "9.2.0" is that one release). The other
// rows of the product in the same container are then not its whole word: each generic one is marked lost (only ever "affected"), and
// its ranges stated unaffected are dropped unless a version scheme reads them (as for a lost product, statedOfLost). rows is not changed.
func describedAside(rows []Range) []Range {
	key := func(r Range) [3]string {
		k := lostKey(r.Vendor, r.Product)
		return [3]string{r.Origin, k.Vendor, k.Product}
	}
	aside := map[[3]string]bool{}
	for _, r := range rows {
		if r.Origin != OriginNVD && r.Described() {
			aside[key(r)] = true
		}
	}
	if len(aside) == 0 {
		return rows
	}
	out := make([]Range, 0, len(rows))
	for _, r := range rows {
		switch {
		case r.Origin == OriginNVD || !aside[key(r)]:
		case r.Described() || r.Unaffected() && !SchemeProduct(r):
			continue
		case r.Generic() && !r.Lost():
			r.VersionType = LostNotation
		}
		out = append(out, r)
	}
	return out
}

// hasNVD says one CVE's rows hold an NVD row.
func hasNVD(rows []Range) bool {
	return slices.ContainsFunc(rows, func(r Range) bool { return r.Origin == OriginNVD })
}

// recordComplete says, per product of the CNA's generic rows of one CVE (recordKey), whether every row states what a version the
// record does not list is (Range.StatesUnlisted, as the rows are read: a third-party CNA's "unaffected" is read as unknown, trustRow).
func recordComplete(rows []Range) map[[3]string]bool {
	out := map[[3]string]bool{}
	for _, r := range rows {
		if r.Origin != OriginCNA || !r.Generic() {
			continue
		}
		k := recordKey(r)
		c, seen := out[k]
		out[k] = (c || !seen) && r.StatesUnlisted()
	}
	return out
}

func recordKey(r Range) [3]string { return [3]string{r.Part, r.Vendor, r.Product} }

// ProductKey names a product as the catalogue's ranges do: CPE vendor and product, lower case ("apache", "http_server").
type ProductKey struct{ Vendor, Product string }

// Ranges returns the ranges of every catalogue CVE that names one of these products, as the match reads them per CVE (matchRows: NVD's
// rows with the CNA's beside them, else the CVE record's). Sorted by CVE, then as stored.
func (s *Store) Ranges(ctx context.Context, keys []ProductKey) ([]Range, error) {
	cves, err := s.rangeCVEs(ctx, keys)
	if err != nil {
		return nil, err
	}
	want := map[ProductKey]bool{}
	for _, k := range keys {
		want[ProductKey{strings.ToLower(k.Vendor), strings.ToLower(k.Product)}] = true
	}
	var out []Range
	for chunk := range slices.Chunk(slices.Sorted(mapsKeys(cves)), 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: ranges: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?))`, string(part))
		if err != nil {
			return nil, err
		}
		for _, per := range groupByCVE(rows) {
			for _, r := range matchRows(per) {
				if want[ProductKey{r.Vendor, r.Product}] {
					out = append(out, r)
				}
			}
		}
	}
	return out, nil
}

// RangeCVEs returns, sorted, the catalogue CVEs a range of which names one of these products (Ranges' CVEs): the match reads every
// row of each (RangesOf), so a CVE carries the same rows whichever products of a scope reached it.
func (s *Store) RangeCVEs(ctx context.Context, keys []ProductKey) ([]string, error) {
	cves, err := s.rangeCVEs(ctx, keys)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(mapsKeys(cves)), nil
}

func (s *Store) rangeCVEs(ctx context.Context, keys []ProductKey) (map[string]bool, error) {
	cves := map[string]bool{}
	for chunk := range slices.Chunk(keys, 400) {
		pairs := make([][2]string, len(chunk))
		for i, k := range chunk {
			pairs[i] = [2]string{strings.ToLower(k.Vendor), strings.ToLower(k.Product)}
		}
		part, err := json.Marshal(pairs)
		if err != nil {
			return nil, fmt.Errorf("feeds: ranges: %w", err)
		}
		got, err := stringSet(ctx, s.db.Reader(), `SELECT r.cve FROM json_each(?1) j
JOIN feeds_cve_range r ON r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]')
UNION SELECT r.cve FROM json_each(?1) j
JOIN feeds_reading_range r ON r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]')`, string(part))
		if err != nil {
			return nil, err
		}
		for c := range got {
			cves[c] = true
		}
	}
	return cves, nil
}

// RangeCVEsOf is RangeCVEs (named) and SchemeCVEs (scheme) of these CVEs alone, from one read of their ranges: what a reader that keeps
// both for a set of products reads again after a write changed these CVEs (the kept match reach of cmd/vedette). A range names a key
// as there: its vendor and product are the key's, lower case. Each sorted.
func (s *Store) RangeCVEsOf(ctx context.Context, keys []ProductKey, cves []string) (named, scheme []string, err error) {
	if len(keys) == 0 || len(cves) == 0 {
		return nil, nil, nil
	}
	want := make(map[ProductKey]bool, len(keys))
	for _, k := range keys {
		want[ProductKey{strings.ToLower(k.Vendor), strings.ToLower(k.Product)}] = true
	}
	n, own := map[string]bool{}, map[string]bool{}
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, nil, fmt.Errorf("feeds: ranges: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT cve, vendor, product, origin <> 'nvd' FROM feeds_cve_range WHERE cve IN (SELECT value FROM json_each(?1))
UNION SELECT DISTINCT cve, vendor, product, 0 FROM feeds_reading_range WHERE cve IN (SELECT value FROM json_each(?1))`,
			string(part))
		if err != nil {
			return nil, nil, fmt.Errorf("feeds: ranges: %w", err)
		}
		for rows.Next() {
			var cve string
			var k ProductKey
			var vendorRow bool
			if err := rows.Scan(&cve, &k.Vendor, &k.Product, &vendorRow); err != nil {
				_ = rows.Close()
				return nil, nil, fmt.Errorf("feeds: ranges: %w", err)
			}
			if want[k] {
				n[cve] = true
				if vendorRow {
					own[cve] = true
				}
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, nil, fmt.Errorf("feeds: ranges: %w", err)
		}
	}
	return slices.Sorted(mapsKeys(n)), slices.Sorted(mapsKeys(own)), nil
}

// RangeProduct is a product a catalogue range names: a CPE's vendor and product, or, Record set, a CVE record's product key (no CPE).
type RangeProduct struct {
	Vendor, Product string
	Record          bool
}

// RangeProducts is every product a catalogue range names, each once: the match pass keeps those its devices run and reads only their
// ranges (RangeCVEs). One walk of the (vendor, product, cpe) index.
func (s *Store) RangeProducts(ctx context.Context) ([]RangeProduct, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT vendor, product, cpe = '' FROM feeds_cve_range UNION SELECT vendor, product, cpe = '' FROM feeds_reading_range`)
	if err != nil {
		return nil, fmt.Errorf("feeds: range products: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []RangeProduct
	for rows.Next() {
		var k RangeProduct
		if err := rows.Scan(&k.Vendor, &k.Product, &k.Record); err != nil {
			return nil, fmt.Errorf("feeds: range products: %w", err)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RangeProductsOf is RangeProducts of the ranges of these CVEs alone: what a reader that keeps RangeProducts adds after a write changed
// them (a product whose last range went stays with such a reader: it reaches no CVE, so the CVEs it reaches are the same).
func (s *Store) RangeProductsOf(ctx context.Context, cves []string) ([]RangeProduct, error) {
	seen := map[RangeProduct]bool{}
	var out []RangeProduct
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: range products: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT vendor, product, cpe = '' FROM feeds_cve_range WHERE cve IN (SELECT value FROM json_each(?1))
UNION SELECT vendor, product, cpe = '' FROM feeds_reading_range WHERE cve IN (SELECT value FROM json_each(?1))`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: range products: %w", err)
		}
		for rows.Next() {
			var k RangeProduct
			if err := rows.Scan(&k.Vendor, &k.Product, &k.Record); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: range products: %w", err)
			}
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: range products: %w", err)
		}
	}
	return out, nil
}

// RangeProductsLive is those of products a catalogue range still names, as RangeProducts reads them: what a reader that keeps
// RangeProducts and adds to them (RangeProductsOf) reads of products that may have lost their last range. In the given order.
func (s *Store) RangeProductsLive(ctx context.Context, products []RangeProduct) ([]RangeProduct, error) {
	var out []RangeProduct
	for chunk := range slices.Chunk(products, 400) {
		ask := make([][3]any, len(chunk))
		for i, p := range chunk {
			ask[i] = [3]any{p.Vendor, p.Product, p.Record}
		}
		part, err := json.Marshal(ask)
		if err != nil {
			return nil, fmt.Errorf("feeds: range products: %w", err)
		}
		// a record's range has no CPE (cpe = ''), any other one has one: each a seek of the (vendor, product, cpe) index
		live, err := s.db.Reader().QueryContext(ctx, `SELECT j.key FROM json_each(?) j WHERE CASE WHEN json_extract(j.value, '$[2]')
THEN EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]') AND r.cpe = '')
  OR EXISTS (SELECT 1 FROM feeds_reading_range r WHERE r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]') AND r.cpe = '')
ELSE EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]') AND r.cpe > '')
  OR EXISTS (SELECT 1 FROM feeds_reading_range r WHERE r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]') AND r.cpe > '') END
ORDER BY j.key`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: range products: %w", err)
		}
		for live.Next() {
			var i int
			if err := live.Scan(&i); err != nil {
				_ = live.Close()
				return nil, fmt.Errorf("feeds: range products: %w", err)
			}
			out = append(out, chunk[i])
		}
		if err := errors.Join(live.Err(), live.Close()); err != nil {
			return nil, fmt.Errorf("feeds: range products: %w", err)
		}
	}
	return out, nil
}

// CatalogueProduct is a product the catalogue names (CatalogueProducts): a range's vendor and product (a CPE's names, or, Record set,
// a CVE record's product key), or an exploited-list entry's own vendor and product (Kev set; Record too when no range names it), with
// how many catalogue CVEs name it and how many of those are on an exploited list.
type CatalogueProduct struct {
	Vendor, Product string
	Record          bool
	Kev             bool
	CVEs, Exploited int
}

// CatalogueProducts is every product the catalogue names, each once, with its CVE counts: the candidates the AI may choose a software
// line's product from (findings' identification), so a product no catalogue CVE names is never offered. One read of the ranges and
// one of the exploited lists.
func (s *Store) CatalogueProducts(ctx context.Context) ([]CatalogueProduct, error) {
	q := `SELECT r.vendor, r.product, r.cpe = '', count(DISTINCT r.cve), count(DISTINCT k.cve), 0 FROM feeds_cve_range r
		LEFT JOIN (SELECT DISTINCT cve FROM feeds_kev) k ON k.cve = r.cve WHERE r.vendor NOT IN ('wordpressplugin', 'wordpresstheme') GROUP BY 1, 2, 3
		UNION ALL
		SELECT vendor, product, 1, count(DISTINCT cve), count(DISTINCT cve), 1 FROM feeds_kev WHERE vendor <> '' AND product <> '' GROUP BY 1, 2`
	rows, err := s.db.Reader().QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("feeds: catalogue products: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []CatalogueProduct
	for rows.Next() {
		var p CatalogueProduct
		if err := rows.Scan(&p.Vendor, &p.Product, &p.Record, &p.CVEs, &p.Exploited, &p.Kev); err != nil {
			return nil, fmt.Errorf("feeds: catalogue products: %w", err)
		}
		out = append(out, p)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: catalogue products: %w", err)
	}
	return s.withReadingProducts(ctx, out)
}

// withReadingProducts adds to out the products of the readings in use (readingInUse): a product only a reading names is offered like
// any other, and a CVE read by AI is counted on its product once, unless a range of the CVE names the product already.
func (s *Store) withReadingProducts(ctx context.Context, out []CatalogueProduct) ([]CatalogueProduct, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT g.vendor, g.product, g.cpe = '', count(DISTINCT g.cve), count(DISTINCT k.cve)
		FROM feeds_reading_range g JOIN feeds_reading x ON x.cve = g.cve
		JOIN feeds_source s ON s.id = '`+readingsFeedID+`' AND s.enabled = 1
		LEFT JOIN (SELECT DISTINCT cve FROM feeds_kev) k ON k.cve = g.cve
		WHERE g.vendor NOT IN ('wordpressplugin', 'wordpresstheme') AND `+readingInUse+`
		AND NOT EXISTS (SELECT 1 FROM feeds_cve_range n WHERE n.cve = g.cve AND n.vendor = g.vendor AND n.product = g.product AND (n.cpe = '') = (g.cpe = ''))
		GROUP BY 1, 2, 3`)
	if err != nil {
		return nil, fmt.Errorf("feeds: catalogue products: %w", err)
	}
	defer func() { _ = rows.Close() }()
	type key struct {
		vendor, product string
		record          bool
	}
	var at map[key]int
	for rows.Next() {
		var p CatalogueProduct
		if err := rows.Scan(&p.Vendor, &p.Product, &p.Record, &p.CVEs, &p.Exploited); err != nil {
			return nil, fmt.Errorf("feeds: catalogue products: %w", err)
		}
		if at == nil {
			at = make(map[key]int, len(out))
			for i, o := range out {
				if !o.Kev {
					at[key{o.Vendor, o.Product, o.Record}] = i
				}
			}
		}
		if i, ok := at[key{p.Vendor, p.Product, p.Record}]; ok {
			out[i].CVEs, out[i].Exploited = out[i].CVEs+p.CVEs, out[i].Exploited+p.Exploited
			continue
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ExampleCVE is one catalogue CVE that names a product, chosen the same way for the same catalogue: kind "cpe" is a range's CPE names
// (NVD's rows first), "record" a CVE record's product key (a range with no CPE), "kev" an exploited-list entry's own vendor and product
// compared as productid.Key writes them (lower case, trimmed; CISA's list first). Among them one on an exploited list first, then the
// lowest id (year, then number). "" when none names it. A shared software identification carries it so the feed's aggregator can check
// the product exists in the public data.
func (s *Store) ExampleCVE(ctx context.Context, kind, vendor, product string) (string, error) {
	const order = `CAST(substr(cve, 5, 4) AS INTEGER), CAST(substr(cve, 10) AS INTEGER), cve`
	var q string
	switch kind {
	case "cpe", "record":
		op := "<>"
		if kind == "record" {
			op = "="
		}
		q = `SELECT cve FROM feeds_cve_range r WHERE vendor = ?1 AND product = ?2 AND cpe ` + op + ` ''
			ORDER BY origin <> 'nvd', NOT EXISTS (SELECT 1 FROM feeds_kev k WHERE k.cve = r.cve), ` + order + ` LIMIT 1`
	case "kev":
		q = `SELECT cve FROM feeds_kev WHERE lower(trim(vendor)) = ?1 AND lower(trim(product)) = ?2
			ORDER BY source_id <> 'cisa-kev', ` + order + ` LIMIT 1`
	default:
		return "", fmt.Errorf("feeds: example CVE: unknown kind %q", kind)
	}
	var cve string
	err := s.db.Reader().QueryRowContext(ctx, q, vendor, product).Scan(&cve)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("feeds: example CVE: %w", err)
	}
	return cve, nil
}

// MatchName is the vendor and product a range names, as the matcher compares them with a device's software: a CPE's own names; for a
// CVE record's product key (record), the product the catalogue knows by that name (core/productid ByRangeName), by its NVD name
// when it has one, else by its own normalised name; a record key the catalogue does not know stays as it is. So a record that names
// "Palo Alto Networks" "PAN-OS" reaches the device NVD's paloaltonetworks:pan-os names.
func MatchName(vendor, product string, record bool) (string, string) {
	if !record {
		return vendor, product
	}
	p, ok := productid.ByRangeName("", vendor, product)
	if !ok {
		return vendor, product
	}
	for _, c := range p.CPEs { // a record that names the product by one of its CPE names reads as that CPE ("Microsoft" "Access")
		if k := RecordProductKey(c.Vendor, c.Product); !c.Prefix && k.Vendor == vendor && k.Product == product {
			return c.Vendor, c.Product
		}
	}
	for _, c := range p.CPEs {
		if !c.Prefix && c.Vendor != "" && c.Product != "" {
			return c.Vendor, c.Product
		}
	}
	return productid.Norm(p.Vendor), productid.Norm(p.Product)
}

// RangesOf returns the ranges of these CVEs as the match reads them per CVE (matchRows), sorted by CVE, then as stored. A CVE
// the catalogue does not hold, or holds without ranges, is absent. MatchReads gives them with the rest of what a match entry reads.
func (s *Store) RangesOf(ctx context.Context, cves []string) ([]Range, error) {
	reads, err := s.MatchReads(ctx, cves)
	if err != nil {
		return nil, err
	}
	var out []Range
	for _, cve := range slices.Sorted(maps.Keys(reads)) {
		out = append(out, reads[cve].Ranges...)
	}
	return out, nil
}

// UnlistedUnaffected returns, per CVE, the products whose own CNA states in the CVE record that every version it does not list is
// unaffected, and the rows of those products' lists (MatchRead's Unlisted and Lists, unlistedUnaffected). A CVE with neither is absent.
func (s *Store) UnlistedUnaffected(ctx context.Context, cves []string) (names map[string][]string, lists map[string][]AffectedRow, err error) {
	reads, err := s.MatchReads(ctx, cves)
	if err != nil {
		return nil, nil, err
	}
	names, lists = map[string][]string{}, map[string][]AffectedRow{}
	for cve, m := range reads {
		if len(m.Unlisted) > 0 {
			names[cve] = m.Unlisted
		}
		if len(m.Lists) > 0 {
			lists[cve] = m.Lists
		}
	}
	return names, lists, nil
}

// SchemeRangesOf returns the ranges of these CVEs a product's version scheme reads (RangeScheme; MatchRead's Schemed, schemeRows), sorted
// by CVE.
func (s *Store) SchemeRangesOf(ctx context.Context, cves []string) ([]Range, error) {
	reads, err := s.MatchReads(ctx, cves)
	if err != nil {
		return nil, err
	}
	var out []Range
	for _, cve := range slices.Sorted(maps.Keys(reads)) {
		out = append(out, reads[cve].Schemed...)
	}
	return out, nil
}

// MatchRead is what a match entry reads of one CVE's ranges and record (MatchReads), every part from the same read of its rows.
type MatchRead struct {
	// Ranges are the rows the match reads (matchRows: NVD's with the CNA's beside them, else the CVE record's), as stored.
	Ranges []Range
	// Unlisted are the products whose own CNA states in the CVE record that every version it does not list is unaffected
	// (Range.UnlistedUnaffectedCPE), as the matcher's CPE names, each once (unlistedUnaffected). Findings reads it before it calls a
	// version of a release line the rows do not list undecided: the vendor's own word decides that line. Lists are every row of those
	// products' lists as the generic comparison reads them (Range.MatchRow), when a list is the product's whole word in the record: what
	// the vendor lists as affected, so that the closing gate can state every other version unaffected.
	Unlisted []string
	Lists    []AffectedRow
	// Unaffected are the ranges the vendor's own CNA states unaffected, of products the generic comparison reads (Range.UnaffectedRow):
	// a version inside one, and inside no row of the product that says "affected", is not affected by the vendor's word.
	Unaffected []AffectedRow
	// Schemed are the rows a product's version scheme reads (RangeScheme, schemeRows): the rows kept in their vendor's notation, the
	// CVE record's rows of a product that has a scheme, NVD's rows of a product NVD writes in the vendor's notation, and for a product
	// whose vendor states its releases in the description (Described) the rows the description gives.
	Schemed []Range
	// VendorUnread are the rows of the CVE record its product's own CNA wrote (Range.VendorCNA) that Ranges does not hand to the
	// generic comparison (recordSkipped, kept in the vendor's notation, or set aside beside NVD's rows: describedAside), as RecordRow
	// names them: findings reads only their products and systems, so the vendor's word on which systems a product is affected on still
	// ranks above NVD's running-on condition.
	VendorUnread []AffectedRow
	// Stamp is the CVE's record stamp (RecordStamps); "" when the catalogue does not hold the CVE.
	Stamp string
	// Reading is the CVE's record as an AI model read it, where it counts (readings.go); nil otherwise. No part of Ranges: it only
	// ever says "affected", and a caller that reads it labels what it opens.
	Reading *ReadByAI
	// Answered: NVD or the record's own fields give the CVE's versions, so no reading of it counts (readingCounts); ReadingOff: the
	// source of the readings is turned off. Findings tells a reading taken back from one that stopped counting by them.
	Answered, ReadingOff bool
}

// matchChunk is the most CVEs MatchReads and RecordStamps read at once.
const matchChunk = 500

// MatchReads returns what a match entry reads of each of these CVEs' ranges and record (MatchRead), each CVE once whatever cves
// repeats; a CVE the catalogue neither holds nor has rows of is absent. Each chunk of CVEs is read in one read transaction, its range
// rows once: every part of a CVE's read is of the same rows.
func (s *Store) MatchReads(ctx context.Context, cves []string) (map[string]MatchRead, error) {
	cves = slices.Compact(slices.Sorted(slices.Values(cves)))
	out := make(map[string]MatchRead, len(cves))
	nvdNamed := map[string]bool{}
	for _, c := range nvdNotationCPEs() {
		nvdNamed[c] = true
	}
	for chunk := range slices.Chunk(cves, matchChunk) {
		err := s.readChunk(ctx, chunk, func(ctx context.Context, q queryer, c chunkRead) error {
			var worded [][]Range // the rows of each CVE with a row of a product whose vendor may state its releases in the description
			part, err := json.Marshal(chunk)
			if err != nil {
				return err
			}
			readings, err := readingsOf(ctx, q, string(part))
			if err != nil {
				return err
			}
			off, err := stringSet(ctx, q, `SELECT id FROM feeds_source WHERE id = '`+readingsFeedID+`' AND enabled = 0`)
			if err != nil {
				return err
			}
			var described map[string]string // the descriptions of the CVEs with a reading
			if len(readings) > 0 {
				if described, err = descriptionsOf(ctx, q, slices.Sorted(mapsKeys(boolKeys(readings)))); err != nil {
					return err
				}
			}
			groups := groupByCVE(c.rows)
			stored := map[string][]Range{} // the rows of each CVE with a reading, as read (nameShared renames them in place)
			for _, per := range groups {
				if _, ok := readings[per[0].CVE]; ok {
					stored[per[0].CVE] = per
				}
			}
			if err := nameShared(ctx, q, groups); err != nil {
				return err
			}
			for _, per := range groups {
				answered := !readingCounts(per, described[per[0].CVE])
				nvd := hasNVD(per)
				unread := vendorUnread(per, nvd) // before describedAside: the vendor's rows it sets aside still name products
				if nvd {
					per = describedAside(per) // every reading below takes the CVE's rows the same way (matchRows)
				}
				m := MatchRead{Ranges: matchRows(per), Stamp: c.stamps[per[0].CVE], Answered: answered}
				m.Unlisted, m.Lists = unlistedUnaffected(per)
				for _, r := range per {
					if row, ok := r.UnaffectedRow(); ok {
						m.Unaffected = append(m.Unaffected, row)
					}
				}
				m.Schemed = schemeRows(per, nvdNamed)
				m.VendorUnread = unread
				if slices.ContainsFunc(per, func(r Range) bool { return r.Origin != OriginNVD && describedProduct(r) }) {
					worded = append(worded, per)
				}
				out[per[0].CVE] = m
			}
			for cve, stamp := range c.stamps {
				if _, ok := out[cve]; !ok {
					out[cve] = MatchRead{Stamp: stamp}
				}
			}
			if len(off) > 0 {
				for _, cve := range chunk {
					if m, ok := out[cve]; ok {
						m.ReadingOff = true
						out[cve] = m
					}
				}
			}
			for cve, rd := range readings {
				if m, ok := out[cve]; ok {
					m.Reading = readByAI(rd, stored[cve], described[cve])
					out[cve] = m
				}
			}
			if len(worded) == 0 {
				return nil
			}
			cves := make([]string, len(worded))
			for i, per := range worded {
				cves[i] = per[0].CVE
			}
			desc, err := descriptionsOf(ctx, q, cves)
			if err != nil {
				return err
			}
			for _, per := range worded {
				m := out[per[0].CVE]
				m.Schemed = describedSchemeRows(m.Schemed, per, desc[per[0].CVE])
				m.Answered = !readingCounts(per, desc[per[0].CVE]) // releases the description states answer too
				out[per[0].CVE] = m
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("feeds: match reads: %w", err)
		}
	}
	return out, nil
}

// nameShared files the CVE record's rows under a name several products of their maker share (productid.Shared) under the product the CVE's own
// words are about (productid.SharedName), in groups, each one CVE's rows: "Acme" "Acme" of "Acme Desktop App versions before 2.1 ..." is the
// desktop app, not the server of that name. NVD's rows say their product themselves; a CPE of that name in the record is only its name again.
func nameShared(ctx context.Context, q queryer, groups [][]Range) error {
	shared := func(r Range) bool { return r.Origin != OriginNVD && productid.Shared(r.Vendor, r.Product) }
	var cves []string
	for _, per := range groups {
		if slices.ContainsFunc(per, shared) {
			cves = append(cves, per[0].CVE)
		}
	}
	if len(cves) == 0 {
		return nil
	}
	texts, err := descriptionsOf(ctx, q, cves)
	if err != nil {
		return err
	}
	for _, per := range groups {
		text := texts[per[0].CVE]
		for i, r := range per {
			if text != "" && shared(r) {
				if v, p, ok := productid.SharedName(r.Vendor, r.Product, text); ok {
					per[i].Vendor, per[i].Product = v, p
					if f := strings.Split(r.CPE, ":"); len(f) == 13 {
						f[3], f[4] = v, p
						per[i].CPE = strings.Join(f, ":")
					} else { // none, or one this does not read: the row goes by its names
						per[i].CPE = ""
					}
				}
			}
		}
	}
	return nil
}

// vendorUnread is MatchRead's VendorUnread of one CVE's rows as stored: the product's own CNA's rows the generic comparison does not
// read, and beside NVD's rows (nvd) those read from its "X lessThan X" (Described), which describedAside sets aside.
func vendorUnread(rows []Range, nvd bool) []AffectedRow {
	var out []AffectedRow
	for _, r := range rows {
		if r.Origin != OriginCNA || !r.VendorCNA || r.Generic() && !recordSkipped(r) && (!nvd || !r.Described()) && !winrel.LegacyEnd(r.Product, cmp.Or(r.EndExcl, r.EndIncl)) {
			continue
		}
		if row, ok := r.RecordRow(); ok {
			out = append(out, row)
		}
	}
	return out
}

// unlistedUnaffected is MatchRead's Unlisted and Lists of one CVE's rows (by CVE, then as stored): the names of every CNA row that states
// the unlisted versions unaffected, and the rows of the products whose whole word in the record is such a list. A list is given only
// when it is the product's whole word in the record: every CNA row of the product (any entry, under any spelling that names the same
// product, MatchName) is the vendor's own, says every unlisted version is unaffected (StatesUnlisted with defaultStatus "unaffected":
// an entry with another default, or none, may list versions the others do not), is limited to no operating system, and is one the
// generic comparison reads.
func unlistedUnaffected(rows []Range) (names []string, lists []AffectedRow) {
	whole := map[[2]string]bool{} // product as the match names it -> every CNA row of the product is of a whole list
	named := make([][2]string, len(rows))
	for i, r := range rows {
		if r.Origin != OriginCNA {
			continue
		}
		v, p := MatchName(r.Vendor, r.Product, true)
		named[i] = [2]string{v, p}
		w, seen := whole[named[i]]
		whole[named[i]] = (w || !seen) && r.VendorCNA && r.StatesUnlisted() && r.DefaultStatus == DefaultUnaffected && recordSystem(r) == "" &&
			r.Generic() && !recordSkipped(r)
		if c, ok := r.UnlistedUnaffectedCPE(); ok && !slices.Contains(names, c) {
			names = append(names, c)
		}
	}
	for i, r := range rows {
		if r.Origin != OriginCNA || !whole[named[i]] {
			continue
		}
		if row, ok := r.MatchRow(); ok {
			lists = append(lists, row)
		}
	}
	return names, lists
}

// schemeRead says r is one of the rows a version scheme may read (schemeRows): a row kept in its vendor's notation (version_type LIKE
// 'vendor:%', which SQLite compares without ASCII case), a CVE record's row, or NVD's row of a product NVD writes in the vendor's
// notation (nvdNamed: nvdNotationCPEs).
func schemeRead(r Range, nvdNamed map[string]bool) bool {
	return vendorLike(r.VersionType) || r.Origin != OriginNVD || nvdNamed[r.Part+":"+r.Vendor+":"+r.Product]
}

// vendorLike is version_type LIKE 'vendor:%' (genericRowSQL's complement) as SQLite reads it: the prefix in any ASCII case.
func vendorLike(vt string) bool {
	if len(vt) < len(VendorNotation) {
		return false
	}
	for i := range len(VendorNotation) {
		c := vt[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != VendorNotation[i] {
			return false
		}
	}
	return true
}

// schemeRows is MatchRead's Schemed of one CVE's rows (by CVE, then as stored) before the description is read (describedSchemeRows): the
// rows kept in their vendor's notation (Range.Generic false), the CVE record's rows of a product that has a scheme (SchemeProduct: the
// vendor's own word, read per release train, never by the generic comparison) and NVD's rows of a product NVD writes in the vendor's
// notation, then what the record's words on ESXi say (esxiWords).
func schemeRows(rows []Range, nvdNamed map[string]bool) []Range {
	var out []Range
	for _, r := range rows {
		if schemeRead(r, nvdNamed) && (!r.Generic() || SchemeProduct(r)) {
			out = append(out, r)
		}
	}
	return esxiWords(junosFixLists(out), rows)
}

// describedSchemeRows adds to schemed, one CVE's scheme rows (schemeRows), the rows its description gives for a product whose vendor
// states its releases there (Described: describedRows; statedUnaffected for a row with a bound, once per product).
func describedSchemeRows(schemed, rows []Range, description string) []Range {
	stated := map[string]bool{} // product whose stated lines are added
	for _, r := range rows {
		if r.Origin == OriginNVD || !describedProduct(r) { // the record's rows
			continue
		}
		if recordBounded(r) {
			if k := r.Part + ":" + r.Vendor + ":" + r.Product; !stated[k] {
				stated[k] = true
				schemed = append(schemed, statedUnaffected(r, description)...)
			}
			continue
		}
		schemed = append(schemed, describedRows(r, description)...)
	}
	return schemed
}

// esxiWords applies to one CVE's scheme rows (out) what esxiLineRows says when its record states ESXi's versions in words
// (RecordTextType rows): the rows of the updates that began after the stated fixes are added, and a line the CVE's generic rows
// (NVD's, CISA's; of rows, every row of the CVE) state affected where the words say it is not keeps no row read from the words.
func esxiWords(out, rows []Range) []Range {
	if !slices.ContainsFunc(out, func(r Range) bool { return r.VersionType == RecordTextType && esxiRow(r) }) {
		return out
	}
	var named []Range
	for _, r := range rows {
		if !vendorLike(r.VersionType) && esxiRow(r) {
			named = append(named, r)
		}
	}
	add, drop := esxiLineRows(out, named)
	if len(drop) > 0 {
		out = slices.DeleteFunc(out, func(r Range) bool { return r.VersionType == RecordTextType && esxiRow(r) && drop[r.StartIncl] })
	}
	return append(out, add...)
}

// descriptionsOf is the description of each of cves.
func descriptionsOf(ctx context.Context, q queryer, cves []string) (map[string]string, error) {
	part, err := json.Marshal(cves)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	err = scanStrings(ctx, q, 2, func(v []string) { out[v[0]] = v[1] }, `SELECT cve, description FROM feeds_cve WHERE cve IN (SELECT value FROM json_each(?))`, string(part))
	if err != nil {
		return nil, fmt.Errorf("read descriptions: %w", err)
	}
	return out, nil
}

// SchemeCVEs returns the CVEs whose CVE record rows (origin cna or adp) name one of these products: a CVE a vendor states in its own
// notation reaches the match pass before NVD analyses it (Ranges returns only the rows the generic comparison reads). Sorted.
func (s *Store) SchemeCVEs(ctx context.Context, keys []ProductKey) ([]string, error) {
	cves := map[string]bool{}
	for chunk := range slices.Chunk(keys, 400) {
		pairs := make([][2]string, len(chunk))
		for i, k := range chunk {
			pairs[i] = [2]string{strings.ToLower(k.Vendor), strings.ToLower(k.Product)}
		}
		part, err := json.Marshal(pairs)
		if err != nil {
			return nil, fmt.Errorf("feeds: scheme CVEs: %w", err)
		}
		got, err := stringSet(ctx, s.db.Reader(), `SELECT DISTINCT r.cve FROM json_each(?) j
JOIN feeds_cve_range r ON r.vendor = json_extract(j.value, '$[0]') AND r.product = json_extract(j.value, '$[1]') WHERE r.origin <> 'nvd'`, string(part))
		if err != nil {
			return nil, err
		}
		for c := range got {
			cves[c] = true
		}
	}
	return slices.Sorted(mapsKeys(cves)), nil
}

// SchemeProduct says the range names a product whose versions the product catalogue declares a version scheme for (core/productid
// ByRangeName, field "scheme"): its CVE record rows are read through that scheme only (RangeScheme).
func SchemeProduct(r Range) bool {
	p, ok := productid.ByRangeName(r.Part, r.Vendor, r.Product)
	return ok && p.Scheme != ""
}

// describedProduct says r names a product whose vendor may state its fixed releases in a record's description (versionscheme
// Described: Synology's DSM).
func describedProduct(r Range) bool {
	p, ok := productid.ByRangeName(r.Part, r.Vendor, r.Product)
	if !ok || p.Scheme == "" {
		return false
	}
	s, ok := versionscheme.Lookup(p.Scheme)
	return ok && s.Described
}

// nvdNotationCPEs is "part:vendor:product" of every NVD name of a product whose scheme NVD writes in the vendor's notation
// (versionscheme NVDNotation: DSM's "7.2.1-69057-6"): NVD's rows of these products are read in the scheme too (SchemeRangesOf), beside
// the generic comparison.
var nvdNotationCPEs = sync.OnceValue(func() []string {
	out := []string{}
	for _, p := range productid.Products() {
		if s, ok := versionscheme.Lookup(p.Scheme); !ok || !s.NVDNotation {
			continue
		}
		for _, c := range p.CPEs {
			if !c.Prefix {
				out = append(out, c.Base())
			}
		}
	}
	return out
})

// recordSkipped says a CVE record row is left out of the generic comparison's views (MatchRow, KEVRecordRows): its product has a
// version scheme that reads it (a row with a bound: one without says no version a scheme could place, recordBounded), or its vendor is
// one whose versions findings compares with rules of its own (recordSkipVendors).
func recordSkipped(r Range) bool {
	return r.Origin != OriginNVD && (recordSkipVendors[r.Vendor] && !windowsReleaseRow(r) || SchemeProduct(r) && recordBounded(r))
}

// windowsReleaseRow says a record row names a Windows release by its NVD name (windowsRelease: Microsoft's "Windows 11 Version 26H2" is
// o:microsoft:windows_11_26h2): its builds are written as NVD writes the release's, and findings reads them with its Windows rules as it
// reads NVD's, so the row is read although its vendor is one of recordSkipVendors.
func windowsReleaseRow(r Range) bool {
	if r.Part != "o" || r.Vendor != "microsoft" {
		return false
	}
	_, ok := winrel.ByProduct(r.Product)
	return ok || winrel.LegacyEnd(r.Product, cmp.Or(r.EndExcl, r.EndIncl))
}

// recordBounded says a CVE record row states a version: a bound or a fixed release. A row of a product with no version at all (Synology's
// records name "DiskStation Manager (DSM)" with only "affected") is no range a scheme can read: the generic comparison keeps it, and it
// asks for the version as before.
func recordBounded(r Range) bool {
	return r.StartIncl != "" || r.StartExcl != "" || r.EndIncl != "" || r.EndExcl != "" || r.Fixed != ""
}

// MatchRow is the range as the matcher's CPE entry: NVD's and a record's CPE as stated, a record's product without a CPE as
// "cpe:2.3:*:<vendor>:<product>:…" of the name the catalogue knows it by (MatchName, kevRecordRow). ok is false for a record row the
// generic comparison does not read (recordSkipped: a product with a version scheme, a vendor whose versions findings compares with
// rules of its own).
func (r Range) MatchRow() (AffectedRow, bool) {
	if recordSkipped(r) {
		return AffectedRow{}, false
	}
	return r.RecordRow()
}

// RecordRow is MatchRow of any row, recordSkipped's included: the names and the system of a row the generic comparison does not read,
// for findings to know which products the record speaks for (the product's own CNA's word ranks above NVD's running-on condition). ok
// is false for a record row with no product.
func (r Range) RecordRow() (AffectedRow, bool) {
	if r.CPE == "" {
		if r.Vendor == "" || r.Product == "" {
			return AffectedRow{}, false
		}
		v, p := MatchName(r.Vendor, r.Product, true)
		return kevRecordRow(r, cpeEscape(v), cpeEscape(p)), true
	}
	row := r.AffectedRow()
	if recordEvery(r) {
		row.StartIncl = "0"
	}
	if sys := recordSystem(r); sys != "" { // a record row limited to one operating system: its target_sw, as in kevRecordRow
		if f := strings.Split(row.CPE, ":"); len(f) == 13 && f[10] == "*" {
			f[10] = sys
			row.CPE = strings.Join(f, ":")
		}
	}
	return row, true
}

// ownStatement says a CVE record row is the vendor's own word: its CNA's, the CNA being the row's vendor (Range.VendorCNA, as trustRow
// reads it). Only such a row's range stated unaffected is read (StatementScheme, UnaffectedRow).
func (r Range) ownStatement() bool { return r.Origin == OriginCNA && r.VendorCNA }

// UnaffectedRow is a range the vendor states unaffected (UnaffectedNotation) as the generic comparison reads it, named as MatchRow names
// a record row: the record's word that the versions inside it do not have the flaw. ok is false for any other row, a third party's (only
// the vendor's own CNA: ownStatement), a row limited to some models or systems (its word is about those), and a product whose version
// scheme reads it instead (StatementScheme) or whose versions findings compares with rules of its own (recordSkipped).
func (r Range) UnaffectedRow() (AffectedRow, bool) {
	if !r.Unaffected() || !r.ownStatement() || len(r.Platforms) > 0 || SchemeProduct(r) {
		return AffectedRow{}, false
	}
	g := r
	g.VersionType, g.DefaultStatus, g.Fixed = "", DefaultUnknown, "" // read as a plain range of versions
	row, ok := g.MatchRow()
	if !ok {
		return AffectedRow{}, false
	}
	row.AffectedOnly, row.VendorList, row.DefaultUnaffected, row.LineFix, row.VendorCNA = false, false, false, "", true
	return row, true
}

// UnlistedUnaffectedCPE is the product of a CVE record row whose own CNA states every version the record does not list unaffected (CVE
// JSON 5 defaultStatus "unaffected" from the product's own CNA, as trustRow reads it: a third party's is unknown), as the matcher's CPE
// name of the product ("cpe:2.3:*:<vendor>:<product>:*:…", the names MatchRow gives a record row). ok is false for any other row, a
// lost row and a row limited to one operating system (its word is about that system's builds only).
func (r Range) UnlistedUnaffectedCPE() (string, bool) {
	if r.Origin != OriginCNA || !r.VendorCNA || r.DefaultStatus != DefaultUnaffected || r.Lost() || r.Vendor == "" || r.Product == "" || recordSystem(r) != "" {
		return "", false
	}
	v, p := MatchName(r.Vendor, r.Product, true)
	return "cpe:2.3:*:" + cpeEscape(v) + ":" + cpeEscape(p) + ":*:*:*:*:*:*:*:*", true
}

// recordEvery says a row is the CNA's statement that every version of the product is affected: a row without a bound (entryRows) of
// an entry whose defaultStatus is affected, the schema's way to say it. The matcher reads it from version 0 with no end: a version, so
// the row decides instead of reading as a list that names no version (NVD's version-less rows). A version word alone ("all", "All
// versions") without defaultStatus is no such statement: records converted from the older format write it for "the versions before the
// fix" (Red Hat's polkit record of CVE-2021-4034, fixed in 0.120), so it stays a row that names no version. Nor does the row of a
// product with a version scheme: its scheme reads the vendor's word (Synology's records say "affected" with no version and name the
// fixed releases in the description: describedRows).
func recordEvery(r Range) bool {
	return r.Origin == OriginCNA && r.Generic() && !recordBounded(r) && r.DefaultStatus == DefaultAffected && !SchemeProduct(r)
}

// groupByCVE splits rows sorted by CVE into one slice per CVE.
func groupByCVE(rows []Range) [][]Range {
	var out [][]Range
	for i := 0; i < len(rows); {
		j := i + 1
		for j < len(rows) && rows[j].CVE == rows[i].CVE {
			j++
		}
		out = append(out, rows[i:j:j])
		i = j
	}
	return out
}

func mapsKeys(m map[string]bool) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// Signal is one feeds_signal row: why a CVE is urgent, from which source, since when.
type Signal struct {
	CVE, Kind, Source             string
	FirstSeen, StoredAt, LastSeen time.Time
	Qualifies                     bool
	URL                           string
	Detail                        json.RawMessage // small, for display; nil when none
}

// Signals returns the signal rows of these CVEs, each CVE's sorted by first sighting.
func (s *Store) Signals(ctx context.Context, cves []string) (map[string][]Signal, error) {
	out := map[string][]Signal{}
	for chunk := range slices.Chunk(cves, 500) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: signals: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT cve, kind, source, first_seen, stored_at, `+signalLastSeenSQL+`, qualifies, url, detail FROM feeds_signal
WHERE cve IN (SELECT value FROM json_each(?)) ORDER BY cve, first_seen, kind, source`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: signals: %w", err)
		}
		for rows.Next() {
			var (
				g          Signal
				fs, sa, ls string
				detail     sql.NullString
			)
			if err := rows.Scan(&g.CVE, &g.Kind, &g.Source, &fs, &sa, &ls, &g.Qualifies, &g.URL, &detail); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: signals: %w", err)
			}
			var e1, e2, e3 error
			g.FirstSeen, e1 = parseTS(fs)
			g.StoredAt, e2 = parseTS(sa)
			g.LastSeen, e3 = parseTS(ls)
			if err := errors.Join(e1, e2, e3); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: signals: %w", err)
			}
			if detail.Valid {
				g.Detail = json.RawMessage(detail.String)
			}
			out[g.CVE] = append(out[g.CVE], g)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: signals: %w", err)
		}
	}
	return out, nil
}

// CatalogueEntry is one CVE of the catalogue as the matcher and the pages read it.
type CatalogueEntry struct {
	CVE                 string
	Published, Modified *time.Time
	NVDStatus           string     // "" until NVD answered
	NVDAt, RecordAt     *time.Time // when NVD answered, when the CVE record was read; nil: never
	Title, Description  string
	CVSS                *CVSS // PickCVSS of the stored scores; nil when none
	Severity            string
	EPSS, Percentile    *float64
	// RangesFrom is the origin of the ranges that count (rangeOrigin): OriginNVD, OriginCNA, OriginADP, or "" when none;
	// RangesComplete says, for the CVE record's rows, whether they make a complete list: every row's entry says
	// affected or unaffected for the versions it does not list.
	RangesFrom     string
	RangesComplete bool
}

// rangesComplete sets RangesComplete of the entries whose ranges are the CVE record's: every generic row of the record says affected or
// unaffected for the versions it does not list, as the rows are read (trustRow: a third party's "unaffected" is unknown).
func (s *Store) rangesComplete(ctx context.Context, out map[string]CatalogueEntry) error {
	var cves []string
	for c, e := range out {
		if e.RangesFrom != "" && e.RangesFrom != OriginNVD {
			cves = append(cves, c)
		}
	}
	slices.Sort(cves)
	for chunk := range slices.Chunk(cves, 500) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return fmt.Errorf("feeds: catalogue: %w", err)
		}
		rows, err := readRanges(ctx, s.db.Reader(), `WHERE r.cve IN (SELECT value FROM json_each(?)) AND r.origin <> 'nvd' AND `+genericRowSQL, string(part))
		if err != nil {
			return err
		}
		open := map[string]bool{}
		for _, r := range rows {
			if !r.StatesUnlisted() { // as recordComplete reads them: a lost row, or a third party's unaffected (trustRow), leaves it open
				open[r.CVE] = true
			}
		}
		for _, c := range chunk {
			e := out[c]
			e.RangesComplete = !open[c]
			out[c] = e
		}
	}
	return nil
}

// Catalogue returns the catalogue entries of these CVEs; a CVE the catalogue does not hold is absent.
func (s *Store) Catalogue(ctx context.Context, cves []string) (map[string]CatalogueEntry, error) {
	out := map[string]CatalogueEntry{}
	db := s.db.Reader()
	for chunk := range slices.Chunk(cves, 500) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: catalogue: %w", err)
		}
		rows, err := db.QueryContext(ctx, `SELECT c.cve, c.published, c.modified, c.nvd_status, c.nvd_at, c.record_at, c.title, c.description, e.epss, e.percentile,
(SELECT CASE WHEN EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = c.cve AND r.origin = 'nvd') THEN 'nvd'
             ELSE (SELECT min(r.origin) FROM feeds_cve_range r WHERE r.cve = c.cve AND `+genericRowSQL+`) END)
FROM feeds_cve c LEFT JOIN feeds_epss e ON e.cve = c.cve WHERE c.cve IN (SELECT value FROM json_each(?))`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: catalogue: %w", err)
		}
		for rows.Next() {
			var (
				e                                 CatalogueEntry
				pub, mod, status, nvdAt, recordAt sql.NullString
				origin                            sql.NullString
			)
			if err := rows.Scan(&e.CVE, &pub, &mod, &status, &nvdAt, &recordAt, &e.Title, &e.Description, &e.EPSS, &e.Percentile, &origin); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: catalogue: %w", err)
			}
			e.Published, e.Modified, e.NVDAt, e.RecordAt = optTime(pub), optTime(mod), optTime(nvdAt), optTime(recordAt)
			e.NVDStatus, e.RangesFrom = status.String, origin.String
			out[e.CVE] = e
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: catalogue: %w", err)
		}
	}
	if err := s.rangesComplete(ctx, out); err != nil {
		return nil, err
	}
	scores, err := s.metricsOf(ctx, slices.Collect(mapsKeys(boolKeys(out))))
	if err != nil {
		return nil, err
	}
	for cve, ms := range scores {
		if c, ok := PickCVSS(ms); ok {
			e := out[cve]
			e.CVSS, e.Severity = &c, Severity(c.Score, c.Version)
			out[cve] = e
		}
	}
	return out, nil
}

func boolKeys[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

func optTime(s sql.NullString) *time.Time {
	if !s.Valid {
		return nil
	}
	t, err := parseTS(s.String)
	if err != nil {
		return nil
	}
	return &t
}

// metricsOf reads the stored scores of these CVEs.
func (s *Store) metricsOf(ctx context.Context, cves []string) (map[string][]Metric, error) {
	out := map[string][]Metric{}
	for chunk := range slices.Chunk(cves, 500) {
		part, err := json.Marshal(chunk) // one parameter: the CVEs as a JSON array (json_each), no SQL built from strings
		if err != nil {
			return nil, fmt.Errorf("feeds: cvss: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT cve, source, version, score, vector FROM feeds_cve_metric WHERE cve IN (SELECT value FROM json_each(?))`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: cvss: %w", err)
		}
		for rows.Next() {
			var cve string
			var m Metric
			if err := rows.Scan(&cve, &m.Source, &m.Version, &m.Score, &m.Vector); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: cvss: %w", err)
			}
			out[cve] = append(out[cve], m)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: cvss: %w", err)
		}
	}
	return out, nil
}

// CVSSOf returns the CVSS base score of each of these CVEs that has one (PickCVSS of the catalogue's scores), with its version, source
// and vector. A CVE without a score is absent: the pages say "No CVSS score", never 0. The source is "nvd" or "cna" as the findings
// API names it: CISA's ADP, another scorer than NVD, reads as "cna" there.
func (s *Store) CVSSOf(ctx context.Context, cves []string) (map[string]CVSS, error) {
	scores, err := s.metricsOf(ctx, cves)
	if err != nil {
		return nil, err
	}
	out := make(map[string]CVSS, len(scores))
	for cve, ms := range scores {
		if c, ok := PickCVSS(ms); ok {
			if c.Source == MetricADP {
				c.Source = MetricCNA
			}
			out[cve] = c
		}
	}
	return out, nil
}

// kevADPRows are, of the exploited lists' CVEs that have NVD rows, the ADP rows that count beside them (matchRows, adpBeside): the
// products only a third party's container names, as the matcher's entries and only ever saying "affected".
func kevADPRows(ctx context.Context, q queryer, only ...string) (map[string][]AffectedRow, error) {
	listed, args := kevCVEs("r.cve", only)
	few, fewArgs := onlyCVEs("cve", only) // else every row of the catalogue is read for the ADP ones
	rows, err := readRanges(ctx, q, `WHERE `+listed+` AND r.cve IN (SELECT cve FROM feeds_cve_range WHERE origin = 'adp'`+few+`)`, append(args, fewArgs...)...)
	if err != nil {
		return nil, err
	}
	out := map[string][]AffectedRow{}
	for _, per := range groupByCVE(rows) {
		if !hasNVD(per) {
			continue
		}
		var adp []Range
		for _, r := range matchRows(per) {
			if r.Origin == OriginADP && r.AffectedOnly && r.Generic() {
				adp = append(adp, r)
			}
		}
		cut := CutCatchAll(adp)
		for i, r := range cut {
			if callsAFixAffected(i, cut) { // a ladder of trains each "before its own fix": read alone, a row calls another train's fix affected
				continue
			}
			if row, ok := r.MatchRow(); ok {
				row.AffectedOnly, row.VendorList, row.ADPRow = true, false, true
				out[r.CVE] = append(out[r.CVE], row)
			}
		}
	}
	return out, nil
}

// KevAffected returns the affected entries of the exploited lists' CVEs, for findings: NVD's with the CNA's CVE record rows for the
// product the list's entry names beside them (matchRows' rule), else the record's alone (kevRecordView; RangesFromCVEOrg names those). A CVE NVD has not answered for and the record gave nothing for is absent; one NVD
// answered for without a vulnerable entry is present with an empty list.
func (s *Store) KevAffected(ctx context.Context) (map[string][]AffectedRow, error) {
	return kevAffected(ctx, s.db.Reader())
}

// KevAffectedOf is KevAffected for these CVEs alone (a reader of a few CVEs: their entries are those of the whole list's read).
func (s *Store) KevAffectedOf(ctx context.Context, cves []string) (map[string][]AffectedRow, error) {
	return kevAffected(ctx, s.db.Reader(), nonNil(cves)...)
}

func kevAffected(ctx context.Context, db queryer, only ...string) (map[string][]AffectedRow, error) {
	listed, args := kevCVEs("r.cve", only)
	rows, err := readRanges(ctx, db, `WHERE r.origin = 'nvd' AND `+listed, args...)
	if err != nil {
		return nil, err
	}
	out := map[string][]AffectedRow{}
	for _, r := range rows {
		out[r.CVE] = append(out[r.CVE], r.AffectedRow())
	}
	fromRecord, _, nvd, err := kevRecordView(ctx, db, only...)
	if err != nil {
		return nil, err
	}
	for cve, rs := range fromRecord {
		if !nvd[cve] {
			out[cve] = rs
			continue
		}
		for _, r := range rs { // beside NVD's rows (matchRows' rule)
			r.AffectedOnly = !r.VendorList
			out[cve] = append(out[cve], r)
		}
	}
	adpRows, err := kevADPRows(ctx, db, only...)
	if err != nil {
		return nil, err
	}
	for cve, rs := range adpRows {
		out[cve] = append(out[cve], rs...)
	}
	slugRows, _, err := kevSlugView(ctx, db, only...) // the plugins and themes the record names by folder (cverecord_wp.go)
	if err != nil {
		return nil, err
	}
	for cve, rs := range slugRows {
		out[cve] = append(out[cve], rs...)
	}
	listed, args = kevCVEs("c.cve", only)
	answered, err := stringSet(ctx, db, `SELECT c.cve FROM feeds_cve c WHERE c.nvd_at IS NOT NULL AND c.nvd_status <> 'Rejected' AND `+listed, args...)
	if err != nil {
		return nil, err
	}
	for cve := range answered {
		if _, ok := out[cve]; !ok {
			out[cve] = []AffectedRow{}
		}
	}
	return out, nil
}

// onlyCVEs is the condition and argument that limit a read to these CVEs ("AND col IN (...)", one JSON array parameter); nil: every
// CVE, no condition.
func onlyCVEs(col string, only []string) (string, []any) {
	if only == nil {
		return "", nil
	}
	b, _ := json.Marshal(only) // a []string always encodes
	return ` AND ` + col + ` IN (SELECT value FROM json_each(?))`, []any{string(b)}
}

// kevCVEs is the condition, with its argument, that col names a CVE of the exploited lists, and one of only unless it is nil: the few are
// looked up in the lists then ("+": by their CVE, never by the source, which names every entry).
func kevCVEs(col string, only []string) (string, []any) {
	if only == nil {
		return col + ` IN (SELECT cve FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev'))`, nil
	}
	few, args := onlyCVEs("cve", only)
	return col + ` IN (SELECT cve FROM feeds_kev WHERE +source_id IN ('cisa-kev', 'vulncheck-kev')` + few + `)`, args
}

// nonNil turns no CVEs into an empty list: a read of these CVEs alone with none reads none, never every CVE.
func nonNil(cves []string) []string {
	if cves == nil {
		return []string{}
	}
	return cves
}

// The sources RangesFromCVEOrg names, as findings reads them.
const (
	rangesCVEOrg        = "cve.org"
	rangesCVEOrgPartial = "cve.org-partial"
)

// RangesFromCVEOrg returns the exploited-list CVEs whose affected versions (KevAffected) come from the CNA's CVE record, not from NVD,
// with their source as findings names it: "cve.org" (a complete list: every row says affected or unaffected) or "cve.org-partial"
// (findings may raise a match on it, never close one). kevRecordView decides both.
func (s *Store) RangesFromCVEOrg(ctx context.Context) (map[string]string, error) {
	return rangesFromCVEOrg(ctx, s.db.Reader())
}

// RangesFromCVEOrgOf is RangesFromCVEOrg for these CVEs alone.
func (s *Store) RangesFromCVEOrgOf(ctx context.Context, cves []string) (map[string]string, error) {
	return rangesFromCVEOrg(ctx, s.db.Reader(), nonNil(cves)...)
}

func rangesFromCVEOrg(ctx context.Context, db queryer, only ...string) (map[string]string, error) {
	_, src, nvd, err := kevRecordView(ctx, db, only...)
	for cve := range nvd {
		delete(src, cve) // NVD's rows lead: the record's are read beside them
	}
	if err != nil {
		return src, err
	}
	slugRows, slugNVD, err := kevSlugView(ctx, db, only...)
	for cve := range slugRows {
		if _, has := src[cve]; !has && !nvd[cve] && !slugNVD[cve] {
			src[cve] = rangesCVEOrgPartial // a third party's folder rows: findings may raise a match on them, never close one
		}
	}
	return src, err
}

// matchStampFeeds are the feeds whose pulls may change what the match pass reads: the exploited lists, the catalogue's records, the
// CVE Program's CNA list (whose word a record's rows carry: trustRow), the distributions' data, EPSS, the scan templates, the
// public-exploit indexes and the vendors' exploitation claims (their signals change no match yet, but the urgency read of the
// findings keys on the same stamp).
const matchStampFeeds = `'alma-osv', 'alpine-osv', 'cisa-kev', 'cisco-psirt', 'cve-cna-list', 'cve-org', 'debian-tracker', 'epss-all', 'exploit-db', 'fortinet-psirt', 'metasploit',
'msrc', 'nuclei-templates', 'nvd-kev', 'nvd-recent', 'poc-in-github', 'redhat-osv', 'redhat-vex', 'ubuntu-osv', 'ubuntu-vex', 'vulncheck-kev'`

// MatchStamp changes whenever what KevVulns, KevAffected and DistroFixes return may have changed: the last pull time and
// rev (turned on or off) of the feeds that write them (each written in the pull's own transaction), and the count and newest change
// of the exploited-list entries and of their catalogue rows; and the loads from the CVE pack, which are no feed's pull. findings (through cmd/vedette) keeps one read of the list per stamp,
// instead of reading the ranges once per device.
func (s *Store) MatchStamp(ctx context.Context) (string, error) {
	var stamp sql.NullString
	err := s.db.Reader().QueryRowContext(ctx, `SELECT (SELECT group_concat(id || '=' || COALESCE(last_fetch, '') || '/' || rev, ',') FROM
(SELECT id, last_fetch, rev FROM feeds_source WHERE id IN (`+matchStampFeeds+`) ORDER BY id))
|| ';' || (SELECT count(*) || '/' || COALESCE(max(updated_at), '') FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev'))
|| ';' || (SELECT count(*) || '/' || COALESCE(max(c.updated_at), '') FROM feeds_cve c WHERE c.cve IN (SELECT cve FROM feeds_kev))
|| ';' || COALESCE((SELECT group_concat(url || '/' || win_from || '/' || win_to, ',') FROM (SELECT url, win_from, win_to FROM feeds_nvd_cursor
WHERE selector IN ('`+selectorPack+`', '`+selectorPackOlder+`', '`+selectorPackNVD+`', '`+selectorPackBad+`') AND mode = 'done' ORDER BY selector)), '')`).Scan(&stamp)
	if err != nil {
		return "", fmt.Errorf("feeds: match stamp: %w", err)
	}
	return stamp.String, nil
}

// PullStamp changes with every committed write of this package to its database (writeDB: a page of a pull, a batch of records, the
// signals of intrusion alerts, a pull's outcome, a person's change of a feed) and with every pull or on/off of any feed as stored (its
// last pull time and rev), which a restart keeps. Wider than MatchStamp, which only follows the exploited list: cmd/vedette reads the
// distributions' state again when it moved, and tells by it that a pull is over (the warm-reads job). What is kept per CVE follows
// MatchChanges.
func (s *Store) PullStamp(ctx context.Context) (string, error) {
	var stamp sql.NullString
	err := s.db.Reader().QueryRowContext(ctx, `SELECT group_concat(id || '=' || COALESCE(last_fetch, '') || '/' || rev, ',') FROM
(SELECT id, last_fetch, rev FROM feeds_source ORDER BY id)`).Scan(&stamp)
	if err != nil {
		return "", fmt.Errorf("feeds: pull stamp: %w", err)
	}
	return fmt.Sprintf("%d;%s", writeCount(s.db).Load(), stamp.String), nil
}

// kevNVDCount is how many CVEs of the exploited lists NVD answered for.
func (s *Store) kevNVDCount(ctx context.Context) (int, error) {
	var n int
	if err := s.db.Reader().QueryRowContext(ctx, kevNVDCountSQL).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: count NVD answers: %w", err)
	}
	return n, nil
}

func kevNVDCountTx(ctx context.Context, tx *sql.Tx) (int, error) {
	var n int
	if err := tx.QueryRowContext(ctx, kevNVDCountSQL).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: count NVD answers: %w", err)
	}
	return n, nil
}

const kevNVDCountSQL = `SELECT count(*) FROM feeds_cve WHERE nvd_at IS NOT NULL AND cve IN (SELECT cve FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev'))`

// KevPublished returns the day each CVE of the exploited lists was published (NVD's, else the CVE record's). A CVE that is absent has
// no known day: findings then treats it as recent and never closes a finding on it for its age.
func (s *Store) KevPublished(ctx context.Context) (map[string]time.Time, error) {
	return s.kevPublished(ctx)
}

// KevPublishedOf is KevPublished for these CVEs alone.
func (s *Store) KevPublishedOf(ctx context.Context, cves []string) (map[string]time.Time, error) {
	return s.kevPublished(ctx, nonNil(cves)...)
}

func (s *Store) kevPublished(ctx context.Context, only ...string) (map[string]time.Time, error) {
	few, args := onlyCVEs("cve", only)
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT cve, published FROM feeds_cve WHERE published IS NOT NULL AND cve IN (SELECT cve FROM feeds_kev WHERE TRUE`+few+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("feeds: read published: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var cve, ts string
		if err := rows.Scan(&cve, &ts); err != nil {
			return nil, fmt.Errorf("feeds: read published: %w", err)
		}
		if t, err := parseTS(ts); err == nil {
			out[cve] = t.UTC().Truncate(24 * time.Hour)
		}
	}
	return out, rows.Err()
}

// DescribedTexts is the description of each of cves whose text states releases in a form findings reads against NVD's lists of exact
// releases (findings.DescribedStatements): "<release> and earlier", "and prior", "or earlier", "or prior", or Oracle's "Supported
// versions that are affected are". A CVE whose description has none of these words is left out, so the match set carries no text it
// never reads.
func (s *Store) DescribedTexts(ctx context.Context, cves []string) (map[string]string, error) {
	out := map[string]string{}
	for chunk := range slices.Chunk(cves, publishedChunk) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: read descriptions: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT c.cve, c.description FROM json_each(?) j JOIN feeds_cve c ON c.cve = j.value
WHERE instr(lower(c.description), ' and earlier') > 0 OR instr(lower(c.description), ' and prior') > 0 OR instr(lower(c.description), ' or earlier') > 0
OR instr(lower(c.description), ' or prior') > 0 OR instr(lower(c.description), 'versions that are affected are') > 0`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: read descriptions: %w", err)
		}
		for rows.Next() {
			var c, d string
			if err := rows.Scan(&c, &d); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: read descriptions: %w", err)
			}
			out[c] = d
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: read descriptions: %w", err)
		}
	}
	return out, nil
}

// publishedChunk is the most CVEs of one PublishedOf query.
const publishedChunk = 500

// PublishedOf returns the day each of these CVEs was published ("2017-03-14"); a CVE with no known day is absent. One query per
// publishedChunk CVEs (the CVEs as one JSON array parameter, json_each), not one per CVE.
func (s *Store) PublishedOf(ctx context.Context, cves []string) (map[string]string, error) {
	out := make(map[string]string, len(cves))
	for chunk := range slices.Chunk(cves, publishedChunk) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: read published: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT c.cve, c.published FROM json_each(?) j JOIN feeds_cve c ON c.cve = j.value WHERE c.published IS NOT NULL`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: read published: %w", err)
		}
		for rows.Next() {
			var c, ts string
			if err := rows.Scan(&c, &ts); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: read published: %w", err)
			}
			if len(ts) >= 10 {
				out[c] = ts[:10]
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: read published: %w", err)
		}
	}
	return out, nil
}

// RefURLs returns the reference URLs the catalogue keeps for each of these CVEs (feeds_cve_ref, every source), sorted; a CVE with none
// is absent. One query per publishedChunk CVEs. The URLs are the records' own text: untrusted, a reader parses them fail-closed.
func (s *Store) RefURLs(ctx context.Context, cves []string) (map[string][]string, error) {
	out := map[string][]string{}
	for chunk := range slices.Chunk(cves, publishedChunk) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: read reference urls: %w", err)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT r.cve, r.url FROM json_each(?) j JOIN feeds_cve_ref r ON r.cve = j.value
			ORDER BY r.cve, r.url`, string(part))
		if err != nil {
			return nil, fmt.Errorf("feeds: read reference urls: %w", err)
		}
		for rows.Next() {
			var c, u string
			if err := rows.Scan(&c, &u); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("feeds: read reference urls: %w", err)
			}
			out[c] = append(out[c], u)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("feeds: read reference urls: %w", err)
		}
	}
	return out, nil
}

// publishedOf is the day one CVE was published ("2017-03-14"), nil when the catalogue has none.
func (s *Store) publishedOf(ctx context.Context, cve string) (*string, error) {
	got, err := s.PublishedOf(ctx, []string{cve})
	if err != nil {
		return nil, err
	}
	if d, ok := got[cve]; ok {
		return &d, nil
	}
	return nil, nil
}

// chunkRead is one chunk's read (readChunk): the record stamp of each CVE the catalogue holds, and every range row of the chunk's
// CVEs as the match reads it (through trustRow), by CVE, then as stored.
type chunkRead struct {
	stamps map[string]string
	rows   []Range
}

// readChunk reads the CVEs of chunk (sorted, each once) in one read transaction and hands what it read to use, with the transaction for
// any other read of the chunk. The range rows are read once: the stamps hash them as stored, the match reads them through trustRow.
func (s *Store) readChunk(ctx context.Context, chunk []string, use func(context.Context, queryer, chunkRead) error) error {
	part, err := json.Marshal(chunk)
	if err != nil {
		return err
	}
	tx, err := s.db.Reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	hs := make(map[string]hash.Hash, len(chunk))
	put := func(h hash.Hash, fields ...string) {
		for _, f := range fields {
			_, _ = h.Write([]byte(f))
			_, _ = h.Write([]byte{0x1f})
		}
		_, _ = h.Write([]byte{0x1e})
	}
	// the CVE's own row opens its hash (a CVE the catalogue does not hold has none), with the assigner and the CNA's organization every
	// row of the CVE is read with (trustRow; alias r as cnaOrgSQL names it): read once per CVE, not once per row
	who := make(map[string][2]string, len(chunk))
	err = scanStrings(ctx, tx, 6, func(v []string) {
		h := sha256.New()
		hs[v[0]] = h
		put(h, "cve", v[1], v[2], v[3])
		who[v[0]] = [2]string{v[4], v[5]}
	}, `SELECT r.cve, ifnull(r.modified, ''), ifnull(r.nvd_status, ''), r.description, ifnull(r.assigner, ''), `+cnaOrgSQL+`
	FROM json_each(?) j JOIN feeds_cve r ON r.cve = j.value`, string(part))
	if err != nil {
		return fmt.Errorf("read record stamps: %w", err)
	}
	err = scanStrings(ctx, tx, 3, func(v []string) {
		if h, ok := hs[v[0]]; ok {
			put(h, "ref", v[1], v[2])
		}
	},
		`SELECT r.cve, r.url, r.tags FROM json_each(?) j JOIN feeds_cve_ref r ON r.cve = j.value ORDER BY r.cve, r.url`, string(part))
	if err != nil {
		return fmt.Errorf("read record stamps: %w", err)
	}
	rows, stored, err := readChunkRanges(ctx, tx, string(part), who)
	if err != nil {
		return err
	}
	for i, j := 0, 0; i < len(rows); i = j {
		j = i + 1
		for j < len(rows) && rows[j].CVE == rows[i].CVE {
			j++
		}
		if h, ok := hs[rows[i].CVE]; ok {
			stampRanges(h, put, rows[i:j], stored[i:j])
		}
	}
	c := chunkRead{stamps: make(map[string]string, len(hs)), rows: rows}
	for cve, h := range hs {
		c.stamps[cve] = hex.EncodeToString(h.Sum(nil))
	}
	return use(ctx, tx, c)
}

// scanStrings runs query and hands each row, n text columns, to row (the slice is reused).
func scanStrings(ctx context.Context, q queryer, n int, row func([]string), query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	vals := make([]string, n)
	ptrs := make([]any, n)
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			_ = rows.Close()
			return err
		}
		row(vals)
	}
	return errors.Join(rows.Err(), rows.Close())
}

// readChunkRanges reads every range row of the CVEs of part (a JSON array), by CVE, then as stored, through trustRow with the CVE's
// assigner and CNA organization (who), as readRanges reads them; stored is each row's defaultStatus and platforms as stored ("" for
// none), which its record stamp hashes.
func readChunkRanges(ctx context.Context, q queryer, part string, who map[string][2]string) (out []Range, stored [][2]string, err error) {
	rows, err := q.QueryContext(ctx, `SELECT r.cve, r.origin, r.part, r.vendor, r.product, r.cpe, r.start_incl, r.start_excl, r.end_incl, r.end_excl, r.fixed,
	r.version_type, r.default_status, r.platforms, r.hardware, ifnull(r.platforms_read = 1, 0) FROM feeds_cve_range r WHERE r.cve IN (SELECT value FROM json_each(?)) ORDER BY r.cve, r.id`, part)
	if err != nil {
		return nil, nil, fmt.Errorf("read ranges: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			r      Range
			pl, hw sql.NullString
		)
		if err := rows.Scan(&r.CVE, &r.Origin, &r.Part, &r.Vendor, &r.Product, &r.CPE, &r.StartIncl, &r.StartExcl, &r.EndIncl, &r.EndExcl, &r.Fixed, &r.VersionType,
			&r.DefaultStatus, &pl, &hw, &r.PlatformsRead); err != nil {
			return nil, nil, fmt.Errorf("read ranges: %w", err)
		}
		r.Hardware, r.HardwareRead = storedHardware(hw)
		r.Platforms = storedPlatforms(pl, r.PlatformsRead)
		plats := pl.String
		if i := slices.Index(r.Platforms, PlatformsMore); i >= 0 && r.Origin == OriginNVD {
			// the reader's mark of a condition with more than its systems is not the record's word: a row read again with it keeps its
			// stamp, as one read again by the reader that keeps the whole condition (platforms_read) does
			if b, err := json.Marshal(slices.Delete(slices.Clone(r.Platforms), i, i+1)); err == nil {
				plats = string(b)
			}
		}
		if len(r.Hardware) > 0 {
			// the hardware NVD names stamps the row only when there is some: a row read again with none ("[]" for NULL) keeps its
			// stamp, so a reader that starts keeping hardware does not make every CVE's kept match and research look changed
			plats += "\x00hardware:" + hw.String
		}
		stored = append(stored, [2]string{r.DefaultStatus, plats})
		w := who[r.CVE]
		trustRow(&r, w[0], w[1])
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("read ranges: %w", err)
	}
	return out, stored, nil
}

// stampRanges puts into h the stamp fields of one CVE's range rows (rows as read, stored their defaultStatus and platforms as stored):
// every stored column, the defaultStatus as the row is read (trustRow: a CNA list that changes what a record's word is worth changes
// the stamp, and a record read again into the same rows does not), in the order of all stored columns.
func stampRanges(h hash.Hash, put func(hash.Hash, ...string), rows []Range, stored [][2]string) {
	idx := make([]int, len(rows))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int {
		x, y := &rows[a], &rows[b]
		return cmp.Or(strings.Compare(x.Origin, y.Origin), strings.Compare(x.Part, y.Part), strings.Compare(x.Vendor, y.Vendor),
			strings.Compare(x.Product, y.Product), strings.Compare(x.CPE, y.CPE), strings.Compare(x.StartIncl, y.StartIncl),
			strings.Compare(x.StartExcl, y.StartExcl), strings.Compare(x.EndIncl, y.EndIncl), strings.Compare(x.EndExcl, y.EndExcl),
			strings.Compare(x.Fixed, y.Fixed), strings.Compare(x.VersionType, y.VersionType), strings.Compare(stored[a][0], stored[b][0]),
			strings.Compare(stored[a][1], stored[b][1]))
	})
	for _, i := range idx {
		r := &rows[i]
		put(h, "range", r.Origin, r.Part, r.Vendor, r.Product, r.CPE, r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl, r.Fixed, r.VersionType,
			r.DefaultStatus, stored[i][1])
	}
}

// RecordStamps returns, for each CVE asked for that the catalogue holds, a stamp that changes whenever its record says something new: a
// hash of what the catalogue holds of it (NVD's change time and status, the description, every reference with its tags and every
// affected range of every origin). It never moves when the box only reads the same record again (nvd_at and record_at are read times:
// an exploited CVE without NVD ranges is read again every recordRecheck). findings keys a check of a CVE's advisories on it, so a
// changed record is checked again and an unchanged one never is. A match entry reads it with the rest of its read (MatchReads).
func (s *Store) RecordStamps(ctx context.Context, cves []string) (map[string]string, error) {
	cves = slices.Compact(slices.Sorted(slices.Values(cves)))
	out := make(map[string]string, len(cves))
	for chunk := range slices.Chunk(cves, matchChunk) {
		err := s.readChunk(ctx, chunk, func(_ context.Context, _ queryer, c chunkRead) error {
			for cve, stamp := range c.stamps {
				out[cve] = stamp
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("feeds: read record stamps: %w", err)
		}
	}
	return out, nil
}
