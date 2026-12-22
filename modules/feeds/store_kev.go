package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The reads below are for the modules that use the exploited lists through their own ports (inventory.KEV, findings.Feeds). They
// answer from the CISA list and VulnCheck KEV only: a custom feed's CVE is not a KEV entry.

// ProductCount is a vendor and product pair of the CISA list with the number of its CVEs.
type ProductCount struct {
	Vendor, Product string
	Count           int
}

// KevProducts lists every vendor and product pair of the exploited lists with its CVE count, and a version that changes whenever
// the set of entries does (entry count and newest update).
func (s *Store) KevProducts(ctx context.Context) (version string, list []ProductCount, err error) {
	var n int
	var newest string
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*), coalesce(max(updated_at), '') FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev')`).Scan(&n, &newest); err != nil {
		return "", nil, fmt.Errorf("feeds: read KEV version: %w", err)
	}
	rows, err := s.db.Reader().QueryContext(ctx, kevOwnerKeysSQL) // the owner entries KevVulns reads, without the page columns
	if err != nil {
		return "", nil, fmt.Errorf("feeds: read KEV products: %w", err)
	}
	defer func() { _ = rows.Close() }()
	at := map[Product]int{}
	for rows.Next() {
		var cve string
		var p Product
		if err := rows.Scan(&cve, &p.Vendor, &p.Product); err != nil {
			return "", nil, fmt.Errorf("feeds: read KEV products: %w", err)
		}
		i, ok := at[p]
		if !ok {
			i = len(list)
			at[p] = i
			list = append(list, ProductCount{Vendor: p.Vendor, Product: p.Product})
		}
		list[i].Count++
	}
	if err := rows.Err(); err != nil {
		return "", nil, fmt.Errorf("feeds: read KEV products: %w", err)
	}
	slices.SortFunc(list, func(a, b ProductCount) int {
		if c := strings.Compare(strings.ToLower(a.Vendor), strings.ToLower(b.Vendor)); c != 0 {
			return c
		}
		if c := strings.Compare(strings.ToLower(a.Product), strings.ToLower(b.Product)); c != 0 {
			return c
		}
		if c := strings.Compare(a.Vendor, b.Vendor); c != 0 {
			return c
		}
		return strings.Compare(a.Product, b.Product)
	})
	return fmt.Sprintf("%d@%s", n, newest), list, nil
}

// KevCVEsByKeys returns the CVEs of the exploited lists for these product keys (productid.Key form, lower case). A "Multiple
// products" entry of a vendor matches every key of that vendor (INV-11). It is one lookup in KevIndex.
func (s *Store) KevCVEsByKeys(ctx context.Context, keys []string) ([]string, error) {
	if len(keys) == 0 {
		return []string{}, nil
	}
	idx, err := s.KevIndex(ctx)
	if err != nil {
		return nil, err
	}
	return idx.CVEs(keys), nil
}

// KevIndex holds the CVEs of the exploited lists (CISA, VulnCheck) by the product key of their owner entry (productid.Key). It is
// never changed once built, so callers share it and look up many keys in it without reading the database again.
type KevIndex struct{ byKey map[string][]string }

// CVEs returns the sorted CVEs listed for any of keys (productid.Key form, lower case). A "Multiple products" entry of a vendor
// matches every key of that vendor (INV-11). Never nil.
func (x *KevIndex) CVEs(keys []string) []string {
	out := []string{}
	if x == nil {
		return out
	}
	for _, k := range keys {
		out = append(out, x.byKey[k]...)
		if v, _, ok := strings.Cut(k, "|"); ok {
			out = append(out, x.byKey[v+"|"+multipleProducts]...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// multipleProducts is the product of an entry that names a vendor's whole range, as productid.Key writes it.
const multipleProducts = "multiple products"

// kevIndexCache keeps the last KevIndex with the stamp it was read under (kevStamp).
type kevIndexCache struct {
	mu    sync.Mutex
	stamp string
	idx   *KevIndex
}

// KevIndex returns the index of the exploited-list CVEs by product key. It is read again only when kevStamp moved: a device page or
// an agent report looks up all of its software in one index, and most calls cost one small stamp query instead of reading every
// entry of the lists.
func (s *Store) KevIndex(ctx context.Context) (*KevIndex, error) {
	stamp, err := s.kevStamp(ctx) // read before the entries: a write in between leaves an index newer than its stamp, never older
	if err != nil {
		return nil, err
	}
	s.kevIdx.mu.Lock() // held while reading, so concurrent callers under a moved stamp read the lists once
	defer s.kevIdx.mu.Unlock()
	if s.kevIdx.idx != nil && s.kevIdx.stamp == stamp {
		return s.kevIdx.idx, nil
	}
	rows, err := s.db.Reader().QueryContext(ctx, kevOwnerKeysSQL)
	if err != nil {
		return nil, fmt.Errorf("feeds: read KEV index: %w", err)
	}
	defer func() { _ = rows.Close() }()
	idx := &KevIndex{byKey: map[string][]string{}}
	for rows.Next() {
		var cve, vendor, product string
		if err := rows.Scan(&cve, &vendor, &product); err != nil {
			return nil, fmt.Errorf("feeds: read KEV index: %w", err)
		}
		k := productid.Key(vendor, product)
		idx.byKey[k] = append(idx.byKey[k], cve)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("feeds: read KEV index: %w", err)
	}
	for k, list := range idx.byKey {
		slices.Sort(list)
		idx.byKey[k] = slices.Compact(list)
	}
	s.kevIdx.stamp, s.kevIdx.idx = stamp, idx
	return idx, nil
}

// kevOwnerKeysSQL reads the CVE, vendor and product of the owner entry of every CVE of the exploited lists: the rows KevVulns
// returns, without the columns and joins only the pages need.
const kevOwnerKeysSQL = `SELECT k.cve, k.vendor, k.product FROM feeds_kev k
WHERE ` + kevSources + ` AND k.list = (SELECT k2.list FROM feeds_kev k2 WHERE k2.cve = k.cve ORDER BY ` + ownerOrder + ` LIMIT 1)`

// kevStamp changes whenever the owner entries of the exploited lists may have changed: the last pull time and rev of their two feeds
// (each pull writes its entries in the transaction that sets its last pull time), and the count and newest change of their entries
// (which also covers a purge or a cascade from the catalogue). A custom feed's entry never owns a CVE these lists have.
func (s *Store) kevStamp(ctx context.Context) (string, error) {
	var stamp sql.NullString
	err := s.db.Reader().QueryRowContext(ctx, `SELECT COALESCE((SELECT group_concat(id || '=' || COALESCE(last_fetch, '') || '/' || rev, ',') FROM
(SELECT id, last_fetch, rev FROM feeds_source WHERE id IN ('cisa-kev', 'vulncheck-kev') ORDER BY id)), '')
|| ';' || (SELECT count(*) || '/' || COALESCE(max(updated_at), '') FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev'))`).Scan(&stamp)
	if err != nil {
		return "", fmt.Errorf("feeds: KEV stamp: %w", err)
	}
	return stamp.String, nil
}

// KevVulns returns the owner entry of every CVE of the exploited lists (CISA, VulnCheck), for matching.
func (s *Store) KevVulns(ctx context.Context) ([]VulnRow, error) {
	return queryVulns(ctx, s.db.Reader(), `AND `+kevSources+` ORDER BY k.cve`)
}

// KevVulnsByCVE returns the owner entries of the exploited lists for these CVEs (upper case); CVEs not on them are absent.
func (s *Store) KevVulnsByCVE(ctx context.Context, cves []string) ([]VulnRow, error) {
	out := []VulnRow{}
	cves = slices.Compact(slices.Sorted(slices.Values(cves))) // a CVE repeated in two chunks is one entry
	for chunk := range slices.Chunk(cves, 400) {
		part, err := json.Marshal(chunk)
		if err != nil {
			return nil, fmt.Errorf("feeds: read vulnerabilities: %w", err)
		}
		rows, err := queryVulns(ctx, s.db.Reader(), `AND `+kevSources+` AND k.cve IN (SELECT value FROM json_each(?))`, string(part))
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// KevPulledAt is when the CISA list was last pulled successfully (zero = never). The weekly report names it as the source time of
// its exploited-list figures.
func (s *Store) KevPulledAt(ctx context.Context) (time.Time, error) {
	r, err := s.source(ctx, "cisa-kev")
	if errors.Is(err, ErrNotFound) || (err == nil && r.LastSuccess == nil) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("feeds: read KEV pull time: %w", err)
	}
	return *r.LastSuccess, nil
}

// The sources a match reads before a device may be called checked: at least one exploited list, and every vulnerability source that is on.
var (
	exploitedSources     = []string{"cisa-kev", "vulncheck-kev"}
	vulnerabilitySources = []string{"nvd-kev", "nvd-recent", "cve-org"}
)

const (
	dataGiveUpFailures = 5              // failed pulls in a row after which a source is no longer waited for
	dataGiveUpAfter    = 6 * time.Hour  // or the time since the box first knew the source with nothing loaded from it
	loadedBeforeAge    = 24 * time.Hour // the CISA list and nvd-kev held longer than this: a box that loaded under an earlier release
)

// DataLoad is where the first load of the vulnerability data stands: Waiting are the sources still to load (ids), GaveUp the ones the box
// stopped waiting for (failing or silent too long) and that are still missing: once the data is ready a page says what is missing, until
// the source ends a pull or is turned off.
type DataLoad struct {
	Waiting, GaveUp []string
}

// Ready says nothing is waited for any more.
func (d DataLoad) Ready() bool { return len(d.Waiting) == 0 }

// DataLoadState says whether the vulnerability data has loaded once. Once it has, a row of feeds_data_loaded says so for good: a source
// turned on later, a pull state reset or a failing pull never sends the box back to waiting. Before that a source counts as loaded only
// when its first pull ended (a success): the paged pulls of nvd-kev and nvd-recent write nothing while paused, so their success is a
// whole first load (NVD's affected versions of the exploited lists' CVEs and of the window's); cve-org's first success is the pull of
// the records the box asks for by ID (the exploited lists' newest entries first). The CVE Program's whole list, which brings every
// other record and the older CVEs of the devices' software, is a background load that adds findings later: nothing waits for it.
// A box that held the CISA list and its NVD records more than a day before this
// answer existed (an update of a box that loaded under an earlier release) is loaded. A source that failed dataGiveUpFailures pulls in a
// row, or that gave nothing dataGiveUpAfter after the box first knew it, is given up on: the box stops waiting and the devices show what
// is known, with the source named until it ends a pull or a person turns it off (stillGivenUp); the "loaded once" fact itself stays.
// A box whose data came with the CVE pack (cvepack_load.go) waits for the same pulls, which then only catch up from the pack's day, and
// for a vulnerability source at most packCatchUp after the import; an exploited list is waited for as ever.
func (s *Store) DataLoadState(ctx context.Context, now time.Time) (DataLoad, error) {
	var gave string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT gave_up FROM feeds_data_loaded WHERE id = 'data'`).Scan(&gave)
	if err == nil {
		still, err := s.stillGivenUp(ctx, splitIDs(gave))
		return DataLoad{GaveUp: still}, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return DataLoad{}, fmt.Errorf("feeds: reading whether the vulnerability data is loaded: %w", err)
	}
	var before int // an update of a box that loaded under an earlier release: the CISA list and its NVD records held for a day
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM feeds_source WHERE id IN ('cisa-kev', 'nvd-kev')
		AND last_success IS NOT NULL AND last_success <> '' AND created_at < ?`, store.FormatTS(now.Add(-loadedBeforeAge))).Scan(&before); err != nil {
		return DataLoad{}, fmt.Errorf("feeds: reading whether the vulnerability data is loaded: %w", err)
	}
	if before == 2 {
		return DataLoad{}, s.noteDataLoaded(ctx, now, nil)
	}
	type row struct {
		enabled, ok bool
		failures    int
		created     time.Time
	}
	read := func(id string) (row, error) {
		var r row
		var created string
		err := s.db.Reader().QueryRowContext(ctx, `SELECT enabled, last_success IS NOT NULL AND last_success <> '', failures, created_at
			FROM feeds_source WHERE id = ?`, id).Scan(&r.enabled, &r.ok, &r.failures, &created)
		if errors.Is(err, sql.ErrNoRows) {
			return row{}, nil
		}
		if err != nil {
			return row{}, fmt.Errorf("feeds: reading whether the vulnerability data is loaded: %w", err)
		}
		r.created, _ = time.Parse(time.RFC3339Nano, created)
		return r, nil
	}
	pack, imported := s.packImported(ctx)
	caughtUp := imported && now.Sub(pack.From) >= packCatchUp // the pack's data is in: a source that has not caught up stops holding the devices
	var out DataLoad
	check := func(ids []string, needOne bool) error {
		var waiting, gave []string
		anyOn, anyOK := false, false
		for _, id := range ids {
			r, err := read(id)
			if err != nil {
				return err
			}
			if !r.enabled {
				continue
			}
			anyOn = true
			switch {
			case r.ok:
				anyOK = true
			case r.failures >= dataGiveUpFailures || !r.created.IsZero() && now.Sub(r.created) >= dataGiveUpAfter || !needOne && caughtUp:
				gave = append(gave, id)
			default:
				waiting = append(waiting, id)
			}
		}
		if needOne && anyOn && !anyOK { // an exploited list is enough when one is loaded; while none is, those still hoped for are waited for
			out.Waiting = append(out.Waiting, waiting...)
		} else if !needOne {
			out.Waiting = append(out.Waiting, waiting...)
		}
		out.GaveUp = append(out.GaveUp, gave...)
		return nil
	}
	if err := check(exploitedSources, true); err != nil {
		return DataLoad{}, err
	}
	if err := check(vulnerabilitySources, false); err != nil {
		return DataLoad{}, err
	}
	if out.Ready() {
		if err := s.noteDataLoaded(ctx, now, out.GaveUp); err != nil {
			return DataLoad{}, err
		}
	}
	return out, nil
}

// stillGivenUp is the part of the sources given up at the first load that is still missing: a source that has since ended a pull
// (last_success) is in the data now, and one a person turned off is no longer part of it, so neither is named any more. The answer is
// read on every call, so a device page drops the name as soon as the pull ends, without waiting for another match.
func (s *Store) stillGivenUp(ctx context.Context, gave []string) ([]string, error) {
	if len(gave) == 0 {
		return nil, nil
	}
	ids, err := json.Marshal(gave)
	if err != nil {
		return nil, fmt.Errorf("feeds: reading the sources given up on: %w", err)
	}
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT id FROM feeds_source WHERE id IN (SELECT value FROM json_each(?))
		AND enabled AND (last_success IS NULL OR last_success = '')`, string(ids))
	if err != nil {
		return nil, fmt.Errorf("feeds: reading the sources given up on: %w", err)
	}
	defer func() { _ = rows.Close() }()
	missing := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("feeds: reading the sources given up on: %w", err)
		}
		missing[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("feeds: reading the sources given up on: %w", err)
	}
	var out []string // in the order the first load named them
	for _, id := range gave {
		if missing[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// noteDataLoaded writes, once, that the vulnerability data has loaded (feeds_data_loaded), with the sources given up on.
func (s *Store) noteDataLoaded(ctx context.Context, now time.Time, gaveUp []string) error {
	err := writeDB(ctx, s.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO feeds_data_loaded (id, at, gave_up) VALUES ('data', ?, ?)`, store.FormatTS(now), strings.Join(gaveUp, ","))
		return err
	})
	if err != nil {
		return fmt.Errorf("feeds: recording that the vulnerability data loaded: %w", err)
	}
	return nil
}

// dataLoadedAt is when DataLoadState first found the data loaded (feeds_data_loaded.at); zero before that.
func (s *Store) dataLoadedAt(ctx context.Context) (time.Time, error) {
	var at string
	err := s.db.Reader().QueryRowContext(ctx, `SELECT at FROM feeds_data_loaded WHERE id = 'data'`).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("feeds: reading when the vulnerability data loaded: %w", err)
	}
	t, err := parseTS(at)
	if err != nil {
		return time.Time{}, nil //nolint:nilerr // an unreadable time is no known load
	}
	return t, nil
}

func splitIDs(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}
