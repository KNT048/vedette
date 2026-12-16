package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The day NVD first stated a fix (feed nvd-fix-history). A fix bound (FixBounds) is a time by which every fix the CVE's sources state
// existed; without more it is the latest update time of those sources, and NVD keeps modifying old records (references, scores,
// remaps), so for an old CVE that time is recent and the closing gate cannot prove a release line years newer than the fix. NVD's CVE
// Change History API (https://services.nvd.nist.gov/rest/json/cvehistory/2.0, the same host and rate limits as the CVE API) lists
// every change NVD made to a CVE with its time and, for a change of the CPE configurations, the configuration before and after. From
// it the box keeps, for each fix NVD's configurations state now (a vulnerable CPE match's versionEndExcluding), the time of the NVD
// change that introduced that value for the product and that no later change took away (feeds_fix_history); FixBounds then dates
// such a fix by that time instead of the record's last modification.
//
// Only CVEs a public source names are asked for (an exploited list, a public signal, a CVE published inside the reporting window),
// and of those only the ones whose bound the history could move past a release line of the product: never because of what the
// devices run. A failed, refused or unclear read leaves the bound as it was.

const fixHistoryFeedID = "nvd-fix-history"

// historyAskAgain: while CVEs still wait for their history, the next 5-minute check pulls the feed again (as nvd-recent does for an
// unfinished fill) instead of the next hourly one, unless NVD answered 429 within this long.
const historyAskAgain = 15 * time.Minute

// historyOwed says the last pull of nvd-fix-history left CVEs waiting and NVD has not answered 429 for historyAskAgain.
func (s *Service) historyOwed(now time.Time) bool {
	s.nvdMu.Lock()
	defer s.nvdMu.Unlock()
	return s.historyBacklog && now.Sub(s.nvd429At) >= historyAskAgain
}

const (
	// historyPerPull is how many CVEs' histories one pull asks for: one request each (with nvdPause between NVD requests, about 6
	// minutes of NVD's turns, inside pullBudget); the rest wait for the next pull.
	historyPerPull = 60
	// historyPageSize is the API's largest page of changes; historyMaxPages caps the pages of one CVE (no CVE has nearly that many).
	historyPageSize = 5000
	historyMaxPages = 4
	// historyMaxAnswer caps one answer: a CVE with thousands of CPE matches carries every configuration before and after each change.
	historyMaxAnswer = 32_000_000
	// historyFailedAgain is how long a CVE whose history could not be read waits before it is asked again.
	historyFailedAgain = 7 * 24 * time.Hour
	// historyBusyAgain is how long a CVE NVD did not answer for (still busy or failing after every try, a timeout, an error status
	// other than a refusal) waits before it is asked again: the next pulls go on with the other CVEs instead of asking it first again.
	historyBusyAgain = 24 * time.Hour
	// historyDayLead is findings' releaseDayLead: a release day's earliest instant anywhere is 14 hours before its midnight in UTC.
	historyDayLead = 14 * time.Hour
	// historySource is the sourceIdentifier of NVD's own changes; another source's change (a CNA's) introduces no dated fix.
	historySource = "nvd@nist.gov"
)

// HistoryURL builds the request of one page of a CVE's change history: base?cveId=CVE-…&resultsPerPage=N&startIndex=I. Only for a
// CVE a public source names (historyDue).
func HistoryURL(base, cve string, start int) (string, error) {
	if err := nvdBase(base); err != nil {
		return "", err
	}
	if !cveRE.MatchString(cve) || len(cve) > 32 {
		return "", fail(ErrBadSample, "%s is not a CVE ID.", quoteVal(cve))
	}
	return fmt.Sprintf("%s?cveId=%s&resultsPerPage=%d&startIndex=%d", strings.TrimSpace(base), cve, historyPageSize, start), nil
}

// historyChange is one change of a CVE's history: when, whether NVD made it, and the values before and after of its details.
type historyChange struct {
	At       time.Time
	NVD      bool
	Old, New []string
}

// historyPage is one answer of the API: the changes it holds and how many the CVE has in all.
type historyPage struct {
	Total   int
	Changes []historyChange
}

type historyAnswer struct {
	TotalResults *int   `json:"totalResults"`
	Format       string `json:"format"`
	CVEChanges   []struct {
		Change struct {
			CVEID            string `json:"cveId"`
			SourceIdentifier string `json:"sourceIdentifier"`
			Created          string `json:"created"`
			Details          []struct {
				Type     string          `json:"type"`
				OldValue json.RawMessage `json:"oldValue"`
				NewValue json.RawMessage `json:"newValue"`
			} `json:"details"`
		} `json:"change"`
	} `json:"cveChanges"`
}

// historyConfig is the type of a change detail that carries NVD's CPE configuration as text, before (oldValue) and after (newValue).
// Other details (references, scores, a CNA's affected list, SSVC as an object) are not read.
const historyConfig = "CPE Configuration"

// parseCVEHistory reads one answer of the change history of cve: of each change, its time, whether NVD made it, and the configuration
// text of its CPE configuration details. The whole answer is refused when it is not the API's format, one of its changes is about
// another CVE or has no time, or a configuration value is not text: a partial history could miss the change that took a fix away.
func parseCVEHistory(data []byte, cve string) (historyPage, error) {
	if len(data) > historyMaxAnswer {
		return historyPage{}, fail(ErrTooLarge, "The NVD change history is larger than %d MB; Vedette would skip it.", historyMaxAnswer/1_000_000)
	}
	var a historyAnswer
	if err := json.Unmarshal(data, &a); err != nil || a.TotalResults == nil || *a.TotalResults < 0 || a.Format != "NVD_CVEHistory" {
		return historyPage{}, fail(ErrBadSample, "The NVD answer is not the CVE Change History API 2.0 format.")
	}
	out := historyPage{Total: *a.TotalResults, Changes: make([]historyChange, 0, len(a.CVEChanges))}
	for _, c := range a.CVEChanges {
		at, ok := nvdTime(c.Change.Created)
		if !ok || at.IsZero() || !strings.EqualFold(strings.TrimSpace(c.Change.CVEID), cve) {
			return historyPage{}, fail(ErrBadSample, "The NVD change history of %s holds a change of another CVE or without a time.", cve)
		}
		h := historyChange{At: at, NVD: strings.EqualFold(strings.TrimSpace(c.Change.SourceIdentifier), historySource)}
		for _, d := range c.Change.Details {
			if strings.TrimSpace(d.Type) != historyConfig {
				continue
			}
			old, okOld := configText(d.OldValue)
			cur, okNew := configText(d.NewValue)
			if !okOld || !okNew {
				return historyPage{}, fail(ErrBadSample, "The NVD change history of %s holds a configuration that is not text.", cve)
			}
			h.Old, h.New = append(h.Old, old), append(h.New, cur)
		}
		out.Changes = append(out.Changes, h)
	}
	return out, nil
}

// configText is a configuration value of a change detail: a JSON string, or nothing (absent or null: an added or removed configuration).
func configText(v json.RawMessage) (string, bool) {
	if len(v) == 0 || string(v) == "null" {
		return "", true
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", false
	}
	return s, true
}

// fixKey is a fix NVD states for a product: the CPE's vendor and product as the NVD rows store them (cpeParts) and the excluded end.
type fixKey struct{ Vendor, Product, Fix string }

// historyFixOpen is how NVD's history writes an excluded end: "*cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:* versions from (including) 1.0
// up to (excluding) 1.4.2".
const historyFixOpen = "up to (excluding)"

// statedFixes adds to into the fixes the configuration texts of values state: each line of a vulnerable match ("*cpe:2.3:…") with an
// excluded end. A line of a match that is not vulnerable (no "*": the platform it runs on) states no fix.
func statedFixes(into map[fixKey]bool, values []string) {
	for _, v := range values {
		for line := range strings.Lines(v) {
			t := strings.TrimSpace(line)
			name, ok := strings.CutPrefix(t, "*")
			if !ok || !strings.HasPrefix(name, "cpe:2.3:") {
				continue
			}
			cpe, rest, _ := strings.Cut(name, " ")
			_, vendor, product := cpeParts(cpe)
			i := strings.Index(rest, historyFixOpen)
			if vendor == "" || product == "" || i < 0 {
				continue
			}
			if fix := strings.TrimSpace(rest[i+len(historyFixOpen):]); fix != "" && len(fix) <= nvdMaxVersion && len(vendor) <= 200 && len(product) <= 200 {
				into[fixKey{vendor, product, fix}] = true
			}
		}
	}
}

// fixIntroductions is, for each fix the history states at its end, the time NVD introduced it: the change after which the fix was
// stated without a break, made by NVD itself. Changes of the same time are read as one. A change whose values before state a fix and
// whose values after state it nowhere took it away (a value replaced by another): a later statement of it counts from that later
// change, so a fix is dated by the change that introduced its current value. A fix a change of another source introduced (a CNA's
// configuration) has no day, nor does one stated before the history's first detailed change (an old record whose first analysis
// lists no details): neither is in the result. covers is the time of the newest change.
func fixIntroductions(changes []historyChange) (since map[fixKey]time.Time, covers time.Time) {
	changes = slices.Clone(changes)
	slices.SortStableFunc(changes, func(a, b historyChange) int { return a.At.Compare(b.At) })
	present := map[fixKey]bool{}
	from := map[fixKey]time.Time{} // zero: stated, with no day
	for i := 0; i < len(changes); {
		at := changes[i].At
		old, kept, nvd := map[fixKey]bool{}, map[fixKey]bool{}, map[fixKey]bool{}
		for ; i < len(changes) && changes[i].At.Equal(at); i++ {
			statedFixes(old, changes[i].Old)
			statedFixes(kept, changes[i].New)
			if changes[i].NVD {
				statedFixes(nvd, changes[i].New)
			}
		}
		for k := range old {
			if !kept[k] {
				present[k] = false
			}
		}
		for k := range kept {
			if present[k] {
				continue
			}
			present[k] = true
			from[k] = time.Time{}
			if nvd[k] {
				from[k] = at
			}
		}
		covers = at
	}
	since = map[fixKey]time.Time{}
	for k, ok := range present {
		if ok && !from[k].IsZero() {
			since[k] = from[k]
		}
	}
	return since, covers
}

// historyRead is what one read of a CVE's history gives: its fixes and the day each was introduced (none when failed), the newest
// change it holds, and the fixes NVD's rows of the CVE stated on the box when it asked (nvdFixesSQL).
type historyRead struct {
	CVE, Fixes string
	ReadAt     time.Time
	Covers     time.Time
	Failed     bool
	Since      map[fixKey]time.Time
}

// historyAsk is a CVE whose history is due: the fixes NVD's rows of it state on the box (nvdFixesSQL), whether an exploited list
// names it, and how many release lines the history could let findings prove (historyHelps). sig is what that count depends on of
// the CVE itself (NVD's last modification and the record's time: any change of its rows moves one of them).
type historyAsk struct {
	CVE, Fixes string
	Exploited  bool
	published  string
	sig        string
	lines      int
}

// nvdFixesSQL is the fixes NVD's rows of the CVE c.cve state on the box, "vendor|product|fix" sorted, ";" between: once they differ from
// those of the last read, a value the history may not date is stated, and the history is asked again. Another change of the record
// (references, scores) asks nothing: a fix the history dates was stated by NVD on that day whatever came after, and a value it does
// not date keeps today's bound.
const nvdFixesSQL = `ifnull((SELECT group_concat(x, ';') FROM (SELECT DISTINCT vendor || '|' || product || '|' || end_excl AS x FROM feeds_cve_range
WHERE cve = c.cve AND origin = 'nvd' AND end_excl <> '' ORDER BY x)), '')`

// buildFixHistory asks NVD for the change history of the CVEs whose fix bound it may move past a release line (historyDue), at most
// historyPerPull a pull, exploited ones first, each a request (or a few pages) through nvdPage: nvdPause apart with every other NVD
// request of the box, tried again while NVD is busy (its Retry-After when longer). NVD refusing (403: the limit of requests without a
// key; 429 after every try), still busy after every try, a timeout, or the pull's budget ending stops the pull: what was read is kept
// and the rest goes on at the next pull. A CVE NVD did not answer for (anything but a refusal or a cancel) is set aside for
// historyBusyAgain first (historyTried), so a CVE whose history always fails never holds the others back. A history Vedette cannot
// read marks its CVE failed: today's bound stays and it is asked again after historyFailedAgain.
func (s *Service) buildFixHistory(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	if err := nvdBase(src.URL); err != nil {
		return p, err
	}
	asks, err := s.st.historyDue(ctx, s.now())
	if err != nil {
		return p, err
	}
	run := &nvdRun{} // the busy reason of this pull's tries (nvdPage)
	var (
		reads []historyRead
		bytes int
		stop  error
	)
	for _, a := range asks[:min(len(asks), historyPerPull)] {
		r, n, err := s.readHistory(ctx, run, src.URL, a)
		bytes += n
		if err != nil {
			if historyTransient(ctx, err) {
				if werr := s.st.historyTried(ctx, a.CVE, s.now().Add(historyBusyAgain)); werr != nil {
					return p, werr
				}
			}
			stop = err
			break
		}
		reads = append(reads, r)
	}
	if len(reads) == 0 && stop != nil {
		return p, stop
	}
	if stop != nil {
		s.Log.InfoContext(ctx, "NVD's change history: the rest is asked at the next pull", "read", len(reads), "error", stop)
	}
	p.history, p.hasHistory = reads, true
	p.out = outcome{OK: true, Bytes: bytes, Accepted: len(reads)}
	left := len(asks) - len(reads)
	s.nvdMu.Lock()
	s.historyBacklog = left > 0
	s.nvdMu.Unlock()
	if left > 0 {
		p.out.Note = fmt.Sprintf("%s CVEs wait for their NVD change history; the next pulls ask for them.", grouped(left))
	}
	return p, nil
}

// historyTransient says err is NVD not answering for one CVE (busy or failing after every try, a timeout, another error status),
// not NVD refusing this box (403, or 429 after every try: the box's own rate) nor the pull being cancelled: the CVE is set aside.
func historyTransient(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	var se *StatusError
	return !errors.As(err, &se) || se.Code != http.StatusForbidden && se.Code != http.StatusTooManyRequests
}

// historyTried sets cve aside until retry: NVD did not answer for it. A CVE never read gets a failed read with no rows; one read
// before keeps its read and rows (they date only values NVD stated then), and is asked again after retry if its fixes still differ.
func (s *Store) historyTried(ctx context.Context, cve string, retry time.Time) error {
	at := store.FormatTS(retry)
	return writeDB(ctx, s.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_fix_history_read (cve, read_at, fixes, failed, retry_at)
SELECT cve, ?, '', 1, ? FROM feeds_cve WHERE cve = ?
ON CONFLICT (cve) DO UPDATE SET retry_at = excluded.retry_at`, at, at, cve)
		if err != nil {
			return fmt.Errorf("feeds: set aside a fix history: %w", err)
		}
		return nil
	})
}

// readHistory reads the change history of one CVE, page by page. err is set only when the pull should stop (NVD busy or refusing, the
// budget, a cancel); a history Vedette refuses is a read with Failed set.
func (s *Service) readHistory(ctx context.Context, run *nvdRun, base string, a historyAsk) (historyRead, int, error) {
	r := historyRead{CVE: a.CVE, Fixes: a.Fixes, ReadAt: s.now()}
	var changes []historyChange
	bytes, total := 0, 0
	for start, page := 0, 0; ; page++ {
		if page >= historyMaxPages {
			r.Failed = true
			return r, bytes, nil
		}
		u, err := HistoryURL(base, a.CVE, start)
		if err != nil {
			return r, bytes, err
		}
		resp, err := s.nvdPage(ctx, run, u, start, historyMaxAnswer)
		if err != nil {
			var se *StatusError
			if ctx.Err() == nil && (errors.As(err, &se) && se.Code == http.StatusNotFound || errors.Is(err, ErrTooLarge)) {
				r.Failed = true // an answer about this CVE alone: the next CVE goes on
				return r, bytes, nil
			}
			return r, bytes, err
		}
		bytes += len(resp.Body)
		pg, err := parseCVEHistory(resp.Body, a.CVE)
		if err != nil {
			s.Log.InfoContext(ctx, "NVD's change history of one CVE could not be read; its fix bound stays as it was", "cve", a.CVE, "error", err)
			r.Failed = true
			return r, bytes, nil
		}
		if page > 0 && pg.Total != total || len(pg.Changes) == 0 && start < pg.Total {
			r.Failed = true // the history changed while it was read, or a page is missing: a partial history could miss a withdrawal
			return r, bytes, nil
		}
		total = pg.Total
		changes = append(changes, pg.Changes...)
		start += len(pg.Changes)
		if start >= pg.Total {
			break
		}
	}
	r.Since, r.Covers = fixIntroductions(changes)
	return r, bytes, nil
}

// applyFixHistory stores what reads found, each CVE's rows replaced; changed says whether a CVE's dated fixes or the newest change
// its history covers moved, so findings matches again.
func applyFixHistory(ctx context.Context, tx *sql.Tx, reads []historyRead) (changed bool, err error) {
	sig := func(cve string) (string, error) {
		var s sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT (SELECT group_concat(vendor || '|' || product || '|' || fix || '|' || stated_at, ';') FROM
(SELECT * FROM feeds_fix_history WHERE cve = ? ORDER BY vendor, product, fix)) || '#' || ifnull((SELECT covers FROM feeds_fix_history_read WHERE cve = ? AND failed = 0), '')`,
			cve, cve).Scan(&s)
		return s.String, err
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO feeds_fix_history (cve, vendor, product, fix, stated_at) VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return false, fmt.Errorf("feeds: write fix history: %w", err)
	}
	defer func() { _ = ins.Close() }()
	for _, r := range reads {
		var known int // the catalogue may have dropped the CVE while the pull ran
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM feeds_cve WHERE cve = ?`, r.CVE).Scan(&known); err != nil {
			return false, fmt.Errorf("feeds: write fix history: %w", err)
		}
		if known == 0 {
			continue
		}
		before, err := sig(r.CVE)
		if err != nil {
			return false, fmt.Errorf("feeds: read fix history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_fix_history WHERE cve = ?`, r.CVE); err != nil {
			return false, fmt.Errorf("feeds: clear fix history: %w", err)
		}
		var covers any
		if !r.Failed {
			keys := slices.SortedFunc(func(yield func(fixKey) bool) {
				for k := range r.Since {
					if !yield(k) {
						return
					}
				}
			}, func(a, b fixKey) int {
				return cmp.Or(strings.Compare(a.Vendor, b.Vendor), strings.Compare(a.Product, b.Product), strings.Compare(a.Fix, b.Fix))
			})
			for _, k := range keys {
				if _, err := ins.ExecContext(ctx, r.CVE, k.Vendor, k.Product, k.Fix, store.FormatTS(r.Since[k])); err != nil {
					return false, fmt.Errorf("feeds: write fix history: %w", err)
				}
			}
			if !r.Covers.IsZero() {
				covers = store.FormatTS(r.Covers)
			}
		}
		var retry any // a failed read is asked again after historyFailedAgain; a good one when NVD's fixes change
		if r.Failed {
			retry = store.FormatTS(r.ReadAt.Add(historyFailedAgain))
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_fix_history_read (cve, read_at, fixes, covers, failed, retry_at) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (cve) DO UPDATE SET read_at = excluded.read_at, fixes = excluded.fixes, covers = excluded.covers, failed = excluded.failed,
retry_at = excluded.retry_at`,
			r.CVE, store.FormatTS(r.ReadAt), r.Fixes, covers, boolInt(r.Failed), retry); err != nil {
			return false, fmt.Errorf("feeds: write fix history: %w", err)
		}
		after, err := sig(r.CVE)
		if err != nil {
			return false, fmt.Errorf("feeds: read fix history: %w", err)
		}
		changed = changed || before != after
	}
	return changed, nil
}

// heldFixHistory is the feed's note: how many CVEs have a fix NVD's history dates, and what that is for.
func heldFixHistory(ctx context.Context, tx *sql.Tx) (string, error) {
	n, err := historyHeldTx(ctx, tx)
	if err != nil {
		return "", err
	}
	cves := "CVEs"
	if n == 1 {
		cves = "CVE"
	}
	return fmt.Sprintf("The day NVD first stated the fixes of %s %s, one fact of a not-affected proof. Never a CVE verdict on its own.", grouped(n), cves), nil
}

// historyHeldTx is how many CVEs have a fix NVD's history dates (the feed's count).
func historyHeldTx(ctx context.Context, tx *sql.Tx) (int, error) {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT cve) FROM feeds_fix_history`).Scan(&n); err != nil {
		return 0, fmt.Errorf("feeds: count fix history: %w", err)
	}
	return n, nil
}

// historyMemo keeps, per CVE, the sig (historyAsk.sig) under which historyHelps found nothing to gain, valid while the release lines
// and the feed's switch (lines) stay as they were: such a CVE is not counted again at every pull (about 2 s for 10,000 candidates).
// Kept in memory only: a restart counts every candidate once more. A CVE it skips wrongly is only asked later; it proves nothing.
type historyMemo struct {
	mu    sync.Mutex
	lines string
	none  map[string]string
}

// historyLinesSQL is the memo's key of the release lines: the pull time and switch of each source the lines come from, and the
// switch of this feed (it decides whether today's bound reads the history).
const historyLinesSQL = `SELECT ifnull((SELECT group_concat(id || '=' || ifnull(last_fetch, '') || '/' || rev, ',') FROM (SELECT id, last_fetch, rev
FROM feeds_source WHERE id IN (SELECT DISTINCT source_id FROM feeds_release_line) ORDER BY id)), '') || ';' ||
ifnull((SELECT enabled || '/' || rev FROM feeds_source WHERE id = '` + fixHistoryFeedID + `'), '')`

// historyDue is the CVEs whose change history is worth asking for now: a CVE a public source names (an exploited list, a public signal,
// or published inside the reporting window: Window.publicListedSQL, never a CVE only this box's devices, findings, alerts or custom
// feeds make interesting) whose NVD rows state an excluded end for a product with release lines, not set aside (retry_at: a failed
// read for historyFailedAgain, a CVE NVD did not answer for historyBusyAgain), and never read, read while NVD's rows stated other
// fixes (nvdFixesSQL), or whose read failed; and, of those, only the ones the history could help (historyHelps). Exploited ones
// first, then those with the most release lines to gain, then the oldest.
func (s *Store) historyDue(ctx context.Context, now time.Time) ([]historyAsk, error) {
	w, err := s.Window(ctx, now)
	if err != nil {
		return nil, err
	}
	var lineKey string
	if err := s.db.Reader().QueryRowContext(ctx, historyLinesSQL).Scan(&lineKey); err != nil {
		return nil, fmt.Errorf("feeds: fix history due: %w", err)
	}
	q, err := s.db.Reader().QueryContext(ctx, `SELECT c.cve, ifnull(c.modified, '') || '|' || ifnull(c.record_at, ''), ifnull(c.published, ''),
c.cve IN (`+missingKEVSQL+`) FROM feeds_cve c
LEFT JOIN feeds_fix_history_read h ON h.cve = c.cve
WHERE c.modified IS NOT NULL
  AND (c.cve IN (`+w.publicListedSQL()+`) OR c.published >= ?)
  AND (h.retry_at IS NULL OR h.retry_at <= ?)
  AND (h.cve IS NULL OR h.failed = 1 OR h.fixes <> `+nvdFixesSQL+`)
  AND EXISTS (SELECT 1 FROM feeds_cve_range r JOIN feeds_release_line l ON l.vendor = r.vendor AND l.product = r.product
    JOIN feeds_source s ON s.id = l.source_id AND s.enabled = 1 WHERE r.cve = c.cve AND r.origin = 'nvd' AND r.end_excl <> '')`,
		store.FormatTS(w.Cutoff), store.FormatTS(now))
	if err != nil {
		return nil, fmt.Errorf("feeds: fix history due: %w", err)
	}
	s.history.mu.Lock()
	defer s.history.mu.Unlock()
	if s.history.lines != lineKey || s.history.none == nil {
		s.history.lines, s.history.none = lineKey, map[string]string{}
	}
	var cands []historyAsk
	for q.Next() {
		var a historyAsk
		if err := q.Scan(&a.CVE, &a.sig, &a.published, &a.Exploited); err != nil {
			_ = q.Close()
			return nil, fmt.Errorf("feeds: fix history due: %w", err)
		}
		if s.history.none[a.CVE] != a.sig {
			cands = append(cands, a)
		}
	}
	_ = q.Close()
	if err := q.Err(); err != nil {
		return nil, fmt.Errorf("feeds: fix history due: %w", err)
	}
	var out []historyAsk
	for chunk := range slices.Chunk(cands, 400) {
		helped, err := s.historyHelped(ctx, chunk)
		if err != nil {
			return nil, err
		}
		out = append(out, helped...)
	}
	slices.SortStableFunc(out, func(a, b historyAsk) int {
		if a.Exploited != b.Exploited {
			if a.Exploited {
				return -1
			}
			return 1
		}
		return cmp.Or(b.lines-a.lines, strings.Compare(a.published, b.published), strings.Compare(a.CVE, b.CVE))
	})
	return out, nil
}

// historyHelped is the asks of chunk the history could help (historyHelps), with the fixes NVD's rows of each state now; the others
// go into the memo. The caller holds s.history.mu.
func (s *Store) historyHelped(ctx context.Context, chunk []historyAsk) ([]historyAsk, error) {
	ids := make([]string, len(chunk))
	pub := make(map[string]string, len(chunk))
	for i, a := range chunk {
		ids[i], pub[a.CVE] = a.CVE, a.published
	}
	cur, err := s.fixBounds(ctx, ids, nil)
	if err != nil {
		return nil, err
	}
	best, err := s.fixBounds(ctx, ids, pub)
	if err != nil {
		return nil, err
	}
	var keys []ProductKey
	for _, bs := range best {
		for _, b := range bs {
			keys = append(keys, ProductKey{Vendor: b.Vendor, Product: b.Product})
		}
	}
	lines, err := s.ReleaseLines(ctx, keys)
	if err != nil {
		return nil, err
	}
	byKey := make(map[string][]ReleaseLine, len(lines))
	for k, ls := range lines {
		byKey[productid.NormKey(k.Vendor, k.Product)] = ls
	}
	var out []historyAsk
	for _, a := range chunk {
		if a.lines = historyHelps(cur[a.CVE], best[a.CVE], byKey); a.lines > 0 {
			out = append(out, a)
		} else {
			s.history.none[a.CVE] = a.sig
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	list, err := json.Marshal(slices.Collect(func(yield func(string) bool) {
		for _, a := range out {
			if !yield(a.CVE) {
				return
			}
		}
	}))
	if err != nil {
		return nil, fmt.Errorf("feeds: fix history due: %w", err)
	}
	fixes, err := stringPairs(ctx, s.db.Reader(), `SELECT c.cve, `+nvdFixesSQL+` FROM feeds_cve c WHERE c.cve IN (SELECT value FROM json_each(?))`, string(list))
	if err != nil {
		return nil, fmt.Errorf("feeds: fix history due: %w", err)
	}
	for i := range out {
		out[i].Fixes = fixes[out[i].CVE]
	}
	return out, nil
}

// stringPairs is a query of two text columns as a map from the first to the second.
func stringPairs(ctx context.Context, q queryer, query string, args ...any) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// historyHelps is how many release lines of the CVE's products, past every fix the product's rows state, dating every fix NVD states
// by the CVE's publication (best: the earliest the history can give) would let findings prove (first released after the bound) that
// today's bound (now) does not. Version numbers that do not compare count as past: asking costs one request, proving is findings'
// own rule.
func historyHelps(now, best []FixBound, lines map[string][]ReleaseLine) int {
	n := 0
	for _, b := range best {
		k := productid.NormKey(b.Vendor, b.Product)
		i := slices.IndexFunc(now, func(n FixBound) bool { return productid.NormKey(n.Vendor, n.Product) == k })
		if i < 0 || b.At.IsZero() {
			continue
		}
		for _, l := range lines[k] {
			day := l.Released.Add(-historyDayLead)
			if !day.After(b.At) || day.After(now[i].At) || !dottedNumbers(l.Line) {
				continue
			}
			if !slices.ContainsFunc(b.Fixes, func(f string) bool { c, ok := cmpVersions(f, l.Line); return ok && c > 0 }) {
				n++
			}
		}
	}
	return n
}

// dottedNumbers says s is a release line name of dotted numbers ("160", "17.5").
func dottedNumbers(s string) bool {
	for p := range strings.SplitSeq(s, ".") {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return s != ""
}

// historyStated is the fixes NVD's history dates for the CVEs of list, while the feed is on: by CVE, then productid.NormKey of vendor
// and product, then the fix. A day NVD stated a value stays true whatever NVD changed after the read: a value it later replaced is no
// longer one the rows state, so it dates nothing, and a value the history does not date keeps the record's time.
func historyStated(ctx context.Context, q queryer, list string) (map[string]map[string]map[string]time.Time, error) {
	rows, err := q.QueryContext(ctx, `SELECT f.cve, f.vendor, f.product, f.fix, f.stated_at FROM feeds_fix_history f
JOIN feeds_fix_history_read h ON h.cve = f.cve AND h.failed = 0
JOIN feeds_source s ON s.id = '`+fixHistoryFeedID+`' AND s.enabled = 1
WHERE f.cve IN (SELECT value FROM json_each(?))`, list)
	if err != nil {
		return nil, fmt.Errorf("feeds: fix history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]map[string]map[string]time.Time{}
	for rows.Next() {
		var cve, vendor, product, fix, at string
		if err := rows.Scan(&cve, &vendor, &product, &fix, &at); err != nil {
			return nil, fmt.Errorf("feeds: fix history: %w", err)
		}
		t, err := parseTS(at)
		if err != nil {
			continue
		}
		k := productid.NormKey(vendor, product)
		if out[cve] == nil {
			out[cve] = map[string]map[string]time.Time{}
		}
		if out[cve][k] == nil {
			out[cve][k] = map[string]time.Time{}
		}
		out[cve][k][fix] = t
	}
	return out, rows.Err()
}
