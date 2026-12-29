package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/orgtime"
)

// The Feeds page shows each feed's count with a note. For most feeds the count says itself (entries of a list, indicators,
// scores). For the feeds below it does not: it can be 0 on a healthy box, or it counts something other than what the name
// suggests (CVEs with versions, package rows, Windows releases). Their note starts with what the feed holds, counted from the
// stored data (Service.live), then the last pull's own sentence (rows rejected, records read). Counted from the data, the sentence is
// right after an update, before the feed's next pull, and after another feed changed what it counts (the CISA list grew, NVD gave
// versions), which a sentence stored by the feed's own pull would miss.

// heldNotes says, for each built-in feed whose count needs words, what it holds now. TestHeldNotes_EveryBuiltinFeedIsDecided keeps
// every built-in feed decided: here, or in the test's list of feeds whose count says itself.
var heldNotes = map[string]func(context.Context, *sql.Tx) (string, error){
	nvdFeedID:           heldNVD,
	cveOrgFeedID:        heldCVEOrg,
	ubuntuOSVFeedID:     heldDistro(ubuntuOSVFeedID),
	ubuntuVEXFeedID:     heldDistro(ubuntuVEXFeedID),
	debianTrackerFeedID: heldDistro(debianTrackerFeedID),
	alpineOSVFeedID:     heldDistro(alpineOSVFeedID),
	redhatOSVFeedID:     heldDistro(redhatOSVFeedID),
	almaOSVFeedID:       heldDistro(almaOSVFeedID),
	redhatVEXFeedID:     heldDistroOf(redhatVEXFeedID, ""), // every package's rows of the documents read, not the devices' packages
	winRelFeedID:        heldWinRel,
	pocGitHubFeedID:     heldPoC,
	nodeLineFeedID:      func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, nodeLineFeedID) },
	oracleLineFeedID:    func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, oracleLineFeedID) },
	openjdkFeedID:       func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, openjdkFeedID) },
	bulletinsFeedID:     func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, bulletinsFeedID) },
	officeFeedID:        func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, officeFeedID) },
	advisoriesFeedID:    func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, advisoriesFeedID) },
	osvGoFeedID:         func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, osvGoFeedID) },
	dotnetFeedID:        func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, dotnetFeedID) },
	announcementsFeedID: func(ctx context.Context, tx *sql.Tx) (string, error) { return lineHeld(ctx, tx, announcementsFeedID) },
	eolFeedID:           func(ctx context.Context, tx *sql.Tx) (string, error) { return supportHeld(ctx, tx, eolFeedID) },
	fixHistoryFeedID:    heldFixHistory,
	readingsFeedID:      heldReadings,
}

// heldFrom names, for each feed of heldNotes, the feeds whose data its sentence counts. That data is written only by a pull of one
// of them (in the transaction that records the pull) or by an edit of one of them (a key removed), so their last_fetch and rev
// change with it: they key the sentence counted last (heldNow). TestHeldNotes_FollowTheData checks every feed.
var heldFrom = map[string][]string{
	nvdFeedID:           {nvdFeedID},
	cveOrgFeedID:        {cveOrgFeedID, nvdFeedID, recentFeedID, kevFeedID, vulnCheckFeedID},
	ubuntuOSVFeedID:     {ubuntuOSVFeedID, kevFeedID, vulnCheckFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	ubuntuVEXFeedID:     {ubuntuVEXFeedID, kevFeedID, vulnCheckFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	debianTrackerFeedID: {debianTrackerFeedID, kevFeedID, vulnCheckFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	alpineOSVFeedID:     {alpineOSVFeedID, kevFeedID, vulnCheckFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	redhatOSVFeedID:     {redhatOSVFeedID, kevFeedID, vulnCheckFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	almaOSVFeedID:       {almaOSVFeedID, kevFeedID, vulnCheckFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	redhatVEXFeedID:     {redhatVEXFeedID, kevFeedID, vulnCheckFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	winRelFeedID:        {winRelFeedID},
	pocGitHubFeedID:     {pocGitHubFeedID},
	nodeLineFeedID:      {nodeLineFeedID, nvdFeedID, recentFeedID, cveOrgFeedID}, // their counts are of the catalogue's CVEs, which these write
	oracleLineFeedID:    {oracleLineFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	openjdkFeedID:       {openjdkFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	bulletinsFeedID:     {bulletinsFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	officeFeedID:        {officeFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	advisoriesFeedID:    {advisoriesFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	osvGoFeedID:         {osvGoFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	dotnetFeedID:        {dotnetFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	announcementsFeedID: {announcementsFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
	eolFeedID:           {eolFeedID},
	fixHistoryFeedID:    {fixHistoryFeedID, nvdFeedID, recentFeedID, cveOrgFeedID}, // the catalogue's pruning drops the rows of CVEs it no longer keeps
	readingsFeedID:      {readingsFeedID, nvdFeedID, recentFeedID, cveOrgFeedID},
}

// heldCache keeps each feed's sentence with the key it was counted under: a count reads every row of its feed (cve-org's whole
// catalogue: 2 to 4 seconds on a small box while it loads), and Settings, the findings page and the readiness panel read the list of
// feeds every few seconds. A read never waits for a count: it shows the sentence it has, none right after a start, and leaves the count
// to the light lane (owed, countOwed). On a slow disk a count takes minutes, and a request that ended meanwhile threw it away.
type heldCache struct {
	mu   sync.Mutex
	held map[string]heldEntry
	owed map[string]bool // the sentences a read found missing or older than their data
	one  sync.Mutex      // held while a sentence is counted: one count at a time
}

type heldEntry struct{ key, note string }

// heldNow is what feed id holds: "" for a feed whose count says itself, or when the count fails (logged; the row keeps its pull's own
// note), and until it was counted once. The light lane, asked to run now, counts it the first time it is asked for and again once a feed
// of heldFrom[id] pulled or was edited; the read after that shows it. Without a lane to ask (Deps.Wake nil) it is counted here.
func (s *Service) heldNow(ctx context.Context, id string) string {
	if heldNotes[id] == nil {
		return ""
	}
	key, err := heldKey(ctx, s.DB.Reader(), id)
	if err != nil {
		s.heldFailed(ctx, id, err)
		return ""
	}
	s.held.mu.Lock()
	e, counted := s.held.held[id]
	if counted && e.key == key {
		s.held.mu.Unlock()
		return e.note
	}
	if s.Wake == nil {
		s.held.mu.Unlock()
		return s.countHeld(ctx, id)
	}
	if s.held.owed == nil {
		s.held.owed = map[string]bool{}
	}
	s.held.owed[id] = true
	s.held.mu.Unlock()
	s.Wake(JobPull)
	return e.note
}

// countOwed counts the sentences the reads found missing, between two pulls of the light lane (a new box pulls for a long time), and with
// older those older than their data too, once the lane has pulled: each pull changes what several of them count.
func (s *Service) countOwed(ctx context.Context, older bool) {
	s.held.mu.Lock()
	var ids []string
	for _, id := range slices.Sorted(maps.Keys(s.held.owed)) {
		if _, counted := s.held.held[id]; older || !counted {
			ids = append(ids, id)
			delete(s.held.owed, id)
		}
	}
	s.held.mu.Unlock()
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		s.countHeld(ctx, id)
	}
}

// countHeld is the sentence of feed id counted from the data as it is now, and keeps it; "" when the count fails.
func (s *Service) countHeld(ctx context.Context, id string) string {
	s.held.one.Lock()
	defer s.held.one.Unlock()
	note, err := func() (string, error) {
		tx, err := s.DB.Reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return "", err
		}
		defer func() { _ = tx.Rollback() }()
		key, err := heldKey(ctx, tx, id)
		if err != nil {
			return "", err
		}
		s.held.mu.Lock()
		e, ok := s.held.held[id]
		s.held.mu.Unlock()
		if ok && e.key == key { // counted while this one waited its turn
			return e.note, nil
		}
		note, err := heldNotes[id](ctx, tx)
		if err != nil {
			return "", err
		}
		s.held.mu.Lock()
		defer s.held.mu.Unlock()
		if s.held.held == nil {
			s.held.held = map[string]heldEntry{}
		}
		s.held.held[id] = heldEntry{key, note}
		return note, nil
	}()
	if err != nil {
		s.heldFailed(ctx, id, err)
		return ""
	}
	return note
}

func (s *Service) heldFailed(ctx context.Context, id string, err error) {
	if ctx.Err() == nil {
		s.Log.ErrorContext(ctx, "feeds: what the feed holds could not be counted", "feed", id, "error", err)
	}
}

// heldKey is the last pull and the edit count of each feed of heldFrom[id]; a count reads it in its own transaction.
func heldKey(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, id string) (string, error) {
	from, err := json.Marshal(heldFrom[id])
	if err != nil {
		return "", fmt.Errorf("feeds: held key: %w", err)
	}
	var key sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT group_concat(k, ' ') FROM (SELECT id || '@' || coalesce(last_fetch, '') || '#' || rev AS k
FROM feeds_source WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id)`, string(from)).Scan(&key); err != nil {
		return "", fmt.Errorf("feeds: held key: %w", err)
	}
	return key.String, nil
}

// withHeld puts what a feed holds in front of a note.
func withHeld(held, note string) string { return strings.TrimSpace(held + " " + note) }

// kevSet is the CVEs of the exploited lists (the CISA list, and VulnCheck KEV when its key is set), as SQL.
const kevSet = `SELECT cve FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev')`

func counts(ctx context.Context, tx *sql.Tx, q string, args []any, into ...any) error {
	return tx.QueryRowContext(ctx, q, args...).Scan(into...)
}

// cves is "1 exploited CVE" or "41 exploited CVEs".
func cves(n int, what string) string {
	if n == 1 {
		return "1 " + what + " CVE"
	}
	return grouped(n) + " " + what + " CVEs"
}

func heldNVD(ctx context.Context, tx *sql.Tx) (string, error) {
	var all, ranged int
	if err := counts(ctx, tx, `SELECT count(*), count(*) FILTER (WHERE EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = c.cve AND r.origin = 'nvd'))
FROM feeds_cve c WHERE c.nvd_at IS NOT NULL AND c.cve IN (`+kevSet+`)`, nil, &all, &ranged); err != nil {
		return "", err
	}
	if all == 0 {
		return "", nil // not loaded yet: the row says so
	}
	return fmt.Sprintf("NVD records of %s; %s of them name affected versions.", cves(all, "exploited"), grouped(ranged)), nil
}

// heldCVEOrg: the feed counts the catalogue CVEs whose CVE record was read; what matters is how many of those NVD gives no affected
// versions for get them from their record, for the catalogue and for the exploited CVEs.
func heldCVEOrg(ctx context.Context, tx *sql.Tx) (string, error) {
	var all, read, gap, held int
	if err := counts(ctx, tx, `SELECT count(*), count(*) FILTER (WHERE c.record_at IS NOT NULL),
count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = c.cve AND r.origin = 'nvd')),
count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = c.cve AND r.origin = 'nvd')
  AND EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = c.cve AND r.origin IN ('cna', 'adp') AND `+genericRowSQL+`))
FROM feeds_cve c`, nil, &all, &read, &gap, &held); err != nil {
		return "", err
	}
	var kevGap int
	if err := counts(ctx, tx, `SELECT count(*) FROM (SELECT DISTINCT cve FROM feeds_kev WHERE source_id IN ('cisa-kev', 'vulncheck-kev')) v
WHERE NOT EXISTS (SELECT 1 FROM feeds_cve_range r WHERE r.cve = v.cve AND r.origin = 'nvd')`, nil, &kevGap); err != nil {
		return "", err
	}
	var parts []string
	if read == 0 {
		parts = append(parts, "No CVE record read yet: the CVE Program's records of the catalogue's CVEs load at the next check.")
	} else {
		parts = append(parts, fmt.Sprintf("%s of %s catalogue CVEs have their record read; %s without affected versions from NVD, %s of them with versions from the record.",
			grouped(read), grouped(all), grouped(gap), grouped(held)))
	}
	if kevGap > 0 {
		aff, _, nvd, err := kevRecordView(ctx, tx)
		if err != nil {
			return "", err
		}
		held := 0
		for cve := range aff {
			if !nvd[cve] {
				held++
			}
		}
		parts = append(parts, fmt.Sprintf("Exploited: %s without affected versions from NVD, %s of them with versions from the record.", grouped(kevGap), grouped(held)))
	}
	return strings.Join(parts, " "), nil
}

// heldDistro: a distribution feed counts one row per package, release and CVE, not CVEs. Grouped by CVE first, so the CISA list is
// looked up once per CVE, not once per row (half the time of counting DISTINCT twice over the rows). Only the CVEs the catalogue
// holds count: the rows of the devices' packages are kept for every CVE, and no match reads the others.
func heldDistro(id string) func(context.Context, *sql.Tx) (string, error) {
	return heldDistroOf(id, " of the packages your devices run")
}

// heldDistroOf is heldDistro with the words that say whose packages the other CVEs' rows are of ("" when every package's are kept).
func heldDistroOf(id, whose string) func(context.Context, *sql.Tx) (string, error) {
	return func(ctx context.Context, tx *sql.Tx) (string, error) {
		var rows, all, kev int
		if err := counts(ctx, tx, `SELECT coalesce(sum(n), 0), count(*), coalesce(sum(kev), 0)
FROM (SELECT count(*) AS n, cve IN (`+kevSet+`) AS kev FROM (SELECT cve FROM feeds_distro_fix WHERE source_id = ?1
UNION ALL SELECT cve FROM feeds_distro_triage WHERE source_id = ?1) WHERE cve IN (SELECT cve FROM feeds_cve) OR cve IN (`+kevSet+`) GROUP BY cve)`, []any{id}, &rows, &all, &kev); err != nil {
			return "", err
		}
		if rows == 0 {
			return "", nil
		}
		t := "Counts one record per package, release and CVE: " + cves(kev, "exploited")
		if other := all - kev; other > 0 {
			t += fmt.Sprintf(" and %s%s", cves(other, "other"), whose)
		}
		return t + ".", nil
	}
}

func heldWinRel(ctx context.Context, tx *sql.Tx) (string, error) {
	var rels, ups int
	var newest sql.NullString
	if err := counts(ctx, tx, `SELECT (SELECT count(*) FROM feeds_winrel), (SELECT count(*) FROM feeds_winrel_update), (SELECT max(day) FROM feeds_winrel_update)`, nil,
		&rels, &ups, &newest); err != nil {
		return "", err
	}
	if rels == 0 {
		return "", nil
	}
	what := "Windows releases"
	if rels == 1 {
		what = "Windows release"
	}
	t := fmt.Sprintf("%s %s on Microsoft's release information pages", grouped(rels), what)
	if d, err := time.Parse(time.DateOnly, newest.String); err == nil && ups > 0 {
		upd := "monthly updates"
		if ups == 1 {
			upd = "monthly update"
		}
		t += fmt.Sprintf(", with %s %s, the newest of %s", grouped(ups), upd, orgtime.CalendarDay(d))
	}
	return t + ".", nil
}

// heldReadings says how many CVE readings the box holds and how many are used now: of a CVE the catalogue holds, for which neither
// NVD nor the record's own fields give a version (readingInUse).
func heldReadings(ctx context.Context, tx *sql.Tx) (string, error) {
	var held, used int
	err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE `+readingInUse+`) FROM feeds_reading x`).Scan(&held, &used)
	if err != nil {
		return "", fmt.Errorf("feeds: count the CVE readings: %w", err)
	}
	if held == 0 {
		return "", nil
	}
	what := "CVEs"
	if held == 1 {
		what = "CVE"
	}
	return fmt.Sprintf("%s %s read by AI; %s of them in use, for CVEs that give no version anywhere else.", grouped(held), what, grouped(used)), nil
}
