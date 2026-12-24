package feeds

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// What findings' match reads of a CVE (cmd/vedette keeps it per CVE: the exploited lists' entries and the catalogue's) is built from
// the rows of the tables of matchTables. The database tells this package, after each committed write, the CVEs of the rows it changed
// in them (store.WatchRows): the kept entries of those CVEs are built again and every other one is still current. The release lines are
// read by product, not by CVE (withReleases): a commit that wrote them names the products of its rows (MatchChange.Products), and a
// reader builds again the entries whose rows name one of them. A change to a table watched whole (the CNA list: it can change what
// many CVEs read) means every CVE. What an entry reads of
// feeds_source (a feed on or off, its rev, the CNA list's freshness) is not a row change of a CVE: MatchChange.Global carries it, and
// a reader starts again when it moved. EPSS is read again for every set (EPSSOf), not kept: its daily pull writes every row.
// TestMatchTablesCoverTheFeedsTables classifies every table of this package.

// globalSQL is what entries read of feeds_source: each feed's on/off and rev, and for a feed that holds a CNA list whether its last
// good pull is recent (cnaFreshSQL: cnaOrgSQL reads the list only then; another feed's freshness changes no entry).
const globalSQL = `SELECT ifnull(group_concat(id || '=' || enabled || '/' || rev || '/' || fresh, ','), '') FROM
(SELECT s.id, s.enabled, s.rev, CASE WHEN EXISTS (SELECT 1 FROM feeds_cna n WHERE n.source_id = s.id) THEN ` + cnaFreshSQL + ` ELSE '' END AS fresh
FROM feeds_source s ORDER BY s.id)`

// globalTables are the tables globalSQL reads: a commit that wrote one reads it again. feeds_cna is watched whole already (matchTables).
var globalTables = []string{"feeds_source", "feeds_cna"}

// matchTables are the tables match entries are built from: by the column naming the CVE of a row, or "" for a table watched whole;
// productTables are those watched by the column naming the product of a row instead.
var matchTables = map[string]string{
	"feeds_cve":              "cve",
	"feeds_cve_range":        "cve",
	"feeds_cve_ref":          "cve",
	"feeds_cve_metric":       "cve",
	"feeds_kev":              "cve",
	"feeds_signal":           "cve",
	"feeds_distro_fix":       "cve",
	"feeds_distro_triage":    "cve",
	"feeds_fix_history":      "cve",
	"feeds_fix_history_read": "cve",
	"feeds_cna":              "",
}

// productTables: the release lines (a product's vendor is left out: a product of the same name by another vendor is built again too,
// which costs a few entries and is never wrong).
var productTables = map[string]string{
	"feeds_release_line": "product",
}

// setTables are read again for every match set and never kept with an entry (cmd/vedette withLines, EPSSOf), and feeds_identity, the
// makers' index a device's lines are named by. A reader that keeps an answer made from them (an entry with its lines and score, a page's
// data) starts again when one of them was written, when a line source went stale or came back (readStale), or when the reporting window
// was set (MatchChange.PerSet). The pulls that run for hours on a new box (NVD's, the CVE Program's) write none of them.
var setTables = []string{"feeds_line_cve", "feeds_line_status", "feeds_line_support", "feeds_epss", "feeds_identity"}

// MatchTables are the tables match entries are built from, sorted (matchTables, productTables): a test of the entries' readers drops
// every other one.
func MatchTables() []string {
	t := slices.AppendSeq(slices.Collect(maps.Keys(matchTables)), maps.Keys(productTables))
	slices.Sort(t)
	return t
}

// SetTables are the tables read anew for every match set whose writes MatchChange.PerSet counts, sorted (setTables).
func SetTables() []string { return slices.Sorted(slices.Values(setTables)) }

// journalKeep is how many changed CVEs and products the journal remembers over its commits; a reader further behind starts again
// (MatchChange.All), and a commit that changed more is kept as All (a pull that rewrites every CVE: the reader reads everything again
// anyway).
const journalKeep = 50_000

// matchJournal is the CVEs and products each committed write changed, per database, newest last, at most keep of them (held).
type matchJournal struct {
	once    sync.Once
	db      *store.DB
	keep    int
	mu      sync.Mutex
	seq     uint64
	held    int
	commits []journalCommit
	// global is globalSQL as last read, read again after every commit that wrote a table of globalTables (before the next write can
	// commit) and globalGen counts its changes: a value that changes and changes back is still two changes, so a reader that kept
	// entries built while it was away never takes them for current (MatchChange.Global). globalMu: one read at a time, each stored in
	// the order it was read.
	globalMu   sync.Mutex
	global     string
	globalGen  uint64
	globalRead bool
	perSet     uint64 // counts the changes of what is read anew for every match set (MatchChange.PerSet)
	stale      string // the line sources whose word was stale when it was last read (readStale)
}

type journalCommit struct {
	seq      uint64
	all      bool
	cves     []string
	products []string // normalised (productid.Norm)
}

// size is what c counts toward the journal's bound.
func (c journalCommit) size() int { return len(c.cves) + len(c.products) }

var journals sync.Map // *store.DB -> *matchJournal

// journalOf is db's journal, watching db's writes from its first call on.
func journalOf(db *store.DB) *matchJournal {
	v, _ := journals.LoadOrStore(db, &matchJournal{db: db, seq: 1, keep: journalKeep}) // 1: a reader's "no position yet" (0) is never the journal's position
	j := v.(*matchJournal)
	j.once.Do(func() { // watching before any caller reads the journal
		watch := maps.Clone(matchTables)
		maps.Copy(watch, productTables)
		watch["feeds_source"] = "id"
		watch["core_setting"] = "key"
		for _, t := range setTables {
			watch[t] = ""
		}
		db.WatchRows(watch, j.note)
	})
	return j
}

// readGlobal reads globalSQL now and counts a change (globalGen) when it differs from the last value, or when it cannot be read: a reader
// then starts again, and the next read (since) tries again.
func (j *matchJournal) readGlobal(ctx context.Context) error {
	j.globalMu.Lock()
	defer j.globalMu.Unlock()
	var g string
	err := j.db.Reader().QueryRowContext(ctx, globalSQL).Scan(&g)
	j.mu.Lock()
	defer j.mu.Unlock()
	if err != nil || !j.globalRead || g != j.global {
		j.globalGen++
	}
	j.global, j.globalRead = g, err == nil
	if err != nil {
		return fmt.Errorf("feeds: match changes: %w", err)
	}
	return nil
}

// lineFeed says feed id is a line source (line-sources.json).
func lineFeed(id string) bool {
	cat, err := lineCat()
	_, ok := cat.sources[id]
	return ok || err != nil
}

// readStale reads which line sources are stale now, as LineData reads it, and says whether that changed since it was last read (a
// failed read counts as a change). What only the clock changes is not seen here: a reader bounds the age of what it keeps.
func (j *matchJournal) readStale(ctx context.Context) bool {
	j.globalMu.Lock()
	defer j.globalMu.Unlock()
	srcs, err := (&Store{db: j.db}).sources(ctx)
	if err != nil {
		return true
	}
	now, stale := time.Now(), ""
	for _, r := range srcs {
		if r.Builtin && r.Enabled && lineFeed(r.ID) && (r.LastSuccess == nil || r.LastSuccess.After(now) || now.Sub(*r.LastSuccess) > interval(r.IntervalHours)+lineStaleAfter) {
			stale += r.ID + ","
		}
	}
	changed := stale != j.stale
	j.stale = stale
	return changed
}

// note records one committed write.
func (j *matchJournal) note(c store.RowChanges) {
	global := c.All
	for _, table := range globalTables {
		_, wrote := c.Keys[table]
		global = global || wrote
	}
	if global && j.db != nil {
		_ = j.readGlobal(context.Background()) // a failed read counts as a change
	}
	perSet := c.All || slices.Contains(c.Keys["core_setting"], windowSettingKey)
	for _, table := range setTables {
		_, wrote := c.Keys[table]
		perSet = perSet || wrote
	}
	if (c.All || slices.ContainsFunc(c.Keys["feeds_source"], lineFeed)) && j.db != nil {
		perSet = j.readStale(context.Background()) || perSet
	}
	if perSet {
		j.mu.Lock()
		j.perSet++
		j.mu.Unlock()
	}
	commit := journalCommit{all: c.All}
	seen := map[string]bool{}
	for table, keys := range c.Keys {
		if _, byProduct := productTables[table]; byProduct {
			commit.products = append(commit.products, keys...)
			continue
		}
		col, watched := matchTables[table]
		if !watched {
			continue
		}
		if col == "" {
			commit.all = true
			continue
		}
		for _, k := range keys {
			if !seen[k] {
				seen[k] = true
				commit.cves = append(commit.cves, k)
			}
		}
	}
	for i, p := range commit.products {
		commit.products[i] = productid.Norm(p)
	}
	slices.Sort(commit.products)
	commit.products = slices.Compact(commit.products)
	if !commit.all && commit.size() == 0 {
		return
	}
	if commit.all || commit.size() > j.keep {
		commit.all, commit.cves, commit.products = true, nil, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	commit.seq = j.seq
	j.commits = append(j.commits, commit)
	j.held += commit.size()
	n := 0
	for ; n < len(j.commits)-1 && j.held > j.keep; n++ {
		j.held -= j.commits[n].size()
	}
	j.commits = slices.Delete(j.commits, 0, n)
}

// MatchChange is what changed in the tables match entries are built from since a reader's last look (MatchChanges).
type MatchChange struct {
	// Seq is the journal's position now: the reader's next `since`.
	Seq uint64
	// All says every CVE may have changed: the reader has no position (since 0), is further behind than the journal remembers, or a
	// write changed a table watched whole or rows the database could not name.
	All bool
	// CVEs are the CVEs whose rows changed after since (each once, sorted), when not All.
	CVEs []string
	// Products are the products whose release lines changed after since, normalised (productid.Norm of the product alone, whatever
	// its vendor; each once, sorted), when not All: the entries whose rows name one of them read other lines now.
	Products []string
	// Global names what entries read of the feeds' settings (globalSQL: each feed's on/off and rev, a CNA list's freshness) as of Seq: it
	// moves with every change of them, also one that is undone later. A reader whose Global differs starts again.
	Global string
	// PerSet moves with every change of what is read anew for each match set (setTables): a reader that keeps an answer made from it
	// starts again when it differs. A reader that keeps the entries alone and reads the rest itself does not need it.
	PerSet uint64
}

// MatchChanges is what changed after since (a MatchChange.Seq this database's journal gave; 0 for none). Read the journal before the
// data: a write committed after the call is in the next call's answer.
func (s *Store) MatchChanges(ctx context.Context, since uint64) (MatchChange, error) {
	return journalOf(s.db).since(ctx, since)
}

// since is MatchChanges of the journal.
func (j *matchJournal) since(ctx context.Context, since uint64) (MatchChange, error) {
	j.mu.Lock()
	read := j.globalRead
	j.mu.Unlock()
	if !read && j.db != nil { // the first reader (or the first after a failed read)
		if err := j.readGlobal(ctx); err != nil {
			return MatchChange{}, err
		}
	}
	j.mu.Lock()
	ch := MatchChange{Seq: j.seq, All: since == 0, Global: strconv.FormatUint(j.globalGen, 10), PerSet: j.perSet}
	var newer []journalCommit // the commits after since, read outside the lock (a commit's CVEs are never written again)
	if !ch.All && since < j.seq {
		if len(j.commits) == 0 || j.commits[0].seq > since+1 {
			ch.All = true // older than the journal remembers
		}
		i := len(j.commits)
		for i > 0 && j.commits[i-1].seq > since {
			i--
		}
		newer = slices.Clone(j.commits[i:]) // note trims j.commits in place
	}
	j.mu.Unlock()
	seen := map[string]bool{}
	for _, c := range newer {
		if ch.All = ch.All || c.all; ch.All {
			break
		}
		for _, cve := range c.cves {
			if !seen[cve] {
				seen[cve] = true
				ch.CVEs = append(ch.CVEs, cve)
			}
		}
		ch.Products = append(ch.Products, c.products...)
	}
	if ch.All {
		ch.CVEs, ch.Products = nil, nil
	} else {
		slices.Sort(ch.CVEs)
		slices.Sort(ch.Products)
		ch.Products = slices.Compact(ch.Products)
	}
	return ch, nil
}
