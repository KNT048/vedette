package feeds

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/knt048/vedette/core/store"
)

// What findings' match reads of a CVE (cmd/vedette keeps it per CVE: the exploited lists' entries and the catalogue's) is built from
// the rows of the tables of matchTables. The database tells this package, after each committed write, the CVEs of the rows it changed
// in them (store.WatchRows): the kept entries of those CVEs are built again and every other one is still current. A change to a table
// watched whole (the CNA list, the release lines: each can change what many CVEs read) means every CVE. What an entry reads of
// feeds_source (a feed on or off, its rev, the CNA list's freshness) is not a row change of a CVE: MatchChange.Global carries it, and
// a reader starts again when it moved. TestMatchTablesCoverTheFeedsTables classifies every table of this package.

// matchTables are the tables match entries are built from: by the column naming the CVE of a row, or "" for a table watched whole.
var matchTables = map[string]string{
	"feeds_cve":              "cve",
	"feeds_cve_range":        "cve",
	"feeds_cve_ref":          "cve",
	"feeds_cve_metric":       "cve",
	"feeds_epss":             "cve",
	"feeds_kev":              "cve",
	"feeds_signal":           "cve",
	"feeds_distro_fix":       "cve",
	"feeds_distro_triage":    "cve",
	"feeds_fix_history":      "cve",
	"feeds_fix_history_read": "cve",
	"feeds_cna":              "",
	"feeds_release_line":     "",
}

// MatchTables are the tables match entries are built from, sorted (matchTables): a test of the entries' readers drops every other one.
func MatchTables() []string {
	return slices.Sorted(maps.Keys(matchTables))
}

// journalKeep is how many changed CVEs the journal remembers over its commits; a reader further behind starts again (MatchChange.All),
// and a commit that changed more is kept as All (a pull that rewrites every CVE: the reader reads everything again anyway).
const journalKeep = 50_000

// matchJournal is the CVEs each committed write changed, per database, newest last, at most keep of them (held).
type matchJournal struct {
	once    sync.Once
	keep    int
	mu      sync.Mutex
	seq     uint64
	held    int
	commits []journalCommit
}

type journalCommit struct {
	seq  uint64
	all  bool
	cves []string
}

var journals sync.Map // *store.DB -> *matchJournal

// journalOf is db's journal, watching db's writes from its first call on.
func journalOf(db *store.DB) *matchJournal {
	v, _ := journals.LoadOrStore(db, &matchJournal{seq: 1, keep: journalKeep}) // 1: a reader's "no position yet" (0) is never the journal's position
	j := v.(*matchJournal)
	j.once.Do(func() { db.WatchRows(matchTables, j.note) }) // watching before any caller reads the journal
	return j
}

// note records one committed write.
func (j *matchJournal) note(c store.RowChanges) {
	commit := journalCommit{all: c.All}
	seen := map[string]bool{}
	for table, keys := range c.Keys {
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
	if !commit.all && len(commit.cves) == 0 {
		return
	}
	if len(commit.cves) > j.keep {
		commit.all, commit.cves = true, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	commit.seq = j.seq
	j.commits = append(j.commits, commit)
	j.held += len(commit.cves)
	n := 0
	for ; n < len(j.commits)-1 && j.held > j.keep; n++ {
		j.held -= len(j.commits[n].cves)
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
	// Global is what entries read of the feeds' settings: each feed's on/off, rev and whether its last good pull is recent as the CNA
	// list's freshness reads it (cnaFreshSQL). A reader whose Global differs starts again.
	Global string
}

// MatchChanges is what changed after since (a MatchChange.Seq this database's journal gave; 0 for none). Read the journal before the
// data: a write committed after the call is in the next call's answer.
func (s *Store) MatchChanges(ctx context.Context, since uint64) (MatchChange, error) {
	ch := journalOf(s.db).since(since)
	err := s.db.Reader().QueryRowContext(ctx, `SELECT ifnull(group_concat(id || '=' || enabled || '/' || rev || '/' || fresh, ','), '') FROM
(SELECT s.id, s.enabled, s.rev, `+cnaFreshSQL+` AS fresh FROM feeds_source s ORDER BY s.id)`).Scan(&ch.Global)
	if err != nil {
		return MatchChange{}, fmt.Errorf("feeds: match changes: %w", err)
	}
	return ch, nil
}

// since is MatchChanges without Global.
func (j *matchJournal) since(since uint64) MatchChange {
	j.mu.Lock()
	ch := MatchChange{Seq: j.seq, All: since == 0}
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
	}
	if ch.All {
		ch.CVEs = nil
	} else {
		slices.Sort(ch.CVEs)
	}
	return ch
}
