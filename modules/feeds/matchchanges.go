package feeds

import (
	"context"
	"fmt"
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
	"feeds_line_cve":         "cve", // read per set (withLines, LineCVEs): a reader of which CVEs a line source reaches follows it too
	"feeds_line_status":      "cve",
	"feeds_cna":              "",
	"feeds_release_line":     "",
	"feeds_line_support":     "",
}

// journalKeep is how many committed writes the journal remembers; a reader further behind starts again (MatchChange.All).
const journalKeep = 4096

// matchJournal is the CVEs each committed write changed, per database, newest last.
type matchJournal struct {
	mu      sync.Mutex
	seq     uint64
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
	if j, ok := journals.Load(db); ok {
		return j.(*matchJournal)
	}
	j, loaded := journals.LoadOrStore(db, &matchJournal{seq: 1}) // 1: a reader's "no position yet" (0) is never the journal's position
	if !loaded {
		db.WatchRows(matchTables, j.(*matchJournal).note)
	}
	return j.(*matchJournal)
}

// note records one committed write.
func (j *matchJournal) note(c store.RowChanges) {
	commit := journalCommit{all: c.All}
	seen := map[string]bool{}
	for table, keys := range c.Keys {
		if matchTables[table] == "" {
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
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	commit.seq = j.seq
	j.commits = append(j.commits, commit)
	if n := len(j.commits) - journalKeep; n > 0 {
		j.commits = slices.Delete(j.commits, 0, n)
	}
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
	j := journalOf(s.db)
	j.mu.Lock()
	ch := MatchChange{Seq: j.seq, All: since == 0}
	if !ch.All && since < j.seq {
		if len(j.commits) == 0 || j.commits[0].seq > since+1 {
			ch.All = true // older than the journal remembers
		}
		seen := map[string]bool{}
		for i := len(j.commits) - 1; i >= 0 && j.commits[i].seq > since && !ch.All; i-- {
			c := j.commits[i]
			ch.All = c.all
			for _, cve := range c.cves {
				if !seen[cve] {
					seen[cve] = true
					ch.CVEs = append(ch.CVEs, cve)
				}
			}
		}
	}
	j.mu.Unlock()
	if ch.All {
		ch.CVEs = nil
	} else {
		slices.Sort(ch.CVEs)
	}
	err := s.db.Reader().QueryRowContext(ctx, `SELECT ifnull(group_concat(id || '=' || enabled || '/' || rev || '/' || fresh, ','), '') FROM
(SELECT s.id, s.enabled, s.rev, `+cnaFreshSQL+` AS fresh FROM feeds_source s ORDER BY s.id)`).Scan(&ch.Global)
	if err != nil {
		return MatchChange{}, fmt.Errorf("feeds: match changes: %w", err)
	}
	return ch, nil
}
