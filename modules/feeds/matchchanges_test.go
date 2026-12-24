package feeds

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// matchNotRead are the tables of this package no match entry is built from, with why: a new table is classified here or in
// matchTables or productTables before it ships (TestMatchTablesCoverTheFeedsTables). One whose reason says it is read for every set
// is in setTables too: what is kept of a page follows its writes (MatchChange.PerSet).
var matchNotRead = map[string]string{
	"feeds_data_loaded":   "one row saying the vulnerability data loaded once; it decides a device's check state, not a match entry",
	"feeds_cve_copy":      "the record copies a re-read starts from; entries read the rows written from them",
	"feeds_cve_old":       "which older CVEs the catalogue keeps (the prune and the fill read it); entries read the feeds_cve rows it keeps, whose writes are watched",
	"feeds_distro_listed": "what the distribution files list, read whole through DistroFresh per DistroFreshStamp (every pull of its feeds changes it), not per CVE",
	"feeds_line_cve":      "the line sources' word, read for every set (withLines, LineCVEs), never kept with an entry",
	"feeds_line_status":   "the line sources' word, read for every set (withLines), never kept with an entry",
	"feeds_line_support":  "the line sources' support, read for every set (withLines), never kept with an entry",
	"feeds_epss":          "read for every set (EPSSOf in cmd/vedette keptMatchSet), never kept with an entry: the daily pull writes every row",
	"feeds_epss_baseline": "EPSS's history for the 7-day change, which match entries do not carry",
	"feeds_epss_hist":     "EPSS's history for the 7-day change, which match entries do not carry",
	"feeds_fetch_log":     "the pulls' log",
	"feeds_identity":      "the identity index of package metadata, read for every set through the devices' lines (findings Makers), not with an entry",
	"feeds_ioc":           "indicators of compromise (intrusion and blocking), not CVEs",
	"feeds_ioc_source":    "indicators of compromise (intrusion and blocking), not CVEs",
	"feeds_nvd_cursor":    "the pulls' positions",
	"feeds_old_scope":     "the products the last fill of the older CVEs read for (whether a fill is owed), not entry data",
	"feeds_source":        "read through MatchChange.Global (on/off, rev, freshness), never by row change: last_fetch moves on every pull",
	"feeds_weekly_answer": "the weekly feed answers shown to a person",
	"feeds_winrel":        "Windows releases, which findings learns at the start, not from the match set",
	"feeds_winrel_update": "Windows releases, which findings learns at the start, not from the match set",
}

// Every table of this package is either one match entries are built from (matchTables: by its CVE column, or whole; productTables: by
// its product column) or one they never read (matchNotRead, with the reason). A table missing from all would change entries the kept
// match data never builds again.
func TestMatchTablesCoverTheFeedsTables(t *testing.T) {
	t.Parallel()
	_, db := newStore(t)
	rows, err := db.Reader().QueryContext(t.Context(), `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'feeds\_%' ESCAPE '\'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	for _, n := range tables {
		col, watched := matchTables[n]
		pcol, byProduct := productTables[n]
		why, notRead := matchNotRead[n]
		if byProduct {
			col = pcol
		}
		switch {
		case watched && byProduct:
			t.Errorf("%s is watched both by CVE and by product", n)
		case (watched || byProduct) && notRead:
			t.Errorf("%s is both watched and not read", n)
		case !watched && !byProduct && (!notRead || why == ""):
			t.Errorf("%s is neither in matchTables, productTables nor matchNotRead with a reason: say whether match entries are built from it", n)
		case byProduct && col == "":
			t.Errorf("%s is watched by product with no column", n)
		case col != "":
			var has int
			if err := db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, n, col).Scan(&has); err != nil || has != 1 {
				t.Errorf("%s has no column %s (%v)", n, col, err)
			}
		}
	}
	for _, n := range MatchTables() {
		if !slices.Contains(tables, n) {
			t.Errorf("matchTables or productTables names %s, which is no table", n)
		}
	}
	for n, why := range matchNotRead {
		if perSet := strings.Contains(why, "read for every set"); perSet != slices.Contains(SetTables(), n) {
			t.Errorf("%s (%s): in setTables %v", n, why, !perSet)
		}
	}
	for _, n := range SetTables() {
		if !slices.Contains(tables, n) {
			t.Errorf("setTables names %s, which is no table", n)
		}
	}
}

// PerSet moves with every write of what is read anew for every match set, with the reporting window and with a line source going stale
// or coming back, and with nothing a new box's long pulls write: what is kept of a page would else be computed again for hours.
func TestMatchChangesCountWhatEverySetReadsAnew(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	perSet := func() uint64 {
		t.Helper()
		ch, err := s.MatchChanges(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		return ch.PerSet
	}
	perSet() // watching from here on
	stamp := func(at time.Time) string { return store.FormatTS(at) }
	now := time.Now()
	for _, w := range []struct {
		name  string
		moves bool
		q     string
		args  []any
	}{
		{"a line source pulled for the first time", true, `UPDATE feeds_source SET enabled = 1, last_success = ?, last_fetch = ? WHERE id = 'nodejs-security-wg'`, []any{stamp(now.Add(-time.Hour)), stamp(now.Add(-time.Hour))}},
		{"a line source pulled again", false, `UPDATE feeds_source SET last_success = ?, last_fetch = ? WHERE id = 'nodejs-security-wg'`, []any{stamp(now), stamp(now)}},
		{"a line source's word on a CVE", true, `INSERT INTO feeds_line_cve (source_id, product, cve, stated_at) VALUES ('nodejs-security-wg', 'nodejs', 'CVE-2026-1001', '2026-12-01')`, nil},
		{"its word on a line", true, `INSERT INTO feeds_line_status (source_id, product, cve, line, status, fixed, explicit) VALUES ('nodejs-security-wg', 'nodejs', 'CVE-2026-1001', '22', 'fixed', '22.9.0', 1)`, nil},
		{"a line's support", true, `INSERT INTO feeds_line_support (product, line, source_id, released) VALUES ('nodejs', '22', 'nodejs-security-wg', '2026-04-01')`, nil},
		{"a score", true, `INSERT INTO feeds_epss (cve, epss, percentile, gen) VALUES ('CVE-2026-1001', 0.1, 0.5, 1)`, nil},
		{"the makers' index", true, `INSERT INTO feeds_identity (cna, kind, vendor, product) VALUES ('acme', 'product', 'acme', 'widget')`, nil},
		{"the reporting window", true, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('` + windowSettingKey + `', '{}', ?, 'system')`, []any{stamp(now)}},
		{"another setting", false, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('feeds.another', '{}', ?, 'system')`, []any{stamp(now)}},
		{"a page of the catalogue", false, `INSERT INTO feeds_cve (cve, updated_at) VALUES ('CVE-2026-1001', ?)`, []any{stamp(now)}},
		{"a pull of the catalogue", false, `UPDATE feeds_source SET last_success = ?, last_fetch = ? WHERE id = 'nvd-recent'`, []any{stamp(now), stamp(now)}},
		{"a line source without a good pull for long", true, `UPDATE feeds_source SET last_success = ? WHERE id = 'nodejs-security-wg'`, []any{stamp(now.AddDate(0, -6, 0))}},
		{"the line source read again", true, `UPDATE feeds_source SET last_success = ? WHERE id = 'nodejs-security-wg'`, []any{stamp(now)}},
	} {
		was := perSet()
		if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, w.q, w.args...); return err }); err != nil {
			t.Fatalf("%s: %v", w.name, err)
		}
		if moved := perSet() != was; moved != w.moves {
			t.Errorf("%s: PerSet moved %v, want %v", w.name, moved, w.moves)
		}
	}
}

// MatchChanges names the CVEs each committed write changed in the watched tables, a change of a table watched whole as every CVE, and
// nothing for a write of other tables; a reader with no position, or further behind than the journal, starts again.
func TestMatchChangesNameTheChangedCVEs(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	first, err := s.MatchChanges(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !first.All || first.Seq == 0 {
		t.Fatalf("no position: %+v, want All at a position", first)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO feeds_cve (cve, updated_at) VALUES ('CVE-2026-1001', '2026-12-01T00:00:00.000Z'), ('CVE-2026-1002', '2026-12-01T00:00:00.000Z')`)
	exec(`UPDATE feeds_source SET last_fetch = '2026-12-02T00:00:00.000Z' WHERE id = 'cisa-kev'`) // no CVE's rows
	got, err := s.MatchChanges(ctx, first.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if got.All || !slices.Equal(got.CVEs, []string{"CVE-2026-1001", "CVE-2026-1002"}) || got.Global != first.Global {
		t.Fatalf("after two CVE rows and a pull's time: %+v", got)
	}
	again, err := s.MatchChanges(ctx, got.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if again.All || len(again.CVEs) != 0 || again.Seq != got.Seq {
		t.Fatalf("nothing written since: %+v", again)
	}
	exec(`DELETE FROM feeds_cve WHERE cve = 'CVE-2026-1002'`)
	if ch, err := s.MatchChanges(ctx, got.Seq); err != nil || ch.All || !slices.Equal(ch.CVEs, []string{"CVE-2026-1002"}) {
		t.Fatalf("after a delete: %+v %v", ch, err)
	}
	// release lines name their products, normalised and whatever the vendor; a product's lines written twice name it once
	exec(`INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES ('acme', 'Widget_Server', '160', 'endoflife-date', '2026-11-10'),
('globex', 'widget-server', '2', 'endoflife-date', '2026-01-10'), ('acme', 'mail_gateway', '17', 'endoflife-date', '2026-01-10')`)
	exec(`UPDATE feeds_release_line SET released = '2026-11-11' WHERE product = 'Widget_Server'`)
	lines, err := s.MatchChanges(ctx, got.Seq)
	if err != nil || lines.All || !slices.Equal(lines.CVEs, []string{"CVE-2026-1002"}) || !slices.Equal(lines.Products, []string{"mailgateway", "widgetserver"}) {
		t.Fatalf("after release-line writes: %+v %v", lines, err)
	}
	if ch, err := s.MatchChanges(ctx, lines.Seq); err != nil || ch.All || len(ch.Products) != 0 {
		t.Fatalf("nothing written since the release lines: %+v %v", ch, err)
	}
	exec(`INSERT INTO feeds_cna (source_id, short_name, organization, may_be_vendor) VALUES ('cve-cna-list', 'acme', 'Acme', 1)`)
	if ch, err := s.MatchChanges(ctx, got.Seq); err != nil || !ch.All || ch.CVEs != nil || ch.Products != nil {
		t.Fatalf("after a change of the CNA list: %+v %v, want All", ch, err)
	}
	exec(`UPDATE feeds_source SET enabled = 1 - enabled WHERE id = 'ubuntu-osv'`)
	switched, err := s.MatchChanges(ctx, got.Seq)
	if err != nil || switched.Global == got.Global {
		t.Fatalf("a feed switched leaves Global %q (%v)", switched.Global, err)
	}
	// the CNA list read or not (its freshness against the newest pull of any feed) is in Global too
	exec(`UPDATE feeds_source SET last_success = '2026-12-01T00:00:00.000Z', last_fetch = '2026-12-01T00:00:00.000Z'`)
	fresh, err := s.MatchChanges(ctx, got.Seq)
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE feeds_source SET last_fetch = '2026-12-02T00:00:00.000Z' WHERE id = 'cisa-kev'`) // a pull that changes no entry
	if same, err := s.MatchChanges(ctx, got.Seq); err != nil || same.Global != fresh.Global {
		t.Fatalf("a pull's time alone moves Global %q -> %q (%v)", fresh.Global, same.Global, err)
	}
	exec(`UPDATE feeds_source SET last_fetch = '2027-02-01T00:00:00.000Z' WHERE id = 'cisa-kev'`)
	stale, err := s.MatchChanges(ctx, got.Seq)
	if err != nil || stale.Global == fresh.Global {
		t.Fatalf("the CNA list growing stale leaves Global %q (%v)", stale.Global, err)
	}
	// fresh again: the settings are as they were, but entries built while the list was stale read no CNA organization, so Global
	// moves again rather than back
	exec(`UPDATE feeds_source SET last_success = '2027-02-01T00:00:00.000Z' WHERE id = 'cve-cna-list'`)
	back, err := s.MatchChanges(ctx, got.Seq)
	if err != nil || back.Global == stale.Global || back.Global == fresh.Global {
		t.Fatalf("the CNA list fresh again: Global %q, was %q then %q (%v)", back.Global, fresh.Global, stale.Global, err)
	}
	// a feed without a CNA list growing stale changes no entry
	exec(`UPDATE feeds_source SET last_success = '2026-01-01T00:00:00.000Z' WHERE id = 'cisa-kev'`)
	if other, err := s.MatchChanges(ctx, got.Seq); err != nil || other.Global != back.Global {
		t.Fatalf("another feed's freshness moves Global %q -> %q (%v)", back.Global, other.Global, err)
	}
}

// The journal holds at most keep changed CVEs: a commit that changed more is All, and a reader behind the oldest commit it still holds
// starts again; a reader within it gets every CVE changed after its position, each once.
func TestMatchJournalKeepsItsBound(t *testing.T) {
	t.Parallel()
	j := &matchJournal{seq: 1, keep: 4}
	since := func(n uint64) MatchChange {
		t.Helper()
		ch, err := j.since(t.Context(), n)
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}
	note := func(cves ...string) { j.note(store.RowChanges{Keys: map[string][]string{"feeds_cve_range": cves}}) }
	note("CVE-1", "CVE-2") // seq 2
	note("CVE-2", "CVE-3") // seq 3
	if ch := since(1); ch.All || !slices.Equal(ch.CVEs, []string{"CVE-1", "CVE-2", "CVE-3"}) || ch.Seq != 3 {
		t.Fatalf("since 1: %+v", ch)
	}
	note("CVE-4", "CVE-5") // seq 4: 6 CVEs held, the oldest commit goes
	if ch := since(1); !ch.All {
		t.Fatalf("a reader behind the oldest commit kept: %+v, want All", ch)
	}
	if ch := since(2); ch.All || !slices.Equal(ch.CVEs, []string{"CVE-2", "CVE-3", "CVE-4", "CVE-5"}) {
		t.Fatalf("since 2: %+v", ch)
	}
	note("CVE-6", "CVE-7", "CVE-8", "CVE-9", "CVE-10") // more than keep: All
	if ch := since(4); !ch.All || ch.Seq != 5 {
		t.Fatalf("after a commit of more CVEs than kept: %+v, want All at 5", ch)
	}
	if ch := since(5); ch.All || len(ch.CVEs) != 0 {
		t.Fatalf("nothing since: %+v", ch)
	}
	j.note(store.RowChanges{Keys: map[string][]string{"feeds_cve_copy": {"CVE-11"}}}) // not a table entries read
	if ch := since(5); ch.Seq != 5 {
		t.Fatalf("a write of a table entries never read moved the journal: %+v", ch)
	}
	lines := func(products ...string) {
		j.note(store.RowChanges{Keys: map[string][]string{"feeds_release_line": products}})
	}
	lines("Chrome", "chrome", "linux-kernel") // seq 6: two products, counted toward the bound
	note("CVE-12")                            // seq 7
	if ch := since(5); ch.All || !slices.Equal(ch.CVEs, []string{"CVE-12"}) || !slices.Equal(ch.Products, []string{"chrome", "linuxkernel"}) {
		t.Fatalf("since 5: %+v", ch)
	}
	lines("nginx", "openssl") // seq 8: 5 held, the commits up to seq 6 go
	if ch := since(5); !ch.All {
		t.Fatalf("a reader behind the oldest commit kept, products counted: %+v, want All", ch)
	}
	if ch := since(7); ch.All || len(ch.CVEs) != 0 || !slices.Equal(ch.Products, []string{"nginx", "openssl"}) {
		t.Fatalf("since 7: %+v", ch)
	}
	lines("a", "b", "c", "d", "e") // more products than kept: All
	if ch := since(8); !ch.All || ch.Products != nil {
		t.Fatalf("after a commit of more products than kept: %+v, want All", ch)
	}
}
