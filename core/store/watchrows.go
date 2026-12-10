package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// RowChanges is what one committed Write changed in the tables a watcher asked for.
type RowChanges struct {
	All bool // the changed rows are not known: treat every row of every watched table as changed
	// Keys is table -> the key column's values of the rows inserted, updated (old and new) or deleted, each once; a table watched whole
	// is present with no values when it changed. The tables are named as in the watcher's map. The slices may be shared with other
	// watchers: do not change them.
	Keys map[string][]string
}

// WatchRows has fn told, after every committed Write that changed a row of a table of watch (table -> key column, "" for the whole
// table), which rows those were. fn runs on the writing goroutine right after the commit, before the writer goes back to the pool
// and before the transaction's AfterCommit functions; it must be quick and must not use the writer (a short read through Reader is fine).
//
// It is SQLite's pre-update hook on the writer connection, so it sees every row a statement changes, also a row deleted by ON
// DELETE CASCADE or by the conflict resolution of INSERT OR REPLACE. A report is All, and lists no keys, when the rows cannot be
// named: the first report after WatchRows (and the first on a connection the writer pool newly opened), after a change made on the
// writer outside a Write (a migration, Compact), after a schema change (the hook does not see CREATE, ALTER or DROP) or a commit by
// another connection to the file, when a key column of a changed table does not exist, and when Commit answered an error (whether
// it committed is not known). A Write that rolls back reports nothing; rows changed by a savepoint it rolled back are still listed.
// A key is the column's value as text: an integer in decimal, a real in strconv's shortest form, a blob as its bytes; NULL is
// skipped. Table and column names are matched without regard to case. A virtual table (FTS5) is not seen: watch its content table.
//
// Watchers are told in the order they were registered and cannot be removed. A panic in fn is raised again by Write once every
// watcher was told. A database nobody watches pays nothing: the hook is only set on a DB with a watcher.
func (db *DB) WatchRows(watch map[string]string, fn func(RowChanges)) {
	if fn == nil {
		panic("store: WatchRows: nil fn")
	}
	w := &rowWatcher{watch: make(map[string]watchKey, len(watch)), fn: fn}
	db.rows.mu.Lock()
	defer db.rows.mu.Unlock()
	p := &watchPlan{tables: map[string][]string{}}
	if old := db.rows.plan.Load(); old != nil {
		p.watchers = slices.Clone(old.watchers)
		for t, cols := range old.tables {
			p.tables[t] = slices.Clone(cols)
		}
	}
	for table, col := range watch {
		k := watchKey{table: strings.ToLower(table), col: strings.ToLower(col)}
		w.watch[table] = k
		cols, ok := p.tables[k.table]
		if !ok {
			cols = []string{}
		}
		if k.col != "" && !slices.Contains(cols, k.col) {
			cols = append(cols, k.col) // appended only: a column keeps its place in the plan
		}
		p.tables[k.table] = cols
	}
	p.watchers = append(p.watchers, w)
	db.rows.plan.Store(p)
}

// rowWatch is the WatchRows state of a DB.
type rowWatch struct {
	mu   sync.Mutex                // serialises WatchRows
	plan atomic.Pointer[watchPlan] // nil until the first WatchRows; Write reads it once when it starts
	// outside makes the next report All: the pre-update hook sets it for a change made on the writer connection while no Write was
	// open, Write for a connection it had not put its hook on.
	outside atomic.Bool

	// Only the Write that holds the writer connection uses the fields below; the pool hands the connection from one Write to the
	// next under its own lock.
	conn  any  // the driver connection the last Write put its hook on (compared, never used)
	known bool // schema and version hold what the last Write saw
	// schema is PRAGMA schema_version before the last Write's commit.
	schema int64
	// version is conn's count of changes to the file (SQLITE_FCNTL_DATA_VERSION) after the last Write's commit: it moves with every
	// commit, of this connection (a schema change and VACUUM too) or of another one, which the connection sees when it next begins.
	version uint32
	places  map[string]keyPlaces // table (lower case) -> where its key columns are, as of schema; replaced whole, never changed
}

// watchPlan is what the watchers asked for. WatchRows replaces it whole: watchers only get added, at the end.
type watchPlan struct {
	watchers []*rowWatcher
	tables   map[string][]string // table (lower case) -> the distinct key columns (lower case) to read; empty for a whole-table watch
}

type rowWatcher struct {
	watch map[string]watchKey // table as the caller named it -> what to report for it
	fn    func(RowChanges)
}

type watchKey struct{ table, col string } // lower case; col "" for the whole table

// keyPlaces is where the key columns of a watched table are in its rows, in the order of watchPlan.tables.
type keyPlaces struct {
	idx   []int // the column's index in the table, as the pre-update hook counts them (PRAGMA table_xinfo)
	width int   // the columns to read from a row: the highest index + 1
	ok    bool  // every column exists and the hook can read the row up to it
}

// rowBuf collects, during one Write, the keys of the rows the Write changes in the watched tables. The pre-update hook calls add on
// the goroutine that runs the statement; database/sql runs one statement at a time on a connection.
type rowBuf struct {
	closed  atomic.Bool  // the Write ended: a later call is a change made outside any Write
	outside *atomic.Bool // rowWatch.outside
	plan    *watchPlan
	places  map[string]keyPlaces
	all     bool                  // the rows cannot be named
	changed map[string]*tableKeys // table (lower case) -> keys of its changed rows
	row     []any                 // the columns read from one row, reused
}

// tableKeys is what one Write changed in one watched table: for each key column of the plan, its distinct values in the order seen.
type tableKeys struct {
	seen []map[string]struct{}
	vals [][]string
}

func (k *tableKeys) add(i int, v string) {
	if _, dup := k.seen[i][v]; dup {
		return
	}
	k.seen[i][v] = struct{}{}
	k.vals[i] = append(k.vals[i], v)
}

// beginRows puts the pre-update hook, bound to a new buffer, on the writer connection of a Write that starts while somebody
// watches. It is set again by every Write: database/sql may close the connection and open another (the driver forgets the hook of a
// closed one), and a hook left on from the last Write must report into its own, closed, buffer. nil when nobody watches.
func (db *DB) beginRows(conn *sql.Conn) (*rowBuf, error) {
	plan := db.rows.plan.Load()
	if plan == nil {
		return nil, nil
	}
	b := &rowBuf{outside: &db.rows.outside, plan: plan, places: db.rows.places, changed: map[string]*tableKeys{}}
	err := conn.Raw(func(dc any) error {
		h, ok := dc.(interface{ RegisterPreUpdateHook(sqlite.PreUpdateHookFn) })
		if !ok {
			b.all = true // not the driver this was written for: nothing is known
			return nil
		}
		if dc != db.rows.conn { // the first Write after WatchRows, or a connection the pool opened since: what was done on it is not known
			db.rows.conn = dc
			db.rows.outside.Store(true)
		}
		h.RegisterPreUpdateHook(b.add)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return b, nil
}

// add is the pre-update hook: SQLite calls it before it inserts, updates or deletes a row, d naming the table and the operation.
func (b *rowBuf) add(d sqlite.SQLitePreUpdateData) {
	if b.closed.Load() {
		b.outside.Store(true)
		return
	}
	if b.all || d.DatabaseName != "main" { // a temp table is the connection's own: readers never see it
		return
	}
	table := strings.ToLower(d.TableName)
	cols, watched := b.plan.tables[table]
	if !watched {
		return
	}
	k := b.changed[table]
	if k == nil {
		k = &tableKeys{seen: make([]map[string]struct{}, len(cols)), vals: make([][]string, len(cols))}
		for i := range k.seen {
			k.seen[i] = map[string]struct{}{}
		}
		b.changed[table] = k
	}
	if len(cols) == 0 {
		return
	}
	pl, ok := b.places[table]
	if !ok || !pl.ok || len(pl.idx) != len(cols) { // not read yet (a table new to the plan), or a key column is missing
		b.all = true
		return
	}
	if d.Op != sqlite3.SQLITE_INSERT && !b.read(&d, k, pl, false) {
		return
	}
	if d.Op != sqlite3.SQLITE_DELETE {
		b.read(&d, k, pl, true)
	}
}

// read adds the key values of the row before (after false) or after the change. The driver reads the columns from the first up to
// width; a column it does not reach (the table lost columns within this Write) stays nil and is skipped.
func (b *rowBuf) read(d *sqlite.SQLitePreUpdateData, k *tableKeys, pl keyPlaces, after bool) bool {
	if cap(b.row) < pl.width {
		b.row = make([]any, pl.width)
	}
	row := b.row[:pl.width]
	clear(row)
	var err error
	if after {
		err = d.New(row...)
	} else {
		err = d.Old(row...)
	}
	if err != nil {
		b.all = true
		return false
	}
	for i, at := range pl.idx {
		if v, ok := keyText(row[at]); ok {
			k.add(i, v)
		}
	}
	return true
}

// keyText is a key column's value as text; NULL has none.
func keyText(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case int64:
		return strconv.FormatInt(v, 10), true
	case []byte:
		return string(v), true
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64), true
	}
	return "", false
}

// close ends the buffer of a Write: what it collected is dropped (the reports hold their own slices), and the hook it leaves on the
// connection marks any later change as made outside a Write.
func (b *rowBuf) close() {
	if b == nil {
		return
	}
	b.closed.Store(true)
	b.changed, b.row, b.places, b.plan = nil, nil, nil, nil
}

// rowsBeforeCommit runs in the transaction of a Write that started while somebody watched, once its function returned nil. The
// pre-update hook sees neither a schema change (CREATE, ALTER, DROP: in this Write or not) nor a commit by another connection (a
// command run next to the service): a schema_version that moved since the last Write's, or a change count that moved since its
// commit, makes this report All. Within the transaction the count stays put until the commit, and no other connection can commit.
// It reads where the key columns are again when the schema changed or a watched table is new to the plan: still in the
// transaction, so the places hold for the schema this Write commits.
func (db *DB) rowsBeforeCommit(ctx context.Context, conn *sql.Conn, tx *sql.Tx, b *rowBuf) {
	r := &db.rows
	var schema int64
	err := tx.QueryRowContext(ctx, `PRAGMA schema_version`).Scan(&schema)
	version, vErr := dataVersion(conn)
	if err != nil || vErr != nil {
		b.all, r.known = true, false
		return
	}
	if !r.known || schema != r.schema || version != r.version {
		b.all = true
	}
	if !r.known || schema != r.schema || !placesCover(r.places, b.plan) {
		places, err := readPlaces(ctx, tx, b.plan)
		if err != nil {
			b.all, r.known = true, false
			return
		}
		r.places = places
	}
	r.schema, r.known = schema, true
}

var errNoDataVersion = errors.New("store: the driver has no SQLITE_FCNTL_DATA_VERSION")

// dataVersion is the writer connection's count of changes to the main database file. A file control: no SQL, no statement.
func dataVersion(conn *sql.Conn) (uint32, error) {
	var v uint32
	err := conn.Raw(func(dc any) error {
		f, ok := dc.(interface {
			FileControlDataVersion(dbName string) (uint32, error)
		})
		if !ok {
			return errNoDataVersion
		}
		var err error
		v, err = f.FileControlDataVersion("main")
		return err
	})
	return v, err
}

// placesCover reports whether places has the key columns of every table of plan.
func placesCover(places map[string]keyPlaces, plan *watchPlan) bool {
	for t, cols := range plan.tables {
		if pl, ok := places[t]; len(cols) > 0 && (!ok || len(pl.idx) != len(cols)) {
			return false
		}
	}
	return true
}

// Values of PRAGMA table_xinfo's hidden column.
const (
	columnPlain           = 0
	columnGeneratedStored = 3
)

// readPlaces reads where the key columns of the watched tables are. PRAGMA table_xinfo counts every column, generated ones too, as
// the pre-update hook does. A table or column that does not exist (yet) is not ok, nor is a key after a VIRTUAL generated column:
// the driver reads every column up to the key, and SQLite cannot hand the hook a column that is not stored.
func readPlaces(ctx context.Context, tx *sql.Tx, plan *watchPlan) (map[string]keyPlaces, error) {
	out := make(map[string]keyPlaces, len(plan.tables))
	for table, cols := range plan.tables {
		if len(cols) == 0 {
			continue
		}
		type column struct{ cid, hidden int }
		at := map[string]column{}
		var hidden []int // cid of each column the hook cannot read
		rows, err := tx.QueryContext(ctx, `SELECT cid, name, hidden FROM pragma_table_xinfo(?, 'main')`, table)
		if err != nil {
			return nil, fmt.Errorf("store: watched table %s: %w", table, err)
		}
		for rows.Next() {
			var c column
			var name string
			if err := rows.Scan(&c.cid, &name, &c.hidden); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("store: watched table %s: %w", table, err)
			}
			at[strings.ToLower(name)] = c
			if c.hidden != columnPlain && c.hidden != columnGeneratedStored {
				hidden = append(hidden, c.cid)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("store: watched table %s: %w", table, err)
		}
		pl := keyPlaces{idx: make([]int, len(cols)), ok: true}
		for i, col := range cols {
			c, found := at[col]
			if !found {
				pl.ok, c.cid = false, -1
			}
			pl.idx[i] = c.cid
			pl.width = max(pl.width, c.cid+1)
		}
		for _, cid := range hidden {
			if cid < pl.width {
				pl.ok = false
			}
		}
		out[table] = pl
	}
	return out, nil
}

// rowsCommitted tells the watchers what a Write changed, once its Commit returned: unsure when Commit answered an error, so
// whether it committed is not known. b is the Write's buffer, nil when it started while nobody watched. A watcher added while the
// Write ran gets All. A panic in a watcher's fn is raised again once every watcher was told.
func (db *DB) rowsCommitted(conn *sql.Conn, b *rowBuf, unsure bool) {
	if b != nil {
		b.closed.Store(true)
		v, err := dataVersion(conn) // the count this Write's commit moved: the next Write compares with it
		if unsure || err != nil {
			db.rows.known = false // nor is the schema_version read before the commit known to be the file's
		} else {
			db.rows.version = v
		}
	}
	plan := db.rows.plan.Load()
	if plan == nil {
		return
	}
	all := db.rows.outside.Swap(false) || unsure || b == nil || b.all
	n := 0
	if b != nil {
		n = len(b.plan.watchers)
	}
	var raised any
	for i, w := range plan.watchers {
		var c RowChanges
		if all || i >= n {
			c.All = true
		} else if c.Keys = w.keys(b); len(c.Keys) == 0 {
			continue
		}
		func() {
			defer func() {
				if p := recover(); p != nil && raised == nil {
					raised = p
				}
			}()
			w.fn(c)
		}()
	}
	if raised != nil {
		panic(raised)
	}
}

// keys is what b collected for the tables of w.
func (w *rowWatcher) keys(b *rowBuf) map[string][]string {
	var out map[string][]string
	for name, k := range w.watch {
		t := b.changed[k.table]
		if t == nil {
			continue
		}
		var vals []string
		if k.col != "" {
			if vals = t.vals[slices.Index(b.plan.tables[k.table], k.col)]; len(vals) == 0 {
				continue // only rows whose key is NULL
			}
		}
		if out == nil {
			out = map[string][]string{}
		}
		out[name] = vals
	}
	return out
}
