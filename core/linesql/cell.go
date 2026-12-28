package linesql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"modernc.org/libc"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// allowed are the functions a statement may call: text, number, date, aggregate, window, reading JSON, and our own.
var allowed = set(
	// text
	"char coalesce concat concat_ws format glob hex if ifnull iif instr length like likelihood likely lower ltrim nullif" +
		" octet_length printf quote replace rtrim soundex substr substring trim typeof unhex unicode unistr unistr_quote unlikely upper " +
		// number
		"abs acos acosh asin asinh atan atan2 atanh ceil ceiling cos cosh degrees exp floor ln log log10 log2 mod pi pow power" +
		" radians random round sign sin sinh sqrt tan tanh trunc " +
		// date
		"current_date current_time current_timestamp date datetime julianday strftime time timediff unixepoch " +
		// aggregate and window
		"avg count cume_dist dense_rank first_value group_concat lag last_value lead max min nth_value ntile percent_rank rank" +
		" row_number string_agg sum total " +
		// JSON, read only
		"-> ->> json_array_length json_extract json_type json_valid " +
		// ours
		"rx kv inside kind ndistinct")

// refused are the other functions of the engine, by name. A test fails for a function that is in neither list.
var refused = set(
	"bm25 changes fts5 fts5_get_locale fts5_insttoken fts5_locale fts5_source_id geopoly_area geopoly_bbox geopoly_blob geopoly_ccw" +
		" geopoly_contains_point geopoly_debug geopoly_group_bbox geopoly_json geopoly_overlap geopoly_regular geopoly_svg" +
		" geopoly_within geopoly_xform highlight json json_array json_array_insert json_error_position json_group_array" +
		" json_group_object json_insert json_object json_patch json_pretty json_quote json_remove json_replace json_set jsonb" +
		" jsonb_array jsonb_array_insert jsonb_extract jsonb_group_array jsonb_group_object jsonb_insert jsonb_object jsonb_patch" +
		" jsonb_remove jsonb_replace jsonb_set last_insert_rowid load_extension match offset randomblob rtreecheck rtreedepth" +
		" rtreenode snippet sqlite_compileoption_get sqlite_compileoption_used sqlite_log sqlite_offset sqlite_source_id" +
		" sqlite_version subtype total_changes zeroblob")

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// cell is the engine of one child: an empty in-memory database with the table lines.
type cell struct {
	db      *sql.DB
	conn    *sql.Conn
	modules map[string]bool // the virtual tables of the engine, none of which may be read
}

// countMemory switches the engine's memory statistics on: it is built with them off, and without them hard_heap_limit does nothing.
// This must come before SQLite starts, so a process that already opened a database cannot host a cell.
var countMemory = sync.OnceValue(func() error {
	tls := libc.NewTLS()
	defer tls.Close()
	va := libc.NewVaList(int32(1))
	defer libc.Xfree(tls, va)
	if rc := sqlite3.Xsqlite3_config(tls, sqlite3.SQLITE_CONFIG_MEMSTATUS, va); rc != sqlite3.SQLITE_OK {
		return fmt.Errorf("linesql: memory statistics: %d", rc)
	}
	return nil
})

// CheckEngine says whether this process can still be the child: cmd/vedette tests that no package of the binary opens SQLite when
// it starts, which would make every query fail.
func CheckEngine() error { return countMemory() }

var configure = sync.OnceValue(func() error {
	if err := countMemory(); err != nil {
		return err
	}
	return registerFunctions()
})

func openCell(heap int) (c *cell, err error) {
	if err := configure(); err != nil {
		return nil, err
	}
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	c = &cell{db: db, conn: conn, modules: map[string]bool{"json_each": true, "json_tree": true, "jsonb_each": true, "jsonb_tree": true}}
	for _, s := range []string{
		"PRAGMA temp_store=MEMORY",
		"PRAGMA hard_heap_limit=" + strconv.Itoa(heap),
		"CREATE TABLE lines(n INTEGER PRIMARY KEY, t REAL, at TEXT, source TEXT, text TEXT)",
		// With it a join of the table with itself inside a time window is fast.
		"CREATE INDEX lines_t ON lines(t)",
		// Loads the time zone and seeds the engine while files can still be opened.
		"SELECT date('now','localtime'), random()",
	} {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			return nil, errors.Join(err, c.close())
		}
	}
	_ = time.Now().Local().String()
	rows, err := conn.QueryContext(ctx, "SELECT name FROM pragma_module_list")
	if err != nil {
		return nil, errors.Join(err, c.close())
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, errors.Join(err, rows.Close(), c.close())
		}
		c.modules[strings.ToLower(name)] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, errors.Join(err, c.close())
	}
	return c, nil
}

func (c *cell) close() error { return errors.Join(c.conn.Close(), c.db.Close()) }

// maxLine keeps a row below the engine's LENGTH limit.
const maxLine = 1<<20 - 4<<10

func (c *cell) load(ctx context.Context, rows []Row) (err error) {
	tx, err := c.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	ins, err := tx.PrepareContext(ctx, "INSERT INTO lines(n, t, at, source, text) VALUES(?, ?, ?, ?, ?)")
	if err != nil {
		return err
	}
	for i := range rows {
		r := &rows[i]
		text := r.Text
		if len(text) > maxLine {
			text = strings.ToValidUTF8(text[:maxLine], "")
		}
		if _, err = ins.ExecContext(ctx, r.N, r.T, r.At, r.Source, text); err != nil {
			return err
		}
		rows[i] = Row{} // the engine holds its own copy now
	}
	if err = ins.Close(); err != nil {
		return err
	}
	return tx.Commit()
}

// lock sets the engine's limits and the authorizer: from here on the connection only reads lines.
func (c *cell) lock() error {
	for _, l := range []struct{ id, n int }{
		{sqlite3.SQLITE_LIMIT_ATTACHED, 0},
		{sqlite3.SQLITE_LIMIT_LENGTH, 1 << 20},
		{sqlite3.SQLITE_LIMIT_SQL_LENGTH, MaxStatement},
		{sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 0},
		{sqlite3.SQLITE_LIMIT_WORKER_THREADS, 0},
		{sqlite3.SQLITE_LIMIT_COLUMN, maxColumns},
		{sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 100},
		{sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 20},
		{sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 200},
		{sqlite3.SQLITE_LIMIT_FUNCTION_ARG, 32},
	} {
		if _, err := sqlite.Limit(c.conn, l.id, l.n); err != nil {
			return err
		}
	}
	return c.conn.Raw(func(dc any) error {
		a, ok := dc.(sqlite.AuthorizerRegisterer)
		if !ok {
			return errors.New("linesql: the driver has no authorizer")
		}
		return a.RegisterAuthorizer(c.authorize)
	})
}

// authorize allows reading lines and what the statement names itself, and calling the allowed functions. Everything else is denied.
func (c *cell) authorize(action sqlite.AuthorizerActionCode, arg1, arg2, database, _ string) sqlite.AuthorizerReturnCode {
	ok := false
	switch action {
	case sqlite.AuthSelect, sqlite.AuthRecursive:
		ok = true
	case sqlite.AuthFunction:
		ok = allowed[strings.ToLower(arg2)]
	case sqlite.AuthRead:
		table := strings.ToLower(arg1)
		// A common table expression or a subquery is in no database. The catalogue and the virtual tables of the engine are
		// refused by name, as some of them are in none either.
		ok = table == "lines" || database == "" && !strings.HasPrefix(table, "sqlite_") && !strings.HasPrefix(table, "pragma_") &&
			!c.modules[table]
	}
	if ok {
		return sqlite.AuthorizerOK
	}
	return sqlite.AuthorizerDeny
}

// run loads the lines and runs the one statement for at most limit.
func (c *cell) run(ctx context.Context, statement string, lines []Row, limit time.Duration) (Result, error) {
	if err := c.load(ctx, lines); err != nil {
		return Result{}, explain(ctx, err)
	}
	if err := c.lock(); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	rows, err := c.conn.QueryContext(ctx, statement)
	if err != nil {
		return Result{}, explain(ctx, err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		return Result{}, explain(ctx, err)
	}
	res := Result{Columns: make([]string, len(cols)), Rows: [][]string{}}
	for i, name := range cols {
		res.Columns[i] = oneLine(name, maxName)
	}
	values := make([]any, len(cols))
	into := make([]any, len(cols))
	for i := range values {
		into[i] = &values[i]
	}
	for rows.Next() {
		if len(res.Rows) == MaxRows {
			res.More = true
			return res, nil
		}
		if err := rows.Scan(into...); err != nil {
			return Result{}, explain(ctx, err)
		}
		row := make([]string, len(cols))
		for i, v := range values {
			row[i] = cellText(v)
		}
		res.Rows = append(res.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return Result{}, explain(ctx, err)
	}
	return res, nil
}

const (
	maxName  = 60  // runes of a column name
	maxError = 300 // runes of the engine's words; a hint of ours may follow

	tookTooLong = "the query took too long: a join of the table with itself needs a time bound (b.t BETWEEN a.t AND a.t+300)," +
		" and a window function or GROUP BY is cheaper than a subquery for each line"
	outOfMemory = "the query needs too much memory: select fewer columns, sort or group by something shorter than the whole text" +
		" (kind(text), substr), and narrow the lines first"
)

// explain turns an error of the engine into a limit or into words for the model that wrote the statement.
func explain(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return limitError(tookTooLong)
	}
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_NOMEM {
		return limitError(outOfMemory)
	}
	words := strings.TrimPrefix(err.Error(), "SQL logic error: ")
	if i := strings.LastIndex(words, " ("); i > 0 && strings.HasSuffix(words, ")") {
		if _, e := strconv.Atoi(words[i+2 : len(words)-1]); e == nil {
			words = words[:i]
		}
	}
	words = oneLine(words, maxError)
	switch {
	case strings.Contains(words, "no such column"):
		words += " (the columns of lines are n, t, at, source, text)"
	case strings.Contains(words, "no such function") || strings.Contains(words, "not authorized to use function"):
		words += " (the functions are: " + functionList() + ")"
	case strings.Contains(words, "not authorized") || strings.Contains(words, "prohibited"):
		words += " (only reading the table lines(n, t, at, source, text) with one SELECT is allowed)"
	case strings.Contains(words, "too big"):
		words += " (one value may be at most 1 MiB)"
	}
	return &StatementError{words}
}

var functionList = sync.OnceValue(func() string {
	names := make([]string, 0, len(allowed))
	for n := range allowed {
		names = append(names, n)
	}
	slices.Sort(names)
	return strings.Join(names, " ")
})

// cellText is a value as one line: integers as they are, floats with at most 6 digits after the point, blobs as "(blob)".
func cellText(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return floatText(v)
	case string:
		return oneLine(v, MaxCell)
	case []byte:
		return "(blob)"
	case bool:
		return strconv.FormatBool(v)
	case time.Time:
		return v.Format(time.DateTime)
	}
	return oneLine(fmt.Sprint(v), MaxCell)
}

func floatText(f float64) string {
	if math.IsInf(f, 0) || math.IsNaN(f) || math.Abs(f) >= 1e18 {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	s := strings.TrimRight(strings.TrimRight(strconv.FormatFloat(f, 'f', 6, 64), "0"), ".")
	if s == "-0" {
		return "0"
	}
	return s
}

// oneLine is s as one line of at most most runes of valid UTF-8: line breaks and tabs become spaces, control, format (the
// bidirectional ones among them) and other invisible characters are dropped.
func oneLine(s string, most int) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s) && n < most; {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029':
			r = ' '
		case r == utf8.RuneError && size == 1:
			r = '�'
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
