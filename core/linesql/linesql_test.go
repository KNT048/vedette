package linesql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/knt048/vedette/core/linesql"
	"github.com/knt048/vedette/core/linesql/linesqltest"
)

var day = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

func line(n int, after time.Duration, source, text string) linesql.Row {
	at := day.Add(after)
	return linesql.Row{N: n, T: float64(at.Unix()), At: at.Format(time.DateTime), Source: source, Text: text}
}

func some() []linesql.Row {
	return []linesql.Row{
		line(1, 0, "GATE", `type="event" user="admin" srcip=10.0.0.9 action="login" status=failed`),
		line(2, time.Minute, "GATE", `type="event" user="admin" srcip=203.0.113.7 action="login" status=success`),
		line(3, 2*time.Minute, "SRV", `sshd[812]: Failed password for root from 198.51.100.4 port 4222 ssh2`),
		line(4, 10*time.Minute, "SRV", `sshd[900]: Failed password for bob from fd00::1 port 51000 ssh2`),
	}
}

func run(t *testing.T, statement string, rows []linesql.Row) (linesql.Result, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return linesql.Run(ctx, statement, rows)
}

func cells(r linesql.Result) string {
	var out []string
	for _, row := range r.Rows {
		out = append(out, strings.Join(row, "|"))
	}
	return strings.Join(out, "\n")
}

func TestQueries(t *testing.T) {
	linesqltest.BuildChild(t)
	for name, c := range map[string]struct{ statement, want string }{
		"count":       {"SELECT count(*) FROM lines", "4"},
		"table":       {"SELECT n, at, source FROM lines WHERE n = 2", "2|2026-12-24 00:01:00|GATE"},
		"seconds":     {"SELECT max(t) - min(t) FROM lines", "600"},
		"cte":         {"WITH s AS (SELECT kv(text,'srcip') a FROM lines) SELECT a FROM s WHERE a IS NOT NULL ORDER BY a", "10.0.0.9\n203.0.113.7"},
		"cte twice":   {"WITH c AS MATERIALIZED (SELECT n FROM lines) SELECT count(*) FROM c, (SELECT count(*) FROM c)", "4"},
		"recursive":   {"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r WHERE x<3) SELECT sum(x) FROM r", "6"},
		"inside":      {"SELECT inside(rx(text, 'from (\\S+)')) FROM lines WHERE source = 'SRV' ORDER BY n", "0\n1"},
		"rx groups":   {"SELECT rx(text, 'port (\\d+)'), rx(text, 'port \\d+'), rx(text, '(port) (\\d+)', 2), rx(text, 'nothing') FROM lines WHERE n = 3", "4222|port 4222|4222|"},
		"kv":          {"SELECT kv(text,'user'), kv(text,'status'), kv(text,'ip') FROM lines WHERE n = 1", "admin|failed|"},
		"kind":        {"SELECT count(*) FROM lines WHERE source='SRV' GROUP BY kind(replace(replace(text,'root','x'),'bob','x'))", "2"},
		"ndistinct":   {"SELECT ndistinct(source), ndistinct(kv(text,'user')) FROM lines", "2|1"},
		"window":      {"SELECT n, ndistinct(source) OVER (ORDER BY t RANGE BETWEEN 60 PRECEDING AND CURRENT ROW) FROM lines ORDER BY n", "1|1\n2|1\n3|2\n4|1"},
		"lag":         {"SELECT n, t - lag(t) OVER (ORDER BY t) FROM lines ORDER BY n LIMIT 2", "1|\n2|60"},
		"json":        {`SELECT '{"a":{"b":2}}' ->> '$.a.b', json_extract('{"a":1}', '$.a'), json_valid('x')`, "2|1|0"},
		"like, glob":  {"SELECT count(*) FROM lines WHERE text LIKE '%failed%' AND text GLOB '*ssh*'", "2"},
		"join":        {"SELECT count(*) FROM lines a JOIN lines b ON b.t BETWEEN a.t+1 AND a.t+60", "2"},
		"floats":      {"SELECT 1.5, 2.0/3, -0.0000001, 100.0, 7", "1.5|0.666667|0|100|7"},
		"blob":        {"SELECT unhex('00ff')", "(blob)"},
		"comments":    {"-- first\n/* second ; */ SELECT ';' ; -- last; DROP TABLE lines\n /* open", ";"},
		"date":        {"SELECT strftime('%H', at), date(t, 'unixepoch') FROM lines WHERE n=1", "00|2026-12-24"},
		"one line":    {"SELECT 'a' || char(10,13,9) || 'b' || char(0x202e, 0x7, 0x200b) || 'c'", "a   bc"},
		"invalid":     {"SELECT CAST(x'ff41' AS TEXT)", "�A"},
		"empty":       {"SELECT n FROM lines WHERE 0", ""},
		"printf many": {"SELECT length(printf(replace(hex(zeroblo), '0', '%'))) FROM (SELECT x'0000' AS zeroblo)", "2"},
	} {
		res, err := run(t, c.statement, some())
		if err != nil || cells(res) != c.want {
			t.Errorf("%s: %q gave %q, %v; want %q", name, c.statement, cells(res), err, c.want)
		}
	}
}

func TestResultIsCut(t *testing.T) {
	linesqltest.BuildChild(t)
	rows := make([]linesql.Row, 150)
	for i := range rows {
		rows[i] = line(i+1, time.Duration(i)*time.Second, "GATE", strings.Repeat("é", 500))
	}
	res, err := run(t, `SELECT text, n AS "a name`+"\n"+strings.Repeat("x", 100)+`" FROM lines`, rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != linesql.MaxRows || !res.More || utf8.RuneCountInString(res.Rows[0][0]) != linesql.MaxCell {
		t.Fatalf("%d rows, more %v", len(res.Rows), res.More)
	}
	if got := res.Columns[1]; utf8.RuneCountInString(got) != 60 || !strings.HasPrefix(got, "a name x") {
		t.Fatalf("column name %q", got)
	}
	if res, err = run(t, "SELECT n FROM lines LIMIT 100", rows); err != nil || res.More {
		t.Fatalf("100 rows of 100: more %v, %v", res.More, err)
	}
}

// Each of these is refused or stopped with the right error, and the parent goes on. "limit" means ErrLimit.
func TestHostileStatements(t *testing.T) {
	linesqltest.BuildChild(t)
	many := make([]linesql.Row, linesql.MaxLines)
	for i := range many {
		many[i] = line(i+1, time.Duration(i)*time.Millisecond, "GATE", fmt.Sprintf("x%d %s", i, strings.Repeat("a", 400)))
	}
	big := "SELECT 'x' || replace(hex(substr(text,1,400)), '6', hex(substr(text,1,400))) AS s FROM lines"
	for name, c := range map[string]struct {
		statement, want string
		rows            []linesql.Row
	}{
		"self join":       {"SELECT count(*) FROM lines a, lines b WHERE a.text < b.text", "limit", many},
		"endless":         {"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT max(x) FROM r", "limit", nil},
		"endless rows":    {"WITH RECURSIVE r(x) AS (SELECT randomblob(10) UNION ALL SELECT x FROM r) SELECT x FROM r", "not authorized to use function: randomblob", nil},
		"sort huge":       {big + " ORDER BY s", "limit", many},
		"zeroblob":        {"SELECT zeroblob(1000000000)", "not authorized to use function: zeroblob", nil},
		"randomblob":      {"SELECT randomblob(10)", "not authorized to use function: randomblob", nil},
		"printf width":    {"SELECT length(printf('%1000000000d', 1))", "too big", nil},
		"printf percents": {"SELECT length(printf('%.*c', 2000000000, 'x'))", "too big", nil},
		"replace grows":   {"WITH RECURSIVE r(x, i) AS (SELECT 'aa', 0 UNION ALL SELECT replace(x, 'a', 'aaaaaaaaaa'), i+1 FROM r WHERE i < 30) SELECT max(length(x)) FROM r", "too big", nil},
		"group_concat":    {"SELECT length(group_concat(text || text)) FROM lines", "too big", many},
		"attach":          {"ATTACH DATABASE '/tmp/x' AS x", "begin with SELECT or WITH", nil},
		"vacuum into":     {"VACUUM INTO '/tmp/x'", "begin with SELECT or WITH", nil},
		"pragma":          {"PRAGMA hard_heap_limit=0", "begin with SELECT or WITH", nil},
		"pragma table":    {"SELECT * FROM pragma_table_info('lines')", "prohibited", nil},
		"pragma hidden":   {"SELECT * FROM pragma_database_list", "prohibited", nil},
		"catalogue":       {"SELECT sql FROM sqlite_master", "prohibited", nil},
		"schema":          {"SELECT * FROM sqlite_schema", "prohibited", nil},
		"temp catalogue":  {"SELECT * FROM sqlite_temp_master", "prohibited", nil},
		"dbstat":          {"SELECT count(*) FROM dbstat", "not authorized", nil},
		"dbpage":          {"SELECT data FROM sqlite_dbpage", "prohibited", nil},
		"json_each":       {"SELECT value FROM json_each('[1]')", "prohibited", nil},
		"jsonb_each":      {"SELECT value FROM jsonb_each('[1]')", "prohibited", nil},
		"jsonb_tree":      {"SELECT value FROM jsonb_tree('[1]')", "prohibited", nil},
		"load_extension":  {"SELECT load_extension('x')", "not authorized to use function: load_extension", nil},
		"create":          {"CREATE TABLE y(a)", "begin with SELECT or WITH", nil},
		"insert":          {"INSERT INTO lines(n) VALUES (9)", "begin with SELECT or WITH", nil},
		"with insert":     {"WITH c AS (SELECT 1) INSERT INTO lines(n) SELECT * FROM c", "not authorized", nil},
		"with delete":     {"WITH c AS (SELECT 1) DELETE FROM lines", "not authorized", nil},
		"with update":     {"WITH c AS (SELECT 1) UPDATE lines SET text=''", "not authorized", nil},
		"two statements":  {"SELECT 1; SELECT 2", "exactly one statement", nil},
		"two semicolons":  {"SELECT 1;;", "exactly one statement", nil},
		"hidden by quote": {"SELECT '--'; DROP TABLE lines", "exactly one statement", nil},
		"hidden by note":  {"SELECT 1 /* ' */; DROP TABLE lines --'", "exactly one statement", nil},
		"nul":             {"SELECT 1\x00; DROP TABLE lines", "NUL byte", nil},
		"too long":        {"SELECT '" + strings.Repeat("a", linesql.MaxStatement-8) + "'", "longer than 4096", nil},
		"nothing":         {" -- only a comment", "there is no statement", nil},
		"variable":        {"SELECT ?", "variable", nil},
		"columns":         {"SELECT " + strings.Repeat("1,", 100) + "1", "too many columns", nil},
		"no column":       {"SELECT usr FROM lines", "no such column: usr (the columns of lines are n, t, at, source, text)", nil},
		"no function":     {"SELECT median(t) FROM lines", "no such function: median (the functions are: ", nil},
		"bad pattern":     {"SELECT rx(text, '(') FROM lines", "rx: bad pattern", some()},
		"bad group":       {"SELECT rx(text, 'a', 2) FROM lines", "groups 0 to 0", some()},
	} {
		start := time.Now()
		_, err := run(t, c.statement, slices.Clone(c.rows))
		var st *linesql.StatementError
		switch {
		case c.want == "limit":
			if !errors.Is(err, linesql.ErrLimit) {
				t.Errorf("%s: %v, want ErrLimit", name, err)
			}
		case !errors.As(err, &st) || !strings.Contains(st.Text, c.want):
			t.Errorf("%s: %v, want a statement error with %q", name, err, c.want)
		case strings.ContainsAny(st.Text, "\n\r\x00"):
			t.Errorf("%s: more than one line: %q", name, st.Text)
		}
		if c.rows != nil || c.want == "limit" {
			t.Logf("%s: %v (%v)", name, time.Since(start).Round(time.Millisecond), err)
		}
	}
	if res, err := run(t, "SELECT count(*) FROM lines", some()); err != nil || cells(res) != "4" {
		t.Fatalf("after the hostile ones: %q %v", cells(res), err)
	}
}

func TestCapsAreRefusedBeforeAChildStarts(t *testing.T) {
	linesql.SetChild("/nonexistent")
	defer linesql.SetChild("")
	for name, rows := range map[string][]linesql.Row{
		"lines": make([]linesql.Row, linesql.MaxLines+1),
		"bytes": {{Text: strings.Repeat("a", linesql.MaxBytes+1)}},
	} {
		if _, err := run(t, "SELECT 1", rows); !errors.Is(err, linesql.ErrLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}
	var st *linesql.StatementError
	if _, err := run(t, strings.Repeat("a", linesql.MaxStatement+1), nil); !errors.As(err, &st) {
		t.Errorf("statement: %v", err)
	}
}

func TestNoRegisteredChildStartsNothing(t *testing.T) {
	if linesql.Ready() {
		t.Fatal("a test binary registers no child")
	}
	if _, err := run(t, "SELECT 1", nil); !errors.Is(err, linesql.ErrNoChild) {
		t.Fatal(err)
	}
}

func TestChildThatSpeaksOutOfTurnIsACrash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no echo")
	}
	linesql.SetChild("/bin/echo") // prints its argument: no marker
	defer linesql.SetChild("")
	if _, err := run(t, "SELECT 1", nil); !errors.Is(err, linesql.ErrCrashed) {
		t.Fatal(err)
	}
}

func TestWallClockAndCancel(t *testing.T) {
	linesqltest.BuildChild(t, "-X github.com/knt048/vedette/core/linesql.queryText=1h")
	const endless = "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT max(x) FROM r"
	defer linesql.SetWallLimit(2 * time.Second)()
	if _, err := run(t, endless, nil); !errors.Is(err, linesql.ErrLimit) {
		t.Fatalf("wall clock: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := linesql.Run(ctx, endless, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller's deadline: %v", err)
	}
}

func TestArgvAllowlist(t *testing.T) {
	if linesql.ValidArgs([]string{"linesql"}) != nil {
		t.Fatal("the subcommand is refused")
	}
	for _, args := range [][]string{nil, {"linesql", "x"}, {"pdftext"}, {"-version"}} {
		if linesql.ValidArgs(args) == nil {
			t.Fatalf("%q is allowed", args)
		}
	}
}

// Every function of the engine is allowed or refused by name, so an update of the engine cannot add one unseen.
func TestEveryFunctionOfTheEngineIsDecided(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(context.Background(), "SELECT DISTINCT name FROM pragma_function_list")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		seen++
		switch {
		case linesql.Allowed[name] && linesql.Refused[name]:
			t.Errorf("%s is in both lists", name)
		case !linesql.Allowed[name] && !linesql.Refused[name]:
			t.Errorf("%s is new: allow it or refuse it", name)
		}
	}
	if rows.Err() != nil || seen < 100 {
		t.Fatalf("%d functions, %v", seen, rows.Err())
	}
}
