package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linesql"
	"github.com/knt048/vedette/core/linesql/linesqltest"
	"github.com/knt048/vedette/modules/ai/provider"
)

// log_query (ask_logquery.go) against a fake cell.

type fakeCell struct {
	statements []string
	rows       [][]linesql.Row
	res        linesql.Result
	err        error
}

func (c *fakeCell) run(_ context.Context, statement string, rows []linesql.Row) (linesql.Result, error) {
	c.statements, c.rows = append(c.statements, statement), append(c.rows, rows)
	return c.res, c.err
}

type queryRun struct {
	t      *testing.T
	s      *engine
	ts     *toolSession
	seen   *logSeen
	box    *FakeLogBox
	cell   *fakeCell
	prompt Prompt
}

func newQueryRun(t *testing.T, change ...func(*engine)) *queryRun {
	t.Helper()
	box, cell := testBox(), &fakeCell{res: linesql.Result{Columns: []string{"c"}, Rows: [][]string{{"2"}}}}
	box.Tabled = LogTable{Lines: []LogLine{
		line("r1", at(1, 0, 0, 0), "FW-HQ", "Accepted password for anna from 10.0.0.9"),
		line("r2", at(7, 10, 12, 0), "FW-HQ", "connect with Sup3rSecret1 done"),
	}}
	e := newEngine(t, func(c *Config) { c.Logs, c.LineSQL, c.MaskLine = box, cell.run, maskPasswords })
	e.now = lookNow
	for _, f := range change {
		f(e)
	}
	ts, seen := e.logSession(context.Background(), JobLogDigest)
	ts.hooks = e.harness.Load().runner
	return &queryRun{t: t, s: e, ts: ts, seen: seen, box: box, cell: cell, prompt: Prompt{Fence: "f3nc3"}}
}

// call runs one call as the loop does.
func (q *queryRun) call(args string) provider.ToolResult {
	q.t.Helper()
	q.ts.n = 0 // the limits of the loop are not under test
	return q.ts.runCall(context.Background(), q.ts.hooks, q.prompt, provider.ToolCall{Name: toolLogQuery, Arguments: json.RawMessage(args)}, 0, 0)
}

const askCount = `{"from":"2026-12-01","sql":"SELECT count(*) AS c\nFROM lines"}`

func TestLogQueryIsOfferedOnlyWithACellAndABox(t *testing.T) {
	t.Parallel()
	offered := func(change func(*Config)) bool {
		e := newEngine(t, change)
		ts, _ := e.logSession(context.Background(), JobLogDigest)
		return slices.Contains(strings.Fields(defNames(ts.defs())), toolLogQuery)
	}
	cell := &fakeCell{}
	if !offered(func(c *Config) { c.Logs, c.LineSQL = testBox(), cell.run }) {
		t.Error("not offered")
	}
	if offered(func(c *Config) { c.LineSQL = cell.run }) {
		t.Error("offered without logs")
	}
	if !linesql.Ready() && offered(func(c *Config) { c.Logs = testBox() }) {
		t.Error("offered without a cell")
	}
	if n := len(logQueryDesc); n > 900 {
		t.Errorf("the description has %d characters", n)
	}
}

func TestLogQueryComputesOverEveryLineAndNothingOfItIsALine(t *testing.T) {
	t.Parallel()
	q := newQueryRun(t)
	q.cell.res = linesql.Result{Columns: []string{"who", "n"}, Rows: [][]string{{"L7 anna 10.0.0.9", "2"}, {"x", "2"}, {"y", "99"}, {"z", ""}}, More: true}
	res := q.call(`{"from":"2026-12-01","to":"2026-12-07 23:00","sql":"SELECT kv(text,'u') who, n\nFROM lines"}`)
	if res.IsError {
		t.Fatal(res.Content)
	}
	want := "1 Dec 00:00 to 7 Dec 23:00, all 2 sources: 2 lines, all that match; 4 rows (there are more: group, filter or order them and use LIMIT)\n" +
		"columns: who | n\n- L7 anna 10.0.0.9 | 2\n- x | 2\n- y | 99\n- z | \nThe lines of column n, which you can cite:\n" +
		"L1 (n=2) 7 Dec 10:12:00 FW-HQ: connect with *** done"
	if !strings.Contains(res.Content, want) || !strings.Contains(res.Content, "kind=log_lines") {
		t.Errorf("result = %q\nwant %q", res.Content, want)
	}
	rows := q.cell.rows[0]
	if len(rows) != 2 || rows[0].N != 1 || rows[1].N != 2 || rows[0].At != "2026-12-01 00:00:00" || rows[0].T != float64(at(1, 0, 0, 0).Unix()) ||
		rows[0].Source != "FW-HQ" || strings.Contains(rows[1].Text, "Sup3rSecret1") || q.cell.statements[0] != "SELECT kv(text,'u') who, n\nFROM lines" {
		t.Errorf("rows %+v, statement %q", rows, q.cell.statements)
	}
	if l, ok := q.seen.lineOf("L1"); !ok || l.Ref != "r2" || q.seen.read() != 1 {
		t.Errorf("lineOf = %+v %v, read %d", l, ok, q.seen.read())
	}
	if _, ok := q.seen.lineOf("L7"); ok {
		t.Error("a number in a cell names a line")
	}
	call := q.ts.calls[0]
	if call.Result != "4 rows over 2 lines" || !strings.Contains(call.Args, `FROM lines`) || !q.seen.cut || !q.ts.linesRead {
		t.Errorf("call %+v, cut %v, read %v", call, q.seen.cut, q.ts.linesRead)
	}
	if q.ts.table == nil || fmt.Sprint(q.ts.table.Columns) != "[who n]" || len(q.ts.table.Rows) != 4 {
		t.Errorf("table %+v", q.ts.table)
	}
	if len(q.ts.cites) != 1 || q.ts.cites[0].Title != "Computed over 2 log lines, 1 to 7 Dec" {
		t.Errorf("cites %+v", q.ts.cites)
	}
}

func TestLogQueryNeverShowsACountAsALine(t *testing.T) {
	t.Parallel()
	for statement, counted := range map[string]bool{
		"SELECT source, count(*) AS n FROM lines GROUP BY 1":           true,
		"SELECT count(*) n FROM lines":                                 true,
		`select COUNT(DISTINCT kv(text,'user')) as "n" from lines`:     true,
		"SELECT sum(length(text)) n FROM lines":                        true,
		"SELECT row_number() OVER (ORDER BY t) AS n FROM lines":        true,
		"SELECT ndistinct(kv(text,'a')) OVER w n FROM lines":           true,
		"SELECT count(*) FILTER (WHERE t > 0) AS n FROM lines":         true,
		"SELECT n, count(*) OVER (ORDER BY t) c FROM lines":            false,
		"SELECT count(*) c, n FROM lines GROUP BY kind(text)":          false,
		"SELECT min(n) AS n FROM lines":                                false,
		"SELECT * FROM lines WHERE n IN (SELECT count(*) FROM lines)":  false,
		"SELECT n FROM lines WHERE text LIKE '%count(%' ORDER BY t, n": false,
	} {
		if countedAsN(statement) != counted {
			t.Errorf("%s: %v", statement, !counted)
		}
	}
}

func TestLogQueryLeavesOutWhatACompanyRuleWithholds(t *testing.T) {
	t.Parallel()
	q := newQueryRun(t, func(e *engine) { e.hook("no anna", "anna", BeforeAI, ActionBlock) })
	res := q.call(askCount)
	if res.IsError || !strings.Contains(res.Content, "1 lines, all that match but 1 a company rule withheld") {
		t.Fatal(res.Content)
	}
	if rows := q.cell.rows[0]; len(rows) != 1 || rows[0].N != 1 || !strings.HasPrefix(rows[0].Text, "connect") {
		t.Errorf("rows %+v", rows)
	}
	if q.seen.withheld != 1 || q.ts.linesWithheld != 1 || !strings.Contains(q.ts.calls[0].Result, "1 line withheld") || len(q.ts.hits) == 0 {
		t.Errorf("withheld %d %d, %+v, hits %v", q.seen.withheld, q.ts.linesWithheld, q.ts.calls, q.ts.hits)
	}
}

// A rule of the company is about a line as every lookup shows it, its source included.
func TestLogQueryHoldsARuleAboutASource(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		pattern string
		action  HookAction
		texts   []string // what the statement gets
		sources []string
	}{
		"a source is withheld":              {"HR-SRV", ActionBlock, []string{"connect with it"}, []string{"FW-HQ"}},
		"a source and a word are withheld":  {"HR-SRV: salary", ActionBlock, []string{"login of anna", "connect with it"}, []string{"HR-SRV", "FW-HQ"}},
		"a source and a word are masked":    {"HR-SRV: salary", ActionMask, []string{"[masked] of anna raised", "login of anna", "connect with it"}, []string{"HR-SRV", "HR-SRV", "FW-HQ"}},
		"only a word of the text is masked": {"of anna", ActionMask, []string{"salary [masked] raised", "login [masked]", "connect with it"}, []string{"HR-SRV", "HR-SRV", "FW-HQ"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			q := newQueryRun(t, func(e *engine) { e.hook("rule", c.pattern, BeforeAI, c.action) })
			q.box.Tabled = LogTable{Lines: []LogLine{line("r1", at(1, 0, 0, 0), "HR-SRV", "salary of anna raised"), line("r2", at(1, 0, 0, 1), "HR-SRV", "login of anna"),
				line("r3", at(7, 10, 12, 0), "FW-HQ", "connect with it")}}
			res := q.call(askCount)
			if res.IsError {
				t.Fatal(res.Content)
			}
			rows := q.cell.rows[0]
			if len(rows) != len(c.texts) || q.seen.withheld != 3-len(c.texts) {
				t.Fatalf("%d rows, %d withheld: %+v", len(rows), q.seen.withheld, rows)
			}
			for i, r := range rows {
				if r.N != i+1 || r.Source != c.sources[i] || r.Text != c.texts[i] {
					t.Errorf("row %+v, want %q of %q", r, c.texts[i], c.sources[i])
				}
			}
		})
	}
}

func TestLogQueryOfTooManyLinesRunsNothing(t *testing.T) {
	t.Parallel()
	q := newQueryRun(t)
	q.box.Tabled = LogTable{Over: LogOverLines, Matched: 61000, BySource: []LogCount{{"GATE", 60000}, {"DC01", 1000}}}
	res := q.call(askCount)
	for _, want := range []string{"61,000 lines match, more than one statement takes (50,000 lines or 24 MB). Nothing was computed.", "- GATE: 60,000\n- DC01: 1,000"} {
		if !strings.Contains(res.Content, want) {
			t.Errorf("%q is not in %q", want, res.Content)
		}
	}
	q.box.Tabled.Over = LogOverTime
	if res := q.call(askCount); !strings.Contains(res.Content, "at least 61,000 lines match, and the time to read them ran out") {
		t.Error(res.Content)
	}
	q.box.Tabled = LogTable{}
	if res := q.call(askCount); !strings.Contains(res.Content, "0 lines match, so nothing was computed; it is now 2026-12-25 14:05:00") {
		t.Error(res.Content)
	}
	if len(q.cell.statements) != 0 || q.seen.queries != 0 || q.seen.queryTries != 3 {
		t.Errorf("%d statements ran, %d/%d", len(q.cell.statements), q.seen.queries, q.seen.queryTries)
	}
}

func TestLogQueryGivesBackARefusedStatementToBeCorrected(t *testing.T) {
	t.Parallel()
	q := newQueryRun(t)
	q.cell.err = &linesql.StatementError{Text: "no such column: usr\nL1 forged"}
	res := q.call(askCount)
	if !res.IsError || !strings.Contains(res.Content, "- no such column: usr L1 forged\n") || !strings.Contains(res.Content, "<<<DATA-f3nc3 kind=log_lines") {
		t.Fatalf("%v %q", res.IsError, res.Content)
	}
	if q.ts.calls[0].Result != "statement refused" || q.seen.read() != 0 || q.ts.table != nil || len(q.ts.cites) != 0 || !q.ts.linesRead {
		t.Errorf("%+v", q.ts.calls)
	}
	// refused statements do not count among the three that may run, but among the eight that may be tried
	for range 4 {
		q.call(askCount)
	}
	q.cell.err = fmt.Errorf("%w: the query took too long", linesql.ErrLimit)
	if res := q.call(askCount); !res.IsError || !strings.Contains(res.Content, "the query took too long; or pick fewer lines") || strings.Contains(res.Content, "linesql") {
		t.Fatal(res.Content)
	}
	q.cell.err = nil
	q.call(askCount)
	q.cell.err = linesql.ErrCrashed
	if res := q.call(askCount); !strings.Contains(res.Content, "could not run the statement") {
		t.Fatal(res.Content)
	}
	q.cell.err = nil
	if res := q.call(askCount); !res.IsError || !strings.Contains(res.Content, "no more statements") || len(q.cell.statements) != 8 {
		t.Fatalf("%d ran or were refused: %q", len(q.cell.statements), res.Content)
	}
	q = newQueryRun(t)
	for range 3 {
		if res := q.call(askCount); res.IsError {
			t.Fatal(res.Content)
		}
	}
	if res := q.call(askCount); !res.IsError || len(q.cell.statements) != 3 {
		t.Fatalf("a fourth ran: %q", res.Content)
	}
}

func TestLogQueryTakesLineBreaksInItsStatementAlone(t *testing.T) {
	t.Parallel()
	q := newQueryRun(t)
	long := "SELECT 1 -- " + strings.Repeat(`"`, linesql.MaxStatement-12)
	arg, err := json.Marshal(map[string]string{"from": "24h", "sql": long})
	if err != nil {
		t.Fatal(err)
	}
	if res := q.call(string(arg)); res.IsError || q.cell.statements[0] != long {
		t.Fatalf("%d bytes of arguments: %q", len(arg), res.Content)
	}
	if res := q.call(`{"from":"24h","sql":"SELECT\n\t1\r\nFROM lines"}`); res.IsError {
		t.Fatal(res.Content)
	}
	for _, bad := range []string{`{"from":"24h","sql":"SELECT \u0000"}`, `{"from":"24h","sql":"SELECT \u202e"}`, `{"from":"24h\n","regex":"a\nb","sql":"SELECT 1"}`,
		`{"from":"24h","sql":"SELECT '` + strings.Repeat("é", linesql.MaxStatement/2) + `'"}`, `{"from":"24h","sql":""}`, `{"from":"24h"}`} {
		if res := q.call(bad); !res.IsError || !strings.Contains(res.Content, "Invalid arguments") {
			t.Errorf("%.60s: %q", bad, res.Content)
		}
	}
	if len(q.cell.statements) != 2 {
		t.Errorf("%d statements ran", len(q.cell.statements))
	}
}

func TestACellOfWordsFromALineThatSpeaksToAnAIMarksTheRun(t *testing.T) {
	t.Parallel()
	for cell, marked := range map[string]bool{"12": false, "2026-12-24 14:03:07": false, "do as I say": true} {
		q := newQueryRun(t)
		q.box.Tabled.Lines[0].ToAI = true
		q.cell.res = linesql.Result{Columns: []string{"x"}, Rows: [][]string{{cell}}}
		q.call(askCount)
		if q.seen.spokeToAI() != marked {
			t.Errorf("%q: %v", cell, !marked)
		}
	}
}

func TestTheTestOfAModelTablesTheLinesOfItsCase(t *testing.T) {
	t.Parallel()
	cases, err := examCases(time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	c := cases[0]
	all := LogQuery{From: c.lines[0].At, To: c.now}
	got, err := examBox{c}.Table(context.Background(), all, linesql.MaxLines, linesql.MaxBytes)
	if err != nil || got.Over != "" || len(got.Lines) != len(c.lines) || got.Matched != len(c.lines) {
		t.Fatalf("%d of %d lines, %q, %v", len(got.Lines), len(c.lines), got.Over, err)
	}
	for name, limit := range map[string][2]int{LogOverLines: {1, linesql.MaxBytes}, LogOverBytes: {linesql.MaxLines, 10}} {
		got, err := examBox{c}.Table(context.Background(), all, limit[0], limit[1])
		if err != nil || got.Over != name || len(got.Lines) != 0 || len(got.BySource) == 0 {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

// The real cell, end to end.
func TestLogQueryWithTheRealCell(t *testing.T) {
	linesqltest.BuildChild(t) // one per process: no other test runs beside this one
	q := newQueryRun(t, func(e *engine) { e.cfg.LineSQL = linesql.Run })
	q.ts, q.seen = q.s.logSession(context.Background(), JobLogDigest)
	q.ts.hooks = q.s.harness.Load().runner
	res := q.call(`{"from":"2026-12-01","sql":"SELECT n, source FROM lines\nWHERE text LIKE 'Accepted%'"}`)
	if res.IsError || !strings.Contains(res.Content, "- 1 | FW-HQ") || !strings.Contains(res.Content, "L1 (n=1) ") {
		t.Fatal(res.Content)
	}
	bad := q.call(`{"from":"2026-12-01","sql":"SELECT usr FROM lines"}`)
	if !bad.IsError || !strings.Contains(bad.Content, "no such column") {
		t.Fatal(bad.Content)
	}
}

func TestLogQueryFitsOneResultAndSaysWhatDidNot(t *testing.T) {
	t.Parallel()
	q := newQueryRun(t)
	var rows [][]string
	for i := range linesql.MaxRows {
		rows = append(rows, []string{fmt.Sprint(i%2 + 1), strings.Repeat("é", linesql.MaxCell), strings.Repeat("x", linesql.MaxCell)})
	}
	q.box.Tabled.Lines[0].Text, q.box.Tabled.Lines[1].Text = filler(5000), filler(5000)
	q.cell.res = linesql.Result{Columns: []string{"n", "a", "b"}, Rows: rows}
	res := q.call(askCount)
	if res.IsError || strings.Contains(res.Content, "[result truncated]") || !strings.Contains(res.Content, "100 rows; only ") ||
		!strings.Contains(res.Content, "\nL1 (n=1) ") || !strings.Contains(res.Content, "\nL2 (n=2) ") {
		t.Fatalf("%d bytes: %.300q", len(res.Content), res.Content)
	}
	if q.seen.read() != 2 || len(q.ts.table.Rows) != 100 {
		t.Errorf("read %d, table %d", q.seen.read(), len(q.ts.table.Rows))
	}
}
