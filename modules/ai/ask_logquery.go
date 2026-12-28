package ai

// log_query: one SELECT over every line that a filter picks, for what no search or count answers. The lines pass the checks of any
// lookup of lines before they become the table, the statement runs in a child process (core/linesql), and what it computes is never a
// line that was read: nothing in it can be cited, only the lines the box itself adds for a column n.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/linesql"
)

const (
	// A run may have queriesRun statements that ran and queriesTried in all.
	queriesRun, queriesTried = 3, 8
	// queryArgsMax is room for the statement, escaped, beside the filter. queryArgsShown is what the answer shows of them.
	queryArgsMax, queryArgsShown = 12 << 10, 1200
	// queryDeadline is the time of one call: the reading of the lines, their checks, the wait for the cell and the statement.
	queryDeadline = time.Minute
	// queryCited is how many lines of a column n the box adds.
	queryCited = 20
	// checkChunk is how many lines one pass of the hooks takes.
	checkChunk = 500

	logQueryDesc = "Compute over log lines with one SQLite SELECT, for what log_lines and log_count cannot: intervals, first times, " +
		"silences, what came before what, sums. from, sources, all, any, none, regex pick ALL lines as for log_lines, as table " +
		"lines(n, t, at, source, text): t unix seconds, at 'YYYY-MM-DD HH:MM:SS' here (use it for hours, days). Also: rx(text,re[,group]), kv(text,key[,i]), " +
		"inside(address) 1 if private, kind(text) the line's shape, ndistinct(x) (also OVER). First: SELECT kind(text), count(*) FROM lines " +
		"GROUP BY 1. Empty often means the wrong kind of line. For \"within 5 minutes\" use a window at each line, not " +
		"t/300. Select n to get those lines to cite; never name a count n. Examples: SELECT n, t - lag(t) OVER (ORDER BY t) gap " +
		"FROM lines WHERE text LIKE '%denied%'; SELECT n, count(*) OVER (PARTITION BY kv(text,'user') ORDER BY t " +
		"RANGE 600 PRECEDING) c FROM lines ORDER BY c DESC LIMIT 1"

	logQuerySchema = `{"type":"object","properties":{` + logFilterProps + `,"sql":{"type":"string"}},"required":["from","sql"],"additionalProperties":false}`
)

// lineSQL is what runs a statement; nil when this box has nothing that can.
func (s *Service) lineSQL() func(context.Context, string, []linesql.Row) (linesql.Result, error) {
	switch {
	case s.cfg.LineSQL != nil:
		return s.cfg.LineSQL
	case linesql.Ready():
		return linesql.Run
	}
	return nil
}

// queryTools is log_query of one run; none when the box cannot run a statement.
func (ts *toolSession) queryTools(box LogBox, seen *logSeen) []toolImpl {
	run := ts.svc.lineSQL()
	if box == nil || seen == nil || run == nil {
		return nil
	}
	words := argSpec{kind: "strings", items: logWords, max: logWordRunes}
	timeArg := argSpec{kind: "string", max: 32}
	spec := map[string]argSpec{"from": timeArg, "to": timeArg, "sources": {kind: "strings", items: 16, max: logWordRunes}, "all": words,
		"any": words, "none": words, "regex": {kind: "string", max: logPatternMax}, "sql": {kind: "string", max: linesql.MaxStatement, lines: true}}
	q := logQuery{logLook: logLook{box, seen}, ts: ts, run: run}
	t := productTool(toolLogQuery, logQueryDesc, logQuerySchema, spec, []string{"from", "sql"}, q.query, JobLogDigest, JobLogInvestigate)
	t.parse = func(raw json.RawMessage) (map[string]any, error) {
		return parseArgsUpTo(raw, queryArgsMax, spec, "from", "sql")
	}
	t.lines, t.deadline, t.maxArgs, t.argsInFull = true, queryDeadline, queryArgsMax, queryArgsShown
	return []toolImpl{t}
}

type logQuery struct {
	logLook
	ts  *toolSession
	run func(context.Context, string, []linesql.Row) (linesql.Result, error)
}

func (l logQuery) query(ctx context.Context, a map[string]any) (toolOut, error) {
	s := l.seen
	if s.queries >= queriesRun || s.queryTries >= queriesTried {
		return toolOut{}, errToolFailed{fmt.Sprintf("no more statements in this run: %d may run and %d be tried. Answer from what you have", queriesRun, queriesTried)}
	}
	statement := str(a, "sql")
	if statement == "" || len(statement) > linesql.MaxStatement {
		return toolOut{}, errBadArgs{fmt.Sprintf("sql is one SELECT of at most %d bytes", linesql.MaxStatement)}
	}
	q, sources, err := l.logLook.query(ctx, a)
	if err != nil {
		return toolOut{}, err
	}
	s.queryTries++
	table, err := l.box.Table(ctx, q, linesql.MaxLines, linesql.MaxBytes)
	if err != nil {
		return toolOut{}, boxFailed(err)
	}
	span := s.span(table.From, table.To)
	if table.Over != "" {
		return l.tooMany(table, span, sources), nil
	}
	if len(table.Lines) == 0 {
		head := fmt.Sprintf("%s, %s: 0 lines match, so nothing was computed; it is now %s%s", span, sources, s.argTime(s.now()), notSavedNote(table.NotSaved))
		return toolOut{Text: head, Summary: "0 lines match", Cite: "Log lines: none match, " + span}, nil
	}
	lines, withheld, err := l.checked(ctx, table.Lines)
	if err != nil {
		return toolOut{}, err
	}
	s.withheld += withheld
	size, words := 0, false
	rows := make([]linesql.Row, len(lines))
	for i, x := range lines {
		size += LogTableSize(x)
		words = words || x.ToAI
		rows[i] = linesql.Row{N: i + 1, T: float64(x.At.UnixMilli()) / 1000, At: x.At.In(s.loc).Format(logArgTime), Source: x.Source, Text: x.Text}
	}
	if size > linesql.MaxBytes { // the company's masking made it longer
		table.Over = LogOverBytes
		return l.tooMany(table, span, sources), nil
	}
	if len(rows) == 0 {
		head := fmt.Sprintf("%s, %s: a company rule withheld all %s lines that match, so nothing was computed", span, sources, number(withheld))
		return toolOut{Text: head, Summary: "0 rows", Cite: "Log lines: all withheld, " + span, Withheld: withheld}, nil
	}
	res, err := l.run(ctx, statement, rows)
	var refused *linesql.StatementError
	switch {
	case errors.As(err, &refused):
		return toolOut{Text: "The database refused the statement. Correct it and call again.\n- " + cleanLine(refused.Text, 300),
			Summary: "statement refused", IsError: true, Withheld: withheld}, nil
	case errors.Is(err, linesql.ErrLimit):
		s.queries++
		return toolOut{}, errToolFailed{strings.TrimPrefix(err.Error(), linesql.ErrLimit.Error()+": ") + "; or pick fewer lines"}
	case err != nil && ctx.Err() != nil:
		return toolOut{}, errToolFailed{"the box was too busy to compute this in time"}
	case err != nil:
		s.queries++
		l.ts.svc.cfg.Log.WarnContext(ctx, "ai: the statement over log lines could not be run", "error", err)
		return toolOut{}, errToolFailed{"the box could not run the statement"}
	}
	s.queries++
	out := l.answer(statement, table, lines, res, span, sources, withheld)
	s.aiWords = s.aiWords || words && slices.ContainsFunc(res.Rows, func(r []string) bool { return slices.ContainsFunc(r, saysWords) })
	return out, nil
}

// saysWords says that a cell can carry words: a number or a time cannot.
func saysWords(cell string) bool {
	return strings.ContainsFunc(cell, func(r rune) bool { return r > '@' })
}

// tooMany answers a filter whose lines one statement cannot take: what was counted, and no line.
func (l logQuery) tooMany(t LogTable, span, sources string) toolOut {
	s := l.seen
	s.cut = true
	why := fmt.Sprintf("more than one statement takes (%s lines or %d MB)", number(linesql.MaxLines), linesql.MaxBytes>>20)
	counted := number(t.Matched) + " lines match"
	if t.Over == LogOverTime {
		why, counted = "and the time to read them ran out", "at least "+number(t.Matched)+" lines match"
	}
	head := fmt.Sprintf("%s, %s: %s, %s. Nothing was computed. Narrow from and to, sources or the filter.%s", span, sources, counted, why, notSavedNote(t.NotSaved))
	rows := make([]string, len(t.BySource))
	for i, r := range t.BySource {
		rows[i] = "- " + logText(r.Key, 60) + ": " + number(r.N)
	}
	return toolOut{Text: logResult(head, rows[:s.fits(rows)]), Summary: "too many lines", Cite: "Log line counts: " + counted + ", " + span}
}

// checked passes the lines of a table through the checks of every lookup of lines (checkLines: the masking and the company's own
// hooks), on every core but one. A line is checked as log_lines writes it, with its time and its source, so that a rule about a source
// holds here too. One a rule withholds is left out and counted; where a rule changed more than the text, the text is the whole line as
// the rule left it.
func (l logQuery) checked(ctx context.Context, lines []LogLine) ([]LogLine, int, error) {
	hooks := l.ts.hooks
	if hooks == nil {
		hooks = l.ts.svc.harness.Load().runner
	}
	// the names of the sources are chosen by devices and go to the model too: each is checked once, after the lines
	var names []string
	at := map[string]int{}
	in := make([]string, len(lines))
	head := func(x LogLine) (when, source string) { return l.seen.at(x.At) + " ", cleanLine(x.Source, 60) + ": " }
	for i, x := range lines {
		when, source := head(x)
		in[i] = when + source + cleanText(x.Text)
		if _, ok := at[x.Source]; !ok {
			at[x.Source] = len(lines) + len(names)
			names = append(names, cleanLine(x.Source, 60))
		}
	}
	in = append(in, names...)
	out, hits, err := checkAll(ctx, hooks, l.ts.svc.cfg.MaskLine, l.ts.svc.hookTimeout(), in, max(1, runtime.GOMAXPROCS(0)-1))
	if err != nil {
		return nil, 0, errToolFailed{"the company's rules could not check the lines in time, so nothing was computed"}
	}
	l.ts.addHits(HookResult{Hits: hits}, StepToolResult, toolLogQuery)
	stopped := func(i int) bool { return out[i] == withheldLine && in[i] != withheldLine }
	kept := make([]LogLine, 0, len(lines))
	for i, x := range lines {
		if stopped(i) {
			continue
		}
		when, source := head(x)
		text, ok := strings.CutPrefix(out[i], when+source)
		if !ok {
			text = strings.TrimPrefix(out[i], when)
		}
		n := at[x.Source]
		if x.Text, x.Source = text, out[n]; stopped(n) {
			x.Source = "a source"
		}
		kept = append(kept, x)
	}
	return kept, len(lines) - len(kept), nil
}

// checkAll is checkLines over lines, one to one, in chunks on so many workers. Each chunk has the time of one pass of the hooks.
func checkAll(ctx context.Context, hooks *HookRunner, mask func(string) string, each time.Duration, lines []string, workers int) ([]string, []HookHit, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := make([]string, len(lines))
	var (
		next   atomic.Int64
		wg     sync.WaitGroup
		mu     sync.Mutex
		hits   []HookHit
		failed error
	)
	for range workers {
		wg.Go(func() {
			for ctx.Err() == nil {
				from := int(next.Add(checkChunk)) - checkChunk
				if from >= len(lines) {
					return
				}
				to := min(from+checkChunk, len(lines))
				hctx, done := context.WithTimeout(ctx, each)
				chk, err := hooks.checkLines(hctx, strings.Join(lines[from:to], "\n"), mask)
				done()
				got := strings.Split(chk.Text, "\n")
				if err == nil && len(got) != to-from {
					err = errors.New("ai: the checks changed the number of lines")
				}
				mu.Lock()
				if err != nil {
					failed = err
					cancel()
				} else {
					copy(out[from:to], got)
					for _, h := range chk.Hits {
						if !slices.Contains(hits, h) {
							hits = append(hits, h)
						}
					}
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if failed == nil && int(next.Load()) < len(lines) {
		failed = ctx.Err()
	}
	return out, hits, failed
}

var (
	countingRE = regexp.MustCompile(`(?i)\b(count|sum|total|avg|ndistinct|row_number|rank|dense_rank)\s*\(`)
	clauseRE   = regexp.MustCompile(`(?i)^\s*(filter|over)\s*\(`)
	namedNRE   = regexp.MustCompile(`(?i)^(\s*over\s+\w+)?(\s+as)?(\s+|\s*["\x60\[])n\b`)
)

// countedAsN says that a statement names a count or a rank n: its column then holds no numbers of lines.
func countedAsN(statement string) bool {
	// closing is the place behind the bracket that closes the one before from.
	closing := func(from int) int {
		for depth := 1; from < len(statement); from++ {
			switch statement[from] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					return from + 1
				}
			}
		}
		return from
	}
	for _, m := range countingRE.FindAllStringIndex(statement, -1) {
		end := closing(m[1])
		for c := clauseRE.FindString(statement[end:]); c != ""; c = clauseRE.FindString(statement[end:]) {
			end = closing(end + len(c))
		}
		if namedNRE.MatchString(statement[end:]) {
			return true
		}
	}
	return false
}

// answer writes a result: what was computed over, the columns, the rows, and the lines a column n names. A row stands under "- " and
// never under a number, so nothing in it can be cited.
func (l logQuery) answer(statement string, t LogTable, lines []LogLine, res linesql.Result, span, sources string, withheld int) toolOut {
	s := l.seen
	s.cut = s.cut || res.More
	cols := make([]string, len(res.Columns))
	for i, c := range res.Columns {
		cols[i] = cleanLine(c, 60)
	}
	cells := make([][]string, len(res.Rows))
	rows := make([]string, len(res.Rows))
	for i, r := range res.Rows {
		cells[i] = make([]string, len(r))
		for k, c := range r {
			cells[i][k] = cleanLine(c, linesql.MaxCell)
		}
		rows[i] = "- " + strings.Join(cells[i], " | ")
	}
	columns := "columns: " + strings.Join(cols, " | ")
	said := plural(len(rows), "row", "rows")
	over := number(len(lines)) + " lines, all that match"
	if withheld > 0 {
		over = fmt.Sprintf("%s lines, all that match but %s a company rule withheld", number(len(lines)), number(withheld))
	}
	head := fmt.Sprintf("%s, %s: %s; %s", span, sources, over, said)
	if res.More {
		head += " (there are more: group, filter or order them and use LIMIT)"
	}
	head += notSavedNote(t.NotSaved)
	if len(rows) == 0 {
		head += "; no row; check the filter and what kind of lines the source writes"
	}
	room := s.size - logSpareBytes - logHeadBytes - len(head) - len(columns)
	// the lines of column n come out of the same room, at most half of it
	var cited []string
	if i := slices.IndexFunc(cols, func(c string) bool { return strings.EqualFold(c, "n") }); i >= 0 && !countedAsN(statement) {
		taken, half := map[int]bool{}, room/2
		for _, r := range cells {
			if len(cited) == queryCited || i >= len(r) {
				break
			}
			n, err := strconv.Atoi(r[i])
			if err != nil || n < 1 || n > len(lines) || taken[n] {
				continue
			}
			taken[n] = true
			// the number of the statement stands behind the box's own, where no line can write it
			id, rest, _ := strings.Cut(s.line(lines[n-1]), " ")
			line := id + " (n=" + r[i] + ") " + rest
			if half -= len(line) + 1; half < 0 {
				break
			}
			cited = append(cited, line)
		}
	}
	for _, c := range cited {
		room -= len(c) + 1
	}
	shown := 0
	for ; shown < len(rows); shown++ {
		if room -= len(rows[shown]) + 1; room < 0 {
			break
		}
	}
	if shown < len(rows) {
		s.cut = true
		head += fmt.Sprintf("; only %d fit here: ask for fewer or shorter columns", shown)
	}
	body := append([]string{columns}, rows[:shown]...)
	if len(cited) > 0 {
		body = append(append(body, "The lines of column n, which you can cite:"), cited...)
	}
	day := s.day(t.From)
	if last := s.day(t.To); last != day {
		if t.From.In(s.loc).Format("2006-01") == t.To.In(s.loc).Format("2006-01") {
			day = strconv.Itoa(t.From.In(s.loc).Day())
		}
		day += " to " + last
	}
	out := toolOut{Text: logResult(head, body), Summary: said + " over " + number(len(lines)) + " lines", Withheld: withheld,
		Cite: fmt.Sprintf("Computed over %s log lines, %s", number(len(lines)), day)}
	if len(rows) > 0 {
		table := &AskTable{Columns: cols}
		for _, r := range cells {
			table.Rows = append(table.Rows, AskRow{Cells: r})
		}
		out.Table = table
	}
	return out
}
