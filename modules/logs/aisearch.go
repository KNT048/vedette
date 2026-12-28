package logs

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// The reads of the logs for an AI model: lines by time, source, words and pattern; counts; the lines around a moment or about an
// address or account; the diary and the stories. They never take a search slot of the Logs page. A person's question has a slot of its
// own, so that it never waits for the watch, and a background search steps aside for it between two steps.

const (
	// aiLineTime and aiCountTime bound a search of lines and a background count: when the time is up, the answer says how far it got.
	aiLineTime  = 5 * time.Second
	aiCountTime = 20 * time.Second
	// MaxReadLines is the most lines one answer holds, maxWords the most words of each kind, maxPattern the longest pattern.
	MaxReadLines = 200
	maxWords     = 8
	maxPattern   = 200
	// maxCountRows is how many rows a count shows; maxCountKeys how many it tells apart.
	maxCountRows = 50
	maxCountKeys = 10000
	// The lines around a moment: from aroundBefore before it to aroundAfter after it, at most aroundSource of its source before and
	// aroundLater after it, and aroundNamed that name its addresses and accounts.
	aroundBefore, aroundAfter = 8 * time.Minute, 2 * time.Minute
	aroundSource              = 1500
	aroundLater               = 500
	aroundNamed               = 1000
	// aboutPerShape is how many lines of one kind of one source About shows.
	aboutPerShape  = 3
	maxReadStories = 100
)

// LineQuery asks for stored lines. From and To are required. A word is matched as the page's search matches it (A-Z and a-z alike),
// an address or an account seen signing in as a whole word, a number as a whole number; the pattern is RE2 on the masked line.
type LineQuery struct {
	From, To       time.Time
	Sources        []string // ids; empty: all
	All, Any, None []string // at most 8 each
	Regex          string
	Limit          int  // at most MaxReadLines; 0: that
	Oldest         bool // the oldest first; false: the newest
	Person         bool // somebody waits for the answer
}

// LinePage is an answer with lines, and what was searched to give it.
type LinePage struct {
	Lines    []ReadLine
	Matched  int       // how many matched in the range that was searched
	From, To time.Time // the range really searched
	Cut      bool      // the time was up before the range was searched
	More     bool      // more matched than are shown
	NotSaved []string  // names of sources asked that keep no lines
}

// CountRow is one row of a count.
type CountRow struct {
	Key string
	N   int
}

// LineCounts is a count of lines: the largest rows first.
type LineCounts struct {
	Rows     []CountRow
	Others   int // lines of the rows left out
	Total    int
	From, To time.Time
	Cut      bool
	NotSaved []string
}

func badSearch(why string) error { return apierr.New(400, "bad_search", why) }

type term struct {
	low           string
	whole, number bool
}

type matcher struct {
	all, any, none []term
	re             *regexp.Regexp
}

func (m *matcher) empty() bool {
	return len(m.all) == 0 && len(m.any) == 0 && len(m.none) == 0 && m.re == nil
}

// hasNumber says whether text has the digits n as a number of their own: not inside a longer number, an address or a version.
func hasNumber(text, n string) bool {
	digit := func(i int) bool { return i >= 0 && i < len(text) && isDigit(text[i]) }
	dot := func(i int) bool { return i >= 0 && i < len(text) && text[i] == '.' }
	for from := 0; ; {
		i := strings.Index(text[from:], n)
		if i < 0 {
			return false
		}
		i += from
		j := i + len(n)
		if !digit(i-1) && !(dot(i-1) && digit(i-2)) && !digit(j) && !(dot(j) && digit(j+1)) {
			return true
		}
		from = i + 1
	}
}

func (t term) in(low string) bool {
	if t.number {
		return hasNumber(low, t.low)
	}
	if t.whole {
		return findWord(low, t.low, 0) >= 0
	}
	return strings.Contains(low, t.low)
}

func (m *matcher) match(masked string) bool {
	low := lowerBytes(masked)
	for _, t := range m.all {
		if !t.in(low) {
			return false
		}
	}
	for _, t := range m.none {
		if t.in(low) {
			return false
		}
	}
	if len(m.any) > 0 && !slices.ContainsFunc(m.any, func(t term) bool { return t.in(low) }) {
		return false
	}
	return m.re == nil || m.re.MatchString(masked)
}

// prefilter is what SQL can say about the raw line: every line that matches masked holds the words as it came.
func (m *matcher) prefilter() (string, []any) {
	var cond string
	var args []any
	for _, t := range m.all {
		cond, args = cond+" AND "+holds, append(args, holding(t.low))
	}
	if len(m.any) > 0 {
		words := make([]string, len(m.any))
		for i, t := range m.any {
			words[i] = t.low
		}
		one, oneArgs := anyOf(words)
		cond, args = cond+" AND "+one, append(args, oneArgs...)
	}
	return cond, args
}

// holds says in SQL that a line has a word, A-Z and a-z alike: LIKE is twice as fast as instr(lower(line)).
const holds = `line LIKE ? ESCAPE '!'`

var likeEscape = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

func holding(word string) string { return "%" + likeEscape.Replace(word) + "%" }

func (r *reader) matcher(q LineQuery) (*matcher, error) {
	words := func(list []string) ([]term, error) {
		if len(list) > maxWords {
			return nil, badSearch("At most 8 words of each kind.")
		}
		var out []term
		for _, w := range list {
			w = strings.TrimSpace(w)
			if w == "" {
				continue
			}
			if utf8.RuneCountInString(w) > 200 {
				return nil, badSearch("A word is at most 200 characters.")
			}
			low := lowerBytes(w)
			_, err := netip.ParseAddr(w)
			number := strings.Trim(w, "0123456789") == ""
			out = append(out, term{low: low, number: number, whole: err == nil || r.known[signature.NormAccount(w)]})
		}
		return out, nil
	}
	m := &matcher{}
	var errAll, errAny, errNone error
	m.all, errAll = words(q.All)
	m.any, errAny = words(q.Any)
	m.none, errNone = words(q.None)
	if err := cmp.Or(errAll, errAny, errNone); err != nil {
		return nil, err
	}
	if q.Regex != "" {
		if len(q.Regex) > maxPattern {
			return nil, badSearch("The pattern is at most 200 bytes.")
		}
		re, err := regexp.Compile(q.Regex)
		if err != nil {
			return nil, badSearch("That is not a pattern that can be searched.")
		}
		m.re = re
	}
	return m, nil
}

// aiSlot takes the slot of a background search, or of one a person waits for.
func (s *Service) aiSlot(ctx context.Context, person bool) (release func(), err error) {
	slot := s.aiSearch[0]
	if person {
		slot = s.aiSearch[1]
	}
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, searchBusy()
	}
}

// yield lets a person's search go first, between two steps of a background one.
func (s *Service) yield(ctx context.Context, person bool) {
	if person {
		return
	}
	select {
	case s.aiSearch[1] <- struct{}{}:
		<-s.aiSearch[1]
	case <-ctx.Done():
	}
	runtime.Gosched()
}

// prepare checks a query and takes what a search needs.
func (s *Service) prepare(ctx context.Context, q LineQuery) (*reader, *matcher, []string, error) {
	if q.From.IsZero() || q.To.IsZero() || q.To.Before(q.From) {
		return nil, nil, nil, badSearch("A search needs a time range that starts before it ends.")
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	m, err := r.matcher(q)
	if err != nil {
		return nil, nil, nil, err
	}
	return r, m, r.notSaved(q.Sources), nil
}

// notSaved are the names of the sources asked (all declared ones when none is) that keep no lines.
func (r *reader) notSaved(asked []string) []string {
	if len(asked) == 0 {
		for id := range r.kinds {
			asked = append(asked, id)
		}
	}
	var out []string
	for _, id := range asked {
		if p, ok := r.pol[id]; ok && !p.SaveLines {
			out = append(out, r.source(id))
		}
	}
	slices.Sort(out)
	return out
}

// boundarySQL finds the row that ends a piece of the walk: the one after offset rows past the position, of one source by its own index
// or, without one, of all by the index of time. Its arguments: the bounds of ts, the position, the source.
func boundarySQL(oldest, source bool, offset int) string {
	return `SELECT ts, id FROM logs_events WHERE ` + rangeSQL(oldest, source) + order(oldest) + ` LIMIT 1 OFFSET ` + strconv.Itoa(offset)
}

// pieceSQL reads the lines of a piece, in the order of the walk; end says that the piece has one. Its arguments: the bounds of ts, the
// position, the end, the source, those of cond.
func pieceSQL(oldest, source, end bool, cond string) string {
	where := rangeSQL(oldest, false)
	switch {
	case end && oldest:
		where += ` AND (ts, id) <= (?, ?)`
	case end:
		where += ` AND (ts, id) >= (?, ?)`
	}
	if source {
		where += ` AND source_id = ?`
	}
	return `SELECT id, ts, source_id, line FROM logs_events WHERE ` + where + cond + order(oldest)
}

// rangeSQL is what lies past a position: one lower bound on ts, as tight as it can be: with two SQLite takes the first and reads the
// whole window.
func rangeSQL(oldest, source bool) string {
	where := `ts >= ? AND ts <= ? AND (ts, id) < (?, ?)`
	if oldest {
		where = `ts >= ? AND ts <= ? AND (ts, id) > (?, ?)`
	}
	if source {
		where += ` AND source_id = ?`
	}
	return where
}

// distinct is the sources asked, each once.
func distinct(sources []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(sources)))
}

var errEnough = errors.New("logs: enough lines")

// pieceReader reads the lines of one piece of a walk that pass cond (SQL over the raw line) and keep, in the order of the walk, at most
// limit of them (0: all).
type pieceReader func(cond string, args []any, keep func(rawLine) bool, limit int) ([]rawLine, error)

// walk steps over the stored lines of a range in pieces of about scanRows rows of an index, newest or oldest first, and gives step the
// reader of each piece. Each source asked is read by its own index and merged, so that quiet sources never make the walk read the lines
// of a busy one. It answers the range that was searched, and cut when the time of ctx was up before the whole range was.
func (s *Service) walk(ctx context.Context, q LineQuery, step func(read pieceReader) error) (from, to time.Time, cut bool, err error) {
	db := s.cfg.Volume.Reader()
	sources, one := distinct(q.Sources), len(q.Sources) > 0
	if !one {
		sources = []string{""} // all of them, by the index of time
	}
	low, high := store.FormatTS(q.From), store.FormatTS(q.To)
	// The position reached: the lines before (newest first) or after it (oldest first) are still to search.
	at := cursor{ts: high, id: math.MaxInt64}
	if q.Oldest {
		at = cursor{ts: low}
	}
	reached := func() (time.Time, time.Time) {
		t, err := time.Parse(time.RFC3339Nano, at.ts)
		if err != nil {
			return q.From, q.To
		}
		if q.Oldest {
			return q.From, t
		}
		return t, q.To
	}
	interrupted := func() bool { return ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) }
	before := func(a, b cursor) bool { // whether the walk meets a before b
		c := cmp.Or(strings.Compare(a.ts, b.ts), cmp.Compare(a.id, b.id))
		return q.Oldest && c < 0 || !q.Oldest && c > 0
	}
	offset := max(s.scanRows/len(sources), 1) - 1
	for i := 0; ; i++ {
		if i > 0 {
			s.yield(ctx, q.Person)
		}
		if interrupted() || s.timeUp != nil && s.timeUp(i) {
			if i == 0 {
				return q.To, q.To, true, nil
			}
			from, to = reached()
			return from, to, true, nil
		}
		position := []any{low, at.ts, at.ts, at.id}
		if q.Oldest {
			position = []any{at.ts, high, at.ts, at.id}
		}
		// The end of this piece: the nearest of the sources' rows that are offset rows past the position; none: the piece reaches the end
		// of the range.
		var end cursor
		last := true
		for _, source := range sources {
			args := slices.Clone(position)
			if one {
				args = append(args, source)
			}
			var c cursor
			err := db.QueryRowContext(ctx, boundarySQL(q.Oldest, one, offset), args...).Scan(&c.ts, &c.id)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				continue
			case err != nil && interrupted():
				from, to = reached()
				return from, to, true, nil
			case err != nil:
				return q.From, q.To, false, fmt.Errorf("logs: searching lines: %w", err)
			}
			if last || before(c, end) {
				end, last = c, false
			}
		}
		base := position
		if !last {
			base = []any{end.ts, at.ts, at.ts, at.id, end.ts, end.id}
			if q.Oldest {
				base = []any{at.ts, end.ts, at.ts, at.id, end.ts, end.id}
			}
		}
		read := func(cond string, args []any, keep func(rawLine) bool, limit int) ([]rawLine, error) {
			var out []rawLine
			for _, source := range sources {
				all := slices.Clone(base)
				if one {
					all = append(all, source)
				}
				lines, err := scanLines(ctx, db, pieceSQL(q.Oldest, one, !last, cond), append(all, args...), keep, limit)
				if err != nil {
					return nil, err
				}
				out = append(out, lines...)
			}
			if len(sources) > 1 {
				slices.SortFunc(out, func(a, b rawLine) int {
					c := cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id))
					if q.Oldest {
						return c
					}
					return -c
				})
			}
			if limit > 0 && len(out) > limit {
				out = out[:limit]
			}
			return out, nil
		}
		switch err := step(read); {
		case errors.Is(err, errEnough):
			from, to = reached()
			return from, to, false, nil
		case err != nil && interrupted():
			from, to = reached()
			return from, to, true, nil
		case err != nil:
			return q.From, q.To, false, err
		}
		if last {
			return q.From, q.To, false, nil
		}
		at = end
	}
}

// countAll counts every line of the range by the index of each source, a day at a time, in the order the query reads: the lines are not
// read, so millions take a second or two. With minutes it counts by minute (UTC, "2006-01-02T15:04") too. The days counted when the time
// is up are the range searched.
func (s *Service) countAll(ctx context.Context, r *reader, q LineQuery, minutes bool, add func(source, minute string, n int)) (from, to time.Time, cut bool, err error) {
	sources := distinct(q.Sources)
	if len(sources) == 0 {
		sources = slices.Sorted(maps.Keys(r.names))
	}
	head, group := `SELECT '', count(*)`, ""
	if minutes {
		head, group = `SELECT substr(ts, 1, 16), count(*)`, " GROUP BY 1"
	}
	type row struct {
		source, minute string
		n              int
	}
	day := func(source string, low, high time.Time, open string) ([]row, error) {
		if p, ok := r.pol[source]; ok { // past what its source keeps, though the purge has not come yet
			if oldest := s.now().Add(-p.keep()); oldest.After(low) {
				low, open = oldest, ">="
			}
		}
		rows, err := s.cfg.Volume.Reader().QueryContext(ctx, head+` FROM logs_events WHERE source_id = ? AND ts `+open+` ? AND ts <= ?`+group, //nolint:gosec // constants and placeholders
			source, store.FormatTS(low), store.FormatTS(high))
		if err != nil {
			return nil, fmt.Errorf("logs: counting lines: %w", err)
		}
		defer func() { _ = rows.Close() }()
		var out []row
		for rows.Next() {
			x := row{source: source}
			if err := rows.Scan(&x.minute, &x.n); err != nil {
				return nil, fmt.Errorf("logs: counting lines: %w", err)
			}
			if x.n > 0 {
				out = append(out, x)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("logs: counting lines: %w", err)
		}
		return out, nil
	}
	const step = 24 * time.Hour
	done := q.To // newest first: the lines after it are counted
	if q.Oldest {
		done = q.From // oldest first: the lines up to it are counted
	}
	for i := 0; ; i++ {
		if i > 0 {
			s.yield(ctx, q.Person)
		}
		low, high, open := done.Add(-step), done, ">"
		if q.Oldest {
			low, high = done, done.Add(step)
		}
		if !low.After(q.From) {
			low = q.From
		}
		if !high.Before(q.To) {
			high = q.To
		}
		if low.Equal(q.From) {
			open = ">=" // the start of the range belongs to the piece that reaches it
		}
		var counted []row
		stop := ctx.Err() != nil || s.timeUp != nil && s.timeUp(i)
		for _, source := range sources {
			if stop {
				break
			}
			rows, err := day(source, low, high, open)
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				stop = true
			case err != nil:
				return q.From, q.To, false, err
			}
			counted = append(counted, rows...)
		}
		if stop {
			if q.Oldest {
				return q.From, done, true, nil
			}
			return done, q.To, true, nil
		}
		for _, x := range counted {
			add(x.source, x.minute, x.n)
		}
		done = low
		if q.Oldest {
			done = high
		}
		if q.Oldest && !high.Before(q.To) || !q.Oldest && !low.After(q.From) {
			return q.From, q.To, false, nil
		}
	}
}

type rawLine struct {
	id     int64
	at     time.Time
	source string
	text   string
}

func rawLines(ctx context.Context, db querier, where string, args []any, order string) ([]rawLine, error) {
	return scanLines(ctx, db, `SELECT id, ts, source_id, line FROM logs_events WHERE `+where+order, args, nil, 0)
}

// scanLines reads the lines of a query of id, ts, source_id and line: those keep takes (nil: all), at most limit (0: all).
func scanLines(ctx context.Context, db querier, query string, args []any, keep func(rawLine) bool, limit int) ([]rawLine, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("logs: reading lines: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []rawLine
	for (limit == 0 || len(out) < limit) && rows.Next() {
		var l rawLine
		var ts string
		if err := rows.Scan(&l.id, &ts, &l.source, &l.text); err != nil {
			return nil, fmt.Errorf("logs: reading lines: %w", err)
		}
		if l.at, err = time.Parse(time.RFC3339Nano, ts); err != nil {
			return nil, fmt.Errorf("logs: reading lines: %w", err)
		}
		if keep == nil || keep(l) {
			out = append(out, l)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: reading lines: %w", err)
	}
	return out, nil
}

func order(oldest bool) string {
	if oldest {
		return " ORDER BY ts, id"
	}
	return " ORDER BY ts DESC, id DESC"
}

// matching walks the range and hands each line that matches to take, masked.
func (s *Service) matching(ctx context.Context, r *reader, m *matcher, q LineQuery, take func(l rawLine, masked string)) (time.Time, time.Time, bool, error) {
	pre, preArgs := m.prefilter()
	return s.walk(ctx, q, func(read pieceReader) error {
		lines, err := read(pre, preArgs, nil, 0)
		if err != nil {
			return err
		}
		for _, l := range lines {
			// A pattern is tried on the raw line first: only a line that matches as it came is masked.
			if r.expired(l.source, l.at) || m.re != nil && !m.re.MatchString(l.text) {
				continue
			}
			if masked := r.masked(l.source, l.text); m.match(masked) {
				take(l, masked)
			}
		}
		return ctx.Err()
	})
}

// LinesFor reads the stored lines of a range that match, newest or oldest first.
func (s *Service) LinesFor(ctx context.Context, q LineQuery) (LinePage, error) {
	request := ctx
	ctx, cancel := context.WithTimeout(ctx, aiLineTime)
	defer cancel()
	r, m, notSaved, err := s.prepare(ctx, q)
	if err != nil {
		return LinePage{}, err
	}
	release, err := s.aiSlot(ctx, q.Person)
	if err != nil {
		return LinePage{}, err
	}
	defer release()
	limit := q.Limit
	if limit <= 0 || limit > MaxReadLines {
		limit = MaxReadLines
	}
	out := LinePage{Lines: []ReadLine{}, NotSaved: notSaved}
	keep := func(l rawLine, masked string) {
		out.Lines = append(out.Lines, ReadLine{Ref: lineRef(l.id, l.source, l.at), At: l.at, SourceID: l.source, Source: r.source(l.source), Text: masked, ToAI: toAI(l.text)})
	}
	if m.empty() { // every line of the range matches: counted by the index, and only those shown are read
		out.From, out.To, out.Cut, err = s.countAll(ctx, r, q, false, func(_, _ string, n int) { out.Matched += n })
		if err == nil && out.Matched > 0 {
			err = s.firstLines(request, r, LineQuery{From: out.From, To: out.To, Sources: q.Sources, Oldest: q.Oldest, Person: q.Person}, limit, keep)
		}
	} else {
		out.From, out.To, out.Cut, err = s.matching(ctx, r, m, q, func(l rawLine, masked string) {
			out.Matched++
			if len(out.Lines) < limit {
				keep(l, masked)
			}
		})
	}
	if err != nil {
		return LinePage{}, err
	}
	out.More = out.Matched > len(out.Lines)
	return out, nil
}

// firstLines hands take the first limit lines of a range that is already counted. The count may have used the time of the search, so
// it has that long again, and it stops when the request is gone.
func (s *Service) firstLines(ctx context.Context, r *reader, q LineQuery, limit int, take func(l rawLine, masked string)) error {
	ctx, cancel := context.WithTimeout(ctx, aiLineTime)
	defer cancel()
	n := 0
	_, _, _, err := s.walk(ctx, q, func(read pieceReader) error {
		lines, err := read("", nil, func(l rawLine) bool { return !r.expired(l.source, l.at) }, limit-n)
		if err != nil {
			return err
		}
		for _, l := range lines {
			n++
			take(l, r.masked(l.source, l.text))
		}
		if n >= limit {
			return errEnough
		}
		return nil
	})
	return err
}

// CountLines counts the lines that match by source, minute, hour or day of the organization's time zone, or by the first group of the
// pattern (by "group").
func (s *Service) CountLines(ctx context.Context, q LineQuery, by string) (LineCounts, error) {
	layout := map[string]string{"minute": "2006-01-02 15:04", "hour": "2006-01-02 15:00", "day": time.DateOnly}[by]
	if by != "source" && by != "group" && layout == "" {
		return LineCounts{}, badSearch("Count by source, minute, hour, day or group.")
	}
	span := aiCountTime
	if q.Person {
		span = aiLineTime
	}
	ctx, cancel := context.WithTimeout(ctx, span)
	defer cancel()
	r, m, notSaved, err := s.prepare(ctx, q)
	if err != nil {
		return LineCounts{}, err
	}
	if by == "group" && (m.re == nil || m.re.NumSubexp() == 0) {
		return LineCounts{}, badSearch("To count by group the pattern needs a group.")
	}
	release, err := s.aiSlot(ctx, q.Person)
	if err != nil {
		return LineCounts{}, err
	}
	defer release()
	loc := orgtime.At(ctx, s.cfg.Zone)
	counts := map[string]int{}
	out := LineCounts{NotSaved: notSaved}
	add := func(key string, n int) {
		out.Total += n
		if _, ok := counts[key]; ok || len(counts) < maxCountKeys {
			counts[key] += n
		}
	}
	if m.empty() && by != "group" {
		var bad error
		out.From, out.To, out.Cut, err = s.countAll(ctx, r, q, by != "source", func(source, minute string, n int) {
			if by == "source" {
				add(r.source(source), n)
				return
			}
			at, err := time.Parse("2006-01-02T15:04", minute)
			bad = cmp.Or(bad, err)
			add(at.In(loc).Format(layout), n)
		})
		if err == nil && bad != nil {
			err = fmt.Errorf("logs: counting lines: %w", bad)
		}
	} else {
		out.From, out.To, out.Cut, err = s.matching(ctx, r, m, q, func(l rawLine, masked string) {
			switch by {
			case "source":
				add(r.source(l.source), 1)
			case "group":
				if g := m.re.FindStringSubmatch(masked); g != nil {
					add(clip(g[1], 120), 1)
				}
			default:
				add(l.at.In(loc).Format(layout), 1)
			}
		})
	}
	if err != nil {
		return LineCounts{}, err
	}
	for k, n := range counts {
		out.Rows = append(out.Rows, CountRow{k, n})
	}
	slices.SortFunc(out.Rows, func(a, b CountRow) int { return cmp.Or(cmp.Compare(b.N, a.N), strings.Compare(a.Key, b.Key)) })
	out.Rows = out.Rows[:min(len(out.Rows), maxCountRows)]
	out.Others = out.Total
	for _, c := range out.Rows {
		out.Others -= c.N
	}
	return out, nil
}

// Moment is a time worth looking around.
type Moment struct {
	SourceID string
	Who      Who
	At       time.Time
}

// terms are the words that name whom w is about, lower case: its addresses except the box, its gateway and the senders of logs (every
// line of theirs would name them), and its accounts.
func (s *Service) terms(ctx context.Context, w Who, senders map[string]bool) []string {
	never := s.neverCounted(ctx)
	var out []string
	for _, a := range w.Addresses {
		a = a.Unmap()
		if a.IsValid() && !never(a) && !senders[a.String()] {
			out = append(out, a.String())
		}
	}
	for _, n := range w.Accounts {
		if n = lowerBytes(strings.TrimSpace(n)); n != "" {
			out = append(out, n)
			if short := signature.NormAccount(n); short != n && short != "" {
				out = append(out, short)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func namesAny(low string, terms []string) bool {
	return slices.ContainsFunc(terms, func(t string) bool { return findWord(low, t, 0) >= 0 })
}

func anyOf(terms []string) (string, []any) {
	args := make([]any, len(terms))
	for i, t := range terms {
		args[i] = holding(t)
	}
	return "(" + holds + strings.Repeat(" OR "+holds, len(terms)-1) + ")", args
}

func (s *Service) senders(ctx context.Context) (map[string]bool, error) {
	rows, err := s.loadSources(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, r := range rows {
		out[r.SenderIP] = true
	}
	return out, nil
}

// Around reads the lines from 8 minutes before to 2 after each moment, of its source or naming its addresses and accounts: one of each
// shape for each source, the lines naming them and those that say what happened first, limit shared between the moments, the newest
// moment served first. Each line says for which moment it was taken and as which pick, so that a reader with little room keeps the
// first picks.
func (s *Service) Around(ctx context.Context, moments []Moment, limit int) (LinePage, error) {
	ctx, cancel := context.WithTimeout(ctx, aiCountTime)
	defer cancel()
	out := LinePage{Lines: []ReadLine{}}
	if limit <= 0 || limit > MaxReadLines {
		limit = MaxReadLines
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return out, err
	}
	senders, err := s.senders(ctx)
	if err != nil {
		return out, err
	}
	release, err := s.aiSlot(ctx, false)
	if err != nil {
		return out, err
	}
	defer release()
	db := s.cfg.Volume.Reader()
	var sources []string
	picks := make([][]rawLine, 0, len(moments))
	matched := map[int64]bool{}
	for _, mo := range moments {
		if ctx.Err() != nil {
			out.Cut = true
			break
		}
		s.yield(ctx, false)
		from, at, to := mo.At.Add(-aroundBefore), mo.At, mo.At.Add(aroundAfter)
		if out.From.IsZero() || from.Before(out.From) {
			out.From = from
		}
		if to.After(out.To) {
			out.To = to
		}
		var found []rawLine
		terms := s.terms(ctx, mo.Who, senders)
		read := func(where, order string, args ...any) error {
			lines, err := rawLines(ctx, db, where, args, order)
			found = append(found, lines...)
			return err
		}
		if mo.SourceID != "" {
			sources = append(sources, mo.SourceID)
			if err := read(`source_id = ? AND ts >= ? AND ts <= ?`, " ORDER BY ts DESC, id DESC LIMIT "+strconv.Itoa(aroundSource),
				mo.SourceID, store.FormatTS(from), store.FormatTS(at)); err != nil {
				return out, err
			}
			if err := read(`source_id = ? AND ts > ? AND ts <= ?`, " ORDER BY ts, id LIMIT "+strconv.Itoa(aroundLater),
				mo.SourceID, store.FormatTS(at), store.FormatTS(to)); err != nil {
				return out, err
			}
		}
		if len(terms) > 0 {
			cond, args := anyOf(terms)
			if err := read(`ts >= ? AND ts <= ? AND `+cond, " ORDER BY ts DESC, id DESC LIMIT "+strconv.Itoa(aroundNamed),
				append([]any{store.FormatTS(from), store.FormatTS(to)}, args...)...); err != nil {
				return out, err
			}
		}
		picks = append(picks, s.shapes(r, found, mo, terms, matched))
	}
	out.Matched = len(matched)
	// Each moment its part first, then the rest one by one; the newest moment first, so a limit below one each costs the oldest.
	newest := make([]int, len(picks))
	for i := range newest {
		newest[i] = i
	}
	slices.SortStableFunc(newest, func(a, b int) int { return moments[b].At.Compare(moments[a].At) })
	pick := map[int64]int{}
	near := map[int64]time.Time{}
	of := make([]int, len(picks))
	taken := map[int64]bool{}
	var chosen []rawLine
	next := make([]int, len(picks))
	take := func(i int) bool {
		for next[i] < len(picks[i]) {
			l := picks[i][next[i]]
			next[i]++
			if !taken[l.id] {
				taken[l.id] = true
				chosen = append(chosen, l)
				of[i]++
				pick[l.id], near[l.id] = of[i], moments[i].At
				return true
			}
		}
		return false
	}
	share := max(1, limit/max(1, len(picks)))
	for _, i := range newest {
		for n := 0; n < share && len(chosen) < limit && take(i); n++ {
		}
	}
	for more := true; more && len(chosen) < limit; {
		more = false
		for _, i := range newest {
			if len(chosen) < limit && take(i) {
				more = true
			}
		}
	}
	slices.SortFunc(chosen, func(a, b rawLine) int { return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id)) })
	for _, l := range chosen {
		line := r.line(l.id, l.at, l.source, l.text)
		line.Pick, line.Near = pick[l.id], near[l.id]
		out.Lines = append(out.Lines, line)
	}
	out.More = out.Matched > len(out.Lines)
	if len(sources) > 0 {
		out.NotSaved = r.notSaved(slices.Compact(slices.Sorted(slices.Values(sources))))
	}
	return out, nil
}

// shapes orders the lines around a moment (those naming whom it is about, then those a reader knows, then the nearest) and keeps the
// first of each kind of each source.
func (s *Service) shapes(r *reader, found []rawLine, mo Moment, terms []string, matched map[int64]bool) []rawLine {
	type scored struct {
		rawLine
		rank  int
		dist  time.Duration
		shape string
	}
	seen := map[int64]bool{}
	var list []scored
	for _, l := range found {
		if seen[l.id] || r.expired(l.source, l.at) {
			continue
		}
		seen[l.id] = true
		// Masking only takes words away, so a line that does not name them as it came is not masked to find that out.
		named := len(terms) > 0 && namesAny(lowerBytes(l.text), terms) && namesAny(lowerBytes(r.masked(l.source, l.text)), terms)
		if l.source != mo.SourceID && !named {
			continue
		}
		matched[l.id] = true
		res := s.read(r.kinds[l.source], l.text)
		x := scored{rawLine: l, rank: 2, dist: l.at.Sub(mo.At).Abs(), shape: l.source + "\x00" + res.Signature}
		switch {
		case named:
			x.rank = 0
		case res.Event.Type != "":
			x.rank = 1
		}
		list = append(list, x)
	}
	slices.SortFunc(list, func(a, b scored) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.dist, b.dist), cmp.Compare(a.id, b.id))
	})
	shapes := map[string]bool{}
	var out []rawLine
	for _, x := range list {
		if !shapes[x.shape] {
			shapes[x.shape] = true
			out = append(out, x.rawLine)
		}
	}
	return out
}

// Stored reads the lines these references name that are still kept, masked, in the order asked; MaxReadLines at most.
func (s *Service) Stored(ctx context.Context, refs []string) (LinePage, error) {
	ctx, cancel := context.WithTimeout(ctx, aiCountTime)
	defer cancel()
	out := LinePage{Lines: []ReadLine{}}
	r, err := s.newReader(ctx)
	if err != nil {
		return out, err
	}
	release, err := s.aiSlot(ctx, false)
	if err != nil {
		return out, err
	}
	defer release()
	for _, ref := range refs[:min(len(refs), MaxReadLines)] {
		id, source, at, ok := parseRef(ref)
		if !ok || r.expired(source, at) {
			continue
		}
		lines, err := rawLines(ctx, s.cfg.Volume.Reader(), `id = ? AND source_id = ? AND ts = ?`, []any{id, source, store.FormatTS(at)}, "")
		if err != nil {
			return out, err
		}
		for _, l := range lines {
			out.Lines = append(out.Lines, r.line(l.id, l.at, l.source, l.text))
		}
	}
	out.Matched = len(out.Lines)
	return out, nil
}

// About reads what was stored about addresses and accounts over a time: first the lines of the stored events that name them, then, in
// one pass for all of them, the lines that name them, at most three of each kind of each source.
func (s *Service) About(ctx context.Context, who Who, from, to time.Time, limit int) (LinePage, error) {
	ctx, cancel := context.WithTimeout(ctx, aiCountTime)
	defer cancel()
	out := LinePage{Lines: []ReadLine{}, From: from, To: to}
	if from.IsZero() || to.Before(from) {
		return out, badSearch("A search needs a time range that starts before it ends.")
	}
	if limit <= 0 || limit > MaxReadLines {
		limit = MaxReadLines
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return out, err
	}
	senders, err := s.senders(ctx)
	if err != nil {
		return out, err
	}
	terms := s.terms(ctx, who, senders)
	if len(terms) == 0 {
		return out, nil
	}
	release, err := s.aiSlot(ctx, false)
	if err != nil {
		return out, err
	}
	defer release()
	var chosen []rawLine
	shapes, taken := map[string]int{}, map[int64]bool{}
	take := func(l rawLine) {
		if taken[l.id] || r.expired(l.source, l.at) {
			return
		}
		taken[l.id] = true
		out.Matched++
		shape := l.source + "\x00" + s.read(r.kinds[l.source], l.text).Signature
		if len(chosen) < limit && shapes[shape] < aboutPerShape {
			shapes[shape]++
			chosen = append(chosen, l)
		}
	}
	stored, err := s.eventLines(ctx, terms, from, to, limit)
	if err != nil {
		return out, err
	}
	for _, l := range stored {
		take(l)
	}
	cond, args := anyOf(terms)
	q := LineQuery{From: from, To: to}
	out.From, out.To, out.Cut, err = s.walk(ctx, q, func(read pieceReader) error {
		lines, err := read(" AND "+cond, args, nil, 0)
		if err != nil {
			return err
		}
		for _, l := range lines {
			if namesAny(lowerBytes(r.masked(l.source, l.text)), terms) {
				take(l)
			}
		}
		if len(chosen) >= limit {
			return errEnough
		}
		return ctx.Err()
	})
	if err != nil {
		return out, err
	}
	slices.SortFunc(chosen, func(a, b rawLine) int { return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id)) })
	for _, l := range chosen {
		out.Lines = append(out.Lines, r.line(l.id, l.at, l.source, l.text))
	}
	out.More = out.Matched > len(out.Lines)
	out.NotSaved = r.notSaved(nil)
	return out, nil
}

// eventLines are the stored lines of the stored events that name one of the terms, the newest first.
func (s *Service) eventLines(ctx context.Context, terms []string, from, to time.Time, limit int) ([]rawLine, error) {
	marks := "(?" + strings.Repeat(", ?", len(terms)-1) + ")"
	args := []any{store.FormatTS(from), store.FormatTS(to)}
	for range 2 {
		for _, t := range terms {
			args = append(args, t)
		}
	}
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT source_id, line_last, line_at FROM logs_sec_events
		WHERE at >= ? AND at <= ? AND line_last > 0 AND type NOT IN (`+boxRows+`) AND (from_ip IN `+marks+` OR who IN `+marks+`)
		ORDER BY at DESC, id DESC LIMIT `+strconv.Itoa(limit), args...) //nolint:gosec // constants and placeholders
	if err != nil {
		return nil, fmt.Errorf("logs: reading events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	type ref struct {
		source, at string
		id         int64
	}
	var refs []ref
	for rows.Next() {
		var x ref
		if err := rows.Scan(&x.source, &x.id, &x.at); err != nil {
			return nil, fmt.Errorf("logs: reading events: %w", err)
		}
		refs = append(refs, x)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("logs: reading events: %w", err)
	}
	var out []rawLine
	for _, x := range refs {
		lines, err := rawLines(ctx, s.cfg.Volume.Reader(), `id = ? AND source_id = ? AND ts = ?`, []any{x.id, x.source, x.at}, "")
		if err != nil {
			return nil, err
		}
		out = append(out, lines...)
	}
	return out, nil
}

// ReadSource is a log source as the AI sees it.
type ReadSource struct {
	ID, Name, Kind string
	Lines24h       int
	First, Last    time.Time // zero: none
	Saved          bool      // false: its lines are read and not kept, so none can be shown
}

// Ready says why the logs cannot be read now: "" when they can.
func (s *Service) Ready(ctx context.Context) (string, error) {
	if s.cfg.ModuleOn != nil && !s.cfg.ModuleOn() {
		return "The Logs module is off.", nil
	}
	list, err := s.ReadSources(ctx)
	if err != nil {
		return "", err
	}
	switch {
	case !slices.ContainsFunc(list, func(x ReadSource) bool { return !x.Last.IsZero() }):
		return "No log source sends lines yet.", nil
	case !slices.ContainsFunc(list, func(x ReadSource) bool { return x.Saved && !x.Last.IsZero() }):
		return "No log source keeps its lines, so none can be read.", nil
	}
	return "", nil
}

// ReadSources lists the declared sources, and the mirror port once it was heard.
func (s *Service) ReadSources(ctx context.Context) ([]ReadSource, error) {
	rows, err := s.loadSources(ctx)
	if err != nil {
		return nil, err
	}
	seen, err := s.lastReceived(ctx)
	if err != nil {
		return nil, err
	}
	day, err := s.linesSince(ctx, s.now().Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := seen[MirrorSourceID]; ok {
		rows = append(rows, sourceRow{ID: MirrorSourceID, Name: "Mirror port", Kind: "mirror"})
	}
	out := make([]ReadSource, 0, len(rows))
	for _, x := range rows {
		src := ReadSource{ID: x.ID, Name: x.Name, Kind: x.Kind, Lines24h: day[x.ID], Last: seen[x.ID], Saved: pol[x.ID].SaveLines}
		first, err := textsArgs(ctx, s.cfg.Volume.Reader(), `SELECT ts FROM logs_events WHERE source_id = ? ORDER BY ts LIMIT 1`, x.ID)
		if err != nil {
			return nil, err
		}
		if len(first) > 0 {
			if src.First, err = time.Parse(time.RFC3339Nano, first[0]); err != nil {
				return nil, fmt.Errorf("logs: reading lines: %w", err)
			}
		}
		out = append(out, src)
	}
	return out, nil
}

// Deed is one row of the diary.
type Deed struct {
	At       time.Time
	Text     string // a sentence of the box
	Source   string
	Ref      string // a stored line that shows it; "" when none is kept
	Weighty  bool   // it matters by itself
	Incident bool   // a step of a story of medium or higher
}

// Deeds is the diary of a time, of whom who names (nobody: everybody), the newest first.
func (s *Service) Deeds(ctx context.Context, who Who, from, to time.Time, limit int) ([]Deed, error) {
	if limit <= 0 || limit > maxActivityPage {
		limit = maxActivityPage
	}
	where, args := `at >= ? AND at <= ? AND type NOT IN (`+boxRows+`)`, []any{store.FormatTS(from), store.FormatTS(to)}
	if !who.empty() {
		var or []string
		for _, a := range who.Addresses {
			or, args = append(or, "from_ip = ?"), append(args, a.Unmap().String())
		}
		for _, n := range who.Accounts {
			or, args = append(or, "who = ?"), append(args, clip(signature.NormAccount(n), 64))
		}
		where += " AND (" + strings.Join(or, " OR ") + ")"
	}
	db := s.cfg.Volume.Reader()
	rows, err := secRows(ctx, db, `SELECT `+secColumns+` FROM logs_sec_events WHERE `+where+` ORDER BY at DESC, id DESC LIMIT `+strconv.Itoa(limit), args...) //nolint:gosec // constants and placeholders
	if err != nil {
		return nil, err
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Deed, 0, len(rows))
	for _, x := range rows {
		text, err := r.sentence(ctx, x)
		if err != nil {
			return nil, err
		}
		d := Deed{At: x.At, Text: text, Source: r.source(x.SourceID), Ref: lineRef(x.LineLast, x.SourceID, x.LineAt), Weighty: signature.Weighty(x.Type)}
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_sec_events e JOIN logs_story s ON s.id = e.story WHERE e.id = ? AND s.level >= ?)`,
			x.ID, story.LevelMedium).Scan(&d.Incident); err != nil {
			return nil, fmt.Errorf("logs: reading stories: %w", err)
		}
		out = append(out, d)
	}
	return out, nil
}

// StoryRead is what one person did, as the rules tell it, for a model.
type StoryRead struct {
	ID, Level, Title, What string
	First, Last            time.Time
	Rev                    int64
	Steps                  []StepRead
	MoreSteps              int
	Question               string   // what it asks and nobody answered; "" none
	Handled                string   // what a person did about it, in words of the box; "" nothing yet
	Noticed                bool     // only the AI's findings made it serious
	Known                  []string // what people said is theirs about the same accounts and addresses
	Lost                   bool     // some events of its sources in its time were only counted, not kept
}

// StepRead is one step of a story.
type StepRead struct {
	Key    string
	At     time.Time
	Level  string // "" when it only says how the rest came about
	Text   string
	Source string
	Ref    string
	Who    Who
}

// ReadStory is one story by its id.
func (s *Service) ReadStory(ctx context.Context, id string) (StoryRead, bool, error) {
	raw, err := textsArgs(ctx, s.cfg.Volume.Reader(), `SELECT state FROM logs_story WHERE id = ?`, id)
	if err != nil || len(raw) == 0 {
		return StoryRead{}, false, err
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return StoryRead{}, false, err
	}
	out, err := r.story(ctx, raw[0])
	return out, err == nil, err
}

// ReadStories are the stories of medium or higher with a step since a time, the latest first.
func (s *Service) ReadStories(ctx context.Context, since time.Time, limit int) ([]StoryRead, error) {
	if limit <= 0 || limit > maxReadStories {
		limit = maxReadStories
	}
	raw, err := textsArgs(ctx, s.cfg.Volume.Reader(), `SELECT state FROM logs_story WHERE level >= ? AND last_at >= ? ORDER BY last_at DESC, id LIMIT ?`,
		story.LevelMedium, store.FormatTS(since), limit)
	if err != nil {
		return nil, err
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]StoryRead, 0, len(raw))
	for _, x := range raw {
		v, err := r.story(ctx, x)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (r *reader) story(ctx context.Context, state string) (StoryRead, error) {
	var v story.Story
	if err := json.Unmarshal([]byte(state), &v); err != nil {
		return StoryRead{}, fmt.Errorf("logs: reading a story: %w", err)
	}
	out := StoryRead{ID: v.ID, Level: v.Level.String(), Title: v.Title, What: v.What, First: v.First, Last: v.Last, Rev: v.Rev, MoreSteps: v.MoreSteps,
		Noticed: v.State.AI && v.State.Ruled < story.LevelMedium, Steps: make([]StepRead, 0, len(v.Steps))}
	// The names that were only tried, of every step: a step of a person's "this was not us" can carry one.
	var tried []string
	for _, st := range v.State.Seen {
		tried = append(tried, st.Names...)
	}
	tried = slices.DeleteFunc(tried, r.knownName)
	who := Who{}
	addWho := func(account string, address netip.Addr) {
		if account != "" && !slices.Contains(who.Accounts, account) {
			who.Accounts = append(who.Accounts, account)
		}
		if address.IsValid() && !slices.Contains(who.Addresses, address) {
			who.Addresses = append(who.Addresses, address)
		}
	}
	addWho(v.Account, v.Address)
	for _, x := range v.Steps {
		text := x.Text
		account := x.Account
		switch names := v.State.Seen[x.Key]; {
		case x.Type == signature.EventSignin && x.Account == "" && names != nil && len(names.Names) > 0:
			// Refused sign-ins: said again from what may be shown.
			said, err := r.sentence(ctx, story.Row{Event: signature.Event{Type: x.Type, From: x.Address}, SourceID: x.SourceID, Count: x.N,
				Tried: names.Names, MoreTried: names.More})
			if err != nil {
				return StoryRead{}, err
			}
			text = said
		case x.Type == story.RowAnswer:
			text = "A person answered: yes, this was us"
			if strings.HasSuffix(x.Text, "this was not us") {
				text = "A person answered: no, this was not us"
			}
		case x.Type == story.RowReport:
			if account != "" && !r.knownName(account) {
				text, account = hide(text, []string{account}), ""
			}
			text = hide(text, tried)
		}
		step := StepRead{Key: x.Key, At: x.At, Level: level(x.Level), Text: text, Ref: lineRef(x.Line, x.SourceID, x.LineAt)}
		if x.SourceID != "" {
			step.Source = r.source(x.SourceID)
		}
		if account != "" {
			step.Who.Accounts = []string{account}
		}
		if x.Address.IsValid() {
			step.Who.Addresses = []netip.Addr{x.Address}
		}
		addWho(account, x.Address)
		out.Steps = append(out.Steps, step)
	}
	if q := v.Question; q != nil {
		switch q.Kind {
		case story.AskSignin:
			out.Question = "Was this sign-in by " + q.Account + " from " + q.Address.String() + " you or your IT provider?"
		case story.AskScan:
			out.Question = "Is " + q.Address.String() + " meant to look at the other computers?"
		case story.AskLearned:
			out.Question = "Do you know all of these sign-ins?"
		case story.AskNoticed:
			out.Question = "Is this expected?"
		}
	}
	h, err := r.s.handled(ctx, v.ID)
	if err != nil {
		return StoryRead{}, err
	}
	out.Handled = handledWords(h, out.Noticed, orgtime.At(ctx, r.s.cfg.Zone))
	// A scan is remembered by the computer it came from, which through a VPN is not the address of the story.
	about := Who{Accounts: who.Accounts, Addresses: slices.Concat(who.Addresses, v.Inside)}
	if out.Known, err = r.knownSentences(ctx, about); err != nil {
		return StoryRead{}, err
	}
	if len(v.Sources) > 0 {
		args := []any{v.First.Add(-time.Hour).Unix() / 3600, v.Last.Unix() / 3600, quotaLines}
		for _, id := range v.Sources {
			args = append(args, id)
		}
		if err := r.s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_sec_quota WHERE over > 0 AND hour >= ? AND hour <= ? AND class <> ?
			AND source_id IN (?`+strings.Repeat(", ?", len(v.Sources)-1)+`))`, args...).Scan(&out.Lost); err != nil {
			return StoryRead{}, fmt.Errorf("logs: reading the quota of events: %w", err)
		}
	}
	return out, nil
}

func handledWords(h Handled, noticed bool, loc *time.Location) string {
	switch {
	case h.Answer == story.AnswerNo:
		return "a person said it was not theirs on " + orgtime.Short(h.Answered, loc)
	case h.Answer == story.AnswerYes && noticed:
		return "a person said it is expected on " + orgtime.Short(h.Answered, loc)
	case h.Answer == story.AnswerYes:
		return "a person said it was theirs on " + orgtime.Short(h.Answered, loc)
	case !h.Resolved.IsZero():
		return "resolved by a person on " + orgtime.Short(h.Resolved, loc)
	case h.Acknowledged:
		return "a person acknowledged it"
	}
	return ""
}

// knownSentences are sentences for what people said is theirs about these accounts and addresses.
func (r *reader) knownSentences(ctx context.Context, who Who) ([]string, error) {
	items, err := r.s.Known(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, n := range who.Accounts {
		names[signature.NormAccount(n)] = true
	}
	addrs := map[string]bool{}
	for _, a := range who.Addresses {
		addrs[knownAddr(a)] = true
	}
	loc := orgtime.At(ctx, r.s.cfg.Zone)
	var out []string
	for _, k := range items {
		account, address := "", ""
		if k.Account != nil {
			account = *k.Account
		}
		if k.Address != nil {
			address = *k.Address
		}
		if !(account != "" && names[signature.NormAccount(account)] || address != "" && addrs[address]) {
			continue
		}
		until := " (until " + orgtime.Short(k.Until, loc) + ")."
		switch {
		case k.Kind == knownSignin:
			from := "from anywhere"
			if address != "" {
				from = "from " + address
			}
			out = append(out, "A person said that sign-ins of "+account+" "+from+" on "+k.SourceName+" are theirs"+until)
		case k.Kind == knownScan:
			out = append(out, "A person said that "+address+" is meant to look at the other computers"+until)
		default:
			whom := cmp.Or(account, address, k.SourceName)
			out = append(out, "A person said this is expected of "+whom+": "+story.NoticedPhrase(strings.TrimPrefix(k.Kind, knownNoticed))+until)
		}
		if len(out) == 10 {
			break
		}
	}
	return out, nil
}
