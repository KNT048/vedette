package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// News is what makes a look of the AI due (logs_news): a kind of message never seen before, one that comes far more often than usual,
// and what the diary shows somebody doing for the first time. Each is written once by its key and waits until a finished look had it.
// A flood stays bounded: what waited is never pushed out by what came later.

// Kinds of news.
const (
	NewsKind   = "kind"   // a kind of message never seen before
	NewsSpike  = "spike"  // a kind that comes far more often than usual
	NewsSignin = "signin" // a sign-in from outside or to administration by a pair of account and address never seen
	NewsBack   = "back"   // an account that comes back after a long time, or was never seen
	NewsChange = "change" // a change, export, stop or deletion by somebody who never did one
)

const (
	// maxNewsRows bounds logs_news; maxWaitingNews is how much of each half (messages, diary) may wait, maxNewsPerSourceDay how much
	// one source may add to each half in a day.
	maxNewsRows         = 2000
	maxWaitingNews      = 500
	maxNewsPerSourceDay = 50
	newsKeep            = 30 * 24 * time.Hour
	// An account that was not seen this long comes back.
	backAfter = 14 * 24 * time.Hour
	// spikeAgain: a kind that was news today is news again once it grew this many times.
	spikeAgain  = 5
	sampleRunes = 600
	// lineSearch is how many of a source's latest lines are looked at for the line of a kind that spikes.
	lineSearch = 2000
)

// Kinds of logs_habit that the news keeps: what a pair of account and address did before.
const (
	habitAccount = "newsacct" // who: an account (as the rules compare it)
	habitSignin  = "newspair" // who: account@source; value: the address it signed in from
	habitDid     = "newsdid"  // who: account@source; value: the address it changed something from
)

// News is one thing worth a look.
type News struct {
	ID       int64
	Kind     string
	SourceID string
	Source   string
	At       time.Time
	Text     string // a sentence of the box
	Count    int
	Line     ReadLine // the stored line that shows it, or a sample of it (Ref "") when it is not kept
	Who      Who
}

// newsItem is one row to write.
type newsItem struct {
	key, kind, source, signature string
	at                           time.Time
	count                        int
	event, line                  int64
	lineAt                       time.Time
	sample                       string
	seenBy                       string // "skipped": not news, kept so that it is not looked at again
}

// newsRoom is what may still be written of one half of the news: the messages, or the diary.
type newsRoom struct {
	waiting int
	source  map[string]int // written today
}

func (r *newsRoom) take(source string) bool {
	if r.waiting >= maxWaitingNews || r.source[source] >= maxNewsPerSourceDay {
		return false
	}
	r.waiting++
	r.source[source]++
	return true
}

func isMessageNews(kind string) string {
	if kind == NewsKind || kind == NewsSpike {
		return `kind IN ('` + NewsKind + `', '` + NewsSpike + `')`
	}
	return `kind NOT IN ('` + NewsKind + `', '` + NewsSpike + `')`
}

func readNewsRoom(ctx context.Context, db querier, kind string, now time.Time) (*newsRoom, error) {
	room := &newsRoom{source: map[string]int{}}
	rows, err := db.QueryContext(ctx, `SELECT source_id, seen_by = '', at >= ?, count(*) FROM logs_news WHERE `+isMessageNews(kind)+` GROUP BY 1, 2, 3`,
		store.FormatTS(now.Truncate(24*time.Hour))) //nolint:gosec // isMessageNews returns constants
	if err != nil {
		return nil, fmt.Errorf("logs: reading the news: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var source string
		var waiting, today bool
		var n int
		if err := rows.Scan(&source, &waiting, &today, &n); err != nil {
			return nil, fmt.Errorf("logs: reading the news: %w", err)
		}
		if waiting {
			room.waiting += n
		}
		if today {
			room.source[source] += n
		}
	}
	return room, rows.Err()
}

func insertNews(ctx context.Context, tx *sql.Tx, n newsItem) error {
	lineAt := ""
	if !n.lineAt.IsZero() {
		lineAt = store.FormatTS(n.lineAt)
	}
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO logs_news (key, kind, source_id, at, signature, count, event_id, line, line_at, sample, seen_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clip(n.key, 400), n.kind, n.source, store.FormatTS(n.at), clip(n.signature, 400), max(n.count, 1), n.event, n.line, lineAt, clip(n.sample, sampleRunes), n.seenBy)
	if err != nil {
		return fmt.Errorf("logs: writing the news: %w", err)
	}
	return nil
}

// messageNews writes the new kinds of message and the spikes of this reading of the counters: each once per source, kind and day, and
// again when it grew five times. A kind the reader of its device knows as a refused sign-in, or skips, is none.
func (s *Service) messageNews(ctx context.Context, now time.Time, found []anomaly, sources map[string]sourceRow) error {
	if len(found) == 0 {
		return nil
	}
	db := s.cfg.Volume.Reader()
	type had struct {
		count  int
		seenBy string
	}
	old := map[string]had{}
	rows, err := db.QueryContext(ctx, `SELECT key, count, seen_by FROM logs_news WHERE `+isMessageNews(NewsKind)) //nolint:gosec // constants
	if err != nil {
		return fmt.Errorf("logs: reading the news: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var key string
		var h had
		if err := rows.Scan(&key, &h.count, &h.seenBy); err != nil {
			return fmt.Errorf("logs: reading the news: %w", err)
		}
		old[key] = h
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("logs: reading the news: %w", err)
	}
	room, err := readNewsRoom(ctx, db, NewsKind, now)
	if err != nil {
		return err
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return err
	}
	var add []newsItem
	var grown []newsItem
	for _, a := range append(roundRobin(found, "new", maxWaitingNews), roundRobin(found, "spike", maxWaitingNews)...) {
		kind, day := NewsKind, a.First
		if a.Kind == "spike" {
			kind, day = NewsSpike, now
		}
		key := kind + "|" + a.SourceID + "|" + day.UTC().Format(time.DateOnly) + "|" + a.Signature
		key = clip(key, 400)
		if h, ok := old[key]; ok {
			if h.seenBy != "skipped" && a.Count >= spikeAgain*h.count {
				grown = append(grown, newsItem{key: key, count: a.Count, at: now})
			}
			continue
		}
		if !room.take(a.SourceID) {
			continue
		}
		n := newsItem{key: key, kind: kind, source: a.SourceID, signature: a.Signature, at: now, count: a.Count}
		src := sources[a.SourceID]
		id, at, raw, err := s.lineOfKind(ctx, a, src.Kind, now)
		if err != nil {
			return err
		}
		if raw == "" {
			d, err := s.detailOf(ctx, a.SourceID, a.Signature, now)
			if err != nil {
				return err
			}
			raw = d.sample
		}
		if raw != "" {
			if res := s.read(src.Kind, raw); res.Read && res.Event.Type == "" || res.Event.Type == signature.EventSignin && !res.Event.OK {
				n.seenBy = "skipped"
				room.waiting--
			}
			n.sample = r.masked(a.SourceID, raw)
		}
		n.line, n.lineAt = id, at
		add = append(add, n)
	}
	if len(add)+len(grown) == 0 {
		return nil
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		for _, n := range add {
			if err := insertNews(ctx, tx, n); err != nil {
				return err
			}
		}
		for _, n := range grown {
			if _, err := tx.ExecContext(ctx, `UPDATE logs_news SET count = ?, at = ?, seen_by = '', seen_at = '' WHERE key = ?`, n.count, store.FormatTS(n.at), n.key); err != nil {
				return fmt.Errorf("logs: writing the news: %w", err)
			}
		}
		return nil
	})
}

// lineOfKind looks up a stored line of a kind: of a new one by its source and first time, of a spike among the latest lines of the
// source. raw is "" when none is kept.
func (s *Service) lineOfKind(ctx context.Context, a anomaly, kind string, now time.Time) (id int64, at time.Time, raw string, err error) {
	q, args := `SELECT id, ts, line FROM logs_events WHERE source_id = ? AND ts = ? ORDER BY id LIMIT 100`, []any{a.SourceID, store.FormatTS(a.First)}
	if a.Kind == "spike" {
		q, args = `SELECT id, ts, line FROM logs_events WHERE source_id = ? AND ts >= ? ORDER BY ts DESC, id DESC LIMIT `+strconv.Itoa(lineSearch),
			[]any{a.SourceID, store.FormatTS(now.Add(-day))}
	}
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return 0, time.Time{}, "", fmt.Errorf("logs: reading lines: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var first struct {
		id       int64
		ts, line string
	}
	for rows.Next() {
		var i int64
		var ts, line string
		if err := rows.Scan(&i, &ts, &line); err != nil {
			return 0, time.Time{}, "", fmt.Errorf("logs: reading lines: %w", err)
		}
		if s.read(kind, line).Signature == a.Signature {
			first.id, first.ts, first.line = i, ts, line
			break
		}
		if first.id == 0 && a.Kind == "new" {
			first.id, first.ts, first.line = i, ts, line
		}
	}
	if err := rows.Err(); err != nil {
		return 0, time.Time{}, "", fmt.Errorf("logs: reading lines: %w", err)
	}
	if first.id == 0 {
		return 0, time.Time{}, "", nil
	}
	if at, err = time.Parse(time.RFC3339Nano, first.ts); err != nil {
		return 0, time.Time{}, "", fmt.Errorf("logs: reading lines: %w", err)
	}
	return first.id, at, first.line, nil
}

// diary collects what a pass of the stories shows somebody doing for the first time. What it remembers goes with the pass's habits, so
// that it is written with the cursor or not at all.
type diary struct {
	w      *world
	uses   []story.HabitUse
	seen   map[[3]string]story.Habit // of this pass, over what is stored
	wanted []diaryNews
}

type diaryNews struct {
	newsItem
	row int64
}

func (d *diary) habit(kind, who, value string) (story.Habit, bool) {
	if h, ok := d.seen[[3]string{kind, who, value}]; ok {
		return h, true
	}
	return d.w.Habit(kind, who, value)
}

func (d *diary) sight(kind, who, value string, at time.Time) {
	h, _ := d.habit(kind, who, value)
	if d.seen == nil {
		d.seen = map[[3]string]story.Habit{}
	}
	d.seen[[3]string{kind, who, value}] = h.Seen(at, 0)
	d.uses = append(d.uses, story.HabitUse{Kind: kind, Who: who, Value: value, At: at})
}

// read looks at one row of the diary.
func (d *diary) read(r story.Row) {
	change := slices.Contains(changeTypes, r.Type)
	if !change && (r.Type != signature.EventSignin || !r.OK) {
		return
	}
	addr := ""
	if r.From.IsValid() {
		addr = signature.ActorAddr(r.From).String()
	}
	who := r.Who
	pair := who + "@" + r.SourceID
	// A source in its first day shows everything for the first time: it is only remembered.
	since := d.w.sinceOf[r.SourceID]
	fresh := !since.IsZero() && r.At.Sub(since) >= WarmUp && d.w.now.Sub(r.At) <= 24*time.Hour
	add := func(kind string, parts ...string) {
		if !fresh {
			return
		}
		n := newsItem{key: kind + "|" + strings.Join(parts, "|"), kind: kind, source: r.SourceID, at: r.At, count: r.Count, event: r.ID, line: r.LineLast, lineAt: r.LineAt}
		d.wanted = append(d.wanted, diaryNews{newsItem: n, row: r.ID})
	}
	if change {
		if who == "" {
			pair = addr + "@" + r.SourceID
		}
		if _, ok := d.habit(habitDid, pair, addr); !ok {
			add(NewsChange, r.SourceID, who, addr)
		}
		d.sight(habitDid, pair, addr, r.At)
		return
	}
	if who == "" {
		return
	}
	weighty := r.Class == signature.ClassAdmin || r.From.IsValid() && d.w.Public(r.From)
	_, pairSeen := d.habit(habitSignin, pair, addr)
	account, known := d.habit(habitAccount, who, "")
	switch {
	case weighty && !pairSeen:
		add(NewsSignin, r.SourceID, who, addr)
	case !known || r.At.Sub(account.Last) >= backAfter:
		add(NewsBack, r.SourceID, who, r.At.UTC().Format(time.DateOnly))
	}
	if weighty {
		d.sight(habitSignin, pair, addr, r.At)
	}
	d.sight(habitAccount, who, "", r.At)
}

// keep picks what of the diary is news: what is in no story of high or more, within the room there is.
func (d *diary) keep(ctx context.Context, c story.Changes) ([]newsItem, error) {
	if len(d.wanted) == 0 {
		return nil, nil
	}
	db := d.w.s.cfg.Volume.Reader()
	storyOf := map[int64]string{}
	for _, m := range c.Rows {
		storyOf[m.ID] = m.Story
	}
	levels := map[string]story.Level{}
	for _, s := range c.Stories {
		levels[s.ID] = s.Level
	}
	room, err := readNewsRoom(ctx, db, NewsSignin, d.w.now)
	if err != nil {
		return nil, err
	}
	var out []newsItem
	for _, n := range d.wanted {
		id := storyOf[n.row]
		if id == "" {
			if err := db.QueryRowContext(ctx, `SELECT story FROM logs_sec_events WHERE id = ?`, n.row).Scan(&id); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("logs: reading events: %w", err)
			}
		}
		lv, ok := levels[id]
		if !ok && id != "" {
			if err := db.QueryRowContext(ctx, `SELECT level FROM logs_story WHERE id = ?`, id).Scan(&lv); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("logs: reading stories: %w", err)
			}
		}
		if lv >= story.LevelHigh {
			continue
		}
		var there bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_news WHERE key = ?)`, clip(n.key, 400)).Scan(&there); err != nil {
			return nil, fmt.Errorf("logs: reading the news: %w", err)
		}
		if there || slices.ContainsFunc(out, func(x newsItem) bool { return x.key == n.key }) || !room.take(n.source) {
			continue
		}
		out = append(out, n.newsItem)
	}
	return out, nil
}

// News is what waits for a look, the oldest first, at most limit; waiting is all that waits.
func (s *Service) News(ctx context.Context, limit int) (items []News, waiting int, err error) {
	db := s.cfg.Volume.Reader()
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM logs_news WHERE seen_by = ''`).Scan(&waiting); err != nil {
		return nil, 0, fmt.Errorf("logs: reading the news: %w", err)
	}
	if waiting == 0 || limit <= 0 {
		return nil, waiting, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT id, kind, source_id, at, count, event_id, line, line_at, sample FROM logs_news WHERE seen_by = '' ORDER BY id LIMIT ?`, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("logs: reading the news: %w", err)
	}
	defer func() { _ = rows.Close() }()
	type row struct {
		n            News
		event, line  int64
		lineAt, text string
	}
	var got []row
	for rows.Next() {
		var x row
		var at string
		if err := rows.Scan(&x.n.ID, &x.n.Kind, &x.n.SourceID, &at, &x.n.Count, &x.event, &x.line, &x.lineAt, &x.text); err != nil {
			return nil, 0, fmt.Errorf("logs: reading the news: %w", err)
		}
		if x.n.At, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return nil, 0, fmt.Errorf("logs: reading the news: %w", err)
		}
		got = append(got, x)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, 0, fmt.Errorf("logs: reading the news: %w", err)
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return nil, 0, err
	}
	for _, x := range got {
		n := x.n
		n.Source = r.source(n.SourceID)
		raw := ""
		if x.line > 0 && x.lineAt != "" {
			at, err := time.Parse(time.RFC3339Nano, x.lineAt)
			if err != nil {
				return nil, 0, fmt.Errorf("logs: reading the news: %w", err)
			}
			line, text, ok, err := r.readStoredLine(ctx, x.line, n.SourceID, at)
			if err != nil {
				return nil, 0, err
			}
			if ok {
				n.Line, raw = line, text
			}
		}
		if n.Line.Ref == "" {
			n.Line = ReadLine{At: n.At, SourceID: n.SourceID, Source: n.Source, Text: x.text, ToAI: toAI(x.text)}
			raw = x.text
		}
		if err := r.newsWords(ctx, &n, x.event, raw); err != nil {
			return nil, 0, err
		}
		items = append(items, n)
	}
	return items, waiting, nil
}

// newsWords writes what a piece of news is and whom it is about.
func (r *reader) newsWords(ctx context.Context, n *News, event int64, raw string) error {
	switch n.Kind {
	case NewsKind, NewsSpike:
		if n.Kind == NewsKind {
			n.Text = "A kind of message never seen before from " + n.Source + " (" + plural(n.Count, "line") + " so far)"
		} else {
			n.Text = "A kind of message from " + n.Source + " comes far more often than usual (" + plural(n.Count, "line") + " in a day)"
		}
		if raw != "" {
			account, address := r.s.whoOf(ctx, []storedLine{{source: n.SourceID, text: raw}}, map[string]sourceRow{n.SourceID: {Kind: r.kinds[n.SourceID]}})
			if account != "" {
				n.Who.Accounts = []string{account}
			}
			if address.IsValid() {
				n.Who.Addresses = []netip.Addr{address}
			}
		}
		return nil
	}
	what := map[string]string{NewsSignin: "a sign-in by a pair of account and address not seen before",
		NewsBack: "this account had not signed in for two weeks, or ever", NewsChange: "the first change by this account from this address"}[n.Kind]
	rows, err := secRows(ctx, r.s.cfg.Volume.Reader(), `SELECT `+secColumns+` FROM logs_sec_events WHERE id = ?`, event)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		n.Text = "From " + n.Source + ": " + what
		return nil
	}
	row := rows[0]
	if row.Account != "" {
		n.Who.Accounts = []string{row.Account}
	}
	if row.From.IsValid() {
		n.Who.Addresses = []netip.Addr{row.From}
	}
	text, err := r.sentence(ctx, row)
	if err != nil {
		return err
	}
	n.Text = text + ": " + what
	return nil
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

// NewsRead marks what a finished look had in its pack.
func (s *Service) NewsRead(ctx context.Context, ids []int64, run string) error {
	if len(ids) == 0 {
		return nil
	}
	args := []any{clip(run, 64), store.FormatTS(s.now())}
	for _, id := range ids {
		args = append(args, id)
	}
	return s.volumeExec(ctx, `UPDATE logs_news SET seen_by = ?, seen_at = ? WHERE seen_by = '' AND id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, args...)
}

// purgeNews drops news past its time or of a deleted source, and past the row limit what was read, the oldest first, then what waits,
// the newest first.
func (s *Service) purgeNews(ctx context.Context, now time.Time, declared map[string]bool) error {
	sources, err := texts(ctx, s.cfg.Volume.Reader(), `SELECT DISTINCT source_id FROM logs_news`)
	if err != nil {
		return err
	}
	where, args := `at < ?`, []any{store.FormatTS(now.Add(-newsKeep))}
	for _, id := range sources {
		if id != MirrorSourceID && !declared[id] {
			where, args = where+` OR source_id = ?`, append(args, id)
		}
	}
	var some bool
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_news WHERE `+where+`) OR (SELECT count(*) FROM logs_news) > ?`, //nolint:gosec // generated placeholders only
		append(slices.Clone(args), maxNewsRows)...).Scan(&some); err != nil {
		return fmt.Errorf("logs: purging the news: %w", err)
	}
	if !some {
		return nil
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_news WHERE `+where, args...); err != nil { //nolint:gosec // as above
			return fmt.Errorf("logs: purging the news: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_news WHERE id IN (SELECT id FROM logs_news
			ORDER BY seen_by = '' DESC, CASE WHEN seen_by = '' THEN id ELSE -id END LIMIT -1 OFFSET ?)`, maxNewsRows); err != nil {
			return fmt.Errorf("logs: purging the news: %w", err)
		}
		return nil
	})
}
