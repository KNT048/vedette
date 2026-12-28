package logs

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// News is what makes a look of the AI due (logs_news): a kind of message never seen before, one that comes far more often than usual,
// and what the diary shows somebody doing for the first time. Each is written once by its key and waits until a finished look had it.
// A flood stays bounded and is never silent: what is new is never refused, something older makes room for it, and what was pushed out or
// only counted is one piece of news of its own (NewsMore).

// Kinds of news.
const (
	NewsKind   = "kind"   // a kind of message never seen before
	NewsSpike  = "spike"  // a kind that comes far more often than usual
	NewsSignin = "signin" // a sign-in from outside or to administration by a pair of account and address never seen
	NewsBack   = "back"   // an account that comes back after a long time, or was never seen
	NewsChange = "change" // a change, export, stop or deletion by somebody who never did one
	NewsMore   = "more"   // how much of one source and half is not listed, of one day
)

// The two halves of the news, which have rooms of their own.
const (
	halfMessages = "messages" // kinds of message
	halfDiary    = "diary"    // what somebody did
)

const (
	// maxWaitingNews is how much of each half may wait, maxWaitingSource how much of it one source may have. Past a source's room a new
	// item takes the place of the oldest waiting one after the first keptFirst: a flood after an attack does not push out what came
	// first, and a flood before it does not keep the attack out.
	maxWaitingNews   = 500
	maxWaitingSource = 50
	keptFirst        = 25
	// maxNewsPerSourceDay is how many items of one source and half are written a day. Past it newsPerHourPast more are written in an hour,
	// so that what comes hours after a flood is still seen, and the rest is only counted.
	maxNewsPerSourceDay = 200
	newsPerHourPast     = 10
	// maxNewsRows bounds logs_news. What was read is kept newsKeep, what nobody looked at waitKeep, the keys taken in hadKeep.
	maxNewsRows = 2000
	newsKeep    = 30 * 24 * time.Hour
	waitKeep    = 7 * 24 * time.Hour
	hadKeep     = 2 * 24 * time.Hour
	// An account that was not seen this long comes back.
	backAfter = 14 * 24 * time.Hour
	// spikeAgain: a kind that was news today, and the count of what is not listed, is news again once it grew this many times.
	spikeAgain  = 5
	sampleRunes = 600
	shapeRunes  = 200
	// lineSearch is how many lines are looked at for the line of a kind: of one moment, or a source's latest.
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

// newsItem is one piece of news to take in.
type newsItem struct {
	key, kind, source, signature string
	at, firstAt                  time.Time
	count                        int
	event, line                  int64
	lineAt                       time.Time
	sample                       string
	skip                         bool // not news: only its key is kept, so that it is not looked at again
}

func halfOf(kind string) string {
	if kind == NewsKind || kind == NewsSpike {
		return halfMessages
	}
	return halfDiary
}

// kindsOf is the condition of the items of a half.
func kindsOf(half string) string {
	if half == halfMessages {
		return `kind IN ('` + NewsKind + `', '` + NewsSpike + `')`
	}
	return `kind NOT IN ('` + NewsKind + `', '` + NewsSpike + `', '` + NewsMore + `')`
}

// waitingOf is the condition of the items of a half that wait and take room.
func waitingOf(half string) string { return `seen_by = '' AND ` + kindsOf(half) }

func optionalTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return store.FormatTS(t)
}

// addNews takes in one piece of news, unless its key is known: it is written and something older makes room for it, or past what its
// source may write in a day and an hour it is counted as not listed.
func addNews(ctx context.Context, tx *sql.Tx, n newsItem, now time.Time) error {
	key, half, day := clip(n.key, 400), halfOf(n.kind), now.UTC().Format(time.DateOnly)
	var known bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_news WHERE key = ?1) OR EXISTS (SELECT 1 FROM logs_news_had WHERE key = ?1)`, key).Scan(&known); err != nil {
		return fmt.Errorf("logs: reading the news: %w", err)
	}
	if known {
		return nil
	}
	listed := false
	if !n.skip {
		var written int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM logs_news_had WHERE listed = 1 AND day = ? AND source_id = ? AND half = ?`, day, n.source, half).Scan(&written); err != nil {
			return fmt.Errorf("logs: reading the news: %w", err)
		}
		listed = written < maxNewsPerSourceDay
		if !listed {
			var lately int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM logs_news WHERE source_id = ? AND at > ? AND `+kindsOf(half), n.source, store.FormatTS(now.Add(-time.Hour))).Scan(&lately); err != nil { //nolint:gosec // constants
				return fmt.Errorf("logs: reading the news: %w", err)
			}
			listed = lately < newsPerHourPast
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO logs_news_had (key, half, source_id, day, listed) VALUES (?, ?, ?, ?, ?)`, key, half, n.source, day, flag(listed)); err != nil {
		return fmt.Errorf("logs: writing the news: %w", err)
	}
	switch {
	case n.skip:
		return nil
	case !listed:
		return countNotListed(ctx, tx, n.source, half, now)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO logs_news (key, kind, source_id, at, first_at, signature, count, event_id, line, line_at, sample) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		key, n.kind, n.source, store.FormatTS(n.at), optionalTS(n.firstAt), clip(n.signature, 400), max(n.count, 1), n.event, n.line, optionalTS(n.lineAt), clip(n.sample, sampleRunes)); err != nil {
		return fmt.Errorf("logs: writing the news: %w", err)
	}
	return makeRoom(ctx, tx, n.source, half, now)
}

// makeRoom keeps the waiting items within the room of their source and of their half, after one of source came to wait.
func makeRoom(ctx context.Context, tx *sql.Tx, source, half string, now time.Time) error {
	waiting := waitingOf(half)
	var ofSource, all int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE source_id = ?), count(*) FROM logs_news WHERE `+waiting, source).Scan(&ofSource, &all); err != nil { //nolint:gosec // constants
		return fmt.Errorf("logs: reading the news: %w", err)
	}
	if ofSource > maxWaitingSource {
		if err := pushOut(ctx, tx, half, source, keptFirst, now); err != nil {
			return err
		}
		all--
	}
	if all <= maxWaitingNews {
		return nil
	}
	var most string
	if err := tx.QueryRowContext(ctx, `SELECT source_id FROM logs_news WHERE `+waiting+` GROUP BY source_id ORDER BY count(*) DESC, source_id LIMIT 1`).Scan(&most); err != nil { //nolint:gosec // constants
		return fmt.Errorf("logs: reading the news: %w", err)
	}
	return pushOut(ctx, tx, half, most, 0, now)
}

// pushOut removes the waiting item of a source that has skip older ones before it, and counts it as not listed.
func pushOut(ctx context.Context, tx *sql.Tx, half, source string, skip int, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM logs_news WHERE id = (SELECT id FROM logs_news WHERE `+waitingOf(half)+` AND source_id = ? ORDER BY id LIMIT 1 OFFSET ?)`, source, skip); err != nil { //nolint:gosec // constants
		return fmt.Errorf("logs: writing the news: %w", err)
	}
	return countNotListed(ctx, tx, source, half, now)
}

// countNotListed counts one more item of a source and half that today's news does not list. The count takes no room; once read it waits
// again when it grew spikeAgain times.
func countNotListed(ctx context.Context, tx *sql.Tx, source, half string, now time.Time) error {
	key := clip(NewsMore+"|"+half+"|"+source+"|"+now.UTC().Format(time.DateOnly), 400)
	if _, err := tx.ExecContext(ctx, `INSERT INTO logs_news (key, kind, source_id, at, signature) VALUES (?1, ?2, ?3, ?4, ?5)
		ON CONFLICT (key) DO UPDATE SET count = count + 1,
		    at = CASE WHEN seen_by <> '' AND count + 1 >= ?6 * told THEN excluded.at ELSE at END,
		    seen_by = CASE WHEN seen_by <> '' AND count + 1 >= ?6 * told THEN '' ELSE seen_by END`,
		key, NewsMore, source, store.FormatTS(now), half, spikeAgain); err != nil {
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
	written := map[string]int{} // by key: the count an item was written with
	rows, err := db.QueryContext(ctx, `SELECT key, count FROM logs_news WHERE kind IN (?, ?)`, NewsKind, NewsSpike)
	if err != nil {
		return fmt.Errorf("logs: reading the news: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var key string
		var n int
		if err := rows.Scan(&key, &n); err != nil {
			return fmt.Errorf("logs: reading the news: %w", err)
		}
		written[key] = n
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("logs: reading the news: %w", err)
	}
	keys, err := texts(ctx, db, `SELECT key FROM logs_news_had WHERE half = 'messages'`)
	if err != nil {
		return err
	}
	had := make(map[string]bool, len(keys))
	for _, k := range keys {
		had[k] = true
	}
	r, err := s.newReader(ctx)
	if err != nil {
		return err
	}
	// In the order of the time they appeared: what is first is what the room keeps.
	found = slices.Clone(found) // found is the shared snapshot
	appeared := func(a anomaly) time.Time {
		if a.Kind == "new" {
			return a.First
		}
		return now
	}
	slices.SortFunc(found, func(a, b anomaly) int { return cmp.Or(appeared(a).Compare(appeared(b)), rank(a, b)) })
	lines := kindLines{s: s, now: now, read: map[string]map[string]keptLine{}}
	var add, grown []newsItem
	for _, a := range found {
		kind, day := NewsKind, a.First
		if a.Kind == "spike" {
			kind, day = NewsSpike, now
		}
		key := clip(kind+"|"+a.SourceID+"|"+day.UTC().Format(time.DateOnly)+"|"+a.Signature, 400)
		count, there := written[key]
		if there && a.Count < spikeAgain*count || !there && had[key] {
			continue
		}
		src := sources[a.SourceID]
		// A new item shows the first line of a new kind; one that keeps coming, and a spike, the latest.
		line, err := lines.of(ctx, a, src.Kind, there || a.Kind == "spike")
		if err != nil {
			return err
		}
		if line.text == "" {
			d, err := s.detailOf(ctx, a.SourceID, a.Signature, now)
			if err != nil {
				return err
			}
			line.text = d.sample
		}
		n := newsItem{key: key, kind: kind, source: a.SourceID, signature: a.Signature, at: now, count: a.Count, line: line.id, lineAt: line.at}
		if a.Kind == "new" {
			n.firstAt = a.First
		}
		if line.text != "" {
			res := s.read(src.Kind, line.text)
			n.skip = res.Read && res.Event.Type == "" || res.Event.Type == signature.EventSignin && !res.Event.OK
			n.sample = r.masked(a.SourceID, line.text)
		}
		if there {
			grown = append(grown, n)
		} else {
			add = append(add, n)
		}
	}
	if len(add)+len(grown) == 0 {
		return nil
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		for _, n := range grown {
			if _, err := tx.ExecContext(ctx, `UPDATE logs_news SET count = ?, at = ?, seen_by = '', seen_at = '', line = ?, line_at = ?, sample = ? WHERE key = ?`,
				n.count, store.FormatTS(n.at), n.line, optionalTS(n.lineAt), clip(n.sample, sampleRunes), n.key); err != nil {
				return fmt.Errorf("logs: writing the news: %w", err)
			}
			if err := makeRoom(ctx, tx, n.source, halfMessages, now); err != nil {
				return err
			}
		}
		for _, n := range add {
			if err := addNews(ctx, tx, n, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// keptLine is a stored line that shows a kind.
type keptLine struct {
	id   int64
	at   time.Time
	text string
}

// kindLines finds the stored lines of kinds, reading each set of lines once.
type kindLines struct {
	s    *Service
	now  time.Time
	read map[string]map[string]keptLine // by the set of lines, then by signature
}

// of is a stored line of the kind of a: the one of the moment it was first seen, or with latest the newest among the last lines of its
// source. The zero value when none is kept: a line of another kind never stands for it. All lines of the moment are read, as a batch is
// received at one time and many kinds share it.
func (k *kindLines) of(ctx context.Context, a anomaly, kind string, latest bool) (keptLine, error) {
	set, q, args := a.SourceID+"|"+store.FormatTS(a.First), `source_id = ? AND ts = ?`, []any{a.SourceID, store.FormatTS(a.First)}
	order := ` ORDER BY id LIMIT `
	if latest {
		set, q, args = a.SourceID, `source_id = ? AND ts >= ?`, []any{a.SourceID, store.FormatTS(k.now.Add(-day))}
		order = ` ORDER BY ts DESC, id DESC LIMIT `
	}
	if m, ok := k.read[set]; ok {
		return m[a.Signature], nil
	}
	lines, err := rawLines(ctx, k.s.cfg.Volume.Reader(), q, args, order+strconv.Itoa(lineSearch))
	if err != nil {
		return keptLine{}, err
	}
	m := map[string]keptLine{}
	for _, l := range lines {
		sig := k.s.read(kind, l.text).Signature
		if _, ok := m[sig]; !ok {
			m[sig] = keptLine{id: l.id, at: l.at, text: l.text}
		}
	}
	k.read[set] = m
	return m[a.Signature], nil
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

// keep picks what of the diary is news: what is in no story of high or more. The room there is for it is decided when it is written
// (addNews), so nothing the habits remember is left out uncounted.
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
		if lv < story.LevelHigh {
			out = append(out, n.newsItem)
		}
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
	rows, err := db.QueryContext(ctx, `SELECT id, kind, source_id, at, count, event_id, line, line_at, sample, signature, first_at, told FROM logs_news WHERE seen_by = '' ORDER BY id LIMIT ?`, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("logs: reading the news: %w", err)
	}
	defer func() { _ = rows.Close() }()
	type row struct {
		n            News
		about        newsAbout
		line         int64
		lineAt, text string
	}
	var got []row
	for rows.Next() {
		var x row
		var at string
		if err := rows.Scan(&x.n.ID, &x.n.Kind, &x.n.SourceID, &at, &x.n.Count, &x.about.event, &x.line, &x.lineAt, &x.text, &x.about.signature, &x.about.firstAt, &x.about.told); err != nil {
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
		if err := r.newsWords(ctx, &n, x.about, raw); err != nil {
			return nil, 0, err
		}
		items = append(items, n)
	}
	return items, waiting, nil
}

// newsAbout is what the words of a piece of news are written from, besides its line.
type newsAbout struct {
	event              int64
	signature, firstAt string // of a kind of message; signature is the half of a count of what is not listed
	told               int    // the count when a look last had it
}

// newsWords writes what a piece of news is and whom it is about.
func (r *reader) newsWords(ctx context.Context, n *News, about newsAbout, raw string) error {
	switch n.Kind {
	case NewsMore:
		n.Text = r.notListedWords(ctx, n, about.signature)
		return nil
	case NewsKind, NewsSpike:
		switch {
		case n.Kind == NewsSpike:
			n.Text = "A kind of message from " + n.Source + " comes far more often than usual (" + plural(n.Count, "line") + " in a day)"
		case about.told > 0 && about.firstAt != "":
			first, err := time.Parse(time.RFC3339Nano, about.firstAt)
			if err != nil {
				return fmt.Errorf("logs: reading the news: %w", err)
			}
			n.Text = "A kind of message first seen " + first.In(orgtime.At(ctx, r.s.cfg.Zone)).Format("2 Jan 15:04") + " from " + n.Source +
				" keeps coming: " + plural(n.Count, "line") + " so far"
		default:
			n.Text = "A kind of message never seen before from " + n.Source + " (" + plural(n.Count, "line") + " so far)"
		}
		if raw == "" { // no line of it is kept: its shape is all there is to show
			n.Text += `: "` + clipRunes(r.masked(n.SourceID, about.signature), shapeRunes) + `"`
			return nil
		}
		account, address := r.s.whoOf(ctx, []storedLine{{source: n.SourceID, text: raw}}, map[string]sourceRow{n.SourceID: {Kind: r.kinds[n.SourceID]}})
		if account != "" {
			n.Who.Accounts = []string{account}
		}
		if address.IsValid() {
			n.Who.Addresses = []netip.Addr{address}
		}
		return nil
	}
	what := map[string]string{NewsSignin: "a sign-in by a pair of account and address not seen before",
		NewsBack: "this account had not signed in for two weeks, or ever", NewsChange: "the first change by this account from this address"}[n.Kind]
	rows, err := secRows(ctx, r.s.cfg.Volume.Reader(), `SELECT `+secColumns+` FROM logs_sec_events WHERE id = ?`, about.event)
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

// notListedWords say how much of a source and half is not listed, and of which day.
func (r *reader) notListedWords(ctx context.Context, n *News, half string) string {
	loc := orgtime.At(ctx, r.s.cfg.Zone)
	when := "today"
	if orgtime.Day(n.At, loc) != orgtime.Day(r.s.now(), loc) {
		when = "on " + orgtime.Short(n.At, loc)
	}
	what, are := "more kinds of message, new or far more frequent than usual,", "are"
	switch {
	case half == halfDiary && n.Count == 1:
		what, are = "more sign-in or change seen for the first time", "is"
	case half == halfDiary:
		what = "more sign-ins and changes seen for the first time"
	case n.Count == 1:
		what, are = "more kind of message, new or far more frequent than usual,", "is"
	}
	return strconv.Itoa(n.Count) + " " + what + " came from " + n.Source + " " + when + " and " + are + " not listed here."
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
	return s.volumeExec(ctx, `UPDATE logs_news SET seen_by = ?, seen_at = ?, told = count WHERE seen_by = '' AND id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, args...)
}

// purgeNews drops what nobody looked at for a week, what is older than a month, what is of a deleted source, and past the row limit what
// was read, the oldest first, then what waits, the newest first (never a count of what is not listed). The keys taken in go after three
// days: by then their kind is not new any more.
func (s *Service) purgeNews(ctx context.Context, now time.Time, declared map[string]bool) error {
	sources, err := texts(ctx, s.cfg.Volume.Reader(), `SELECT source_id FROM logs_news UNION SELECT source_id FROM logs_news_had`)
	if err != nil {
		return err
	}
	where, args := `at < ? OR seen_by = '' AND at < ?`, []any{store.FormatTS(now.Add(-newsKeep)), store.FormatTS(now.Add(-waitKeep))}
	hadWhere, hadArgs := `day < ?`, []any{now.Add(-hadKeep).UTC().Format(time.DateOnly)}
	for _, id := range sources {
		if id != MirrorSourceID && !declared[id] {
			where, args = where+` OR source_id = ?`, append(args, id)
			hadWhere, hadArgs = hadWhere+` OR source_id = ?`, append(hadArgs, id)
		}
	}
	var some bool
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_news WHERE `+where+`) OR (SELECT count(*) FROM logs_news) > ? OR EXISTS (SELECT 1 FROM logs_news_had WHERE `+hadWhere+`)`, //nolint:gosec // generated placeholders only
		slices.Concat(args, []any{maxNewsRows}, hadArgs)...).Scan(&some); err != nil {
		return fmt.Errorf("logs: purging the news: %w", err)
	}
	if !some {
		return nil
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_news WHERE `+where, args...); err != nil { //nolint:gosec // as above
			return fmt.Errorf("logs: purging the news: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_news_had WHERE `+hadWhere, hadArgs...); err != nil { //nolint:gosec // as above
			return fmt.Errorf("logs: purging the news: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_news WHERE id IN (SELECT id FROM logs_news
			ORDER BY seen_by = '' AND kind = ? DESC, seen_by = '' DESC, CASE WHEN seen_by = '' THEN id ELSE -id END LIMIT -1 OFFSET ?)`, NewsMore, maxNewsRows); err != nil {
			return fmt.Errorf("logs: purging the news: %w", err)
		}
		return nil
	})
}
