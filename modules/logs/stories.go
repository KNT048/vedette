package logs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// The one loop that turns stored events into stories (rules: modules/logs/story). A pass reads the rows after the cursor in the order of
// their lines, steps the rules, relays the state of every changed story to the main database and only then saves the state with the
// cursor, in one transaction of logs.db. So a relay or a save that fails, or a process that stops anywhere in between, loses nothing: the
// same rows are read again, the same stories come out under the same ids, and notify applies a state it has already seen without effect.

const (
	storyBatch   = 500
	storyEvery   = 15 * time.Second
	storyRetry   = time.Second // the wait after a failed pass, doubled up to storyRetryMax
	storyTimeout = 10 * time.Second
	stepTries    = 3 // a row the rules fail on this many times is passed
	// mediumPerDay is how many new medium stories are told in a day; the others stay in the diary. High and critical ones are never held.
	mediumPerDay = 100

	storyRetryMax = time.Minute
)

// Kinds of logs_habit the loop keeps next to the rules' own.
const (
	habitSince = "since" // who: a source; first_at: when it was first read
	habitHeld  = "held"  // who: a medium story past the day's limit: not told unless it rises
	// flagAsked is set on the since habit once the learned row of the source was written.
	flagAsked = 1 << 8
	// flagAskedTaught is the same of what learned rules read of a source that others read before.
	flagAskedTaught = 1 << 9
)

// storyLoop is the state of the one loop that turns stored events into stories. It is used by one goroutine.
type storyLoop struct {
	engine *story.Engine // nil: to be loaded from logs.db
	held   map[string]bool
	// lastAt is the time of the last row stepped: what a pass that did not reach the end lets the rules' time pass to.
	lastAt time.Time
	// The row the rules failed on last (by seq: one that took more lines is tried again), how often, and how many rows were passed
	// for that since the start.
	failSeq   int64
	failCount int
	passed    int
}

// secState is the one row of logs_sec_state.
type secState struct {
	epoch     string
	cursor    int64
	mediumDay string
	medium    int
}

// runStories is the job: a pass after every batch with events, and every storyEvery. A failed pass is tried again after a wait that
// doubles, whatever wakes the loop meanwhile: a busy main database is not asked for every batch that comes in. When it still fails after
// two minutes, the run ends with the error.
func (s *Service) runStories(ctx context.Context) error {
	s.announceLeftover(ctx)
	wait := time.Duration(0)
	for {
		more, err := s.storyPass(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case err != nil && wait >= storyRetryMax:
			return err // the job starts again by itself; a run that fails is how the system log hears of it (job.failing)
		case err != nil:
			wait = min(max(2*wait, storyRetry), storyRetryMax)
			s.cfg.Log.WarnContext(ctx, "logs: reading what happened failed; it is tried again", "err", err, "after", wait)
			if !sleepCtx(ctx, wait) {
				return ctx.Err()
			}
			continue
		case more:
			wait = 0
			continue
		}
		wait = 0
		timer := time.NewTimer(storyEvery)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-s.wake:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// storyPass is one pass. more is set when a full batch was read: the next pass starts at once. After any failure past the first
// Step the engine holds what was not saved, so it is dropped and loaded again.
func (s *Service) storyPass(ctx context.Context) (more bool, err error) {
	l := &s.stories
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Log.ErrorContext(ctx, "logs: the rules of the stories panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = fmt.Errorf("logs: the rules of the stories panicked: %v", r)
		}
		if err != nil {
			l.engine = nil
		}
	}()
	now := s.ts()
	w := s.newWorld(ctx, now)
	if err := w.learnSources(); err != nil {
		return false, err
	}
	var st secState
	db := s.cfg.Volume.Reader()
	if err := db.QueryRowContext(ctx, `SELECT epoch, cursor, medium_day, medium_count FROM logs_sec_state WHERE id = 1`).Scan(&st.epoch, &st.cursor, &st.mediumDay, &st.medium); err != nil {
		return false, fmt.Errorf("logs: reading the state of the stories: %w", err)
	}
	if l.engine == nil {
		if err := s.loadStories(ctx, st, now); err != nil {
			return false, err
		}
	}
	rows, err := secAfter(ctx, db, st.cursor, storyBatch)
	if err != nil {
		return false, err
	}
	more = len(rows) == storyBatch
	news := &diary{w: w}
	for _, r := range rows {
		if r.Seq == l.failSeq && l.failCount >= stepTries {
			l.passed++
			s.cfg.Log.ErrorContext(ctx, "logs: the rules failed on an event again and again; it is passed", "event", r.ID, "type", r.Type, "passed_since_start", l.passed)
			st.cursor = r.Seq
			continue
		}
		w.read(r)
		if r.Type == story.RowReport {
			if err := reported(ctx, db, &r); err != nil {
				return false, err
			}
		}
		if err := s.step(ctx, w, r, now); err != nil {
			return false, err
		}
		news.read(r)
		st.cursor = r.Seq
		if r.Type != story.RowNoticed { // the line of a finding can be old: the rules' time does not go back to it
			l.lastAt = r.At
		}
	}
	tick := now
	if more {
		tick = l.lastAt // an event waits for what may follow it, and that is not read yet
	}
	if err := l.engine.Tick(w, tick); err != nil {
		return false, fmt.Errorf("logs: the rules of the stories: %w", err)
	}
	if w.err != nil {
		return false, w.err
	}
	c := l.engine.Take()
	if len(rows) == 0 && len(c.Stories)+len(c.Links)+len(c.Habits)+len(c.Holds)+len(c.Rows) == 0 && len(w.since) == 0 {
		return false, nil
	}
	items, err := news.keep(ctx, c)
	if err != nil {
		return false, err
	}
	if w.err != nil {
		return false, w.err
	}
	c.Habits = append(c.Habits, news.uses...)
	tell, held := s.toTell(&st, c.Stories, now)
	for _, v := range tell {
		v.Told = true
		l.engine.Told(v.ID) // a failed pass drops the engine, so this never outlives a save that did not happen
	}
	if err := s.relayStories(ctx, w, tell); err != nil {
		return false, err
	}
	if err := s.saveStories(ctx, st, c, w, held, items); err != nil {
		return false, err
	}
	for id, v := range held {
		l.held[id] = v
	}
	return more, nil
}

// reported gives a report the type and time of the row it points at, when that is still stored.
func reported(ctx context.Context, db *sql.DB, r *story.Row) error {
	var at string
	err := db.QueryRowContext(ctx, `SELECT type, at FROM logs_sec_events WHERE id = ?`, r.Report).Scan(&r.ReportedType, &at)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("logs: reading the event a person pointed at: %w", err)
	}
	if r.ReportedAt, err = time.Parse(time.RFC3339Nano, at); err != nil {
		return fmt.Errorf("logs: reading the event a person pointed at: %w", err)
	}
	return nil
}

// step applies one row. Only an error or a panic of the rules counts against the row: a fact that could not be looked up fails the pass
// and nothing else, so it is never taken for "no".
func (s *Service) step(ctx context.Context, w *world, r story.Row, now time.Time) (err error) {
	l := &s.stories
	failed := func() {
		if l.failSeq != r.Seq {
			l.failSeq, l.failCount = r.Seq, 0
		}
		l.failCount++
	}
	defer func() {
		if p := recover(); p != nil {
			if w.err == nil {
				failed()
			}
			s.cfg.Log.ErrorContext(ctx, "logs: the rules of the stories panicked", "event", r.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			err = fmt.Errorf("logs: the rules panicked on the event %d", r.ID)
		}
	}()
	err = l.engine.Step(w, r, now)
	if w.err != nil {
		return w.err
	}
	if err != nil {
		failed()
		return fmt.Errorf("logs: the rules of the stories on the event %d: %w", r.ID, err)
	}
	return nil
}

func (s *Service) loadStories(ctx context.Context, st secState, now time.Time) error {
	engine, held, lastAt, err := s.engineAt(ctx, st, now)
	if err != nil {
		return err
	}
	l := &s.stories
	l.engine, l.held, l.lastAt = engine, held, lastAt
	return nil
}

// engineAt makes the rules as logs.db holds them at the cursor: the stories, what they remember, and the events that wait. held are
// the medium stories the day's limit holds back, lastAt the time of the last row the rules saw.
func (s *Service) engineAt(ctx context.Context, st secState, now time.Time) (engine *story.Engine, held map[string]bool, lastAt time.Time, err error) {
	fail := func(err error) (*story.Engine, map[string]bool, time.Time, error) { return nil, nil, time.Time{}, err }
	db := s.cfg.Volume.Reader()
	var stories []*story.Story
	raw, err := texts(ctx, db, `SELECT state FROM logs_story ORDER BY id`)
	if err != nil {
		return fail(err)
	}
	for _, x := range raw {
		v := &story.Story{}
		if err := json.Unmarshal([]byte(x), v); err != nil {
			s.cfg.Log.ErrorContext(ctx, "logs: a stored story cannot be read; it is left out", "err", err)
			continue
		}
		stories = append(stories, v)
	}
	links, err := loadLinks(ctx, db)
	if err != nil {
		return fail(err)
	}
	var holds []story.Hold
	rows, err := db.QueryContext(ctx, `SELECT row, due_at, why, key FROM logs_hold ORDER BY event_id`)
	if err != nil {
		return fail(fmt.Errorf("logs: reading the events that wait: %w", err))
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var h story.Hold
		var row, due string
		if err := rows.Scan(&row, &due, &h.Why, &h.Key); err != nil {
			return fail(fmt.Errorf("logs: reading the events that wait: %w", err))
		}
		if h.Due, err = time.Parse(time.RFC3339Nano, due); err != nil {
			return fail(fmt.Errorf("logs: reading the events that wait: %w", err))
		}
		if err := json.Unmarshal([]byte(row), &h.Row); err != nil {
			return fail(fmt.Errorf("logs: reading the events that wait: %w", err))
		}
		holds = append(holds, h)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fail(fmt.Errorf("logs: reading the events that wait: %w", err))
	}
	recent, err := secUpTo(ctx, db, st.cursor, now.Add(-24*time.Hour))
	if err != nil {
		return fail(err)
	}
	ids, err := texts(ctx, db, `SELECT who FROM logs_habit WHERE kind = '`+habitHeld+`'`)
	if err != nil {
		return fail(err)
	}
	held = map[string]bool{}
	for _, id := range ids {
		held[id] = true
	}
	set := story.DefaultSettings(st.epoch)
	if s.learn > 0 {
		set.Learn = s.learn
	}
	if s.learnScan > 0 {
		set.LearnScan = s.learnScan
	}
	engine = story.New(set)
	engine.Load(stories, links, holds, recent)
	lastAt = now
	for i := len(recent) - 1; i >= 0; i-- {
		if recent[i].Type != story.RowNoticed { // the line of a finding can be old
			lastAt = recent[i].At
			break
		}
	}
	return engine, held, lastAt, nil
}

func loadLinks(ctx context.Context, db querier) ([]story.Link, error) {
	rows, err := db.QueryContext(ctx, `SELECT kind, key, value, who, source_id, at, since FROM logs_link ORDER BY at, kind, key`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading the sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []story.Link
	for rows.Next() {
		var k story.Link
		var value, at, since string
		if err := rows.Scan(&k.Kind, &k.Key, &value, &k.Who, &k.SourceID, &at, &since); err != nil {
			return nil, fmt.Errorf("logs: reading the sessions: %w", err)
		}
		if value != "" {
			if k.Value, err = netip.ParseAddr(value); err != nil {
				return nil, fmt.Errorf("logs: reading the sessions: %w", err)
			}
		}
		if k.At, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return nil, fmt.Errorf("logs: reading the sessions: %w", err)
		}
		k.Since, _ = time.Parse(time.RFC3339Nano, since) // "" of an earlier version: not known
		out = append(out, k)
	}
	return out, rows.Err()
}

// toTell picks the stories to relay: medium or higher, changed by something that is not old, and of the medium ones that are new only
// the first mediumPerDay of a day. held says which stories the limit holds back from now on (true) or lets go (false).
func (s *Service) toTell(st *secState, stories []*story.Story, now time.Time) (tell []*story.Story, held map[string]bool) {
	held = map[string]bool{}
	if day := now.Format("2006-01-02"); st.mediumDay != day {
		st.mediumDay, st.medium = day, 0
	}
	for _, v := range stories {
		if v.Level < story.LevelMedium || v.Quiet {
			continue
		}
		switch {
		case v.Level > story.LevelMedium:
			if s.stories.held[v.ID] {
				held[v.ID] = false
			}
		case v.Rose == story.LevelMedium:
			st.medium++
			if st.medium > s.mediumCap {
				held[v.ID] = true
				continue
			}
		case s.stories.held[v.ID]:
			continue
		}
		tell = append(tell, v)
	}
	return tell, held
}

// relayStories writes the state of each story to the event log of the main database, all in one write.
func (s *Service) relayStories(ctx context.Context, w *world, stories []*story.Story) error {
	if s.cfg.Events == nil || len(stories) == 0 {
		return nil
	}
	evs := make([]events.Event, len(stories))
	for i, v := range stories {
		ev := s.storyEvent(ctx, w, v)
		evs[i] = events.Event{Name: EventStoryChanged, Data: ev}
	}
	if w.err != nil {
		return w.err
	}
	ctx, cancel := context.WithTimeout(ctx, storyTimeout)
	defer cancel()
	if err := s.cfg.Events.Relay(ctx, evs...); err != nil {
		return fmt.Errorf("logs: telling of the stories: %w", err)
	}
	return nil
}

func formatOrNone(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return store.FormatTS(t)
}

// level is the word of a level in an event: "" below medium.
func level(l story.Level) string {
	if l < story.LevelMedium {
		return ""
	}
	return l.String()
}

// storyEvent is the whole state of a story as notify and the SIEM take it.
func (s *Service) storyEvent(ctx context.Context, w *world, v *story.Story) StoryEvent {
	ev := StoryEvent{Story: v.ID, Rev: v.Rev, Kind: v.Kind, Level: v.Level.String(), Rose: level(v.Rose), Title: v.Title, What: v.What, Action: v.Action,
		Account: v.Account, Address: addrText(v.Address), Link: "/logs?view=activity&story=" + v.ID, First: store.FormatTS(v.First), Last: store.FormatTS(v.Last),
		Weighty: formatOrNone(v.Weighty), Once: v.Once, Devices: []DeviceInfo{}, Steps: make([]StoryStep, len(v.Steps)), MoreSteps: v.MoreSteps}
	// The devices: the one it is about, those that wrote the logs (where it happened), then the computers inside that the person used.
	var ips []string
	for _, id := range append([]string{v.Source}, v.Sources...) {
		if ip := w.sender(id); ip != "" {
			ips = append(ips, ip)
		}
	}
	for _, a := range v.Inside {
		ips = append(ips, a.String())
	}
	found := map[string]bool{}
	for _, ip := range ips {
		for _, d := range s.devicesByIP(ctx, []string{ip}, nil) {
			switch {
			case found[d.ID]:
			case len(ev.Devices) < maxStoryDevices:
				found[d.ID], ev.Devices = true, append(ev.Devices, d)
			default:
				found[d.ID] = true
				ev.MoreDevices++
			}
		}
	}
	for i, x := range v.Steps {
		step := StoryStep{Key: x.Key, At: store.FormatTS(x.At), Until: formatOrNone(x.Until), News: formatOrNone(x.News), N: x.N, Type: x.Type, Level: level(x.Level), Text: x.Text, Detail: x.Detail,
			Account: x.Account, Address: addrText(x.Address), SourceID: x.SourceID, Line: lineRef(x.Line, x.SourceID, x.LineAt), LineAt: formatOrNone(x.LineAt), Tell: x.Tell}
		if x.SourceID != "" {
			step.Source = w.Source(x.SourceID).Name
		}
		ev.Steps[i] = step
	}
	if v.Kind == story.KindLearned {
		w.fail(s.learnedRows(ctx, v, ev.Steps))
	}
	if q := v.Question; q != nil {
		ev.Question = &StoryQuestion{Kind: q.Kind, Account: q.Account, Address: addrText(q.Address), SourceID: q.SourceID, Class: q.Class, What: q.What,
			IfNot: strings.Join(story.DeniedActions(w, *q), "\n")}
		if q.Kind == story.AskNoticed {
			ev.Question.Level = level(v.Level)
		}
		if q.SourceID != "" {
			ev.Question.Source = w.Source(q.SourceID).Name
		}
	}
	return ev
}

// learnedRows gives each address of a learned source its latest row of the diary, the one a person can say "This was not us" about. An
// address whose rows are no longer kept has none.
func (s *Service) learnedRows(ctx context.Context, v *story.Story, steps []StoryStep) error {
	type pair struct {
		who  string
		from netip.Addr
	}
	latest := map[pair]int64{}
	for _, source := range v.Sources {
		rows, err := secRows(ctx, s.cfg.Volume.Reader(), `SELECT `+secColumns+` FROM logs_sec_events WHERE source_id = ? AND type = 'signin' AND ok = 1 ORDER BY at`, source)
		if err != nil {
			return err
		}
		for _, r := range rows {
			latest[pair{r.Who, signature.ActorAddr(r.From)}] = r.ID
		}
	}
	for i, p := range v.State.Pairs[:min(len(v.State.Pairs), len(steps))] {
		if id := latest[pair{p.Who, p.Address}]; id != 0 {
			steps[i].Activity = strconv.FormatInt(id, 10)
		}
	}
	return nil
}

// maxStoryDevices is how many devices an event of a story names.
const maxStoryDevices = 20

// saveStories writes what the pass changed and the cursor in one transaction of logs.db.
func (s *Service) saveStories(ctx context.Context, st secState, c story.Changes, w *world, held map[string]bool, news []newsItem) error {
	err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		exec := func(q string, args ...any) error {
			_, err := tx.ExecContext(ctx, q, args...)
			return err
		}
		for _, v := range c.Stories {
			state, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if err := exec(`INSERT INTO logs_story (id, kind, key, opened_at, last_at, level, rev, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET last_at = excluded.last_at, level = excluded.level, rev = excluded.rev, state = excluded.state`,
				v.ID, v.Kind, clip(v.Key, 200), store.FormatTS(v.First), store.FormatTS(v.Latest()), int(v.Level), v.Rev, string(state)); err != nil {
				return err
			}
		}
		for _, k := range c.Links {
			var err error
			if k.Gone {
				err = exec(`DELETE FROM logs_link WHERE kind = ? AND key = ?`, k.Kind, clip(k.Key, 200))
			} else {
				since := ""
				if !k.Since.IsZero() {
					since = store.FormatTS(k.Since)
				}
				err = exec(`INSERT INTO logs_link (kind, key, value, who, source_id, at, since) VALUES (?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT (kind, key) DO UPDATE SET value = excluded.value, who = excluded.who, source_id = excluded.source_id, at = excluded.at, since = excluded.since`,
					k.Kind, clip(k.Key, 200), addrText(k.Value), clip(k.Who, 64), clip(k.SourceID, 64), store.FormatTS(k.At), since)
			}
			if err != nil {
				return err
			}
		}
		for _, u := range c.Habits {
			if err := addHabit(ctx, tx, u); err != nil {
				return err
			}
		}
		for _, n := range news {
			if err := addNews(ctx, tx, n, w.now); err != nil {
				return err
			}
		}
		if len(news) > 0 {
			if err := makeRoom(ctx, tx, halfDiary, w.now); err != nil {
				return err
			}
		}
		for _, h := range c.Holds {
			if h.Gone {
				if err := exec(`DELETE FROM logs_hold WHERE event_id = ?`, h.Row.ID); err != nil {
					return err
				}
				continue
			}
			row, err := json.Marshal(h.Row)
			if err != nil {
				return err
			}
			if err := exec(`INSERT OR REPLACE INTO logs_hold (event_id, due_at, why, key, row) VALUES (?, ?, ?, ?, ?)`,
				h.Row.ID, store.FormatTS(h.Due), h.Why, clip(h.Key, 400), string(row)); err != nil {
				return err
			}
		}
		for _, m := range c.Rows { // an empty actor or story never erases what the row already has
			if err := exec(`UPDATE logs_sec_events SET actor = CASE WHEN ?1 = '' THEN actor ELSE ?1 END, story = CASE WHEN ?2 = '' THEN story ELSE ?2 END WHERE id = ?3`,
				clip(m.Actor, 200), m.Story, m.ID); err != nil {
				return err
			}
		}
		for source, at := range w.since {
			if err := exec(`INSERT OR IGNORE INTO logs_habit (kind, who, value, first_at, last_at, days) VALUES (?, ?, '', ?, ?, 1)`,
				habitSince, source, store.FormatTS(at), store.FormatTS(w.now)); err != nil {
				return err
			}
		}
		for id, on := range held {
			var err error
			if on {
				err = exec(`INSERT OR IGNORE INTO logs_habit (kind, who, value, first_at, last_at, days) VALUES (?, ?, '', ?, ?, 1)`,
					habitHeld, id, store.FormatTS(w.now), store.FormatTS(w.now))
			} else {
				err = exec(`DELETE FROM logs_habit WHERE kind = ? AND who = ?`, habitHeld, id)
			}
			if err != nil {
				return err
			}
		}
		return exec(`UPDATE logs_sec_state SET cursor = ?, medium_day = ?, medium_count = ? WHERE id = 1`, st.cursor, st.mediumDay, st.medium)
	})
	if err != nil {
		return fmt.Errorf("logs: saving the stories: %w", err)
	}
	return nil
}

// addHabit applies one use to what is stored, the way the rules apply it to what they hold (story.HabitUse.After).
func addHabit(ctx context.Context, tx *sql.Tx, u story.HabitUse) error {
	if u.Who == "" {
		return nil
	}
	who, value := clip(u.Who, 200), clip(u.Value, 120)
	h, ok, err := readHabit(tx.QueryRowContext(ctx, habitSQL, u.Kind, who, value))
	if err != nil || !ok && u.Lift != 0 {
		return err
	}
	h = u.After(h)
	_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO logs_habit (kind, who, value, first_at, last_at, days, flags) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.Kind, who, value, store.FormatTS(h.First), store.FormatTS(h.Last), h.Days, h.Flags)
	return err
}

const habitSQL = `SELECT first_at, last_at, days, flags FROM logs_habit WHERE kind = ? AND who = ? AND value = ?`

func readHabit(row *sql.Row) (h story.Habit, ok bool, err error) {
	var first, last string
	switch err := row.Scan(&first, &last, &h.Days, &h.Flags); {
	case errors.Is(err, sql.ErrNoRows):
		return h, false, nil
	case err != nil:
		return h, false, err
	}
	var e1, e2 error
	h.First, e1 = time.Parse(time.RFC3339Nano, first)
	h.Last, e2 = time.Parse(time.RFC3339Nano, last)
	return h, true, errors.Join(e1, e2)
}

// answered is the durable handler of notify.incident.answered. It only puts the answer among the events, once however often it is
// delivered: the loop applies it like any other, so it alone writes stories. What the person asks to have remembered is written here,
// in the main database, with its audit row.
func (s *Service) answered(ctx context.Context, e events.Event) error {
	var a AnswerEvent
	if err := events.Decode(e.Data, &a); err != nil {
		return events.Permanent(err)
	}
	switch a.Answer {
	case story.AnswerYes, story.AnswerNo, story.AnswerClosed:
	default:
		return nil
	}
	q := a.Question
	var addr netip.Addr
	if q.Address != "" {
		addr, _ = netip.ParseAddr(q.Address)
	}
	if a.Answer == story.AnswerYes && q.Kind == story.AskNoticed { // said to be expected: the same finding is left for 90 days
		if err := s.rememberNoticed(ctx, a.By, a.Story, q, addr); err != nil {
			return err
		}
	}
	if a.Answer == story.AnswerYes && a.Remember != "" {
		switch {
		case q.Kind == story.AskScan && addr.IsValid():
			if err := s.remember(ctx, a.By, knownScan, "", "", addr, story.LevelNone); err != nil {
				return err
			}
		case q.Kind == story.AskSignin && q.Account != "":
			from := addr
			if a.Remember == "account" {
				from = netip.Addr{}
			}
			if a.Remember == "account" || from.IsValid() {
				if err := s.remember(ctx, a.By, knownSignin, q.SourceID, q.Account, from, story.LevelNone); err != nil {
					return err
				}
			}
		}
	}
	now := s.ts()
	ev, _ := cleanEvent(signature.Event{Type: story.RowAnswer, Account: q.Account, From: addr, Class: q.Class})
	r := story.Row{Event: ev, SourceID: clip(q.SourceID, 64), FirstAt: now, At: now, Count: 1, Who: clip(signature.NormAccount(q.Account), 64),
		Answer: &story.Answer{Story: clip(a.Story, 96), Value: a.Answer, Remember: a.Remember, By: clip(a.By, 200), Asked: clip(q.Kind, 16)}}
	key := clip(strings.Join([]string{"ans", a.Incident, a.Answer, a.At}, "|"), 200)
	wrote := false
	err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		var there bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_sec_events WHERE fold = ?)`, key).Scan(&there); err != nil || there {
			return err
		}
		seq, err := nextSeq(ctx, tx, 1)
		if err != nil {
			return err
		}
		ps := newPrepared(tx)
		defer ps.close()
		wrote = true
		return insertSec(ctx, ps, r, seq, key)
	})
	if err != nil {
		return fmt.Errorf("logs: taking an answer: %w", err)
	}
	if wrote {
		s.wakeStories()
	}
	return nil
}
