package story

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// The windows and bounds of the rules.
const (
	gap        = time.Hour      // a story that had no step for this long is over
	dayLife    = 24 * time.Hour // how long a story can go on
	longLife   = 72 * time.Hour // the same once it is high or critical
	burstSpan  = 10 * time.Minute
	stopSpan   = 10 * time.Minute // stops and deletions counted together
	signedLife = 12 * time.Hour   // a session or a VPN address without a line for this long is over
	adminLife  = time.Hour        // the same for the session a line without account is given to
	copyWait   = time.Minute      // the report of a standby unit waits this long for the active one
	copySpan   = 3 * time.Minute  // and is dropped when the active one said it this long before
	serverWait = 10 * time.Minute // a log server taken away may be added again
	pairSpan   = time.Minute      // between the line of a VPN sign-in and the line with the address it was given
	doorQuiet  = 30 * 24 * time.Hour
	oldRow     = 24 * time.Hour // a change by events older than this is not told
	askSpan    = 72 * time.Hour
	awaySpan   = 30 * 24 * time.Hour // an account that was not used from outside for so long is news
	askKeep    = 30 * 24 * time.Hour // how long a story with an open question waits for its answer

	maxStories = 2000
	maxActors  = 10_000
	maxLinks   = 10_000
	maxHolds   = 1000
	maxPairing = 4096
	maxWindow  = 16 // rows per window of an actor
	maxStops   = 64 // stops and deletions of the window of ten minutes: how large a routine can be told apart
	maxRoutine = 16 // habits a story keeps to refuse them when a person says it was not them
	maxDoorDay = 64 // rows per source of the refusals of a day
	maxAskDay  = 3
	doorBurst  = 5
	doorDay    = 20
	gotInAfter = 5
	stopTotal  = 3
	scanDays   = 2 // earlier days of the same work that make it ordinary
)

type actorWindow struct {
	refused []*Row    // refused sign-ins of the last hour
	quiet   []seen    // what was done in the last hour and is in no story
	stops   []*Row    // stops and deletions of the last ten minutes
	run     time.Time // when the run of stops began: no pause of ten minutes since
}

type seen struct {
	row  *Row
	kind string // the kind of sensitive step, "" none
	lv   Level
}

type linkKey struct{ kind, key string }

type groupKey struct{ kind, group string } // the links of an account on a source, or the administrator sessions of a source

type timedAddr struct {
	a  netip.Addr
	at time.Time
}

type original struct {
	key string
	at  time.Time
}

// Engine holds the live stories and the short windows of the rules. It is used by one goroutine.
type Engine struct {
	set Settings

	stories map[string]*Story
	byKey   map[string]string // kind and key of a story: the latest one
	created map[string]string // an account made in a story: that story
	askDay  map[int64]int     // questions asked per day
	asking  map[string]bool   // stories that have had an open question

	actors *recent[string, *actorWindow]
	door   map[string][]*Row // source: refusals from the internet of the last day
	links  *recent[linkKey, *Link]
	groups map[groupKey]map[linkKey]*Link

	vpnSeen, vpnWaits *recent[string, timedAddr] // by source and account: a VPN sign-in, and an address waiting for one
	originals         []original
	holds             map[int64]*Hold

	rows []Row // loaded, waiting for the first World

	// Changes since the last Take.
	dirty     map[string]bool // story: every change came from old events
	order     []string
	habits    map[HabitRef]Habit
	uses      []HabitUse
	linkMoves map[linkKey]int
	linkOut   []Link
	holdOut   []Hold
	marks     []RowMark
	markAt    map[int64]int

	maxSeq int64
	w      World
	old    bool // the event at hand is older than a day
	// released is when the wait of the event at hand was over; zero when it did not wait.
	released time.Time
	warming  bool // loaded rows are replayed: links only, nothing changes
}

// New returns an engine with nothing in it.
func New(set Settings) *Engine {
	e := &Engine{set: set, stories: map[string]*Story{}, byKey: map[string]string{}, created: map[string]string{}, askDay: map[int64]int{}, asking: map[string]bool{},
		actors: newRecent[string, *actorWindow](maxActors), door: map[string][]*Row{}, links: newRecent[linkKey, *Link](maxLinks),
		groups: map[groupKey]map[linkKey]*Link{}, vpnSeen: newRecent[string, timedAddr](maxPairing),
		vpnWaits: newRecent[string, timedAddr](maxPairing), holds: map[int64]*Hold{}}
	e.actors.keep = func(k string) bool { _, ok := e.byKey[KindActor+"|"+k]; return ok }
	e.reset()
	return e
}

func (e *Engine) reset() {
	e.dirty, e.order = map[string]bool{}, nil
	e.habits, e.uses = map[HabitRef]Habit{}, nil
	e.linkMoves, e.linkOut, e.holdOut = map[linkKey]int{}, nil, nil
	e.marks, e.markAt = nil, map[int64]int{}
}

// Load gives a new engine the stored state: the live stories, the links, the events that wait, and the rows of the last 24 hours up to
// the cursor in order of Seq, which only fill its windows.
func (e *Engine) Load(stories []*Story, links []Link, holds []Hold, rows []Row) {
	stories = slices.Clone(stories)
	slices.SortFunc(stories, func(a, b *Story) int { return cmp.Or(a.Last.Compare(b.Last), cmp.Compare(a.ID, b.ID)) })
	for _, s := range stories {
		s = s.clone()
		e.stories[s.ID] = s
		e.byKey[s.Kind+"|"+s.Key] = s.ID
		for _, a := range s.State.Created {
			e.created[a] = s.ID
		}
		if s.Question != nil {
			e.asking[s.ID] = true
		}
		if !s.State.Asked.IsZero() {
			e.askDay[utcDay(s.State.Asked)]++
		}
		e.maxSeq = max(e.maxSeq, s.Rev)
	}
	for _, h := range holds {
		e.holds[h.Row.ID] = &h
	}
	e.rows = rows
	// The stored links are the newest truth: they are put over what the rows say once these are replayed.
	for _, l := range links {
		e.setLink(l, false)
	}
}

// warm replays the loaded rows into the links and windows.
func (e *Engine) warm() {
	if e.rows == nil {
		return
	}
	rows := e.rows
	e.rows = nil
	var stored []Link
	for el := e.links.order.Front(); el != nil; el = el.Next() {
		stored = append(stored, *el.Value.(*entry[linkKey, *Link]).val)
	}
	e.links = newRecent[linkKey, *Link](maxLinks)
	e.groups = map[groupKey]map[linkKey]*Link{}
	taken := map[int64]bool{}
	for _, s := range e.stories {
		for _, st := range s.State.Seen {
			for _, r := range st.Rows {
				taken[r.ID] = true
			}
		}
	}
	e.warming = true
	for i := range rows {
		r := rows[i]
		e.maxSeq = max(e.maxSeq, r.Seq)
		if r.Type == RowNoticed {
			continue // the windows and sessions are of what the devices said
		}
		a := e.attribute(&r)
		if _, waits := e.holds[r.ID]; waits {
			continue // it has not been applied yet
		}
		said := r.Copy && slices.ContainsFunc(e.originals, func(o original) bool { return o.key == copyKey(&r) })
		switch {
		case r.Type == signature.EventSignin && !r.OK:
			e.countRefused(a, &r)
		case taken[r.ID]:
		case r.Type == signature.EventSignin && (r.Class == signature.ClassAdmin || e.public(a.addr)):
			e.keepQuiet(a, &r, "", LevelNone)
		case isChange(r.Type) && !said:
			if isStop(r.Type) {
				e.countStop(a, &r)
			}
			e.keepQuiet(a, &r, plainKind(&r), LevelNone)
		}
		if isChange(r.Type) && !r.Copy {
			e.originals = append(e.originals, original{copyKey(&r), r.At})
		}
	}
	e.warming = false
	for _, l := range stored {
		e.setLink(l, false)
	}
}

// Step applies one row. Rows come in order of Seq; a row that was seen before counts only for what is new in it. now is the time of the box:
// a story changed by rows older than a day is not told.
func (e *Engine) Step(w World, r Row, now time.Time) error {
	e.w = w
	e.warm()
	e.release(r.At, now)
	e.maxSeq = max(e.maxSeq, r.Seq)
	// What the AI noticed is news when it is said, however old its line is.
	e.old = now.Sub(r.At) > oldRow && r.Type != RowNoticed
	e.feed(r)
	return nil
}

// Tick lets time pass: events that waited long enough are applied, stories that are over are forgotten. now is the time of the box when
// every stored row was stepped, else the time of the last row that was: an event waits for what may follow it.
func (e *Engine) Tick(w World, now time.Time) error {
	e.w = w
	e.warm()
	e.release(now, now)
	for id, s := range e.stories {
		life := longLife
		if s.Question != nil {
			life = askKeep // it takes no new steps, and waits for the answer
		}
		if _, changed := e.dirty[id]; !changed && now.Sub(s.Latest()) > life {
			e.forget(s)
		}
	}
	for d := range e.askDay {
		if utcDay(now)-d > 3 {
			delete(e.askDay, d)
		}
	}
	return nil
}

// Take returns what changed since the last Take.
func (e *Engine) Take() Changes {
	c := Changes{Links: e.linkOut, Habits: e.uses, Holds: e.holdOut, Rows: e.marks}
	for _, id := range e.order {
		s := e.stories[id]
		if s == nil {
			continue
		}
		var rose Level
		if s.Level > s.State.Peak {
			rose, s.State.Peak = s.Level, s.Level
		}
		out := s.clone()
		out.Rose, out.Quiet = rose, e.dirty[id]
		c.Stories = append(c.Stories, out)
	}
	e.reset()
	return c
}

func (e *Engine) forget(s *Story) {
	delete(e.stories, s.ID)
	delete(e.asking, s.ID)
	if k := s.Kind + "|" + s.Key; e.byKey[k] == s.ID {
		delete(e.byKey, k)
	}
	for _, a := range s.State.Created {
		if e.created[a] == s.ID {
			delete(e.created, a)
		}
	}
}

// story returns the latest story of a kind and key, or nil.
func (e *Engine) story(kind, key string) *Story { return e.stories[e.byKey[kind+"|"+key]] }

// Told notes that the loop handed a story out to be told: it is stored with the story.
func (e *Engine) Told(id string) {
	if s := e.stories[id]; s != nil {
		s.Told = true
	}
}

// open starts a story, named after the row that opened it.
func (e *Engine) open(kind, key string, r *Row) *Story {
	id := "st-" + e.set.Epoch + "-" + kind[:1] + strconv.FormatInt(r.ID, 10)
	if s := e.stories[id]; s != nil {
		return s
	}
	if len(e.stories) >= maxStories {
		e.shed()
	}
	s := &Story{ID: id, Kind: kind, Key: key, First: r.At, Last: r.At, Once: kind != KindActor}
	s.State.Seen = map[string]*StepRows{}
	e.stories[id] = s
	e.byKey[kind+"|"+key] = id
	return s
}

// shed makes room: the lowest and oldest stories go, a tenth at a time so that a flood does not search them all for each new one.
func (e *Engine) shed() {
	all := slices.Collect(maps.Values(e.stories))
	slices.SortFunc(all, func(a, b *Story) int {
		return cmp.Or(cmp.Compare(a.Level, b.Level), a.Last.Compare(b.Last), cmp.Compare(a.ID, b.ID))
	})
	for _, s := range all[:maxStories/10] {
		e.forget(s)
	}
}

// open questions, of the stories that have one.
func (e *Engine) openQuestions(yield func(*Story) bool) {
	for id := range e.asking {
		s := e.stories[id]
		if s == nil || s.Question == nil {
			delete(e.asking, id)
		} else if !yield(s) {
			return
		}
	}
}

// touch marks a story as changed.
func (e *Engine) touch(s *Story) {
	s.Rev = e.maxSeq
	quiet, ok := e.dirty[s.ID]
	if !ok {
		e.order = append(e.order, s.ID)
		quiet = true
	}
	e.dirty[s.ID] = quiet && e.old
}

func (e *Engine) mark(id int64, actor string, s *Story) {
	m := RowMark{ID: id, Actor: actor}
	if s != nil {
		m.Story = s.ID
	}
	if i, ok := e.markAt[id]; ok {
		if m.Story == "" {
			m.Story = e.marks[i].Story
		}
		e.marks[i] = m
		return
	}
	e.markAt[id] = len(e.marks)
	e.marks = append(e.marks, m)
}

// habit is what was seen before, the sightings that are not stored yet included.
func (e *Engine) habit(kind, who, value string) (Habit, bool) {
	if h, ok := e.habits[HabitRef{kind, who, value}]; ok {
		return h, true
	}
	return e.w.Habit(kind, who, value)
}

// sight records one sighting of a habit.
func (e *Engine) sight(kind, who, value string, at time.Time, flags int) {
	if e.warming {
		return
	}
	value = cut(value, 120)
	h, _ := e.habit(kind, who, value)
	e.habits[HabitRef{kind, who, value}] = h.Seen(at, flags)
	e.uses = append(e.uses, HabitUse{Kind: kind, Who: who, Value: value, At: at, Flags: flags})
}

// lift takes flags from a habit that has them.
func (e *Engine) lift(kind, who, value string, at time.Time, flags int) {
	h, ok := e.habit(kind, who, value)
	if e.warming || !ok || h.Flags&flags == 0 {
		return
	}
	u := HabitUse{Kind: kind, Who: who, Value: value, At: at, Lift: flags}
	e.habits[HabitRef{kind, who, value}] = u.After(h)
	e.uses = append(e.uses, u)
}

// values are what is remembered of one kind of habit of somebody, what this pass saw included.
func (e *Engine) values(kind, who string) []string {
	out := e.w.Values(kind, who)
	for k := range e.habits {
		if k.Kind == kind && k.Who == who && !slices.Contains(out, k.Value) {
			out = append(out, k.Value)
		}
	}
	return out
}

// daysBefore counts the earlier days a thing was seen on, the day of at aside.
func daysBefore(h Habit, at time.Time) int {
	if h.Days > 0 && utcDay(h.Last) == utcDay(at) {
		return h.Days - 1
	}
	return h.Days
}

// hold lets an event wait; false when too many wait already.
func (e *Engine) hold(r Row, due time.Time, why string) bool {
	if len(e.holds) >= maxHolds {
		return false
	}
	h := &Hold{Row: r, Due: due, Why: why, Key: copyKey(&r)}
	e.holds[r.ID] = h
	e.holdOut = append(e.holdOut, *h)
	return true
}

func (e *Engine) unhold(h *Hold) {
	delete(e.holds, h.Row.ID)
	gone := *h
	gone.Gone = true
	e.holdOut = append(e.holdOut, gone)
}

// waiting lists the held events that match, in the order of their rows.
func (e *Engine) waiting(match func(*Hold) bool) []*Hold {
	var out []*Hold
	for _, h := range e.holds {
		if match(h) {
			out = append(out, h)
		}
	}
	slices.SortFunc(out, func(a, b *Hold) int { return cmp.Compare(a.Row.ID, b.Row.ID) })
	return out
}

// release applies the events that waited until upto, the earliest first.
func (e *Engine) release(upto, now time.Time) {
	due := e.waiting(func(h *Hold) bool { return !h.Due.After(upto) })
	slices.SortStableFunc(due, func(a, b *Hold) int { return a.Due.Compare(b.Due) })
	for _, h := range due {
		e.unhold(h)
		e.old, e.released = now.Sub(h.Row.At) > oldRow, h.Due
		e.apply(h.Row)
		e.released = time.Time{}
	}
}

// link is a link that was touched within life of at, or nil.
func (e *Engine) link(kind, key string, at time.Time, life time.Duration) *Link {
	l, ok := e.links.get(linkKey{kind, key})
	if !ok || at.Sub(l.At) >= life {
		return nil
	}
	return l
}

// linkGroup names the links that are looked up together.
func linkGroup(l *Link) groupKey {
	switch l.Kind {
	case linkAdmin:
		return groupKey{l.Kind, l.SourceID}
	case LinkWas:
		pool, _, _ := strings.Cut(l.Key, "|")
		return groupKey{l.Kind, pool}
	}
	return groupKey{l.Kind, l.SourceID + "|" + l.Who}
}

func (e *Engine) setLink(l Link, record bool) {
	k := linkKey{l.Kind, l.Key}
	if old, ok := e.links.get(k); ok {
		delete(e.groups[linkGroup(old)], k)
	}
	v := &l
	if gone, evicted := e.links.put(k, v); evicted {
		delete(e.groups[linkGroup(gone)], linkKey{gone.Kind, gone.Key})
	}
	g := linkGroup(v)
	if e.groups[g] == nil {
		e.groups[g] = map[linkKey]*Link{}
	}
	e.groups[g][k] = v
	if record {
		e.moved(k, l)
	}
}

func (e *Engine) dropLink(l *Link) {
	k := linkKey{l.Kind, l.Key}
	delete(e.groups[linkGroup(l)], k)
	e.links.remove(k)
	gone := *l
	gone.Gone = true
	e.moved(k, gone)
}

func (e *Engine) moved(k linkKey, l Link) {
	if e.warming {
		return
	}
	if i, ok := e.linkMoves[k]; ok {
		e.linkOut[i] = l
		return
	}
	e.linkMoves[k] = len(e.linkOut)
	e.linkOut = append(e.linkOut, l)
}

// liveLinks are the links of a group that are not over, in the order of their keys.
func (e *Engine) liveLinks(g groupKey, at time.Time, life time.Duration) []*Link {
	var out []*Link
	for _, l := range e.groups[g] {
		if at.Sub(l.At) < life {
			out = append(out, l)
		}
	}
	slices.SortFunc(out, func(a, b *Link) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

func (e *Engine) window(key string) *actorWindow {
	a, ok := e.actors.get(key)
	if !ok {
		a = &actorWindow{}
	}
	e.actors.put(key, a)
	return a
}

// into puts a row into a window in place of what it was before, and forgets what is older than span.
func into(rows []*Row, r *Row, span time.Duration, most int) []*Row {
	rows = slices.DeleteFunc(rows, func(x *Row) bool { return x.ID == r.ID || r.At.Sub(x.At) > span })
	if len(rows) >= most {
		rows = slices.Delete(rows, 0, len(rows)-most+1)
	}
	c := *r
	return append(rows, &c)
}

func (e *Engine) public(a netip.Addr) bool { return a.IsValid() && e.w.Public(a) }
