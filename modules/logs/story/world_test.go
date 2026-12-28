package story

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

var t0 = time.Date(2026, 3, 2, 8, 0, 0, 0, time.UTC)

// box is the world of a test: what the box knows, and what it was told to remember.
type box struct {
	shared, own, server map[netip.Addr]bool
	alarmed             map[netip.Addr]bool
	sources             map[string]SourceInfo
	habits              map[[3]string]Habit
	known               map[[4]string]bool
	pairs               map[string][]Pair
}

func newBox() *box {
	old := t0.Add(-60 * 24 * time.Hour)
	b := &box{shared: map[netip.Addr]bool{}, own: map[netip.Addr]bool{}, server: map[netip.Addr]bool{}, alarmed: map[netip.Addr]bool{},
		sources: map[string]SourceInfo{}, habits: map[[3]string]Habit{}, known: map[[4]string]bool{}, pairs: map[string][]Pair{}}
	for _, id := range []string{"fw", "srv", "nas", "esx", "mirror"} {
		b.sources[id] = SourceInfo{Name: id, Since: old, Network: id == "fw" || id == "esx"}
	}
	return b
}

func (b *box) Public(a netip.Addr) bool {
	return a.IsValid() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast()
}
func (b *box) Shared(a netip.Addr) bool            { return b.shared[a] }
func (b *box) Own(a netip.Addr) bool               { return b.own[a] }
func (b *box) Server(a netip.Addr) bool            { return b.server[a] }
func (b *box) Name(a netip.Addr) string            { return a.String() }
func (b *box) Source(id string) SourceInfo         { return b.sources[id] }
func (b *box) Alarmed(a netip.Addr, _ string) bool { return b.alarmed[a] }
func (b *box) Habit(kind, who, value string) (Habit, bool) {
	h, ok := b.habits[[3]string{kind, who, value}]
	return h, ok
}
func (b *box) Known(kind, source, who string, a netip.Addr) bool {
	return b.known[[4]string{kind, source, who, a.String()}]
}
func (b *box) Values(kind, who string) (out []string) {
	for k := range b.habits {
		if k[0] == kind && k[1] == who {
			out = append(out, k[2])
		}
	}
	return out
}
func (b *box) Pairs(source string) []Pair { return b.pairs[source] }

// forgets drops what was not seen for 90 days, as the purge does.
func (b *box) forgets(now time.Time) {
	for k, h := range b.habits {
		if now.Sub(h.Last) > 90*24*time.Hour {
			delete(b.habits, k)
		}
	}
}

// seen stores a habit as the loop does.
func (b *box) seen(u HabitUse) {
	k := [3]string{u.Kind, u.Who, u.Value}
	if h, ok := b.habits[k]; ok || u.Lift == 0 {
		b.habits[k] = u.After(h)
	}
}

// cameFrom is what a sign-in of the account from outside leaves behind.
func (b *box) cameFrom(who, from string, at time.Time) {
	b.seen(HabitUse{Kind: HabitPlace, Who: who, Value: signature.Place(ip(from)).String(), At: at})
	b.seen(HabitUse{Kind: HabitRegion, Who: Everybody, Value: region(ip(from)).String(), At: at})
	b.seen(HabitUse{Kind: HabitOutside, Who: who, At: at})
}

// site runs rows through an engine and keeps what it hands out, as the loop and the database do.
type site struct {
	t       *testing.T
	w       *box
	e       *Engine
	n       int64
	stories map[string]*Story
	rose    map[string][]Level
	tells   map[string][]string
	marks   map[int64]RowMark
}

func newSite(t *testing.T) *site {
	return &site{t: t, w: newBox(), e: New(DefaultSettings("e1")), stories: map[string]*Story{}, rose: map[string][]Level{},
		tells: map[string][]string{}, marks: map[int64]RowMark{}}
}

func (s *site) take() Changes {
	c := s.e.Take()
	for _, st := range c.Stories {
		s.stories[st.ID] = st
		if st.Rose != LevelNone {
			s.rose[st.ID] = append(s.rose[st.ID], st.Rose)
		}
		for _, step := range st.Steps {
			if step.Tell && !slices.Contains(s.tells[st.ID], step.Key) {
				s.tells[st.ID] = append(s.tells[st.ID], step.Key)
			}
		}
	}
	for _, h := range c.Habits {
		s.w.seen(h)
	}
	for _, m := range c.Rows {
		s.marks[m.ID] = m
	}
	return c
}

// feed numbers the rows that have no number and steps them; a row is stored at the time of its latest line.
func (s *site) feed(rows ...Row) *site {
	s.t.Helper()
	for _, r := range rows {
		s.n++
		if r.ID == 0 {
			r.ID = s.n
		}
		r.Seq = s.n
		if err := s.e.Step(s.w, r, r.At); err != nil {
			s.t.Fatal(err)
		}
		s.take()
	}
	return s
}

// all lists the stories, the one that opened first first.
func (s *site) all() []*Story {
	var out []*Story
	for _, st := range s.stories {
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b *Story) int {
		if c := a.First.Compare(b.First); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// person gives the one story about what a person did.
func (s *site) person() *Story {
	s.t.Helper()
	var out []*Story
	for _, st := range s.all() {
		if st.Kind == KindActor {
			out = append(out, st)
		}
	}
	if len(out) != 1 {
		s.t.Fatalf("want one story of a person, got %v", titles(s.all()))
	}
	return out[0]
}

// only gives the one story there is.
func (s *site) only() *Story {
	s.t.Helper()
	all := s.all()
	if len(all) != 1 {
		s.t.Fatalf("want one story, got %d: %v", len(all), titles(all))
	}
	return all[0]
}

func titles(all []*Story) []string {
	var out []string
	for _, st := range all {
		out = append(out, st.Level.String()+" "+st.Kind+": "+st.Title)
	}
	return out
}

// worst is the highest level of any story; LevelNone when there is none.
func (s *site) worst() Level {
	l := LevelNone
	for _, st := range s.stories {
		l = max(l, st.Level)
	}
	return l
}

func ip(s string) netip.Addr {
	if s == "" {
		return netip.Addr{}
	}
	return netip.MustParseAddr(s)
}

func row(at time.Duration, source, typ string) Row {
	return Row{FirstAt: t0.Add(at), At: t0.Add(at), SourceID: source, Count: 1, Event: signature.Event{Type: typ}}
}

func account(r Row, a string) Row {
	r.Account, r.Who = a, signature.NormAccount(a)
	return r
}

// accepted is a sign-in that was let in, refused the number of wrong passwords of its address before it.
func accepted(at time.Duration, source, class, who, from string, before int) Row {
	r := account(row(at, source, signature.EventSignin), who)
	r.OK, r.Class, r.From = true, class, ip(from)
	r.RefusedAddr, r.RefusedWho, r.RefusedAddrDay = before, before, before
	if before > 0 && who != "" {
		r.Tried = []string{r.Who}
	}
	return r
}

func refused(at time.Duration, source, class, who, from string, n int) Row {
	r := account(row(at, source, signature.EventSignin), who)
	r.Class, r.From, r.Count = class, ip(from), n
	if who != "" {
		r.Tried = []string{who}
	}
	return r
}

func change(at time.Duration, source, typ, who, from, object string) Row {
	r := account(row(at, source, typ), who)
	r.From, r.Object = ip(from), object
	return r
}

func mins(n int) time.Duration { return time.Duration(n) * time.Minute }
func hour(n int) time.Duration { return time.Duration(n) * time.Hour }
func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }
