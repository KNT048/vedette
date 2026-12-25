package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/logs/story"
)

// storyPubs keeps the stories that were relayed; fail makes the next relays fail, and before runs ahead of each.
type storyPubs struct {
	mu     sync.Mutex
	got    []StoryEvent
	fail   int
	before func()
}

func (p *storyPubs) Relay(_ context.Context, evs ...events.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.before != nil {
		p.before()
	}
	if p.fail > 0 {
		p.fail--
		return errors.New("the main database is busy")
	}
	for _, e := range evs {
		if v, ok := e.Data.(StoryEvent); ok {
			p.got = append(p.got, v)
		}
	}
	return nil
}

// ids are the stories that were told, each once.
func (p *storyPubs) ids() []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range p.got {
		if !seen[v.Story] {
			seen[v.Story], out = true, append(out, v.Story)
		}
	}
	return out
}

func (p *storyPubs) last(t *testing.T) StoryEvent {
	t.Helper()
	if len(p.got) == 0 {
		t.Fatal("no story was told")
	}
	return p.got[len(p.got)-1]
}

const outsider = "203.0.113.50"

func fortiHead(logid string) string {
	return `<189>date=2026-12-10 time=01:01:20 devname="FG-A" devid="FG80FTK22091472" logid="` + logid + `" type="event" subtype="system" level="notice" vd="root" `
}

func fortiSignin(user, ip string, ok bool) string {
	logid, desc, status := "0100032002", "Admin login failed", "failed"
	if ok {
		logid, desc, status = "0100032001", "Admin login successful", "success"
	}
	return fortiHead(logid) + fmt.Sprintf(`logdesc=%q user=%q ui="https(%s)" srcip=%s action="login" status=%q msg=%q`, desc, user, ip, ip, status, desc)
}

func fortiNewAdmin(user, ip, object string) string {
	return fortiHead("0100044547") + fmt.Sprintf(`logdesc="Object attribute configured" user=%q ui="GUI(%s)" action="Add" cfgtid=1 cfgpath="system.admin" cfgobj=%q cfgattr="accprofile[super_admin] password[*]" msg="Add system.admin %s"`,
		user, ip, object, object)
}

// breakIn is six wrong passwords and then the right one, from the internet, in one go: the sign-in page story opens too.
func breakIn(ip string) []string {
	var out []string
	for range 6 {
		out = append(out, fortiSignin("admin", ip, false))
	}
	return append(out, fortiSignin("admin", ip, true))
}

// guessedIn is a guesser who takes his time: six wrong passwords, six minutes apart, and then the right one. No burst, so the
// only story is that of the person who got in.
func (e *env) guessedIn(src Source, ip string) {
	e.t.Helper()
	for range 6 {
		e.ingest(src, fortiSignin("admin", ip, false))
		e.advance(6 * time.Minute)
	}
	e.ingest(src, fortiSignin("admin", ip, true))
}

func storyEnv(t *testing.T) (*env, Source, *storyPubs) {
	t.Helper()
	e := newEnv(t)
	p := &storyPubs{}
	e.svc.cfg.Events = p
	return e, e.add("FW-HQ", "192.168.10.1"), p
}

func (e *env) storyStep() {
	e.t.Helper()
	if _, err := e.svc.storyPass(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

// addKind declares a source of another kind.
func (e *env) addKind(kind, name, ip string) Source {
	e.t.Helper()
	s, err := e.svc.AddSource(e.t.Context(), "admin@acme.example", Input{Kind: kind, Name: name, SenderIP: ip, Proto: "udp", Port: 514})
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// restarted is the same box after its process stopped: a new service on the same databases.
func (e *env) restarted(p Publisher) *env {
	e.t.Helper()
	cfg := e.svc.cfg
	cfg.Events = p
	svc, err := NewService(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return &env{t: e.t, cfg: e.cfg, vol: e.vol, clock: e.clock, svc: svc}
}

// A break-in is one story: it is told with its steps and the cursor stands behind the rows it was made of.
func TestStories_ABreakInIsOneStory(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.guessedIn(src, outsider)
	e.storyStep()
	e.ingest(src, fortiNewAdmin("admin", outsider, "support2"))
	e.storyStep()
	if ids := p.ids(); len(ids) != 1 {
		t.Fatalf("stories told: %v", ids)
	}
	ev := p.last(t)
	if ev.Level != "critical" || ev.Kind != story.KindActor || ev.Address != outsider || ev.Question != nil || len(ev.Steps) < 3 {
		t.Fatalf("story = %+v", ev)
	}
	if ev.Link != "/logs?view=activity&story="+ev.Story || len(ev.Devices) != 1 || ev.Devices[0].ID != "a-fw" || ev.Steps[0].Source != "FW-HQ" || ev.Steps[0].Line == "" {
		t.Fatalf("story = %+v", ev)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE seq > (SELECT cursor FROM logs_sec_state)`); n != 0 {
		t.Fatalf("%d rows behind the cursor", n)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE story = ?`, ev.Story); n < 3 {
		t.Fatalf("%d rows marked with the story", n)
	}
	told := len(p.got)
	e.storyStep() // nothing new: nothing is told again
	if len(p.got) != told {
		t.Fatalf("an idle pass told %d more", len(p.got)-told)
	}
}

// A pass that stops at any point loses no story and doubles none: the relay fails, the save fails, the process starts again.
func TestStories_AStoppedPassLosesAndDoublesNothing(t *testing.T) {
	t.Parallel()
	for name, stop := range map[string]func(e *env, p *storyPubs) *env{
		"the relay fails": func(e *env, p *storyPubs) *env {
			p.fail = 1
			if _, err := e.svc.storyPass(t.Context()); err == nil {
				t.Fatal("no error")
			}
			return e
		},
		"the save fails after the relay": func(e *env, p *storyPubs) *env {
			p.before = func() { e.volumeSQL(`CREATE TRIGGER stop BEFORE UPDATE OF cursor ON logs_sec_state BEGIN SELECT RAISE(ABORT, 'disk'); END`) }
			if _, err := e.svc.storyPass(t.Context()); err == nil {
				t.Fatal("no error")
			}
			p.before = nil
			e.volumeSQL(`DROP TRIGGER stop`)
			return e
		},
		"the process starts again": func(e *env, p *storyPubs) *env { return e.restarted(p) },
	} {
		t.Run(name, func(t *testing.T) {
			e, src, p := storyEnv(t)
			e.guessedIn(src, outsider)
			e.storyStep()
			first := p.last(t).Story
			e.ingest(src, fortiNewAdmin("admin", outsider, "support2"))
			e = stop(e, p)
			e.storyStep()
			if ids := p.ids(); len(ids) != 1 || ids[0] != first {
				t.Fatalf("stories told: %v, want %s only", ids, first)
			}
			if ev := p.last(t); ev.Level != "critical" || !strings.Contains(fmt.Sprint(ev.Steps), "support2") {
				t.Fatalf("the new administrator is lost: %+v", ev)
			}
			if n := count(t, e.vol, `SELECT count(*) FROM logs_story`); n != 1 {
				t.Fatalf("%d stories stored", n)
			}
		})
	}
}

func (e *env) volumeSQL(q string, args ...any) {
	e.t.Helper()
	if err := e.vol.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), q, args...)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// However long the main database is busy, nothing is passed over and everything is told once it is back.
func TestStories_ABusyMainDatabaseDelaysAndLosesNothing(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.guessedIn(src, outsider)
	p.fail = 100
	for range 100 {
		if _, err := e.svc.storyPass(t.Context()); err == nil {
			t.Fatal("no error")
		}
		e.advance(6 * time.Second)
	}
	e.storyStep()
	if ids := p.ids(); len(ids) != 1 || p.last(t).Level != "high" && p.last(t).Level != "critical" || e.svc.stories.passed != 0 {
		t.Fatalf("told %v, passed %d", ids, e.svc.stories.passed)
	}
}

// What was read while the module was off changes the state and tells nothing.
func TestStories_OldRowsAreKeptAndNotTold(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.guessedIn(src, outsider)
	e.advance(48 * time.Hour)
	e.storyStep()
	if len(p.got) != 0 || count(t, e.vol, `SELECT count(*) FROM logs_story`) != 1 {
		t.Fatalf("told %d, stored %d", len(p.got), count(t, e.vol, `SELECT count(*) FROM logs_story`))
	}
	e.ingest(src, fortiSignin("admin", "198.51.100.7", true))
	e.storyStep()
	for _, v := range p.got {
		if v.Address == outsider {
			t.Fatalf("the old story was told: %+v", v)
		}
	}
}

// A fact that cannot be looked up makes the pass wait; the row is not counted as one the rules cannot take.
func TestStories_AFailedLookupWaits(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	broken := true
	e.svc.cfg.Facts = func(context.Context) (Facts, error) {
		if broken {
			return Facts{}, errors.New("inventory is busy")
		}
		return Facts{}, nil
	}
	e.guessedIn(src, outsider)
	for range 5 {
		if _, err := e.svc.storyPass(t.Context()); err == nil {
			t.Fatal("no error")
		}
	}
	broken = false
	e.storyStep()
	if len(p.ids()) != 1 || e.svc.stories.passed != 0 {
		t.Fatalf("told %v, passed %d", p.ids(), e.svc.stories.passed)
	}
}

// A row the rules panic on three times is passed, and the rows behind it are read.
func TestStories_ARowTheRulesCannotTakeIsPassedAfterThreeTries(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	bad := true
	e.svc.cfg.Facts = func(context.Context) (Facts, error) {
		if bad {
			panic("a fault of the rules")
		}
		return Facts{}, nil
	}
	e.ingest(src, fortiSignin("admin", outsider, true))
	for range stepTries {
		if _, err := e.svc.storyPass(t.Context()); err == nil {
			t.Fatal("no error")
		}
	}
	bad = false
	e.guessedIn(src, "198.51.100.9")
	e.storyStep()
	if e.svc.stories.passed != 1 || len(p.ids()) != 1 || p.last(t).Address != "198.51.100.9" {
		t.Fatalf("passed %d, told %+v", e.svc.stories.passed, p.got)
	}
}

// Only so many new medium stories are told in a day; a critical one is never held, and a held one is told once it rises.
func TestStories_MediumStoriesAreLimitedADay(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.svc.mediumCap = 1
	e.ingest(src, fortiSignin("admin", "203.0.113.11", true), fortiSignin("boss", "198.51.100.12", true))
	e.storyStep()
	if len(p.ids()) != 1 || p.last(t).Level != "medium" {
		t.Fatalf("told %+v", p.got)
	}
	if n := count(t, e.vol, `SELECT medium_count FROM logs_sec_state`); n != 2 {
		t.Fatalf("medium stories of the day = %d", n)
	}
	e = e.restarted(p)
	e.ingest(src, fortiNewAdmin("boss", "198.51.100.12", "support2"))
	e.storyStep()
	if ids := p.ids(); len(ids) != 2 {
		t.Fatalf("the held story that rose: %v", ids)
	}
	e.advance(24 * time.Hour)
	e.ingest(src, fortiSignin("carol", "192.0.2.13", true))
	e.storyStep()
	if len(p.ids()) != 3 {
		t.Fatalf("a new day: %v", p.ids())
	}
}

// A source that has been read for as long as it takes to know what is usual gets one row that asks about it.
func TestStories_ALearnedSourceIsAskedAboutOnce(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.svc.learn = 48 * time.Hour
	e.ingest(src, fortiSignin("admin", outsider, true))
	e.storyStep()
	e.advance(49 * time.Hour)
	e.storyStep()
	e.storyStep()
	e = e.restarted(p)
	e.svc.learn = 48 * time.Hour
	e.storyStep()
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'learned'`); n != 1 {
		t.Fatalf("%d learned rows", n)
	}
	ev := p.last(t)
	if ev.Kind != story.KindLearned || ev.Question == nil || ev.Question.Kind != story.AskLearned || ev.Question.Source != "FW-HQ" {
		t.Fatalf("event = %+v", ev)
	}
}

// An answer is one row per incident and answer, what is to be remembered is written with it, and the loop applies it.
func TestStories_AnAnswerIsAppliedOnce(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.svc.learn = time.Minute
	e.ingest(src, fortiSignin("admin", outsider, true))
	e.storyStep()
	e.advance(2 * time.Minute)
	e.storyStep()
	asked := p.last(t)
	for _, v := range p.got {
		if v.Question != nil && v.Question.Kind == story.AskSignin {
			asked = v
		}
	}
	a := AnswerEvent{Incident: "in-1", Story: asked.Story, Answer: story.AnswerNo, By: "anna@acme.example",
		Question: StoryQuestion{Kind: story.AskSignin, Account: "admin", Address: outsider, SourceID: src.ID}}
	for range 2 {
		if err := e.svc.answered(t.Context(), events.Event{Name: EventIncidentAnswered, Data: a}); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'answer'`); n != 1 {
		t.Fatalf("%d answer rows", n)
	}
	e.storyStep()
	if ev := p.last(t); ev.Story != asked.Story || ev.Level != "critical" || ev.Question != nil {
		t.Fatalf("after no: %+v", ev)
	}
	a.Incident, a.Answer, a.Remember = "in-2", story.AnswerYes, "address"
	if err := e.svc.answered(t.Context(), events.Event{Name: EventIncidentAnswered, Data: a}); err != nil {
		t.Fatal(err)
	}
	known, err := e.svc.isKnown(t.Context(), knownSignin, src.ID, "admin", netip.MustParseAddr(outsider))
	if err != nil || !known {
		t.Fatalf("remembered = %v, %v", known, err)
	}
}

// A new logs.db next to incidents of an old one has nothing to say: no story is made up and nothing is told.
func TestStories_AnEmptyVolumeTellsNothing(t *testing.T) {
	t.Parallel()
	e, _, p := storyEnv(t)
	e.storyStep()
	e.storyStep()
	if len(p.got) != 0 {
		t.Fatalf("told %+v", p.got)
	}
}

// What the box knows about an address: its own, shared ones and the computers that talk to every other.
func TestStories_TheWorldKnowsTheBoxesAndServers(t *testing.T) {
	t.Parallel()
	e, _, _ := storyEnv(t)
	e.svc.cfg.Facts = func(context.Context) (Facts, error) {
		return Facts{
			Devices: []Host{{ID: "dc", Name: "SRV01", Kind: "domain_controller", IP: "192.168.10.5"}, {ID: "mon", Name: "Zabbix", Kind: "server", IP: "192.168.10.6"},
				{ID: "rt", Name: "Branch", Kind: "router", IP: "192.168.20.254"}, {ID: "pc", Name: "PC-Anna", Kind: "pc", IP: "192.168.10.20"}},
			Gateways: []netip.Addr{netip.MustParseAddr("192.168.30.254")}, Own: []netip.Addr{netip.MustParseAddr("192.168.10.2")},
			Public: []netip.Addr{netip.MustParseAddr("198.51.100.80")}, LANs: []netip.Prefix{netip.MustParsePrefix("2001:db8:10::/48")},
		}, nil
	}
	w := e.svc.newWorld(t.Context(), e.svc.ts())
	if err := w.learnSources(); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr
	if !w.Server(a("192.168.10.5")) || !w.Server(a("192.168.10.6")) || w.Server(a("192.168.10.20")) {
		t.Error("servers")
	}
	for _, ip := range []string{"192.168.30.254", "192.168.20.254", "198.51.100.80", "192.168.10.1"} {
		if !w.Shared(a(ip)) {
			t.Errorf("%s is shared", ip)
		}
	}
	if w.Shared(a("192.168.10.20")) || !w.Own(a("192.168.10.2")) {
		t.Error("shared or own")
	}
	if !w.Public(a(outsider)) || !w.Public(a("2001:db8:99::1")) || w.Public(a("2001:db8:10::1")) || w.Public(a("10.0.0.1")) {
		t.Error("public")
	}
	if w.Name(a("192.168.10.20")) != "PC-Anna" || w.Name(a("192.168.10.99")) != "192.168.10.99" || w.err != nil {
		t.Errorf("names, err %v", w.err)
	}
}
