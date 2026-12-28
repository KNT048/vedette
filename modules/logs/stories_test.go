package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/logs/signature"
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
			p.before = func() {
				e.volumeSQL(`CREATE TRIGGER stop BEFORE UPDATE OF cursor ON logs_sec_state BEGIN SELECT RAISE(ABORT, 'disk'); END`)
			}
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
	if v, err := e.svc.Activity(t.Context(), ActivityQuery{Window: "24h"}); err != nil || v.Held != 1 {
		t.Fatalf("held today = %d, %v: a story nobody is told of is said on the page", v.Held, err)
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

// Only a story that was told is an incident a row of the diary can link to, also once the story is gone.
func TestStories_OnlyToldStoriesAreLinked(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.svc.mediumCap = 1
	e.ingest(src, fortiSignin("admin", "203.0.113.11", true), fortiSignin("boss", "198.51.100.12", true))
	e.storyStep()
	linked := func() (out []string) {
		t.Helper()
		v, err := e.svc.Activity(t.Context(), ActivityQuery{Window: "7d"})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range v.Items {
			if it.Story != nil {
				out = append(out, *it.Story)
			}
		}
		return out
	}
	if got := linked(); len(got) != 1 || got[0] != p.ids()[0] {
		t.Fatalf("linked %v, told %v", got, p.ids())
	}
	e.advance(4 * 24 * time.Hour)
	if _, err := e.svc.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_story`); n != 0 {
		t.Fatalf("%d stories after their three days", n)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE story = ?`, p.ids()[0]); n == 0 {
		t.Fatal("the told story lost its mark")
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE story <> ''`); n != 1 {
		t.Fatalf("%d marks: a story nobody was told of keeps none", n)
	}
}

// "This was not us" leads to the incident from the row that was pointed at.
func TestStories_TheReportedRowCarriesTheIncident(t *testing.T) {
	t.Parallel()
	e, src, p := storyEnv(t)
	e.ingest(src, fortiSignin("marta", "192.168.10.30", true))
	e.storyStep()
	v, err := e.svc.Activity(t.Context(), ActivityQuery{Window: "24h"})
	if err != nil || len(v.Items) != 1 || v.Items[0].Story != nil {
		t.Fatalf("%+v, %v", v.Items, err)
	}
	if err := e.svc.NotUs(t.Context(), "anna@acme.example", v.Items[0].ID); err != nil {
		t.Fatal(err)
	}
	e.storyStep()
	v, err = e.svc.Activity(t.Context(), ActivityQuery{Window: "24h", Type: "signin"})
	if err != nil || len(v.Items) != 1 || v.Items[0].Story == nil || *v.Items[0].Story != p.last(t).Story {
		t.Fatalf("%+v, %v", v.Items, err)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'signin' AND actor <> ''`); n != 1 {
		t.Fatal("the row lost whose it is")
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
	// the address can be pointed at: its step names the row of the diary that "This was not us" takes
	if len(ev.Steps) != 1 || ev.Steps[0].Activity == "" {
		t.Fatalf("steps = %+v", ev.Steps)
	}
	if err := e.svc.NotUs(t.Context(), "anna@acme.example", ev.Steps[0].Activity); err != nil {
		t.Fatal(err)
	}
	e.storyStep()
	if ev := p.last(t); ev.Kind != story.KindActor || ev.Level != "critical" {
		t.Fatalf("after pointing at the address: %+v", ev)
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

// What a person said is theirs is asked about again once they take it back, for one address and for an account known from anywhere.
func TestStories_ForgettingAsksAgain(t *testing.T) {
	t.Parallel()
	for _, remember := range []string{"address", "account"} {
		t.Run(remember, func(t *testing.T) {
			e, src, p := storyEnv(t)
			e.svc.learn = time.Minute
			e.ingest(src, fortiSignin("marta", "192.168.10.30", true)) // the source is read, and learned
			e.storyStep()
			e.advance(time.Hour)
			asks := func() (n int) {
				for _, v := range p.got {
					if v.Question != nil && v.Question.Kind == story.AskSignin {
						n++
					}
				}
				return n
			}
			signin := func() {
				e.ingest(src, fortiSignin("admin", outsider, true))
				e.storyStep()
				e.advance(3 * time.Minute)
				e.storyStep()
			}
			signin()
			if asks() == 0 {
				t.Fatalf("the first sign-in: %+v", p.got)
			}
			var asked StoryEvent
			for _, v := range p.got {
				if v.Question != nil && v.Question.Kind == story.AskSignin {
					asked = v
				}
			}
			if err := e.svc.answered(t.Context(), events.Event{Name: EventIncidentAnswered, Data: AnswerEvent{Incident: "in-1", Story: asked.Story, Answer: story.AnswerYes, Remember: remember, By: "anna@acme.example",
				Question: StoryQuestion{Kind: story.AskSignin, Account: "admin", Address: outsider, SourceID: src.ID}}}); err != nil {
				t.Fatal(err)
			}
			e.storyStep()
			e.advance(4 * 24 * time.Hour)
			p.got = nil
			for range 9 { // long enough to become usual by itself
				signin()
				e.advance(24 * time.Hour)
			}
			if asks() != 0 {
				t.Fatalf("remembered, and asked: %+v", p.got)
			}
			known, err := e.svc.Known(t.Context())
			if err != nil || len(known) != 1 {
				t.Fatalf("known = %+v, %v", known, err)
			}
			if err := e.svc.ForgetKnown(t.Context(), "anna@acme.example", known[0].ID); err != nil {
				t.Fatal(err)
			}
			e.storyStep()
			if len(p.got) != 0 {
				t.Fatalf("forgetting told of %+v", p.got)
			}
			if err := e.svc.ForgetKnown(t.Context(), "anna@acme.example", known[0].ID); err == nil {
				t.Error("forgotten twice")
			}
			e.advance(4 * 24 * time.Hour)
			signin()
			if asks() == 0 {
				t.Fatalf("not asked again: %+v", p.got)
			}
		})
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

// The SIEM gets a record when a story reaches a level, not at every change, and the incident of the story is not sent a second time.
func TestSiemRecordsAStoryAtEachNewLevel(t *testing.T) {
	e := newSiemEnv(t)
	bus := newTestBus(t, e.cfg)
	e.svc.Subscribe(bus)
	e.saveSiem(SiemInput{Enabled: true, Format: "syslog", Host: "192.168.10.50", Port: 514, Proto: "udp", Events: []string{"alerts"}})
	e.svc.siemRunning.Store(true)
	row, err := e.svc.loadSiem(t.Context(), e.cfg.Reader(), false)
	if err != nil {
		t.Fatal(err)
	}
	e.svc.siemCache.Store(&row)
	e.svc.siemQ.clear()
	publish(t, bus, EventStoryChanged, StoryEvent{Story: "st-1-a1", Kind: "actor", Level: "high", Rose: "high"})
	publish(t, bus, EventStoryChanged, StoryEvent{Story: "st-1-a1", Kind: "actor", Level: "high"})
	publish(t, bus, siemEventIncident, map[string]any{"id": "i-1", "kind": "access", "severity": "high"})
	publish(t, bus, EventStoryChanged, StoryEvent{Story: "st-1-a1", Kind: "actor", Level: "critical", Rose: "critical"})
	got, _ := e.svc.siemQ.peek(10)
	if len(got) != 2 || got[0].Name != "story.raised" || got[0].Fields[0].Val != "st-1-a1:high" || got[1].Severity != "critical" {
		t.Fatalf("records = %+v", got)
	}
}

// A hit that was stored and never announced, because the process stopped, is announced by the next one, once.
func TestIOCAHitNotAnnouncedBeforeAStopIsAnnouncedAfterIt(t *testing.T) {
	t.Parallel()
	e, src, _, _ := iocEnv(t)
	e.svc.cfg.Events = failingPublisher{} // and the process stops with the announcement in memory
	e.feedAll(src, []string{traffic(lanDevice, badIP)})
	if n := count(t, e.vol, `SELECT count(*) FROM logs_ioc_hits WHERE unannounced = 1`); n != 1 {
		t.Fatalf("%d hits wait", n)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'listed' AND from_ip = ?`, lanDevice); n != 1 {
		t.Fatalf("%d listed events", n)
	}
	p := &iocPubs{}
	next := e.restarted(p)
	next.svc.announceLeftover(t.Context())
	next.svc.announceLeftover(t.Context())
	if h, b := p.counts(); h != 1 || b != 1 {
		t.Fatalf("announced %d and %d", h, b)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_ioc_hits WHERE unannounced = 1`); n != 0 {
		t.Fatalf("%d hits still wait", n)
	}
}

// One computer that tries many others is noted at the fifteenth and at each new one, in a window of ten minutes.
func TestScanIsNotedFromTheFifteenthAddress(t *testing.T) {
	t.Parallel()
	var s scans
	conn := func(i int) signature.InsideConn {
		return signature.InsideConn{Src: netip.MustParseAddr("192.168.10.9"), Dst: netip.MustParseAddr("192.168.11." + strconv.Itoa(i))}
	}
	for i := 1; i < scanTargets; i++ {
		if n := s.note(conn(i), t0); n != 0 {
			t.Fatalf("at %d: %d", i, n)
		}
	}
	if n := s.note(conn(1), t0); n != 0 {
		t.Fatalf("an address again: %d", n)
	}
	if n := s.note(conn(scanTargets), t0); n != scanTargets {
		t.Fatalf("at the fifteenth: %d", n)
	}
	for i := range 100 {
		s.note(conn(100+i), t0)
	}
	if n := len(s.srcs[netip.MustParseAddr("192.168.10.9")]); n != maxScanDsts {
		t.Fatalf("%d destinations kept", n)
	}
	if n := s.note(conn(250), t0.Add(scanWindow+time.Minute)); n != 0 {
		t.Fatalf("after the window: %d", n)
	}
}

// A full table forgets the source with the fewest destinations.
func TestScanTableFullDropsTheQuietest(t *testing.T) {
	t.Parallel()
	var s scans
	busy := netip.MustParseAddr("10.9.9.9")
	for i := range 3 {
		s.note(signature.InsideConn{Src: busy, Dst: netip.AddrFrom4([4]byte{192, 168, 1, byte(i + 1)})}, t0)
	}
	for i := range maxScanSrcs + 10 {
		s.note(signature.InsideConn{Src: netip.AddrFrom4([4]byte{10, 1, byte(i / 256), byte(i)}), Dst: busy}, t0)
	}
	if len(s.srcs) != maxScanSrcs || len(s.srcs[busy]) != 3 {
		t.Fatalf("%d sources, busy has %d", len(s.srcs), len(s.srcs[busy]))
	}
}

// A source whose changes are read opens no event for a new kind of message: the digest has it, the stories say what matters.
func TestDetectLeavesReadSourcesToTheStories(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := &pubs{}
	e.svc.cfg.Events = p
	src := e.warmSource("fortigate", "192.168.10.1")
	e.feed(src, fw(3389, "192.168.10.1"), 4)
	e.detect()
	if len(p.events()) != 0 || len(e.digest().New) != 1 {
		t.Fatalf("events %+v", p.events())
	}
}

// A loop that cannot go on ends its run with the error, so that the system log can tell of it, instead of trying for ever unseen.
func TestStories_AFailureThatLastsEndsTheRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, src, _ := storyEnv(t)
		e.svc.cfg.Facts = func(context.Context) (Facts, error) { return Facts{}, errors.New("inventory is gone") }
		e.guessedIn(src, outsider)
		start := time.Now()
		err := e.svc.runStories(t.Context())
		if took := time.Since(start); err == nil || !strings.Contains(err.Error(), "inventory is gone") || took < time.Minute || took > 5*time.Minute {
			t.Fatalf("after %v: %v", took, err)
		}
	})
}

// The loop keeps up: a backlog of two thousand stored events is read in full passes, one straight after the other.
func TestStories_AFullPassAsksForTheNextAtOnce(t *testing.T) {
	t.Parallel()
	e, src, _ := storyEnv(t)
	var texts []string
	for i := range MaxBatch {
		texts = append(texts, fortiNewAdmin("admin", "192.168.10.40", "a"+letters(i)))
	}
	e.ingest(src, texts...)
	e.ingest(src, texts[:10]...)
	more, err := e.svc.storyPass(t.Context())
	if err != nil || !more {
		t.Fatalf("more = %v, %v", more, err)
	}
	if more, err = e.svc.storyPass(t.Context()); err != nil || more {
		t.Fatalf("more = %v, %v", more, err)
	}
}

// How far the loop falls behind under a flood: a thousand events a second for a minute, from many addresses and accounts.
func TestMeasureStoryLag(t *testing.T) {
	t.Parallel()
	if os.Getenv("VEDETTE_MEASURE") == "" {
		t.Skip("set VEDETTE_MEASURE=1 to measure")
	}
	e, src, _ := storyEnv(t)
	var ingest, passes, worst time.Duration
	for second := range 60 {
		var texts []string
		for i := range 1000 {
			n := second*1000 + i
			texts = append(texts, fortiSignin("u"+letters(n%200), fmt.Sprintf("203.%d.%d.%d", n%7, n%251, n%97+1), n%10 == 0))
		}
		start := time.Now()
		e.ingest(src, texts[:500]...)
		e.ingest(src, texts[500:]...)
		ingest += time.Since(start)
		start = time.Now()
		for more := true; more; {
			var err error
			if more, err = e.svc.storyPass(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		took := time.Since(start)
		passes, worst = passes+took, max(worst, took)
		e.advance(time.Second)
	}
	t.Logf("60,000 events: ingest %v, passes %v, the longest catch-up %v, %d stored rows, %d stories", ingest, passes, worst,
		count(t, e.vol, `SELECT count(*) FROM logs_sec_events`), count(t, e.vol, `SELECT count(*) FROM logs_story`))
}
