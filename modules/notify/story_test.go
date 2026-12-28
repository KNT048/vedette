package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/notify"
)

// storyAt is a logs.story.changed as modules/logs documents it (storyevent.go): notify reads the field names only.
type storyAt struct {
	e      *env
	fields map[string]any
}

// ts is the clock's time, as the logs write times.
func (e *env) ts() string {
	return e.clock.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// step is one step of a story, at the clock's time.
func (e *env) step(key, typ, level, text string) map[string]any {
	return map[string]any{"key": key, "at": e.ts(), "n": 1, "type": typ, "level": level, "text": text,
		"account": "admin", "address": "203.0.113.7", "source_id": "src-1", "source": "fw-edge", "line": "l1"}
}

func signinQuestion() map[string]any {
	return map[string]any{"kind": "signin", "account": "admin", "address": "203.0.113.7", "source_id": "src-1", "source": "fw-edge", "class": "admin"}
}

// story is the state of the story st-1 at rev, at level, with these steps.
func (e *env) story(rev int, level string, steps ...map[string]any) *storyAt {
	return &storyAt{e, map[string]any{"story": "st-1", "rev": rev, "kind": "actor", "level": level, "title": "admin signed in to fw-edge from 203.0.113.7",
		"what": "An administrator signed in from the internet.", "action": "Check that it was you.", "account": "admin", "address": "203.0.113.7",
		"link": "/logs?view=activity&story=st-1", "first": e.ts(), "last": e.ts(), "weighty": e.ts(),
		"devices": []map[string]any{{"id": "d1", "name": "fw-edge"}}, "steps": steps}}
}

func (s *storyAt) with(k string, v any) *storyAt { s.fields[k] = v; return s }

func (s *storyAt) publish() {
	s.e.t.Helper()
	if err := s.e.bus.Publish(s.e.ctx(), events.Event{Name: notify.EventLogStory, Data: s.fields}); err != nil {
		s.e.t.Fatal(err)
	}
}

// access is the one incident of the list.
func (e *env) access() notify.Incident { return e.only() }

func (e *env) full(id string) notify.IncidentDetail {
	e.t.Helper()
	d, err := e.svc.IncidentDetail(e.ctx(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

// textOf is the text of a Telegram call's body.
func textOf(body string) string {
	var m struct {
		Text string `json:"text"`
	}
	if json.Unmarshal([]byte(body), &m) == nil && m.Text != "" {
		return m.Text
	}
	return body
}

// stepsOf are the step lines of a message.
func stepsOf(body string) (out []string) {
	for _, l := range strings.Split(textOf(body), "\n") {
		if r, ok := strings.CutPrefix(l, "- "); ok && !strings.HasPrefix(r, "and ") {
			out = append(out, r)
		}
	}
	return out
}

func TestAStoryOpensOneIncidentAndOneReadableMessage(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	e.defaultTriggers()
	e.story(10, "high", e.step("k1", "signin", "medium", "admin signed in to fw-edge from 203.0.113.7"),
		e.step("k2", "account_added", "high", "admin added the account support2")).publish()
	i := e.access()
	if i.Kind != notify.IncidentAccess || i.Severity != notify.High || *i.Account != "admin" || *i.Address != "203.0.113.7" || i.Rev != 10 || i.StepsTotal != 2 || len(i.Devices) != 1 {
		t.Fatalf("incident %+v", i)
	}
	d := e.full(i.ID)
	if len(d.Steps) != 2 || d.Steps[1].Level != notify.High || *d.Steps[1].Line != "l1" || d.StepsLeftOut != 0 {
		t.Fatalf("steps %+v left out %d", d.Steps, d.StepsLeftOut)
	}
	seen := 0
	got := e.told(&seen)
	wantMessages(t, got, 1, "admin signed in to fw-edge", "10:00 admin added the account support2", "Check that it was you.", "/incidents/"+i.ID)
	if text := textOf(got[0]); strings.Contains(text, "from the internet.") || len(stepsOf(got[0])) != 2 || strings.Index(text, "support2") > strings.Index(text, "What to do first") {
		t.Fatalf("a message is title, steps, what to do, link:\n%s", text)
	}
	if d = e.full(i.ID); len(d.Previews) != 1 || !strings.Contains(d.Previews[0].Text, "support2") {
		t.Fatalf("preview %+v", d.Previews)
	}
}

// In the list of a learned source each address carries the diary row a person can say "This was not us" about; other steps carry none.
func TestAnAddressOfALearnedSourceCarriesItsDiaryRow(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	one := e.step("p0", "signin", "medium", "anna signed in from 203.0.113.7")
	one["activity"] = "41"
	e.story(10, "medium", one, e.step("p1", "signin", "medium", "bob signed in from 203.0.113.8")).with("question", map[string]any{"kind": "learned", "source_id": "src-1", "source": "fw-edge"}).publish()
	d := e.full(e.access().ID)
	if len(d.Steps) != 2 || d.Steps[0].Activity == nil || *d.Steps[0].Activity != "41" || d.Steps[1].Activity != nil {
		t.Fatalf("steps %+v", d.Steps)
	}
}

func TestTheSameStateAgainAndAnOlderOneChangeNothing(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	first := e.story(10, "high", e.step("k1", "account_added", "high", "admin added support2"))
	first.publish()
	first.publish()
	e.story(9, "critical", e.step("k0", "logging_off", "critical", "an older state")).publish()
	i := e.access()
	if i.Severity != notify.High || i.Rev != 10 || i.StepsTotal != 1 {
		t.Fatalf("incident %+v", i)
	}
	seen := 0
	wantMessages(t, e.told(&seen), 1)
}

func TestARiseIsToldOnceAndAnAcknowledgedIncidentIsNewAgain(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	e.story(10, "high", e.step("k1", "account_added", "high", "admin added support2")).publish()
	seen := 0
	wantMessages(t, e.told(&seen), 1)
	e.handle(e.access().ID, notify.StatusAcknowledged)
	e.clock.Add(time.Minute)
	up := e.story(11, "critical", e.step("k2", "config_exported", "critical", "admin downloaded the settings")).with("title", "admin took over fw-edge")
	up.publish()
	up.publish()
	e.story(12, "critical", e.step("k2", "config_exported", "critical", "admin downloaded the settings")).with("title", "admin took over fw-edge").publish()
	i := e.access()
	if i.Severity != notify.Critical || i.Status != notify.StatusNew || i.Title != "admin took over fw-edge" {
		t.Fatalf("incident %+v", i)
	}
	wantMessages(t, e.told(&seen), 1, "Critical: admin took over fw-edge", "downloaded the settings")
}

func TestALowerLevelNeverReplacesTheWords(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "critical", e.step("k1", "logging_off", "critical", "admin cleared the log")).with("title", "the critical words").publish()
	e.story(11, "medium", e.step("k2", "settings_changed", "medium", "admin changed a setting")).with("title", "the medium words").publish()
	if i := e.access(); i.Severity != notify.Critical || i.Title != "the critical words" || i.Rev != 11 || i.StepsTotal != 2 {
		t.Fatalf("incident %+v", i)
	}
}

func TestAfterAResolveOnlyANewWeightyStepOpensAnotherIncidentWithItsOwnWords(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	old := e.step("k1", "logging_off", "critical", "admin cleared the log")
	e.story(10, "critical", old).with("question", signinQuestion()).publish()
	first := e.access()
	if _, err := e.svc.AnswerIncident(e.ctx(), "it@acme.example", first.ID, notify.AnswerNo, "", 10); err != nil {
		t.Fatal(err)
	}
	seen := 0
	e.told(&seen)
	e.clock.Add(time.Hour)
	e.handle(first.ID, notify.StatusResolved)
	e.clock.Add(time.Hour)
	// the same story goes on with a harmless line: the last weighty step is before the resolve
	harmless := e.story(11, "critical", old, e.step("k2", "signout", "", "admin signed out")).with("weighty", first.LastSeen).with("question", signinQuestion())
	harmless.publish()
	if l := e.incidents(); len(l) != 1 {
		t.Fatalf("a harmless step opened an incident: %+v", l)
	}
	later := e.step("k3", "settings_changed", "medium", "admin changed the DNS server")
	e.story(12, "critical", old, later).with("question", signinQuestion()).publish()
	l := e.incidents()
	if len(l) != 2 {
		t.Fatalf("%d incidents, want 2", len(l))
	}
	n := l[0]
	if n.ID == first.ID {
		n = l[1]
	}
	if n.Severity != notify.Medium || n.Title != "admin changed the DNS server" || n.Question != nil {
		t.Fatalf("new incident %s %q %+v", n.Severity, n.Title, n.Question)
	}
	got := e.told(&seen)
	wantMessages(t, got, 1, "DNS server")
	if s := stepsOf(got[0]); len(s) != 1 {
		t.Fatalf("an old step was told again: %q", s)
	}
}

func TestAStoryToldOnceNeverOpensAgain(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "medium", e.step("k1", "signin", "medium", "wrong passwords from the internet")).with("once", true).publish()
	e.handle(e.access().ID, notify.StatusResolved)
	e.clock.Add(time.Hour)
	e.story(11, "high", e.step("k2", "signin", "high", "more of them")).with("once", true).publish()
	if i := e.access(); i.Status != notify.StatusResolved {
		t.Fatalf("incident %+v", i)
	}
}

func TestAProducerIsNeverRefusedForLongTexts(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	long := strings.Repeat("é", 2000)
	var devs []map[string]any
	for i := range 20 {
		devs = append(devs, map[string]any{"id": fmt.Sprint("d", i), "name": long})
	}
	e.story(10, "high", e.step("k1", "signin", "high", long)).with("title", long).with("what", long).with("action", long).with("account", long).
		with("address", long).with("devices", devs).with("more_devices", 40).with("more_steps", 7).publish()
	i := e.access()
	if len([]rune(i.Title)) != 200 || len([]rune(*i.Account)) != 64 || len(i.Devices) != 20 || i.MoreDevices != 40 || i.StepsTotal != 8 {
		t.Fatalf("title %d account %d devices %d more %d steps %d", len([]rune(i.Title)), len([]rune(*i.Account)), len(i.Devices), i.MoreDevices, i.StepsTotal)
	}
	if d := e.full(i.ID); d.StepsLeftOut != 7 || len([]rune(d.Steps[0].Text)) != 400 {
		t.Fatalf("left out %d, text %d", d.StepsLeftOut, len([]rune(d.Steps[0].Text)))
	}
}

func TestAnIncidentKeepsAtMostTwoHundredStepsAndTheSeriousOnes(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(1, "high", e.step("serious", "account_added", "high", "admin added support2")).publish()
	for r := range 6 {
		var steps []map[string]any
		for i := range 40 {
			e.clock.Add(time.Second)
			steps = append(steps, e.step(fmt.Sprintf("k%d-%d", r, i), "signout", "", "admin signed out"))
		}
		e.story(2+r, "high", steps...).publish()
	}
	d := e.full(e.access().ID)
	if len(d.Steps) != 200 || d.Steps[0].Key != "serious" || d.Incident.StepsTotal != 200+d.StepsLeftOut || d.StepsLeftOut == 0 {
		t.Fatalf("%d steps, first %s, left out %d", len(d.Steps), d.Steps[0].Key, d.StepsLeftOut)
	}
}

func (e *env) incidents() []notify.Incident {
	e.t.Helper()
	l, err := e.svc.Incidents(e.ctx())
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func TestAQuestionIsAskedOnChannelsThatOnlyTakeHighButNotWhenTheTriggerIsOff(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.High)
	e.defaultTriggers()
	e.story(10, "medium", e.step("k1", "signin", "medium", "admin signed in from 203.0.113.7")).with("question", signinQuestion()).publish()
	seen := 0
	wantMessages(t, e.told(&seen), 1, "Was this you or your IT provider (admin from 203.0.113.7)?", "signed in from")

	if _, err := e.svc.SaveTriggers(e.ctx(), "admin@acme.example", []notify.Trigger{{ID: "access", On: false, Min: notify.High}}, nil); err != nil {
		t.Fatal(err)
	}
	e.story(20, "medium", e.step("k9", "signin", "medium", "root signed in")).with("story", "st-2").with("question", signinQuestion()).publish()
	wantMessages(t, e.told(&seen), 0)
}

func TestAQuestionThatAppearsOnAnOpenIncidentIsSentOnce(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.High)
	e.defaultTriggers()
	step := e.step("k1", "signin", "medium", "admin signed in from 203.0.113.7")
	e.story(10, "medium", step).publish()
	seen := 0
	wantMessages(t, e.told(&seen), 0)
	e.story(11, "medium", step).with("question", signinQuestion()).publish()
	e.story(12, "medium", step).with("question", signinQuestion()).publish()
	wantMessages(t, e.told(&seen), 1, "Was this you")
	if q := e.access().Question; q == nil || q.Kind != "signin" || *q.Class != "admin" || q.Answer != nil {
		t.Fatalf("question %+v", q)
	}
}

func (e *env) answered() *[]map[string]any {
	var got []map[string]any
	e.bus.on([]string{notify.EventIncidentAnswered}, func(_ context.Context, ev events.Event) error {
		var m map[string]any
		if err := events.Decode(ev.Data, &m); err != nil {
			return err
		}
		got = append(got, m)
		return nil
	})
	return &got
}

func (e *env) answer(id, answer, remember string, rev int64) (notify.IncidentDetail, error) {
	d, err := e.svc.AnswerIncident(e.ctx(), "it@acme.example", id, answer, remember, rev)
	e.bus.idle()
	return d, err
}

func TestYesClosesAMediumSignInAndTellsTheLogsWhatToRemember(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	got := e.answered()
	e.story(10, "medium", e.step("k0", "signin", "medium", "admin signed in"), e.step("k1", "signout", "", "admin signed out")).with("question", signinQuestion()).publish()
	id := e.access().ID
	if q := e.access().Question; q.KeepsOpen != nil || !q.CanRemember {
		t.Fatalf("a yes closes it and can be remembered: %+v", q)
	}
	d, err := e.answer(id, notify.AnswerYes, "address", 10)
	if err != nil {
		t.Fatal(err)
	}
	if i := d.Incident; i.Status != notify.StatusResolved || *i.HandledBy != "it@acme.example" || *i.Question.Answer != "yes" || *i.Question.AnsweredBy != "it@acme.example" {
		t.Fatalf("incident %+v", i)
	}
	want := map[string]any{"incident": id, "story": "st-1", "answer": "yes", "remember": "address", "by": "it@acme.example", "at": (*got)[0]["at"],
		"question": map[string]any{"kind": "signin", "account": "admin", "address": "203.0.113.7", "source_id": "src-1", "source": "fw-edge", "class": "admin"}}
	if len(*got) != 1 || !reflect.DeepEqual((*got)[0], want) {
		t.Fatalf("told %v", *got)
	}
	_, err = e.answer(id, notify.AnswerNo, "", 10)
	wantCode(t, err, 409, "already_resolved")
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'notify.incident_answer'`); n != 1 {
		t.Fatalf("%d audit entries", n)
	}
}

// What a yes does is said on the question before anybody answers, and the answer does the same: it closes a medium incident with
// nothing else serious in it, and only what is not serious is remembered.
func TestAYesThatDoesNotCloseSaysWhichOfTheTwoReasons(t *testing.T) {
	for _, c := range []struct {
		name, level, asked, other string
		keeps                     string
		remembers                 bool
	}{
		{"high with other steps", "high", "signin", "medium", notify.KeptBySteps, false},
		{"medium with another step", "medium", "signin", "medium", notify.KeptBySteps, true},
		{"a serious sign-in and nothing else", "critical", "signin", "", notify.KeptBySeverity, false},
		{"a serious scan and nothing else", "high", "scan", "", notify.KeptBySeverity, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.svc.Subscribe(e.bus)
			got := e.answered()
			q := signinQuestion()
			q["kind"] = c.asked
			e.story(10, c.level, e.step("k0", c.asked, c.level, "admin signed in"), e.step("k1", "settings_changed", c.other, "admin changed DNS")).with("question", q).publish()
			check := func(i notify.Incident) {
				t.Helper()
				if i.Question.KeepsOpen == nil || *i.Question.KeepsOpen != c.keeps || i.Question.CanRemember != c.remembers {
					t.Fatalf("question %+v", i.Question)
				}
			}
			check(e.access())
			d, err := e.answer(e.access().ID, notify.AnswerYes, "account", 10)
			if err != nil {
				t.Fatal(err)
			}
			// the reason is the question's, not a sentence added to what happened
			if i := d.Incident; i.Status != notify.StatusNew || i.What != "An administrator signed in from the internet." {
				t.Fatalf("incident %s %q", i.Status, i.What)
			}
			check(d.Incident)
			// a later state never asks again
			e.story(11, c.level, e.step("k2", "settings_changed", c.other, "admin changed DNS again")).with("question", q).publish()
			if i := e.access(); *i.Question.Answer != "yes" {
				t.Fatalf("incident %+v", i.Question)
			}
			_, err = e.answer(e.access().ID, notify.AnswerYes, "", 11)
			wantCode(t, err, 409, "no_question")
			if len(*got) != 1 || c.remembers == ((*got)[0]["remember"] == nil) {
				t.Fatalf("remembered %v: %v", c.remembers, *got)
			}
		})
	}
}

func TestNoMakesItCriticalSaysWhatToDoAndSendsItsOwnMessage(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.High)
	e.defaultTriggers()
	got := e.answered()
	step := e.step("k1", "signin", "medium", "admin signed in from 203.0.113.7")
	e.story(10, "medium", step).with("question", signinQuestion()).publish()
	seen := 0
	e.told(&seen)
	id := e.access().ID
	e.handle(id, notify.StatusAcknowledged)
	if _, err := e.answer(id, notify.AnswerNo, "", 10); err != nil {
		t.Fatal(err)
	}
	i := e.access()
	if i.Severity != notify.Critical || i.Status != notify.StatusNew || !strings.Contains(i.Action, "Change the password of admin") || strings.Contains(i.What, "not you") {
		t.Fatalf("incident %+v", i)
	}
	wantMessages(t, e.told(&seen), 1, "Critical:", "Change the password of admin", "signed in from")
	// a state made before the logs heard of the answer never softens it
	e.story(11, "medium", step).with("title", "medium words").with("action", "medium action").with("question", signinQuestion()).publish()
	if i := e.access(); i.Severity != notify.Critical || i.Title == "medium words" || !strings.Contains(i.Action, "Change the password") || *i.Question.Answer != "no" {
		t.Fatalf("incident %+v", i)
	}
	if len(*got) != 1 || (*got)[0]["answer"] != "no" {
		t.Fatalf("told %v", *got)
	}
}

func TestUnsureOnlyMarksAndAQuestionHeldByQuietHoursIsNotSentAfterAnAnswer(t *testing.T) {
	for _, answer := range []string{notify.AnswerUnsure, notify.AnswerYes} {
		t.Run(answer, func(t *testing.T) {
			e := newEnv(t)
			e.svc.Subscribe(e.bus)
			e.telegram(notify.High)
			e.defaultTriggers()
			got := e.answered()
			e.quietNow()
			e.story(10, "medium", e.step("k1", "signin", "medium", "admin signed in")).with("question", signinQuestion()).publish()
			seen := 0
			wantMessages(t, e.told(&seen), 0)
			id := e.access().ID
			if _, err := e.answer(id, answer, "", 10); err != nil {
				t.Fatal(err)
			}
			e.clock.Add(12 * time.Hour)
			wantMessages(t, e.told(&seen), 0)
			if i := e.access(); *i.Question.Answer != answer || i.NotSent == nil {
				t.Fatalf("incident %+v", i)
			}
			if wantEvents := map[string]int{notify.AnswerUnsure: 0, notify.AnswerYes: 1}[answer]; len(*got) != wantEvents {
				t.Fatalf("told %v", *got)
			}
		})
	}
}

func TestAnAnswerToAnOlderStateIsRefusedWithTheIncidentOfNow(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "medium", e.step("k1", "signin", "medium", "admin signed in")).with("question", signinQuestion()).publish()
	e.story(11, "critical", e.step("k2", "backup_deleted", "critical", "admin deleted the backups")).with("question", signinQuestion()).publish()
	id := e.access().ID
	_, err := e.answer(id, notify.AnswerYes, "", 10)
	wantCode(t, err, 409, "changed")
	var a *apierr.Error
	if errors.As(err, &a); a.Extra["incident"].(notify.Incident).Rev != 11 {
		t.Fatalf("extra %+v", a.Extra)
	}
	if i := e.access(); i.Status != notify.StatusNew || i.Question.Answer != nil {
		t.Fatalf("incident %+v", i)
	}
}

func TestResolvingAnOpenQuestionTellsTheLogsAndDropsTheLaterMessages(t *testing.T) {
	for _, how := range []string{"one", "bulk"} {
		t.Run(how, func(t *testing.T) {
			e := newEnv(t)
			e.svc.Subscribe(e.bus)
			e.telegram(notify.Low)
			got := e.answered()
			e.quietNow()
			step := e.step("k1", "signin", "medium", "admin signed in")
			e.story(10, "medium", step).publish()
			e.story(11, "medium", step).with("question", signinQuestion()).publish()
			id := e.access().ID
			if how == "one" {
				e.handle(id, notify.StatusResolved)
			} else if _, err := e.svc.HandleIncidents(e.ctx(), "it@acme.example", []string{id}, notify.StatusResolved, ""); err != nil {
				t.Fatal(err)
			}
			e.bus.idle()
			if len(*got) != 1 || (*got)[0]["answer"] != "closed" || (*got)[0]["by"] != "it@acme.example" {
				t.Fatalf("told %v", *got)
			}
			if n := e.count(`SELECT count(*) FROM notify_pending WHERE notice_id LIKE '%-more-%' OR json_extract(notice, '$.asks')`); n != 0 {
				t.Fatalf("%d notices still wait", n)
			}
		})
	}
}

// The incident of a story that is closed is told to the logs whether or not it asked something, each time it is closed: what is done
// again afterwards is news.
func TestClosingAnAccessIncidentTellsTheLogs(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	got := e.answered()
	e.story(10, "high", e.step("k1", "access_opened", "high", "admin opened a port")).publish()
	id := e.access().ID
	e.handle(id, notify.StatusAcknowledged)
	e.bus.idle()
	if len(*got) != 0 {
		t.Fatalf("acknowledging told %v", *got)
	}
	e.handle(id, notify.StatusResolved)
	e.clock.Add(time.Hour)
	e.handle(id, notify.StatusNew)
	e.handle(id, notify.StatusResolved)
	e.bus.idle()
	if len(*got) != 2 || (*got)[0]["at"] == (*got)[1]["at"] {
		t.Fatalf("told %v", *got)
	}
	for _, m := range *got {
		if m["answer"] != "closed" || m["story"] == "" || m["incident"] != id || m["by"] != "it@acme.example" {
			t.Fatalf("told %v", m)
		}
	}
}

func TestOnlyAMediumAccessIncidentWithNothingToAnswerClosesByItself(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	got := e.answered()
	for k, c := range []struct {
		level string
		asks  bool
	}{{"medium", false}, {"medium", true}, {"high", false}, {"critical", false}} {
		s := e.story(10, c.level, e.step("k1", "signin", c.level, "signed in")).with("story", fmt.Sprint("st-", k))
		if c.asks {
			s.with("question", signinQuestion())
		}
		s.publish()
	}
	e.clock.Add(4 * 24 * time.Hour)
	e.autoClose()
	open := e.count(`SELECT count(*) FROM notify_incident WHERE status <> 'resolved'`)
	e.bus.idle()
	if open != 3 || len(*got) != 1 || (*got)[0]["story"] != "st-0" || (*got)[0]["answer"] != "closed" {
		t.Fatalf("%d open, told %v", open, *got)
	}
}

func TestTheIncidentOfAStoryIsFoundByTheStorysID(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "high", e.step("k1", "account_added", "high", "admin added support2")).publish()
	if d := e.full("st-1"); d.Incident.ID != e.access().ID {
		t.Fatalf("found %+v", d.Incident)
	}
}

// The AI is told what the box called that is no story of the logs, resolved or not: never a story, a low incident, one about the box
// itself or one of long ago.
func TestTheOtherIncidentsAreNoStoriesAndNothingAboutTheBox(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "high", e.step("k1", "account_added", "high", "admin added support2")).publish()
	var last string
	for _, in := range []notify.IncidentInput{
		{Kind: notify.IncidentUnknownDevice, Source: "nd", Target: "z", Severity: notify.Low, Title: "Quiet device"},
		{Kind: notify.IncidentBadAddress, Source: "pc", Target: "x", Severity: notify.High, Title: "PC connected to 198.51.100.9"},
		{Kind: notify.IncidentUnknownDevice, Source: "nd", Target: "y", Severity: notify.Medium, Title: "New device"},
	} {
		in.Link = "/x"
		id, _, err := e.svc.OpenIncident(e.ctx(), in)
		if err != nil {
			t.Fatal(err)
		}
		last = id
		e.clock.Add(time.Minute)
	}
	since := e.clock.Now().Add(-time.Hour)
	got, err := e.svc.OtherIncidents(e.ctx(), since, 10)
	if err != nil || len(got) != 2 || got[0].Title != "New device" || got[0].Severity != notify.Medium || got[1].Title != "PC connected to 198.51.100.9" ||
		!got[1].Open || got[1].First.IsZero() || got[1].Last.Before(got[1].First) {
		t.Fatalf("other incidents = %+v, %v", got, err)
	}
	e.handle(last, notify.StatusResolved)
	if got, err = e.svc.OtherIncidents(e.ctx(), since, 1); err != nil || len(got) != 1 || got[0].Title != "New device" || got[0].Open {
		t.Fatalf("a resolved incident is told as resolved: %+v, %v", got, err)
	}
	if got, err = e.svc.OtherIncidents(e.ctx(), e.clock.Now(), 10); err != nil || len(got) != 0 {
		t.Fatalf("older than asked: %+v, %v", got, err)
	}
}

func TestOpenAboutSaysWhetherADeviceOrAnAddressIsUnderAnOpenAlarm(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "high", e.step("k1", "account_added", "high", "admin added support2")).publish()
	e.story(10, "medium", e.step("k1", "signin", "medium", "signed in")).with("story", "st-2").with("devices", []map[string]any{{"id": "d2", "name": "nas"}}).publish()
	if _, _, err := e.svc.OpenIncident(e.ctx(), notify.IncidentInput{Kind: notify.IncidentBadAddress, Source: "pc", Target: "x", Severity: notify.High,
		Title: "PC (192.168.10.60) connected to 198.51.100.9", Link: "/logs"}); err != nil {
		t.Fatal(err)
	}
	since := e.clock.Now().Add(-time.Hour)
	for _, c := range []struct {
		device, address, except string
		since                   time.Time
		want                    bool
	}{
		{"d1", "", "", since, true},
		{"d2", "", "", since, false}, // only medium
		{"", "203.0.113.7", "", since, true},
		{"", "203.0.113.7", "st-1", since, false},
		{"d1", "", "st-1", since, false},
		{"", "192.168.10.60", "st-1", since, true}, // only its words say it
		{"", "192.168.10.6", "", since, false},
		{"", "", "", since, false},
		{"d1", "", "", e.clock.Now(), false},
	} {
		got, err := e.svc.OpenAbout(e.ctx(), c.device, c.address, c.except, c.since)
		if err != nil || got != c.want {
			t.Errorf("OpenAbout(%q, %q, %q) = %v %v, want %v", c.device, c.address, c.except, got, err, c.want)
		}
	}
	e.handle(e.full("st-1").Incident.ID, notify.StatusResolved)
	if got, _ := e.svc.OpenAbout(e.ctx(), "d1", "203.0.113.7", "", since); got {
		t.Fatal("a resolved incident is no alarm")
	}
}

// quietNow turns on quiet hours around the clock's time (10:00), critical included.
func (e *env) quietNow() {
	e.t.Helper()
	if _, err := e.svc.SaveRules(e.ctx(), "admin@acme.example", notify.Rules{Quiet: notify.Quiet{Enabled: true, From: "08:00", To: "18:00"}}); err != nil {
		e.t.Fatal(err)
	}
}

// takeover is ten steps over 40 minutes: a sign-in that asks, the rise to critical, then a new step every few minutes.
func (e *env) takeover(tellAt func()) {
	var steps []map[string]any
	add := func(rev int, level, typ, text string, tell bool) {
		s := e.step(fmt.Sprint("k", rev), typ, level, text)
		s["tell"] = tell
		steps = append(steps, s)
		st := e.story(rev, level, append([]map[string]any(nil), steps...)...)
		if rev == 1 {
			st.with("question", signinQuestion())
		}
		st.publish()
		tellAt()
		e.clock.Add(4 * time.Minute)
		tellAt()
	}
	add(1, "medium", "signin", "admin signed in from the internet", false)
	add(2, "critical", "account_added", "admin added the account support2", true)
	add(3, "critical", "account_rights", "admin made support2 an administrator", true)
	add(4, "critical", "access_opened", "support2 opened a port forward", true)
	add(5, "critical", "config_exported", "support2 downloaded the settings", true)
	add(6, "critical", "logging_off", "support2 switched off logging", true)
	add(7, "critical", "settings_changed", "support2 changed the DNS server", true)
	add(8, "critical", "mgmt_changed", "support2 opened management", true)
	add(9, "critical", "script_added", "support2 added a schedule", true)
	add(10, "critical", "backup_deleted", "support2 deleted the backups", true)
}

func TestATakeoverOfTenStepsIsAFewMessagesOnEveryChannel(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	e.slack(notify.High)
	e.defaultTriggers()
	seen, slackSeen := 0, 0
	var got, slack []string
	e.takeover(func() {
		got = append(got, e.told(&seen)...)
		calls := e.net.to("hooks.slack.com")
		for _, c := range calls[slackSeen:] {
			slack = append(slack, c.Body)
		}
		slackSeen = len(calls)
	})
	e.clock.Add(time.Hour)
	got = append(got, e.told(&seen)...)
	calls := e.net.to("hooks.slack.com")
	for _, c := range calls[slackSeen:] {
		slack = append(slack, c.Body)
	}
	// the question, the rise, the two that go at once, and grouped ones
	if len(got) != len(slack) || len(got) < 4 || len(got) > 7 {
		t.Fatalf("%d telegram and %d slack messages:\n%s", len(got), len(slack), strings.Join(got, "\n---\n"))
	}
	all := strings.Join(got, "\n")
	for _, w := range []string{"switched off logging", "deleted the backups", "support2 an administrator"} {
		if !strings.Contains(all, w) {
			t.Fatalf("%q was never told:\n%s", w, strings.Join(got, "\n---\n"))
		}
	}
	for _, m := range got {
		if n := len(stepsOf(m)); n > 6 {
			t.Fatalf("%d lines:\n%s", n, m)
		}
	}
}

func TestAWaitingQuietHoursTakesNewStepsIntoTheMessageThatWaits(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	e.rules(notify.Quiet{Enabled: true, From: "08:00", To: "18:00"})
	seen := 0
	var got []string
	e.takeover(func() { got = append(got, e.told(&seen)...) })
	if len(got) != 0 {
		t.Fatalf("sent in quiet hours: %q", got)
	}
	e.clock.Add(9 * time.Hour)
	got = e.told(&seen)
	if len(got) < 1 || len(got) > 4 {
		t.Fatalf("%d messages at the end of quiet hours:\n%s", len(got), strings.Join(got, "\n---\n"))
	}
	for _, m := range got {
		if len(stepsOf(m)) > 6 {
			t.Fatalf("too long:\n%s", m)
		}
	}
}

// A message that already waits with its six lines is written again when a step joins it: what is urgent keeps a line.
func TestAStepThatJoinsAFullMessageIsNamedWhenItIsUrgent(t *testing.T) {
	for _, quiet := range []bool{false, true} {
		t.Run(fmt.Sprint("quiet hours ", quiet), func(t *testing.T) {
			e := newEnv(t)
			e.svc.Subscribe(e.bus)
			e.telegram(notify.Low)
			if quiet {
				e.rules(notify.Quiet{Enabled: true, From: "08:00", To: "18:00"})
			}
			var steps []map[string]any
			add := func(rev int, typ, level, text string) {
				s := e.step(fmt.Sprint("k", rev), typ, level, text)
				s["tell"] = true
				steps = append(steps, s)
				e.story(rev, "critical", steps...).publish()
				e.clock.Add(time.Second)
			}
			seen := 0
			add(1, "account_added", "high", "added support2")
			if !quiet {
				wantMessages(t, e.told(&seen), 1)
			}
			for i := range 7 {
				add(i+2, "settings_changed", "critical", fmt.Sprint("changed setting ", i))
			}
			add(9, "backup_deleted", "high", "deleted the backups")
			add(10, "logging_off", "high", "switched off logging")
			e.clock.Add(9 * time.Hour)
			got := e.told(&seen)
			if len(got) == 0 {
				t.Fatal("nothing sent")
			}
			all := strings.Join(got, "\n")
			for _, w := range []string{"deleted the backups", "switched off logging"} {
				if !strings.Contains(all, w) {
					t.Fatalf("%q was never named:\n%s", w, strings.Join(got, "\n---\n"))
				}
			}
			last := got[len(got)-1]
			if n := len(stepsOf(last)); n != 6 || !strings.Contains(textOf(last), "and ") {
				t.Fatalf("six lines and the rest counted:\n%s", last)
			}
		})
	}
}

func TestTheFirstLogSwitchedOffIsToldAtOnceAndTheOthersAfterAPause(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	step := func(k, typ, text string) map[string]any {
		s := e.step(k, typ, "high", text)
		s["tell"] = true
		return s
	}
	e.story(1, "high", step("a", "account_added", "added support2")).publish()
	seen := 0
	wantMessages(t, e.told(&seen), 1)
	e.clock.Add(time.Minute)
	e.story(2, "high", step("b", "access_opened", "opened a port")).publish()
	wantMessages(t, e.told(&seen), 0)
	e.story(3, "high", step("c", "logging_off", "switched off logging")).publish()
	wantMessages(t, e.told(&seen), 1, "switched off logging")
	e.clock.Add(15 * time.Minute)
	wantMessages(t, e.told(&seen), 0) // the port went with the message about logging
	e.story(4, "high", step("d", "logging_off", "cleared the log again")).publish()
	wantMessages(t, e.told(&seen), 1, "again")
}

func TestAtMostThreeMessagesADayTellOfNewSteps(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	seen := 0
	var got int
	for i := range 8 {
		s := e.step(fmt.Sprint("k", i), "settings_changed", "high", fmt.Sprint("changed setting ", i))
		s["tell"] = true
		e.story(i+1, "high", s).publish()
		e.clock.Add(time.Hour)
		got += len(e.told(&seen))
	}
	if got != 4 { // the incident and three more
		t.Fatalf("%d messages", got)
	}
}

func TestAHeldFirstRunIncidentIsInTheSummaryAndAQuestionIsAskedAtOnce(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.firstRunAt(e.clock.Now())
	e.telegram(notify.Low)
	seen := 0
	e.story(1, "medium", e.step("k", "signin", "medium", "wrong passwords")).with("story", "st-9").publish()
	e.story(1, "medium", e.step("k", "signin", "medium", "admin signed in")).with("question", signinQuestion()).publish()
	wantMessages(t, e.told(&seen), 1, "Was this you")
	e.autoClose()
	wantMessages(t, e.told(&seen), 1, "First-run summary", "1 sign-in or change to look at")
}

func TestTheAnswerEndpointAsksForAnOperatorAndRepliesWithTheIncident(t *testing.T) {
	a := newAPI(t)
	a.svc.Subscribe(a.bus)
	a.story(10, "medium", a.step("k1", "signin", "medium", "admin signed in")).with("question", signinQuestion()).publish()
	path := "/notify/incidents/" + a.access().ID + "/answer"
	a.want("POST", path, "viewer", `{"answer":"yes","seen_rev":10}`, 403, "")
	a.want("POST", path, "operator", `{"answer":"maybe","seen_rev":10}`, 400, "invalid")
	if body := a.want("POST", path, "operator", `{"answer":"yes","seen_rev":9}`, 409, "changed"); body["error"].(map[string]any)["incident"] == nil {
		t.Fatalf("no incident of now: %v", body)
	}
	d := a.want("POST", path, "operator", `{"answer":"unsure","seen_rev":10}`, 200, "")
	if q := d["incident"].(map[string]any)["question"].(map[string]any); q["answer"] != "unsure" || len(d["steps"].([]any)) != 1 {
		t.Fatalf("answer = %v", d)
	}
}

func TestAnAnswerAboutAnIncidentThatAsksNothingIsRefused(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "high", e.step("k1", "account_added", "high", "admin added support2")).publish()
	_, err := e.answer(e.access().ID, notify.AnswerYes, "", 10)
	wantCode(t, err, 409, "no_question")
}
