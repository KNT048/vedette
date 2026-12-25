package notify_test

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/notify"
)

func noticedQuestion() map[string]any {
	return map[string]any{"kind": "noticed", "account": "admin", "address": "203.0.113.7", "source_id": "src-1", "source": "fw-edge", "what": "data_leaving"}
}

// noticedStory is a story that only findings made serious.
func (e *env) noticedStory(rev int, level string, steps ...map[string]any) *storyAt {
	return e.story(rev, level, steps...).with("title", "admin: files may be leaving the network (noticed by the AI)").
		with("what", "The AI read 3 lines of fw-edge and thinks so. No rule confirms it, and it can be wrong.").
		with("action", "Find out what sends the files and where to.").with("question", noticedQuestion())
}

func (e *env) noticedStep(key, level string) map[string]any {
	return e.step(key, "noticed", level, "Noticed by the AI: files may be leaving the network, in the lines of fw-edge")
}

func TestAMediumFindingAsksOnThePageAndNotByPhone(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	e.defaultTriggers()
	e.noticedStory(10, "medium", e.noticedStep("k1", "medium")).publish()
	i := e.access()
	if i.Question == nil || i.Question.Kind != "noticed" {
		t.Fatalf("question %+v", i.Question)
	}
	seen := 0
	wantMessages(t, e.told(&seen), 0)
}

func TestAHighFindingIsSentWithItsQuestion(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.High)
	e.defaultTriggers()
	e.noticedStory(10, "high", e.noticedStep("k1", "high")).publish()
	seen := 0
	wantMessages(t, e.told(&seen), 1, "noticed by the AI", "Is this expected?", "Find out what sends the files")
}

func TestYesClosesWhatOnlyFindingsMadeSeriousWhateverItsLevel(t *testing.T) {
	for _, level := range []string{"medium", "high"} {
		t.Run(level, func(t *testing.T) {
			e := newEnv(t)
			e.svc.Subscribe(e.bus)
			got := e.answered()
			e.noticedStory(10, level, e.step("k0", "signin", "", "admin signed in"), e.noticedStep("k1", level)).publish()
			if _, err := e.answer(e.access().ID, notify.AnswerYes, "", 10); err != nil {
				t.Fatal(err)
			}
			if i := e.access(); i.Status != notify.StatusResolved {
				t.Fatalf("incident %+v", i)
			}
			if len(*got) != 1 || (*got)[0]["answer"] != "yes" || (*got)[0]["question"].(map[string]any)["what"] != "data_leaving" {
				t.Fatalf("told %v", *got)
			}
		})
	}
}

func TestYesKeepsOpenWhatARuleAlsoFound(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.noticedStory(10, "high", e.step("k0", "access_opened", "medium", "admin opened new access"), e.noticedStep("k1", "high")).publish()
	if _, err := e.answer(e.access().ID, notify.AnswerYes, "", 10); err != nil {
		t.Fatal(err)
	}
	if i := e.access(); i.Status != notify.StatusNew || !strings.Contains(i.What, "It stays open") || strings.Contains(i.What, "sign-in was yours") {
		t.Fatalf("incident %+v", i)
	}
}

func TestNoMakesAFindingCriticalWithWhatToDo(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.High)
	e.defaultTriggers()
	e.noticedStory(10, "medium", e.noticedStep("k1", "medium")).publish()
	seen := 0
	wantMessages(t, e.told(&seen), 0)
	if _, err := e.answer(e.access().ID, notify.AnswerNo, "", 10); err != nil {
		t.Fatal(err)
	}
	if i := e.access(); i.Severity != notify.Critical || !strings.Contains(i.What, "not expected") || !strings.Contains(i.Action, "admin") {
		t.Fatalf("incident %+v", i)
	}
	wantMessages(t, e.told(&seen), 1, "Critical:", "not expected")
}

func TestAnIncidentOfFindingsAloneIsNoAlarmAboutADevice(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	since := e.clock.Now().Add(-time.Hour)
	e.noticedStory(10, "high", e.noticedStep("k1", "high")).publish()
	alarm := func() bool {
		yes, err := e.svc.OpenAbout(e.ctx(), "d1", "203.0.113.7", "", since)
		if err != nil {
			t.Fatal(err)
		}
		return yes
	}
	if alarm() {
		t.Fatal("a finding alone is an alarm")
	}
	e.noticedStory(11, "high", e.step("k2", "access_opened", "high", "admin opened new access")).publish()
	if !alarm() {
		t.Fatal("a step of the rules is no alarm")
	}
}

func TestStoryHandledSaysWhatAPersonDidAboutAStory(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	state := func() notify.StoryHandled {
		h, err := e.svc.StoryHandled(e.ctx(), "st-1")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if h := state(); h.Open || !h.Resolved.IsZero() || h.Answer != "" {
		t.Fatalf("nothing yet: %+v", h)
	}
	e.noticedStory(10, "medium", e.noticedStep("k1", "medium")).publish()
	id := e.access().ID
	e.handle(id, notify.StatusAcknowledged)
	if h := state(); !h.Open || !h.Acknowledged || !h.Resolved.IsZero() {
		t.Fatalf("acknowledged: %+v", h)
	}
	e.clock.Add(time.Hour)
	e.handle(id, notify.StatusResolved)
	if h := state(); h.Open || !h.Resolved.Equal(e.clock.Now().Truncate(time.Millisecond)) {
		t.Fatalf("resolved: %+v", h)
	}
}

func TestStoryHandledDoesNotCountWhatTheBoxClosed(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.story(10, "medium", e.step("k1", "signin", "medium", "admin signed in")).publish()
	e.clock.Add(4 * 24 * time.Hour)
	e.autoClose()
	h, err := e.svc.StoryHandled(e.ctx(), "st-1")
	if err != nil {
		t.Fatal(err)
	}
	if h.Open || !h.Resolved.IsZero() {
		t.Fatalf("closed by Vedette: %+v", h)
	}
}
