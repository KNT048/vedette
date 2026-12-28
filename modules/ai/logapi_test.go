package ai_test

// The API of the AI watch and check (S-AI-4, S-ALERT-3), through the handlers: what they answer fits the schema of the box.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/server/servertest"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// fits reads raw as the generated type T of an endpoint and runs the schema's checks on it.
func fits[T any, P interface {
	*T
	Validate() error
}](t *testing.T, raw string) {
	t.Helper()
	v := P(new(T))
	if err := json.Unmarshal([]byte(raw), v); err != nil {
		t.Fatalf("does not fit the schema: %v: %s", err, raw)
	}
	if err := v.Validate(); err != nil {
		t.Fatalf("does not fit the schema: %v: %s", err, raw)
	}
}

func (a *api) watch(t *testing.T) map[string]any {
	t.Helper()
	code, m, raw := a.do("GET", "/ai/logs/watch", "viewer", "")
	if code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	fits[oas.AiGetAiLogsWatchOK](t, raw)
	return m
}

func (a *api) checkOf(t *testing.T, story string) map[string]any {
	t.Helper()
	code, m, raw := a.do("GET", "/ai/logs/checks/"+story, "viewer", "")
	if code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	fits[oas.AiGetAiLogsChecksStoryOK](t, raw)
	return m
}

func (a *api) runLogs(t *testing.T) {
	t.Helper()
	if err := a.svc.RunLogQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// lookBox is a box with a model whose logs hold one line that waits for a look.
func lookBox(t *testing.T) *api {
	t.Helper()
	a := newAPI(t)
	a.logBox.Why = ""
	a.logBox.SourceList = []ai.LogSourceInfo{{ID: "src-fw", Name: "FW-HQ", Kind: "fortigate", Saved: true}}
	line := ai.LogLine{Ref: "1.src-fw.1", At: a.clock.Now().Add(-time.Hour), SourceID: "src-fw", Source: "FW-HQ", Text: "Admin login successful user=anna"}
	a.logBox.Page = ai.LogLines{Lines: []ai.LogLine{line}}
	a.logBox.Waiting = []ai.LogNews{{ID: 1, Kind: ai.NewsSignin, SourceID: "src-fw", Source: "FW-HQ", At: line.At, Text: "anna signed in", Line: line}}
	return a
}

func answerBy(tool, args string) turn { return turn{calls: []provider.ToolCall{call(tool, args)}} }

const nowLook = `{"call":"now","what":"break_in","sentence":"Somebody signed in as anna. See https://evil.example/x","lines":["L1"],"innocent":"It may be anna.","not_checked":["Her computer."]}`

const attackCheck = `{"verdict":"attack","text":"An attacker signed in. Settings were read. A third sentence.","points":[{"text":"The sign-in.","lines":["L1"]}],"more":[],"not_checked":[]}`

func TestTheWatchPageSaysWhyNothingIsLookedAt(t *testing.T) {
	a := newAPI(t)
	m := a.watch(t)
	if st := m["stopped"].(map[string]any); st["code"] != "no_model" || st["since"] != nil || !strings.Contains(st["text"].(string), "Settings, AI") {
		t.Fatalf("%v", m)
	}
	if m["on"] != true || m["model"] != nil || len(m["notes"].([]any)) != 0 || m["last"] != nil {
		t.Fatalf("%v", m)
	}
	a.want("POST", "/ai/logs/watch", "operator", "", 409, "log_ai_stopped")
	// since when the watch does not look is kept by its pass
	if err := a.svc.LogPass(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := a.clock.Now()
	a.clock.Add(time.Hour)
	if st := a.watch(t)["stopped"].(map[string]any); st["since"] != at.Format(time.RFC3339Nano) {
		t.Fatalf("%v", st)
	}
}

func TestALookAPersonAsksForIsANoteWithItsLinesAndWhatCameOfIt(t *testing.T) {
	a := lookBox(t)
	a.addProfile(cloudBody("Claude", keyA))
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	if m := a.watch(t); m["waiting"] != float64(1) || m["busy"] != false || m["next_at"] == nil || m["model"] != "claude-haiku-5-5" || m["looks_a_day"].(float64) < 1 {
		t.Fatalf("%v", m)
	}
	a.want("POST", "/ai/logs/watch", "viewer", "", 403, "")
	code, m, raw := a.do("POST", "/ai/logs/watch", "operator", "")
	if code != 200 || m["busy"] != true {
		t.Fatalf("%d %s", code, raw)
	}
	fits[oas.AiPostAiLogsWatchOK](t, raw)
	a.want("POST", "/ai/logs/watch", "operator", "", 409, "busy")
	a.fake.play(answerBy("answer_watch", nowLook), answerBy("answer_check", attackCheck))
	a.runLogs(t)
	m = a.watch(t)
	notes := m["notes"].([]any)
	if len(notes) != 1 || m["total"] != float64(1) || m["waiting"] != float64(0) || m["busy"] != false {
		t.Fatalf("%v", m)
	}
	n := notes[0].(map[string]any)
	lines := n["lines"].([]any)
	if n["state"] != "done" || n["by"] == nil || n["call"] != "now" || n["what"] != "break_in" || n["outcome"] != "told" || n["story"] != "st-noticed" ||
		n["who"] != "anna" || n["read"] != float64(1) || n["outcome_text"] != "Part of an incident." || len(lines) != 1 || lines[0].(map[string]any)["ref"] != "1.src-fw.1" {
		t.Fatalf("%v", n)
	}
	if s := n["says"].(string); strings.Contains(s, "evil.example") || !strings.Contains(s, "signed in as anna") {
		t.Fatalf("says %q", s)
	}
	if last := m["last"].(map[string]any); last["read"] != float64(1) || last["called"] != true {
		t.Fatalf("%v", last)
	}
	if got := a.fake.called("Claude"); got != 2 {
		t.Fatalf("%d calls", got)
	}
}

func TestAFailedLookIsANoteThatSaysWhy(t *testing.T) {
	a := lookBox(t)
	a.addProfile(cloudBody("Claude", keyA))
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	a.want("POST", "/ai/logs/watch", "operator", "", 200, "")
	a.fake.play(turn{text: "I cannot say."})
	a.runLogs(t)
	a.clock.Add(3 * time.Minute)
	a.runLogs(t)
	n := a.watch(t)["notes"].([]any)[0].(map[string]any)
	if n["state"] != "failed" || n["call"] != nil || n["outcome"] != nil || !strings.Contains(n["reason"].(string), "could not be used") {
		t.Fatalf("%v", n)
	}
}

func TestPeopleAskForAtMostSixRunsAnHour(t *testing.T) {
	a := lookBox(t)
	a.addProfile(cloudBody("Claude", keyA))
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	a.fake.play(answerBy("answer_watch", `{"call":"no","what":"nothing","sentence":"","lines":[],"innocent":"","not_checked":[]}`))
	for range 6 {
		a.want("POST", "/ai/logs/watch", "operator", "", 200, "")
		a.runLogs(t)
		a.clock.Add(time.Minute)
	}
	a.want("POST", "/ai/logs/watch", "operator", "", 429, "rate_limited")
}

func TestALookIsNotStartedWhileSwitchedOffOrOutOfBudget(t *testing.T) {
	a := lookBox(t)
	a.addProfile(cloudBody("Claude", keyA))
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":1000000,"redact_pii":true,"logs_ai":false}`, 200, "")
	m := a.want("POST", "/ai/logs/watch", "operator", "", 409, "log_ai_stopped")
	if e := m["error"].(map[string]any); e["why"] != "off" {
		t.Fatalf("%v", e)
	}
	if st := a.watch(t)["stopped"].(map[string]any); st["code"] != "off" {
		t.Fatalf("%v", st)
	}
	if a.watch(t)["on"] != false {
		t.Fatal("on")
	}
}

func TestTheCheckOfAnIncident(t *testing.T) {
	a := lookBox(t)
	a.addProfile(cloudBody("Claude", keyA))
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	if m := a.checkOf(t, "st-1"); m["state"] != "none" || m["result"] != nil || m["stopped"] != nil || len(m["noticed"].([]any)) != 0 {
		t.Fatalf("%v", m)
	}
	a.want("POST", "/ai/logs/checks/st-1", "viewer", "", 403, "")
	a.want("POST", "/ai/logs/checks/st-1", "operator", "", 404, "not_found")
	step := ai.LogStep{Key: "k1", At: a.clock.Now(), Level: "high", Text: "anna signed in", Source: "FW-HQ", Ref: "1.src-fw.1"}
	a.logBox.StoryList = []ai.LogStory{{ID: "st-1", Level: "high", Title: "A sign-in from outside", First: step.At, Last: step.At, Rev: 3, Steps: []ai.LogStep{step}}}
	code, m, raw := a.do("POST", "/ai/logs/checks/st-1", "operator", "")
	if code != 200 || m["state"] != "waiting" || m["due_at"] != a.clock.Now().Format(time.RFC3339Nano) {
		t.Fatalf("%d %s", code, raw)
	}
	fits[oas.AiPostAiLogsChecksStoryOK](t, raw)
	a.want("POST", "/ai/logs/checks/st-1", "operator", "", 409, "busy")
	a.fake.play(answerBy("answer_check", attackCheck))
	a.runLogs(t)
	m = a.checkOf(t, "st-1")
	res := m["result"].(map[string]any)
	points := res["points"].([]any)
	if m["state"] != "done" || res["verdict"] != "attack" || res["found_nothing"] != false || res["after"] != float64(0) || res["model"] != "claude-haiku-5-5" ||
		res["text"] != "An attacker signed in. Settings were read." || len(points) != 1 || res["tokens"].(float64) <= 0 {
		t.Fatalf("%v", m)
	}
	// steps that came after the check
	a.logBox.StoryList[0].Steps = append(a.logBox.StoryList[0].Steps, ai.LogStep{Key: "k2", At: a.clock.Now(), Level: "high", Text: "more", Source: "FW-HQ"})
	a.logBox.StoryList[0].MoreSteps = 2
	if res := a.checkOf(t, "st-1")["result"].(map[string]any); res["after"] != float64(3) {
		t.Fatalf("%v", res)
	}
	// a new check waits, the one before is still shown
	a.want("POST", "/ai/logs/checks/st-1", "operator", "", 200, "")
	if m := a.checkOf(t, "st-1"); m["state"] != "waiting" || m["result"] == nil {
		t.Fatalf("%v", m)
	}
}

func TestTheCheckShowsWhatTheAINoticedAtItsSteps(t *testing.T) {
	a := lookBox(t)
	a.addProfile(cloudBody("Claude", keyA))
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	a.logBox.Told = ai.LogNoticed{Outcome: ai.NoticeTold, Story: "st-9", Who: "anna"}
	a.want("POST", "/ai/logs/watch", "operator", "", 200, "")
	a.fake.play(answerBy("answer_watch", strings.Replace(nowLook, `"now"`, `"today"`, 1)))
	a.runLogs(t)
	a.logBox.StoryList = []ai.LogStory{{ID: "st-9", Level: "medium", Title: "Noticed", Steps: []ai.LogStep{{Key: "other", Ref: "9.x.1"}, {Key: "nk", Ref: "1.src-fw.1"}}}}
	noticed := a.checkOf(t, "st-9")["noticed"].([]any)
	if len(noticed) != 1 {
		t.Fatalf("%v", noticed)
	}
	if n := noticed[0].(map[string]any); n["key"] != "nk" || !strings.Contains(fmt.Sprint(n["says"]), "anna") || len(n["lines"].([]any)) != 1 {
		t.Fatalf("%v", n)
	}
}

func TestTheNoticeThatTheAIReadsLogLinesIsForABoxThatHadAModel(t *testing.T) {
	a := newAPI(t)
	if m := a.want("GET", "/ai/config", "viewer", "", 200, ""); m["logs_ai_notice"] != false {
		t.Fatalf("a fresh box: %v", m["logs_ai_notice"])
	}
	a.addProfile(cloudBody("Claude", keyA))
	a.logBox.Why = ""
	if err := a.svc.ModelsPassed(); err != nil {
		t.Fatal(err)
	}
	// the box as an update finds it: a model and nothing of this release settled yet
	if err := a.db.Write(a.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(a.ctx(), `DELETE FROM ai_setting WHERE key IN ('budget_settled', 'logs_notice')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	a.svc = a.newService()
	a.h = a.handler(servertest.NewGate())
	if m := a.want("GET", "/ai/config", "viewer", "", 200, ""); m["logs_ai_notice"] != true || m["logs_ai"] != true {
		t.Fatalf("%v", m)
	}
	a.want("POST", "/ai/logs/notice", "operator", `{"turn_off":false}`, 403, "")
	code, m, raw := a.do("POST", "/ai/logs/notice", "admin", `{"turn_off":true}`)
	if code != 200 || m["logs_ai_notice"] != false || m["logs_ai"] != false {
		t.Fatalf("%d %s", code, raw)
	}
	fits[oas.AiPostAiLogsNoticeOK](t, raw)
}
