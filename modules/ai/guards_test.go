package ai_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// planSpec is one background run of the response-plan job on a fixed input; other inputs differ by the question.
func planSpec(q string) ai.JobSpec {
	return ai.JobSpec{Job: ai.JobResponsePlan, Actor: "system", Ask: sysAsk(), Task: "Write a plan.", Question: ai.Instruction(q), MaxTokens: 100}
}

func apiCode(err error) string {
	if e, ok := apierr.As(err); ok {
		return e.Code
	}
	return ""
}

// The safety limits are on by default, shown with their values, and an administrator sets any number or switches one off (null).
func TestSafetyLimitsDefaultsAndSettings(t *testing.T) {
	a := newAPI(t)
	got := a.want("GET", "/ai/config", "viewer", "", 200, "")
	if got["run_limit"] != float64(ai.DefaultRunLimit) || got["repeat_limit"] != float64(ai.DefaultRepeatLimit) || got["hourly_limit"] != float64(ai.DefaultHourlyLimit) || got["paused"] != nil {
		t.Fatalf("defaults = %v %v %v %v", got["run_limit"], got["repeat_limit"], got["hourly_limit"], got["paused"])
	}
	put := a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":null,"redact_pii":true,"run_limit":40000000,"repeat_limit":null,"hourly_limit":900000000}`, 200, "")
	if put["run_limit"] != float64(40_000_000) || put["repeat_limit"] != nil || put["hourly_limit"] != float64(900_000_000) || put["monthly_budget"] != nil {
		t.Fatalf("saved = %v", put)
	}
	// a request that does not name them leaves them as they are; 0 is no limit, it is refused (off is null)
	if p := a.want("PUT", "/ai/config", "admin", `{"tier":"max","monthly_budget":null,"redact_pii":true}`, 200, ""); p["run_limit"] != float64(40_000_000) || p["repeat_limit"] != nil {
		t.Fatalf("unchanged = %v", p)
	}
	a.want("PUT", "/ai/config", "admin", `{"tier":"max","monthly_budget":null,"redact_pii":true,"run_limit":0}`, 400, "")
	if back := newAPIOver(a.env).want("GET", "/ai/config", "viewer", "", 200, ""); back["run_limit"] != float64(40_000_000) || back["repeat_limit"] != nil {
		t.Fatalf("after restart = %v", back)
	}
}

// One run stops at the run limit, a person's question too, also on an unlimited box: the turn that would pass it is not sent, the run
// keeps its row with the tokens it spent, and the person reads why.
func TestARunStopsAtTheRunLimit(t *testing.T) {
	a := newAskAPI(t)
	a.want("PUT", "/ai/config", "admin", `{"tier":"max","monthly_budget":null,"redact_pii":true,"run_limit":2000}`, 200, "")
	c := call("list_findings", `{}`)
	a.fake.play(turn{calls: []provider.ToolCall{c}}, turn{calls: []provider.ToolCall{c}}, turn{calls: []provider.ToolCall{c}}, turn{text: "Never reached."})
	a.fake.setUsage(1200, 300) // each turn 1,500 tokens: the next turn, as estimated, would take the run past 2,000, so it is not sent
	calls := a.fake.total()
	m := a.ask("Which of my devices is most at risk?", 409, "run_limit")
	msg, _ := m["error"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "this run used 1,500 tokens, and one run may use at most 2,000") || !strings.Contains(msg, "Safety limits") {
		t.Fatalf("message = %q", msg)
	}
	if sent := a.fake.total() - calls; sent != 1 {
		t.Fatalf("%d requests sent, want 1", sent)
	}
	rows := a.activity()
	if len(rows) != 1 || rows[0].TokensIn+rows[0].TokensOut != 1500 || !strings.Contains(rows[0].Summary, "the most one run may use") {
		t.Fatalf("row = %+v", rows)
	}
	// off: the same question runs to its answer
	a.want("PUT", "/ai/config", "admin", `{"tier":"max","monthly_budget":null,"redact_pii":true,"run_limit":null}`, 200, "")
	a.fake.play(turn{calls: []provider.ToolCall{c}}, turn{calls: []provider.ToolCall{c}}, turn{text: "FW-HQ first."})
	a.ask("Which of my devices is most at risk?", 200, "")
}

// A background job on exactly the same input runs at most repeat_limit times a day, across a restart; another input still runs, a
// person's run is not counted, and the next day it runs again. The first refusal is in the audit log.
func TestTheSameBackgroundRunIsRefusedPastTheRepeatLimit(t *testing.T) {
	a := newAPI(t)
	id := a.addProfile(cloudBody("Claude", keyA))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"response-plan": {id, ""}}), 200, "")
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":null,"redact_pii":true,"repeat_limit":3}`, 200, "")
	a.fake.setAnswer("A plan.")
	for i := range 3 {
		a.clock.Add(5 * time.Second)
		if _, err := a.svc.RunJob(a.ctx(), planSpec("Plan for FW-HQ.")); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}
	calls := a.fake.total()
	restarted := newAPIOver(a.env) // a restart does not forget today's runs
	_, err := restarted.svc.RunJob(a.ctx(), planSpec("Plan for FW-HQ."))
	if apiCode(err) != "repeat_limit" {
		t.Fatalf("the 4th run on the same input: %v", err)
	}
	// it waits until local midnight (UTC+7): from 10:00 and 15 s, about 14 hours
	if e, _ := apierr.As(err); e.Extra["retry_after"] != 14*3600-15 {
		t.Fatalf("retry_after = %v", e.Extra["retry_after"])
	}
	if _, err := restarted.svc.RunJob(a.ctx(), planSpec("Plan for FW-HQ.")); apiCode(err) != "repeat_limit" || a.fake.total() != calls {
		t.Fatalf("refused runs reached the provider or ran: %v", err)
	}
	if _, err := restarted.svc.RunJob(a.ctx(), planSpec("Plan for NAS-1.")); err != nil {
		t.Fatalf("another input: %v", err)
	}
	person := planSpec("Plan for FW-HQ.")
	person.Actor = "it@acme.example"
	if _, err := restarted.svc.RunJob(a.ctx(), person); err != nil {
		t.Fatalf("a person's run: %v", err)
	}
	if n := strings.Count(strings.Join(a.auditRows(), "\n"), "ai.repeat"); n != 1 {
		t.Fatalf("audit lines = %d, want one", n)
	}
	a.clock.Add(24 * time.Hour)
	if _, err := restarted.svc.RunJob(a.ctx(), planSpec("Plan for FW-HQ.")); err != nil {
		t.Fatalf("the next day: %v", err)
	}
}

// Past the hourly limit background jobs pause (one problem, one audit line), on an unlimited box too; a person's question still runs;
// an administrator resumes them and they run at once, the hour that paused them not counted again.
func TestBackgroundJobsPauseAtTheHourlyLimitUntilResumed(t *testing.T) {
	a := newAPI(t)
	id := a.addProfile(cloudBody("Claude", keyA))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"response-plan": {id, ""}, "explain-finding": {id, ""}}), 200, "")
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":null,"redact_pii":true,"hourly_limit":30}`, 200, "")
	var alerts []sentAlert // the service of the box with its alert channels, over the same settings
	svc, err := ai.New(a.ctx(), ai.Config{DB: a.db, Secrets: a.sec, Audit: audit.New(a.clock.Now), Log: slog.New(slog.DiscardHandler), Clock: a.clock.Now, Factory: a.fake.factory, Facts: a.facts,
		Alert: func(_ context.Context, id, title, text string, high bool) error {
			alerts = append(alerts, sentAlert{id, title, text, high})
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	a.fake.setAnswer("A plan.")
	for i := range 2 { // 17 tokens each (the fake's plan), 34 in the hour
		a.clock.Add(time.Minute)
		if _, err := svc.RunJob(a.ctx(), planSpec("Plan number "+string(rune('A'+i)))); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}
	calls := a.fake.total()
	for range 2 {
		if _, err := svc.RunJob(a.ctx(), planSpec("Plan number C")); apiCode(err) != "ai_paused" {
			t.Fatalf("past the hourly limit: %v", err)
		}
	}
	if a.fake.total() != calls || len(alerts) != 0 {
		t.Fatalf("calls %d -> %d, alerts = %+v", calls, a.fake.total(), alerts)
	}
	if p := checked(t, svc, "ai/pause"); len(p) != 1 || p[0].Code != "ai.paused" {
		t.Fatalf("the system log says AI is paused: %+v", p)
	}
	got := a.want("GET", "/ai/config", "viewer", "", 200, "")
	if p, _ := got["paused"].(map[string]any); p == nil || p["tokens"] != float64(34) || p["limit"] != float64(30) {
		t.Fatalf("paused = %v", got["paused"])
	}
	// a person's explanation still runs
	a.fake.setAnswer(goodExplain)
	a.explain("CVE-2022-27593", 200, "")
	// the pause holds an hour later too, until an administrator resumes it
	a.clock.Add(2 * time.Hour)
	if _, err := svc.RunJob(a.ctx(), planSpec("Plan number D")); apiCode(err) != "ai_paused" {
		t.Fatalf("an hour later: %v", err)
	}
	a.want("POST", "/ai/pause/resume", "operator", "", 403, "forbidden")
	a.want("POST", "/ai/pause/resume", "admin", "", 200, "")
	a.want("POST", "/ai/pause/resume", "admin", "", 409, "not_paused")
	a.fake.setAnswer("A plan.")
	if _, err := svc.RunJob(a.ctx(), planSpec("Plan number E")); err != nil {
		t.Fatalf("after the resume: %v", err)
	}
	rows := strings.Join(a.auditRows(), "\n")
	if strings.Count(rows, "ai.pause") != 1 || strings.Count(rows, "ai.resume") != 1 {
		t.Fatalf("audit = %s", rows)
	}
}

// The questions of one conversation stop together at conversation_limit: a follow-up runs with what the conversation has left, and
// once it is used a follow-up is refused before anything is sent; a new conversation runs. On an unlimited box too.
func TestAConversationStopsAtItsLimit(t *testing.T) {
	a := newAskAPI(t)
	a.want("PUT", "/ai/config", "admin", `{"tier":"max","monthly_budget":null,"redact_pii":true,"conversation_limit":2000}`, 200, "")
	a.fake.setUsage(1200, 300) // 1,500 tokens a request
	a.fake.play(turn{text: answer2})
	conv := a.askIn("operator", "", "Which machines still expose RDP?", 200, "")["conversation_id"].(string)
	// 1,500 used, 500 left: the follow-up's first request goes, its next one would pass what is left
	c := call("list_findings", `{}`)
	a.fake.play(turn{calls: []provider.ToolCall{c}}, turn{text: "Never reached."})
	stop := a.askIn("operator", conv, "Which of those has findings?", 409, "conversation_limit") // the conversation's limit stopped it, not the run's
	if msg, _ := stop["error"].(map[string]any)["message"].(string); !strings.Contains(msg, "this conversation reached its limit of 2,000 tokens partway through this question, which used 1,500") {
		t.Fatalf("stop = %q", msg)
	}
	// the stopped question is a turn of the conversation, with no answer, the limit's sentence and the tokens it spent
	turns := list(a.want("GET", "/ai/conversations/"+conv, "operator", "", 200, "")["turns"])
	if last := turns[len(turns)-1].(map[string]any); len(turns) != 2 || last["model"] != "" || !strings.Contains(fmt.Sprint(last["answer"]), "reached its limit of 2,000") || last["tokens"].(map[string]any)["input"] != float64(1200) {
		t.Fatalf("turns = %v", turns)
	}
	a.fake.play(turn{text: "SRV-AD."})
	calls := a.fake.total()
	m := a.askIn("operator", conv, "And which is the domain server?", 409, "conversation_limit")
	if msg, _ := m["error"].(map[string]any)["message"].(string); !strings.Contains(msg, "one conversation may use at most 2,000") || a.fake.total() != calls {
		t.Fatalf("refusal = %q, sent %d", msg, a.fake.total()-calls)
	}
	a.askIn("operator", "", "Which devices are not approved yet?", 200, "") // a new conversation
	if got := a.want("GET", "/ai/config", "viewer", "", 200, ""); got["conversation_limit"] != float64(2000) {
		t.Fatalf("conversation limit = %v", got["conversation_limit"])
	}
}

// One research of a CVE is one run: its layers share the run limit, so an escalation cannot spend the limit once per layer. A
// person's research is held the same way.
func TestTheLayersOfOneResearchShareTheRunLimit(t *testing.T) {
	a := researchSetup(t, ai.ResearchBalanced, true)
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":null,"redact_pii":true,"run_limit":1500}`, 200, "")
	la := &layerAnswers{by: map[string]string{"Quick": verdict("unsure", "medium", ""), "Strong": verdict("affected", "high", vendorSentence)},
		texts: map[string][]string{"Strong": {"The advisory says: " + vendorSentence}}}
	a.fake.research = la.answer // 1,100 tokens a layer: the strong layer would take the research past 1,500
	ans, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq)
	if err != nil && apiCode(err) != "run_limit" {
		t.Fatalf("research: %v", err)
	}
	if len(la.calls) != 1 || la.calls[0] != "Quick" || ans.Layer == ai.LayerStrong {
		t.Fatalf("calls %v, layer %s: the strong layer was asked", la.calls, ans.Layer)
	}
	// off: the research escalates as it would
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":null,"redact_pii":true,"run_limit":null}`, 200, "")
	la.calls = nil
	if _, err := a.svc.Research(a.ctx(), "it@acme.example", researchReq); err != nil || len(la.calls) != 2 {
		t.Fatalf("without the limit: calls %v, %v", la.calls, err)
	}
}
