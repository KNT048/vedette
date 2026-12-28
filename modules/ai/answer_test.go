package ai

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai/provider"
)

// JobSpec.Answer: the one tool a job answers with, whose arguments are what Check and Store get.

type verdictAnswer struct {
	Call string `json:"call"`
	Why  string `json:"why"`
}

var verdictTool = &AnswerTool{Name: "answer_watch", Description: "Give your answer.",
	Schema: []byte(`{"type":"object","properties":{"call":{"type":"string","enum":["now","no"]},"why":{"type":"string"}},"required":["call","why"],"additionalProperties":false}`)}

type answered struct {
	got    verdictAnswer
	stored []string
	res    JobResult
}

// answerSpec is a background run of the watch that answers with verdictTool; with lookups when withLookups.
func answerSpec(e *engine, a *answered, withLookups bool) JobSpec {
	spec := watchSpec()
	spec.Answer = verdictTool
	spec.Check = func(text string) error {
		var err error
		a.got, err = decodeAnswer(text, func(v *verdictAnswer) error { return oneOf("call", v.Call, "now", "no") })
		return err
	}
	spec.Store = func(_ context.Context, _ *sql.Tx, r JobResult) error {
		a.stored = append(a.stored, r.Text)
		return nil
	}
	if withLookups {
		var args map[string]any
		spec.tools = linesSession(e, JobLogDigest, &args, "L1 14:00:00 FW-HQ: a line")
	}
	return spec
}

const nowArgs = `{"why":"a sign-in of john@company.vn","call":"now"}`

func runAnswer(t *testing.T, withLookups bool, turns ...reply) (*engine, *answered, error) {
	t.Helper()
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	e.play(turns...)
	a := &answered{}
	var err error
	a.res, err = e.RunJob(context.Background(), answerSpec(e, a, withLookups))
	return e, a, err
}

func answerCall(args string) reply {
	return reply{calls: []provider.ToolCall{toolCall("answer_watch", args)}}
}

func TestTheAnswerToolEndsTheRunWithItsArguments(t *testing.T) {
	permitLogLines(t, JobLogDigest)
	e, a, err := runAnswer(t, true, reply{calls: []provider.ToolCall{toolCall("log_lines", `{}`)}},
		reply{calls: []provider.ToolCall{toolCall("answer_watch", nowArgs), toolCall("log_lines", `{}`)}})
	if err != nil {
		t.Fatal(err)
	}
	reqs := e.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests", len(reqs))
	}
	if got := defNames(reqs[0].Tools); got != "log_lines answer_watch" || reqs[0].Schema != nil {
		t.Errorf("offered %q, schema %v", got, reqs[0].Schema)
	}
	// the arguments as canonical JSON, the address as the model wrote it
	want := `{"call":"now","why":"a sign-in of john@company.vn"}`
	if len(a.stored) != 1 || a.stored[0] != want || a.res.Text != want || a.got.Call != "now" {
		t.Errorf("stored %q, text %q, checked %+v", a.stored, a.res.Text, a.got)
	}
	row := e.lastRow()
	if row.Result != string(ResultOK) || row.Summary != "Looked with 1 tool call" {
		t.Errorf("row = %+v", row)
	}
}

func defNames(defs []provider.ToolDef) string {
	var out []string
	for _, d := range defs {
		out = append(out, d.Name)
	}
	return strings.Join(out, " ")
}

func TestAnAnswerTheJobRefusesIsSentBackOnce(t *testing.T) {
	permitLogLines(t, JobLogDigest)
	e, a, err := runAnswer(t, true, answerCall(`{"call":"later","why":"x"}`), answerCall(nowArgs))
	if err != nil {
		t.Fatal(err)
	}
	reqs := e.requests()
	back := reqs[1].Messages[len(reqs[1].Messages)-1].ToolResults
	if len(reqs) != 2 || len(back) != 1 || !back[0].IsError || !strings.Contains(back[0].Content, `call "later" is not one of the allowed values`) || !strings.Contains(back[0].Content, "answer_watch") || a.got.Call != "now" {
		t.Fatalf("%d requests, sent back %+v", len(reqs), back)
	}

	e, a, err = runAnswer(t, true, answerCall(`{"call":"later","why":"x"}`), answerCall(`{"call":"soon","why":"x"}`), answerCall(nowArgs))
	if x, ok := apierr.As(err); !ok || x.Code != "ai_bad_format" || len(e.requests()) != 2 || len(a.stored) != 0 {
		t.Fatalf("a second bad answer: %v after %d requests", err, len(e.requests()))
	}
}

func TestAnAnswerInWordsIsSentBackOnce(t *testing.T) {
	permitLogLines(t, JobLogDigest)
	e, a, err := runAnswer(t, true, reply{text: "I think somebody broke in."}, answerCall(nowArgs))
	if err != nil {
		t.Fatal(err)
	}
	reqs := e.requests()
	last := reqs[1].Messages[len(reqs[1].Messages)-1]
	if len(reqs) != 2 || last.Role != provider.RoleUser || !strings.Contains(last.Text, "answer_watch") || a.got.Call != "now" {
		t.Fatalf("%d requests, last message %+v", len(reqs), last)
	}
	// words again after the one send-back: refused
	e, _, err = runAnswer(t, true, reply{text: "I think so."}, reply{text: "Yes, I do."})
	if x, ok := apierr.As(err); !ok || x.Code != "ai_bad_format" || len(e.requests()) != 2 {
		t.Fatalf("%v after %d requests", err, len(e.requests()))
	}
	// the answer written as text, fenced, is taken as it is
	e, a, err = runAnswer(t, true, reply{text: "```json\n" + nowArgs + "\n```"})
	if err != nil || len(e.requests()) != 1 || a.got.Call != "now" {
		t.Fatalf("%v after %d requests: %+v", err, len(e.requests()), a.got)
	}
}

func TestAnAnswerWithoutLookupsIsOneRequestWithTheSchema(t *testing.T) {
	t.Parallel()
	e, a, err := runAnswer(t, false, reply{text: nowArgs})
	if err != nil {
		t.Fatal(err)
	}
	reqs := e.requests()
	if len(reqs) != 1 || len(reqs[0].Tools) != 0 || reqs[0].Schema == nil || reqs[0].Schema.Name != "answer_watch" || string(reqs[0].Schema.JSON) != string(verdictTool.Schema) {
		t.Fatalf("%d requests, %+v", len(reqs), reqs[0].Schema)
	}
	if a.got.Call != "now" || a.res.NoTools {
		t.Fatalf("%+v", a.res)
	}
}

func TestAModelThatTakesNoToolsGetsOneRequestWithTheSchema(t *testing.T) {
	permitLogLines(t, JobLogDigest)
	refused := reply{err: &provider.Error{Kind: provider.ErrRequest, Status: 400, Message: "this model does not support tools"}}
	e, a, err := runAnswer(t, true, refused, reply{text: nowArgs})
	if err != nil {
		t.Fatal(err)
	}
	reqs := e.requests()
	if len(reqs) != 2 || len(reqs[1].Tools) != 0 || reqs[1].Schema == nil || len(reqs[1].Messages) != 1 || !strings.Contains(reqs[1].Messages[0].Text, "no tools") || !strings.Contains(reqs[1].Messages[0].Text, "a line") {
		t.Fatalf("%d requests: %+v", len(reqs), reqs[len(reqs)-1])
	}
	if !a.res.NoTools || a.got.Call != "now" {
		t.Fatalf("%+v", a.res)
	}
	if row := e.lastRow(); !strings.Contains(row.Summary, "the model takes no tools") {
		t.Errorf("summary = %q", row.Summary)
	}

	// refused without tools too: the provider's error, not "needs tools"
	e, _, err = runAnswer(t, true, refused)
	if x, ok := apierr.As(err); !ok || x.Code != "provider_error" || len(e.requests()) != 2 {
		t.Fatalf("%v after %d requests", err, len(e.requests()))
	}
}

// The answer is judged by the hooks on answers, not by the checks on what a tool is sent.
func TestTheAnswerGoesThroughTheHooksOnAnswers(t *testing.T) {
	permitLogLines(t, JobLogDigest)
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	e.hook("no company mail", "company", BeforeTool, ActionBlock)
	e.hook("names", "john", AfterAI, ActionMask)
	e.play(answerCall(nowArgs))
	a := &answered{}
	if _, err := e.RunJob(context.Background(), answerSpec(e, a, true)); err != nil {
		t.Fatal(err)
	}
	if len(a.stored) != 1 || !strings.Contains(a.stored[0], "[masked]@company.vn") {
		t.Fatalf("stored %q", a.stored)
	}
}

func TestAPromptTheModelCutIsNeverAnAnswer(t *testing.T) {
	permitLogLines(t, JobLogDigest)
	long := strings.Repeat("L1 14:00:00 FW-HQ: a line of the firewall\n", 1000)
	for _, tc := range []struct {
		name    string
		lookups bool
		turns   []reply
	}{
		{"one request", false, []reply{{text: nowArgs, in: 900}}},
		{"first turn", true, []reply{{calls: []provider.ToolCall{toolCall("answer_watch", nowArgs)}, in: 900}}},
		{"a later turn", true, []reply{{calls: []provider.ToolCall{toolCall("log_lines", `{}`)}}, {calls: []provider.ToolCall{toolCall("answer_watch", nowArgs)}, in: 900}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t)
			e.add("Claude", LocationCloud)
			e.play(tc.turns...)
			a := &answered{}
			spec := answerSpec(e, a, tc.lookups)
			spec.Data = []DataBlock{Untrusted(SourceLogLines, "lines", long)}
			_, err := e.RunJob(context.Background(), spec)
			if !errors.Is(err, ErrPromptCut) || logRunCause(err) != causeReadsLess {
				t.Fatalf("err = %v", err)
			}
			if x, _ := apierr.As(err); !strings.HasPrefix(x.Message, "This model reads too little at once") {
				t.Errorf("message = %q", x.Message)
			}
			if len(a.stored) != 0 || len(e.requests()) != len(tc.turns) {
				t.Errorf("stored %q after %d requests", a.stored, len(e.requests()))
			}
			if row := e.lastRow(); row.Result != string(ResultError) || row.TokensIn < 900 || !strings.Contains(row.Summary, "did not read the whole prompt") {
				t.Errorf("row = %+v", row)
			}
		})
	}
}

func TestAProviderThatReportsNoInputIsNotCut(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	e.play(reply{text: nowArgs, in: -1})
	a := &answered{}
	spec := answerSpec(e, a, false)
	spec.Data = []DataBlock{Untrusted(SourceLogLines, "lines", strings.Repeat("a line of the firewall\n", 1000))}
	if _, err := e.RunJob(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
}
