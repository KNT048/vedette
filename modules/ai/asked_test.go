package ai_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// planAsk is one question of the tests: item and print as given.
func planAsk(item, input string, have bool) []ai.AskQuery {
	return []ai.AskQuery{{Asked: ai.Asked{Kind: ai.AskSoftware, Item: item, Print: input}, Have: have}}
}

func askedPlanSpec(ask []ai.AskQuery) ai.JobSpec {
	return ai.JobSpec{Job: ai.JobExplainFinding, Actor: "system", Ask: ask, Task: "Name the product.", Question: "Which product is it?", MaxTokens: 100}
}

func askState(t *testing.T, a *api, svc *ai.Service, q ai.AskQuery) ai.AskState {
	t.Helper()
	m, err := svc.AskStates(a.ctx(), []ai.AskQuery{q})
	if err != nil {
		t.Fatal(err)
	}
	return m[q.Asked]
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if e, ok := apierr.As(err); !ok || e.Code != code {
		t.Fatalf("err = %v, want %s", err, code)
	}
}

// A background call must name the questions it asks: one without is a programming error and sends nothing.
func TestRunJob_ABackgroundCallMustNameItsQuestion(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	_, err := a.svc.RunJob(a.ctx(), askedPlanSpec(nil))
	if err == nil || !strings.Contains(err.Error(), "must name the questions") || len(a.fake.reqsSent()) != 0 || len(a.activity()) != 0 {
		t.Fatalf("a background call without its question: %v, %d sent", err, len(a.fake.reqsSent()))
	}
}

// A question is sent once for the same input, before and after the caller kept its answer; a new input is asked once, and an input
// that comes back is not asked again. Nothing is sent and no activity row is written for a refused call.
func TestAsked_TheSameQuestionIsSentOnceAndANewInputOnce(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	q := planAsk("finding-1", "A", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err != nil {
		t.Fatal(err)
	}
	sent, rows := len(a.fake.reqsSent()), len(a.activity())
	_, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	wantCode(t, err, "already_asked") // answered, the caller has not kept it yet: still not asked again
	if err := a.svc.AskDone(a.ctx(), []ai.Asked{q[0].Asked}); err != nil {
		t.Fatal(err)
	}
	if st := askState(t, a, a.svc, q[0]); st.Due || !st.Kept {
		t.Fatalf("a kept answer: %+v", st)
	}
	a.clock.Add(40 * 24 * time.Hour) // age alone asks nothing
	_, err = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	wantCode(t, err, "already_asked")
	if len(a.fake.reqsSent()) != sent || len(a.activity()) != rows {
		t.Fatal("a refused question was sent or left an activity row")
	}
	b := planAsk("finding-1", "B", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(b)); err != nil {
		t.Fatalf("a new input is asked once: %v", err)
	}
	_ = a.svc.AskDone(a.ctx(), []ai.Asked{b[0].Asked})
	_, err = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	wantCode(t, err, "already_asked") // the input flipped back: answered before
	if len(a.fake.reqsSent()) != sent+1 {
		t.Fatalf("%d sent, want %d", len(a.fake.reqsSent()), sent+1)
	}
}

// A person's request always goes out, whatever the question's state, and its answer counts as the answer for that input.
func TestAsked_APersonAlwaysAsks(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	q := planAsk("finding-2", "A", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err != nil {
		t.Fatal(err)
	}
	_ = a.svc.AskDone(a.ctx(), []ai.Asked{q[0].Asked})
	spec := askedPlanSpec(q)
	spec.Actor = "ops@example.com"
	sent := len(a.fake.reqsSent())
	if _, err := a.svc.RunJob(a.ctx(), spec); err != nil || len(a.fake.reqsSent()) != sent+1 {
		t.Fatalf("a person's request: %v", err)
	}
}

// A provider that refuses before any answer (a server error) is the provider's state, not the question's: the question keeps no
// failure, the background calls of the job wait (kept in the database), and a person's request still runs.
func TestAsked_AProviderRefusalHoldsTheJobNotTheQuestion(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrServer, Status: 503})
	q := planAsk("finding-3", "A", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
		t.Fatal("the provider failed")
	}
	if st := askState(t, a, a.svc, q[0]); !st.Due || st.Known {
		t.Fatalf("the question after a provider refusal: %+v, want due with no row", st)
	}
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.Equal(a.clock.Now().Add(15 * time.Minute).UTC()) {
		t.Errorf("the job's hold ends %v, want 15 minutes from now", until) // what the device page says as the next try
	}
	a.fake.failWith("Claude", nil)
	sent := len(a.fake.reqsSent())
	_, err := a.newService().RunJob(a.ctx(), askedPlanSpec(planAsk("finding-4", "A", true))) // a restart keeps the hold
	if !errors.Is(err, ai.ErrAskHeld) || len(a.fake.reqsSent()) != sent {
		t.Fatalf("a background call while the job is held: %v", err)
	}
	spec := askedPlanSpec(planAsk("finding-4", "A", true))
	spec.Actor = "ops@example.com"
	if _, err := a.svc.RunJob(a.ctx(), spec); err != nil {
		t.Fatalf("a person's request while the job is held: %v", err)
	}
	a.clock.Add(16 * time.Minute)
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.IsZero() {
		t.Errorf("after the hold: held until %v, want none", until)
	}
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err != nil {
		t.Fatalf("after the hold: %v", err)
	}
}

// An answer cut off at the output limit (also after the raised-limit retry) was paid for and is a deterministic failure: a
// one-question call is final at once, and a restart does not ask it again.
func TestAsked_AFailedQuestionWaitsAcrossARestart(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.fake.setAnswer(`{"ok":true}`)
	a.fake.setCaps(false, true)
	a.fake.cutNext(2)
	q := planAsk("finding-5", "A", true)
	spec := askedPlanSpec(q)
	spec.Schema = &provider.Schema{Name: "s", JSON: []byte(`{"type":"object"}`)}
	_, err := a.svc.RunJob(a.ctx(), spec)
	wantCode(t, err, "ai_cut_off")
	svc := a.newService()
	if st := askState(t, a, svc, q[0]); !st.Final || st.Due || st.Fail != "cut_off" {
		t.Fatalf("after a restart: %+v", st)
	}
	sent := len(a.fake.reqsSent())
	_, err = svc.RunJob(a.ctx(), spec)
	wantCode(t, err, "already_asked")
	if len(a.fake.reqsSent()) != sent {
		t.Fatal("a final question was sent again after a restart")
	}
}

// A paid transient failure (the provider timed out) waits 1 hour, then 6 hours, and is final at the third.
func TestAsked_PaidTransientFailuresStopAtThree(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrTimeout})
	q := planAsk("finding-6", "A", true)
	for i, gap := range []time.Duration{0, time.Hour, 6 * time.Hour} {
		a.clock.Add(gap)
		if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
			t.Fatal("the provider timed out")
		}
		st := askState(t, a, a.svc, q[0])
		if i < 2 && (st.Due || st.Until.IsZero() || st.Fail != "provider") || i == 2 && !st.Final {
			t.Fatalf("after failure %d: %+v", i+1, st)
		}
	}
	a.clock.Add(48 * time.Hour)
	_, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	wantCode(t, err, "already_asked")
}

// A call the box gave up after its request was sent (the box stopping) counts as a try that failed: it is not sent again at once.
func TestAsked_ACallCutAfterItWasSentCountsAsATry(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	ctx, cancel := context.WithCancel(a.ctx())
	a.fake.setOnCall(cancel)
	a.fake.failWith("Claude", context.Canceled)
	q := planAsk("finding-7", "A", true)
	if _, err := a.svc.RunJob(ctx, askedPlanSpec(q)); err == nil {
		t.Fatal("the call was cancelled")
	}
	a.fake.setOnCall(nil)
	if st := askState(t, a, a.svc, q[0]); st.Due || st.Until.IsZero() {
		t.Fatalf("a call cut after it was sent: %+v", st)
	}
}

// An answer the caller never kept (lost between the answer and the caller's write) is a paid try that failed once the claim is
// stale, and an answer the caller holds for another input (an undo flipped the input back) is asked again once, never a third time.
func TestAsked_AnAnswerLostTwiceIsNotAskedAThirdTime(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	q := planAsk("finding-8", "A", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err != nil {
		t.Fatal(err)
	}
	if st := askState(t, a, a.svc, q[0]); !st.Asking || st.Due {
		t.Fatalf("an answer the caller has not kept yet: %+v, want in flight", st) // the device page says it is being asked now
	}
	a.clock.Add(3*time.Hour + time.Minute) // never kept: stale
	if st := askState(t, a, a.svc, q[0]); st.Due || st.Until.IsZero() || st.Asking {
		t.Fatalf("an answer the caller did not keep: %+v, want a held try", st)
	}
	a.clock.Add(2 * time.Hour)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err != nil {
		t.Fatal(err)
	}
	_ = a.svc.AskDone(a.ctx(), []ai.Asked{q[0].Asked})
	lost := planAsk("finding-8", "A", false)
	if st := askState(t, a, a.svc, lost[0]); !st.Due {
		t.Fatalf("the caller holds another input's answer: %+v, want due once", st)
	}
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(lost)); err != nil {
		t.Fatal(err)
	}
	_ = a.svc.AskDone(a.ctx(), []ai.Asked{q[0].Asked})
	if st := askState(t, a, a.svc, lost[0]); st.Due {
		t.Fatalf("lost a second time: %+v, want not asked again", st)
	}
}

// A final question is asked once more when an administrator routes another model to its job, never again on the same model.
func TestAsked_ANewModelForTheJobAsksAFinalQuestionOnce(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrRefused})
	q := planAsk("finding-9", "A", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
		t.Fatal("the model declined")
	}
	if st := askState(t, a, a.svc, q[0]); !st.Final {
		t.Fatalf("a model's refusal of a one-question call: %+v, want final", st)
	}
	other := a.addProfile(cloudBody("Other", keyB))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"explain-finding":{"primary":"`+other+`","fallback":null}}}`, 200, "")
	if st := askState(t, a, a.svc, q[0]); !st.Due {
		t.Fatalf("a new model for the job: %+v, want due once", st)
	}
	a.fake.failWith("Other", &provider.Error{Kind: provider.ErrRefused})
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
		t.Fatal("the new model declined too")
	}
	if st := askState(t, a, a.svc, q[0]); !st.Final {
		t.Fatalf("the same new model: %+v, want final", st)
	}
}

// A batch that failed in a way one item may cause (an answer out of format) is tried once more, each item alone, a day later.
func TestAsked_ABatchFailureIsTriedOnceMoreAlone(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":50}`, 200, "")
	a.fake.setAnswer(`{"items":[{"index":1,"choice":"c1","match":"maybe","reason":"x"}]}`)
	items := askItems(append(distinctItems(2), distinctItems(3)...))
	items[1].Index = 2
	if _, err := a.svc.IdentifyProducts(a.ctx(), "system", items); err == nil {
		t.Fatal("an answer outside the schema")
	}
	st := askState(t, a, a.svc, *items[0].Ask)
	if st.Due || !st.Alone || st.Until.IsZero() {
		t.Fatalf("an item of a batch out of format: %+v", st)
	}
	a.clock.Add(25 * time.Hour)
	if st := askState(t, a, a.svc, *items[0].Ask); !st.Due || !st.Alone {
		t.Fatalf("a day later: %+v", st)
	}
	if _, err := a.svc.IdentifyProducts(a.ctx(), "system", items[:1]); err == nil {
		t.Fatal("still out of format")
	}
	if st := askState(t, a, a.svc, *items[0].Ask); !st.Final {
		t.Fatalf("alone and out of format again: %+v, want final", st)
	}
}

// A research a stop cut after the excerpts' answer was paid keeps that answer, and the next automatic research of the question runs
// only the web call that was left.
func TestResearch_AStopAfterAPaidAnswerKeepsItAndFinishesOnlyTheRestLater(t *testing.T) {
	a := researchSetup(t, ai.ResearchEconomy, false)
	var reqs []provider.Request
	a.fake.research = func(_ context.Context, _ ai.Profile, r provider.Request) (provider.Response, error) {
		reqs = append(reqs, r)
		return provider.Response{Text: verdict("unsure", "low", ""), Usage: provider.Usage{InputTokens: 70000, OutputTokens: 100}, Stop: provider.StopEnd}, nil
	}
	// the share is 1 % of 6,000,000: the excerpts' call uses it up, so the web call after it is refused before it is sent
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"research_share":1}`, 200, "")
	req := researchReq
	req.Excerpts = []ai.RefExcerpt{{Source: 1, URL: "https://example.com/sa", Text: "Widget 4 is under investigation."}}
	req.Ask = &ai.AskQuery{Asked: ai.Asked{Kind: ai.AskResearch, Item: "CVE-2099-81001|acme|4", Print: "record-1"}, Have: true}
	ans, err := a.svc.Research(a.ctx(), "system", req)
	if err == nil || ans.Verdict != "unsure" || ans.Partial != ai.LayerWeb || len(reqs) != 1 {
		t.Fatalf("a stop after the excerpts' answer: %v, answer %+v, %d calls", err, ans, len(reqs))
	}
	_ = a.svc.AskDone(a.ctx(), []ai.Asked{req.Ask.Asked})
	if st := askState(t, a, a.svc, *req.Ask); !st.Due || st.Resume != ai.LayerWeb {
		t.Fatalf("the question after a partial research: %+v", st)
	}
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"research_share":100}`, 200, "")
	if ans, err = a.svc.Research(a.ctx(), "system", req); err != nil || ans.Partial != "" {
		t.Fatalf("the rest of the research: %v %+v", err, ans)
	}
	if len(reqs) != 2 || reqs[1].Web == nil {
		t.Fatalf("%d calls; the second must be the web call alone: %+v", len(reqs), reqs[len(reqs)-1].Web)
	}
	_ = a.svc.AskDone(a.ctx(), []ai.Asked{req.Ask.Asked})
	if st := askState(t, a, a.svc, *req.Ask); st.Due {
		t.Fatalf("a whole research: %+v, want not due", st)
	}
}

// An answer cut mid-stream (a server or network error after the provider began its answer) may be billed: it is a paid try of the
// question, never a free refusal of the provider that holds the job and leaves the question to be paid again every day.
func TestAsked_AnAnswerCutMidStreamIsAPaidTry(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	for _, kind := range []error{provider.ErrServer, provider.ErrNetwork} {
		q := planAsk("cut-"+kind.Error(), "A", true)
		a.fake.failWith("Claude", &provider.Error{Kind: kind, Status: 200, Started: true})
		if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
			t.Fatal("the answer was cut")
		}
		if st := askState(t, a, a.svc, q[0]); st.Due || st.Until.IsZero() || st.Fail != "provider" {
			t.Fatalf("%v after the answer began: %+v, want a paid try that waits", kind, st)
		}
		a.fake.failWith("Claude", nil)
		if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(planAsk("other-"+kind.Error(), "A", true))); err != nil {
			t.Fatalf("%v after the answer began held the job: %v", kind, err)
		}
	}
}

// A gateway's rate limit sent as the stream's first event (a 200 status, nothing of the answer: not started) is a refusal before any
// answer: the question keeps no try and the job's background calls are held.
func TestAsked_ARateLimitEventBeforeAnyAnswerHoldsTheJob(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrRateLimited, Status: 200})
	q := planAsk("gateway-limit", "A", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
		t.Fatal("the gateway refused")
	}
	if st := askState(t, a, a.svc, q[0]); !st.Due || st.Known {
		t.Fatalf("the question after the gateway's refusal: %+v, want due with no try", st)
	}
	a.fake.failWith("Claude", nil)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(planAsk("gateway-next", "A", true))); !errors.Is(err, ai.ErrAskHeld) {
		t.Fatalf("a background call after the refusal: %v, want the job held", err)
	}
}

// A provider's refusal of the request (a 400 for a schema keyword it does not take) is refused the same way every time: the questions
// wait like a transient failure, together, so the next passes of a scheduler send nothing; after the waits the question is final, and
// a new build asks it once more (a restart of the same build does not).
func TestAsked_ARequestTheProviderRefusedIsNotSentAgainOnEveryPass(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":50}`, 200, "")
	a.build = "1.0.0"
	a.svc = a.newService() // the box restarted on a build (the HTTP handler keeps the first service: not used below)
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrRequest, Status: 400, Message: "output_config.format.schema: For 'array' type, property 'maxItems' is not supported"})
	items := append(firstMatchItems(), ai.FirstMatchItem{Index: 2, Maker: "TP-Link", Product: "Archer AX53", Version: "1.9.0", Kind: "router", Ask: freshAsk(ai.AskFirstMatch)})
	check := func() error { _, err := a.svc.CheckFirstMatch(a.ctx(), "system", items); return err }
	if err := check(); err == nil {
		t.Fatal("the provider refused the request")
	}
	if n := a.fake.total(); n != 1 {
		t.Fatalf("%d calls, want 1", n)
	}
	st := askState(t, a, a.svc, *items[0].Ask)
	if st.Due || st.Alone || st.Final || st.Fail != "request_refused" || !st.Until.Equal(a.clock.Now().Add(time.Hour)) {
		t.Fatalf("after the refusal: %+v, want a wait of an hour for the batch together", st)
	}
	for pass := range 3 { // three passes of the scheduler within the hour
		a.clock.Add(5 * time.Minute)
		if err := check(); err == nil {
			t.Fatalf("pass %d: the waiting questions were taken", pass+1)
		}
	}
	if n := a.fake.total(); n != 1 {
		t.Fatalf("%d calls after three more passes, want still 1", n)
	}
	a.clock.Add(time.Hour)
	if err := check(); err == nil || a.fake.total() != 2 {
		t.Fatalf("after the wait: %v, %d calls, want the batch sent once more", err, a.fake.total())
	}
	if st := askState(t, a, a.svc, *items[1].Ask); st.Due || st.Until.Sub(a.clock.Now()) != 6*time.Hour {
		t.Fatalf("after the second refusal: %+v, want a wait of 6 hours", st)
	}
	a.clock.Add(7 * time.Hour)
	_ = check()
	if st := askState(t, a, a.svc, *items[0].Ask); !st.Final || a.fake.total() != 3 {
		t.Fatalf("after the third refusal: %+v, %d calls, want final", st, a.fake.total())
	}
	a.svc = a.newService() // a restart of the same build
	if st := askState(t, a, a.svc, *items[0].Ask); !st.Final {
		t.Fatalf("a restart of the same build: %+v, want still final", st)
	}
	a.build = "1.0.1"
	a.svc = a.newService()
	if st := askState(t, a, a.svc, *items[0].Ask); !st.Due {
		t.Fatalf("a new build: %+v, want due once", st)
	}
	a.fake.failWith("Claude", nil)
	a.fake.setAnswer(`{"items":[{"index":1,"cpe_vendor":"hp","cpe_product":"ilo","cves":[],"reason":"x"},{"index":2,"cpe_vendor":"","cpe_product":"","cves":[],"reason":"x"}]}`)
	if err := check(); err != nil || a.fake.total() != 4 {
		t.Fatalf("the new build's try: %v, %d calls", err, a.fake.total())
	}
}

// A provider's 4xx about the account or the model (credits run out, a key the provider no longer takes, a retired model, a payment
// required) is the provider's state, not the request's: it holds the job like a key or rate problem and counts no try of the question,
// so the question is asked again once the hold ends, never left final by an empty account.
func TestAsked_AnAccountRefusalHoldsTheJobAndCountsNoTry(t *testing.T) {
	for _, e := range []*provider.Error{
		{Kind: provider.ErrRequest, Status: 400, Message: "Your credit balance is too low to access the API. Please go to Plans & Billing to upgrade or purchase credits."},
		{Kind: provider.ErrRequest, Status: 400, Message: "API key not valid. Please pass a valid API key."},
		{Kind: provider.ErrRequest, Status: 402, Message: "Insufficient credits"},
		{Kind: provider.ErrRequest, Status: 404, Message: "model: claude-old-1"},
	} {
		a := newAPI(t)
		a.withProfile()
		a.fake.failWith("Claude", e)
		q := planAsk("account-"+e.Message, "A", true)
		if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
			t.Fatalf("%d %q: the provider refused", e.Status, e.Message)
		}
		if st := askState(t, a, a.svc, q[0]); st.Known || !st.Due {
			t.Errorf("%d %q: %+v, want the question given back with no try", e.Status, e.Message, st)
		}
		n := a.fake.total()
		_, err := a.svc.RunJob(a.ctx(), askedPlanSpec(planAsk("other-"+e.Message, "A", true)))
		if !errors.Is(err, ai.ErrAskHeld) || a.fake.total() != n {
			t.Errorf("%d %q: the next background call: %v, want the job held and nothing sent", e.Status, e.Message, err)
		}
	}
}

// An administrator who saves the profile a job runs on, or routes the job, may have ended a refusal of the request (a model the
// provider took back, a key, an address): the job's refused questions, final ones too, are asked once more. Another job's are not.
func TestAsked_AProfileSaveOrARoutingAsksTheRefusedQuestionsOnceMore(t *testing.T) {
	a := newAPI(t)
	id := a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrRequest, Status: 400, Message: "max_tokens: 64000 > 32000"})
	q := planAsk("refused-final", "A", true)
	for range 3 {
		_, _ = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
		a.clock.Add(7 * time.Hour)
	}
	if st := askState(t, a, a.svc, q[0]); !st.Final || st.Fail != "request_refused" {
		t.Fatalf("three refusals: %+v, want final", st)
	}
	a.want("PUT", "/ai/profiles/"+id, "admin", noKey(cloudBody("Claude", keyA)), 200, "")
	if st := askState(t, a, a.svc, q[0]); !st.Due {
		t.Fatalf("after the profile was saved: %+v, want due once", st)
	}
	_, _ = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	if st := askState(t, a, a.svc, q[0]); !st.Final {
		t.Fatalf("refused once more: %+v, want final again", st)
	}
	other := a.addProfile(cloudBody("Other", keyB))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"explain-finding":{"primary":"`+id+`","fallback":null},"cve-news":{"primary":"`+other+`","fallback":null}}}`, 200, "")
	if st := askState(t, a, a.svc, q[0]); st.Due {
		t.Fatalf("another job was routed: %+v, want this job's question still final", st)
	}
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"explain-finding":{"primary":"`+id+`","fallback":"`+other+`"},"cve-news":{"primary":"`+other+`","fallback":null}}}`, 200, "")
	if st := askState(t, a, a.svc, q[0]); !st.Due {
		t.Errorf("after the job was routed: %+v, want due once", st)
	}
}

// A batch the provider refuses for one item's content waits together twice; its last try is item by item, so the four other items are
// answered and only the item the provider refuses goes final.
func TestAsked_ABatchRefusedForOneItemIsolatesItOnTheLastTry(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":100}`, 200, "")
	var items []ai.FirstMatchItem
	for i := 1; i <= 5; i++ {
		p := fmt.Sprintf("Router %d", i)
		if i == 3 {
			p = "Router FILTERED"
		}
		items = append(items, ai.FirstMatchItem{Index: i, Maker: "Acme", Product: p, Version: "1.0", Kind: "router", Ask: freshAsk(ai.AskFirstMatch)})
	}
	a.fake.answerFor = func(req provider.Request) (provider.Response, error) {
		text := req.System
		for _, m := range req.Messages {
			text += m.Text
		}
		if strings.Contains(text, "FILTERED") {
			return provider.Response{}, &provider.Error{Kind: provider.ErrRequest, Status: 400, Message: "The response was filtered due to the prompt triggering content management policy"}
		}
		var rs []string
		for i := 1; i <= 5; i++ {
			if strings.Contains(text, fmt.Sprintf("Router %d", i)) {
				rs = append(rs, fmt.Sprintf(`{"index":%d,"cpe_vendor":"","cpe_product":"","cves":[],"reason":"x"}`, i))
			}
		}
		return provider.Response{Text: `{"items":[` + strings.Join(rs, ",") + `]}`, Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopEnd}, nil
	}
	pass := func() { // a scheduler's pass: what the ledger lets it ask, a batch, or each item alone when the ledger says so
		var due, alone []ai.FirstMatchItem
		for _, it := range items {
			if st := askState(t, a, a.svc, *it.Ask); st.Due && st.Alone {
				alone = append(alone, it)
			} else if st.Due {
				due = append(due, it)
			}
		}
		calls := [][]ai.FirstMatchItem{}
		if len(due) > 0 {
			calls = append(calls, due)
		}
		for _, it := range alone {
			calls = append(calls, []ai.FirstMatchItem{it})
		}
		for _, c := range calls {
			if _, err := a.svc.CheckFirstMatch(a.ctx(), "system", c); err == nil {
				var as []ai.Asked
				for _, it := range c {
					as = append(as, it.Ask.Asked)
				}
				_ = a.svc.AskDone(a.ctx(), as)
			}
		}
	}
	pass()
	a.clock.Add(time.Hour + time.Minute)
	pass()
	if n := a.fake.total(); n != 2 {
		t.Fatalf("%d calls after two passes, want the batch twice", n)
	}
	a.clock.Add(6*time.Hour + time.Minute)
	pass()
	if n := a.fake.total(); n != 7 {
		t.Fatalf("%d calls after the last try, want 2 + 5 alone", n)
	}
	for _, it := range items {
		st := askState(t, a, a.svc, *it.Ask)
		if it.Index == 3 && !st.Final || it.Index != 3 && !st.Kept {
			t.Errorf("item %d: %+v, want only the filtered one final and the others kept", it.Index, st)
		}
	}
}

// A provider's content filter refuses this request's content, not the key or the account, even when it answers 403 and its message
// names credits (a moderation flag: "No credits were charged"): the question waits on the request ladder and the job is not held.
func TestAsked_AContentRefusalIsTheQuestionsNotTheAccount(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrContentRefused, Status: 403, Message: `Your input was flagged for "violence". No credits were charged.`})
	q := planAsk("flagged", "A", true)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil {
		t.Fatal("the provider refused")
	}
	if st := askState(t, a, a.svc, q[0]); st.Due || st.Fail != "request_refused" || !st.Until.Equal(a.clock.Now().Add(time.Hour).UTC()) {
		t.Fatalf("the flagged question: %+v, want a refused request that waits an hour", st)
	}
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.IsZero() {
		t.Fatalf("the job is held until %v, want not held", until)
	}
	a.fake.failWith("Claude", nil)
	if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(planAsk("next", "A", true))); err != nil {
		t.Errorf("the next question of the job: %v, want it sent", err)
	}
}

// A refusal the box reads as the key's or the account's (a 403 a provider words in no way the box knows) holds the job; when the same
// question is refused the same way by the first call after the hold, it is that question's: it waits on the request ladder and the
// job goes on. A refusal for another question still holds the job: the account's state is not lost.
func TestAsked_AnItemRefusedAgainAfterTheHoldIsHeldAloneNotTheJob(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrAuth, Status: 403, Message: "request denied"})
	q := planAsk("denied", "A", true)
	_, _ = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); until.IsZero() {
		t.Fatal("the first refusal: want the job held")
	}
	a.clock.Add(16 * time.Minute)
	_, _ = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	if st := askState(t, a, a.svc, q[0]); st.Due || st.Fail != "request_refused" || !st.Until.Equal(a.clock.Now().Add(time.Hour).UTC()) {
		t.Fatalf("refused again after the hold: %+v, want its own refused request, an hour's wait", st)
	}
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.IsZero() {
		t.Fatalf("refused again after the hold: the job is held until %v, want not held", until)
	}
	n := a.fake.total()
	_, _ = a.svc.RunJob(a.ctx(), askedPlanSpec(planAsk("other", "A", true)))
	if a.fake.total() != n+1 {
		t.Fatal("another question: want it sent")
	}
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.Equal(a.clock.Now().Add(time.Hour).UTC()) {
		t.Errorf("another question refused: the job is held until %v, want the next hold step (an hour)", until)
	}
}

// A batch the provider refuses as a key or account problem because of one item's content (a 403 the box cannot tell from one) holds the
// job; refused again by the first call after the hold, it is asked item by item at once: the other items are answered, only the one
// item waits on the request ladder, and the job is not held.
func TestAsked_ABatchRefusedAgainAfterTheHoldIsAskedItemByItem(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":100}`, 200, "")
	var items []ai.FirstMatchItem
	for i := 1; i <= 4; i++ {
		p := fmt.Sprintf("Router %d", i)
		if i == 2 {
			p = "Router FLAGGED"
		}
		items = append(items, ai.FirstMatchItem{Index: i, Maker: "Acme", Product: p, Version: "1.0", Kind: "router", Ask: freshAsk(ai.AskFirstMatch)})
	}
	a.fake.answerFor = func(req provider.Request) (provider.Response, error) {
		text := req.System
		for _, m := range req.Messages {
			text += m.Text
		}
		if strings.Contains(text, "FLAGGED") {
			return provider.Response{}, &provider.Error{Kind: provider.ErrAuth, Status: 403, Message: "request denied"}
		}
		var rs []string
		for i := 1; i <= 4; i++ {
			if strings.Contains(text, fmt.Sprintf("Router %d", i)) {
				rs = append(rs, fmt.Sprintf(`{"index":%d,"cpe_vendor":"","cpe_product":"","cves":[],"reason":"x"}`, i))
			}
		}
		return provider.Response{Text: `{"items":[` + strings.Join(rs, ",") + `]}`, Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}, Stop: provider.StopEnd}, nil
	}
	pass := func() { // a scheduler's pass: the due items in one batch, the ones the ledger asks alone each in a call of its own
		var due, alone []ai.FirstMatchItem
		for _, it := range items {
			if st := askState(t, a, a.svc, *it.Ask); st.Due && st.Alone {
				alone = append(alone, it)
			} else if st.Due {
				due = append(due, it)
			}
		}
		calls := [][]ai.FirstMatchItem{}
		if len(due) > 0 {
			calls = append(calls, due)
		}
		for _, it := range alone {
			calls = append(calls, []ai.FirstMatchItem{it})
		}
		for _, c := range calls {
			if _, err := a.svc.CheckFirstMatch(a.ctx(), "system", c); err == nil {
				var as []ai.Asked
				for _, it := range c {
					as = append(as, it.Ask.Asked)
				}
				_ = a.svc.AskDone(a.ctx(), as)
			}
		}
	}
	pass()
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); until.IsZero() || a.fake.total() != 1 {
		t.Fatalf("the first refusal: %d calls, held until %v, want one call and the job held", a.fake.total(), until)
	}
	a.clock.Add(16 * time.Minute)
	pass() // the same batch, refused again: split
	for _, it := range items {
		if st := askState(t, a, a.svc, *it.Ask); !st.Due || !st.Alone {
			t.Fatalf("item %d after the second refusal: %+v, want due at once, alone", it.Index, st)
		}
	}
	pass()
	if n := a.fake.total(); n != 2+4 {
		t.Fatalf("%d calls, want the batch twice and then each item alone", n)
	}
	for _, it := range items {
		st := askState(t, a, a.svc, *it.Ask)
		if it.Index == 2 && (st.Due || st.Fail != "request_refused" || st.Until.IsZero()) || it.Index != 2 && !st.Kept {
			t.Errorf("item %d: %+v, want only the flagged one waiting as a refused request and the others kept", it.Index, st)
		}
	}
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.IsZero() {
		t.Errorf("the job is held until %v, want not held once the others answered", until)
	}
}

// Only a hold a 403 set that names nothing of the account can turn into the questions' own refusal: an unreachable provider, a server
// error, a rate limit, a rejected key (401), an exhausted credit (402 or its words), a 403 that names the key, the project or the API,
// a gateway's 403 page and a 403 after a hold another cause set hold the job step after step (15 minutes, an hour, 6 hours, a day) for
// the same question, which never fails and never goes final.
func TestAsked_AnOutageHoldsTheJobStepAfterStepAndNeverFailsTheQuestion(t *testing.T) {
	for name, e := range map[string]*provider.Error{
		"unreachable":  {Kind: provider.ErrNetwork, Message: "connection failed"},
		"server error": {Kind: provider.ErrServer, Status: 503},
		"rate limit":   {Kind: provider.ErrRateLimited, Status: 429},
		"401":          {Kind: provider.ErrAuth, Status: 401, Message: "invalid x-api-key"},
		"402":          {Kind: provider.ErrRequest, Status: 402, Message: "Insufficient credits"},
		"credit words": {Kind: provider.ErrRequest, Status: 400, Message: "Your credit balance is too low to access the API."},
		// 403s that name the key, the project or the API: the account's, never possibly the content's
		"403 key without permission": {Kind: provider.ErrAuth, Status: 403, Message: "Your API key does not have permission to use the specified resource."},
		"403 project without access": {Kind: provider.ErrAuth, Status: 403, Message: "Project `proj_abc` does not have access to model `gpt-4o`"},
		"403 API disabled":           {Kind: provider.ErrAuth, Status: 403, Message: "Generative Language API has not been used in project 123 before or it is disabled."},
		// a web filter or gateway in front of the provider that blocks the box: its page is not the provider's word
		"403 page of a gateway": {Kind: provider.ErrAuth, Status: 403, Message: "<html><body>Request denied</body></html>", NotJSON: true},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.withProfile()
			a.fake.failWith("Claude", e)
			q := planAsk("outage", "A", true)
			for i, step := range []time.Duration{15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
				if _, err := a.svc.RunJob(a.ctx(), askedPlanSpec(q)); err == nil || errors.Is(err, ai.ErrAskHeld) {
					t.Fatalf("call %d: %v, want sent and refused", i+1, err)
				}
				if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.Equal(a.clock.Now().Add(step).UTC()) {
					t.Fatalf("call %d: the job is held until %v, want %v from now", i+1, until, step)
				}
				if st := askState(t, a, a.svc, q[0]); st.Known || !st.Due || st.Final {
					t.Fatalf("call %d: %+v, want the question given back, no failure", i+1, st)
				}
				a.clock.Add(step + time.Minute)
			}
		})
	}
	// a 403 after a hold another cause set is held again: only two 403s in a row are the questions'
	a := newAPI(t)
	a.withProfile()
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrServer, Status: 503})
	q := planAsk("mixed", "A", true)
	_, _ = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	a.clock.Add(16 * time.Minute)
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrAuth, Status: 403, Message: "request denied"})
	_, _ = a.svc.RunJob(a.ctx(), askedPlanSpec(q))
	if st := askState(t, a, a.svc, q[0]); st.Known {
		t.Errorf("a 403 after a server error's hold: %+v, want the question given back", st)
	}
	if until := a.svc.HeldUntil(a.ctx(), ai.JobExplainFinding); !until.Equal(a.clock.Now().Add(time.Hour).UTC()) {
		t.Errorf("a 403 after a server error's hold: held until %v, want the next step", until)
	}
}
