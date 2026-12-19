package ai_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/modules/ai"
)

type sentAlert struct {
	id, title, text string
	high            bool
}

// budgetWatch builds a service over a's database with Alert wired (a restart: the meter is seeded from ai_activity) and returns its
// budget-watch job.
func budgetWatch(t *testing.T, a *api, alerts *[]sentAlert) func(context.Context) error {
	t.Helper()
	svc, err := ai.New(a.ctx(), ai.Config{DB: a.db, Secrets: a.sec, Audit: audit.New(a.clock.Now), Log: slog.New(slog.DiscardHandler), Clock: a.clock.Now,
		Alert: func(_ context.Context, id, title, text string, high bool) error {
			*alerts = append(*alerts, sentAlert{id, title, text, high})
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range svc.Jobs() {
		if j.Name == "budget-watch" {
			if j.Housekeeping {
				t.Fatal("the budget watch calls out, so it is not housekeeping")
			}
			return j.Run
		}
	}
	t.Fatal("no budget-watch job although Alert is wired")
	return nil
}

// The box's monthly budget warns once at 80 % (medium) and once at 100 % (high), across restarts; raising the budget arms its
// alerts again. The text says the use, the renewal day and where to raise it.
func TestBudgetWatchWarnsAt80AndStopsAt100(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":10000,"redact_pii":true}`, 200, "")
	var alerts []sentAlert
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil || len(alerts) != 0 {
		t.Fatalf("nothing used: %v %v", err, alerts)
	}
	a.fake.setUsage(4000, 4500)
	a.explain("CVE-2022-27593", 200, "")
	for range 2 { // a second run and a restart send nothing more
		if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil {
			t.Fatal(err)
		}
	}
	if len(alerts) != 1 || alerts[0].high || !strings.Contains(alerts[0].title, "80 %") ||
		!strings.Contains(alerts[0].text, "8,500 of 10,000 tokens used this month (85 %)") || !strings.Contains(alerts[0].text, "renews on 1 Dec 2026") ||
		!strings.Contains(alerts[0].text, "Settings, AI") {
		t.Fatalf("alerts at 85 %% = %+v", alerts)
	}
	// past 100 %: the call that passed it keeps its answer, the next is refused, and one high alert goes out
	a.facts.mu.Lock()
	a.facts.assets["CVE-2022-27593"][0].Name = "NAS-2"
	a.facts.mu.Unlock()
	a.fake.setUsage(1000, 1000)
	a.explain("CVE-2022-27593", 200, "")
	a.facts.mu.Lock()
	a.facts.assets["CVE-2022-27593"][0].Name = "NAS-3"
	a.facts.mu.Unlock()
	if msg := a.explain("CVE-2022-27593", 429, "budget_reached")["error"].(map[string]any)["message"].(string); !strings.HasPrefix(msg, "This month's AI budget of 10,000 tokens is used up, so AI jobs are stopped until it renews on 1 Dec 2026.") {
		t.Fatalf("message = %q", msg)
	}
	for range 2 {
		if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil {
			t.Fatal(err)
		}
	}
	if len(alerts) != 2 || !alerts[1].high || !strings.Contains(alerts[1].title, "is used up") || !strings.Contains(alerts[1].text, "AI jobs are stopped until the budget renews") {
		t.Fatalf("alerts at 105 %% = %+v", alerts)
	}
	// a higher budget arms its alerts again: at 105 % of 10,000 that is 42 % of 25,000, so nothing yet
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":25000,"redact_pii":true}`, 200, "")
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil || len(alerts) != 2 {
		t.Fatalf("after raising: %v %+v", err, alerts)
	}
	// a new month starts again from nothing
	a.clock.Add(31 * 24 * time.Hour)
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":10000,"redact_pii":true}`, 200, "")
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil || len(alerts) != 2 {
		t.Fatalf("new month: %v %+v", err, alerts)
	}
}

// A profile's own budget warns with the profile's name; the box's budget, far from 80 %, says nothing.
func TestBudgetWatchNamesTheProfile(t *testing.T) {
	a := newAPI(t)
	a.addProfile(strings.Replace(cloudBody("Claude", keyA), `"monthly_budget":60000`, `"monthly_budget":10000`, 1))
	a.fake.setAnswer(goodExplain)
	a.fake.setUsage(4000, 4500)
	a.explain("CVE-2022-27593", 200, "")
	var alerts []sentAlert
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].high || !strings.Contains(alerts[0].text, `The own monthly limit of the AI model "Claude"`) || !strings.Contains(alerts[0].text, "8,500 of 10,000") {
		t.Fatalf("alerts = %+v", alerts)
	}
	if p := a.want("GET", "/ai/profiles", "viewer", "", 200, "")["items"].([]any)[0].(map[string]any); p["used_month"] != float64(8500) || p["monthly_budget"] != float64(10000) {
		t.Fatalf("profile = %v", p)
	}
}

// The runaway fuse. A job may call the AI 30 times in a minute; the next call is refused before anything is sent (429
// rate_limited), the trip writes one audit line for the minute, and the next minute the job runs again.
func TestRunawayFuseCutsALoopAndSaysSo(t *testing.T) {
	a := newAskAPI(t)
	for range 30 {
		a.fake.play(turn{text: "Nothing."})
		a.ask("Which machines still expose RDP?", 200, "")
	}
	calls := a.fake.total()
	for range 2 {
		m := a.ask("Which machines still expose RDP?", 429, "rate_limited")
		if msg := m["error"].(map[string]any)["message"].(string); !strings.Contains(msg, "more than 30 times in one minute, which looks like a loop") || !strings.Contains(msg, "Nothing was sent") {
			t.Fatalf("message = %q", msg)
		}
	}
	if a.fake.total() != calls {
		t.Fatal("a call past the fuse reached the provider")
	}
	n := 0
	for _, r := range a.auditRows() {
		if strings.HasPrefix(r, "ai.fuse ask-my-data ") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("fuse audit lines = %d: %v", n, a.auditRows())
	}
	// another job is not held by this one's fuse, and the next minute this one runs again
	a.fake.setAnswer(goodExplain)
	a.explain("CVE-2022-27593", 200, "")
	a.clock.Add(time.Minute)
	a.fake.play(turn{text: "Nothing."})
	a.ask("Which machines still expose RDP?", 200, "")
}

// Review of #688: "used up" only when the tokens spent reach the budget. At 90 % with the last 10 % held by a call in flight, the
// next call is refused for a moment (429 rate_limited with retry_after), never told the budget is used up; once the hold is given
// back it goes. A call the budget refuses (budget_reached) carries retry_after too: the seconds until the budget renews.
func TestBudgetHeldByCallsInFlightIsNotUsedUp(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":10000,"redact_pii":true}`, 200, "")
	a.fake.setUsage(4500, 4500)
	a.explain("CVE-2022-27593", 200, "")
	release := a.svc.HoldBudget(1200)
	rename := func(n string) {
		a.facts.mu.Lock()
		a.facts.assets["CVE-2022-27593"][0].Name = n
		a.facts.mu.Unlock()
	}
	rename("NAS-2")
	calls := a.fake.total()
	e := a.explain("CVE-2022-27593", 429, "rate_limited")["error"].(map[string]any)
	if msg := e["message"].(string); strings.Contains(msg, "used up") || !strings.Contains(msg, "holding the rest of this month's AI budget") || !strings.Contains(msg, "Try again in a few seconds") {
		t.Fatalf("message = %q", msg)
	}
	if e["retry_after"] != float64(15) || a.fake.total() != calls {
		t.Fatalf("retry_after = %v, calls %d -> %d", e["retry_after"], calls, a.fake.total())
	}
	release()
	a.fake.setUsage(1000, 1000)
	a.explain("CVE-2022-27593", 200, "")
	rename("NAS-3")
	e = a.explain("CVE-2022-27593", 429, "budget_reached")["error"].(map[string]any)
	if n, ok := e["retry_after"].(float64); !ok || n < 1 || n > 31*24*3600 || !strings.Contains(e["message"].(string), "is used up") {
		t.Fatalf("used up: %v", e)
	}
}

// Review of #688: a scheduled job (response plans, Actor "system") pauses at 80 % of the month's budget so a person's questions keep
// the rest, and at 100 % it stops without writing a capped row each run; nothing reaches the provider either way.
func TestScheduledJobsPauseAt80AndWriteNoRowWhenUsedUp(t *testing.T) {
	a := newAPI(t)
	id := a.withProfile()
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"response-plan": {id, ""}, "explain-finding": {id, ""}}), 200, "")
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":10000,"redact_pii":true}`, 200, "")
	plan := func() error {
		_, err := a.svc.RunJob(a.ctx(), ai.JobSpec{Job: ai.JobResponsePlan, Actor: "system", Ask: sysAsk(), Task: "Write a plan.", Question: "Write the response plan.", MaxTokens: 100})
		return err
	}
	a.fake.setUsage(4000, 4000)
	a.explain("CVE-2022-27593", 200, "") // 80 %
	rows, calls := len(a.activity()), a.fake.total()
	for _, want := range []string{"pause at 80 % of this month's AI budget", "is used up"} {
		for range 3 {
			err := plan()
			e, ok := apierr.As(err)
			if !ok || e.Code != "budget_reached" || !strings.Contains(e.Message, want) || e.Extra["retry_after"] == nil {
				t.Fatalf("plan at %q: %v", want, err)
			}
		}
		if len(a.activity()) != rows || a.fake.total() != calls {
			t.Fatalf("a paused plan wrote a row or reached the provider: rows %d -> %d, calls %d -> %d", rows, len(a.activity()), calls, a.fake.total())
		}
		if want == "is used up" {
			break
		}
		// a person's question still goes in the last 20 % (and here uses the budget up)
		a.facts.mu.Lock()
		a.facts.assets["CVE-2022-27593"][0].Name = "NAS-" + want
		a.facts.mu.Unlock()
		a.fake.setUsage(1500, 1500)
		a.explain("CVE-2022-27593", 200, "")
		rows, calls = len(a.activity()), a.fake.total()
	}
}

// A profile's own monthly budget that is used up (no fallback) stops a scheduled job like the shared budget does: 429
// budget_reached, no provider call and no capped ai_activity row every 5 minutes for the rest of the month. A person's call still
// gets its row.
func TestScheduledJobsWriteNoRowWhenTheProfileBudgetIsUsedUp(t *testing.T) {
	a := newAPI(t)
	id := a.addProfile(strings.Replace(cloudBody("Claude", keyA), `"monthly_budget":60000`, `"monthly_budget":1000`, 1))["id"].(string)
	a.fake.setAnswer(goodExplain)
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"response-plan": {id, ""}, "explain-finding": {id, ""}}), 200, "")
	a.fake.setUsage(1200, 300) // the first call passes the profile's own budget of 1,000 (the shared one is far off)
	a.explain("CVE-2022-27593", 200, "")
	rows, calls := len(a.activity()), a.fake.total()
	for range 3 {
		_, err := a.svc.RunJob(a.ctx(), ai.JobSpec{Job: ai.JobResponsePlan, Actor: "system", Ask: sysAsk(), Task: "Write a plan.", Question: "Write the response plan.", MaxTokens: 100})
		e, ok := apierr.As(err)
		if !ok || e.Code != "budget_reached" || !strings.Contains(e.Message, "The AI model Claude has used its own monthly limit") || e.Extra["retry_after"] == nil {
			t.Fatalf("scheduled plan: %v", err)
		}
	}
	if len(a.activity()) != rows || a.fake.total() != calls {
		t.Fatalf("a stopped scheduled plan wrote a row or reached the provider: rows %d -> %d, calls %d -> %d", rows, len(a.activity()), calls, a.fake.total())
	}
	// the reasons alternate (the shared budget used up, then raised again): each is logged once for the month
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":1500,"redact_pii":true}`, 200, "")
	if _, err := a.svc.RunJob(a.ctx(), ai.JobSpec{Job: ai.JobResponsePlan, Actor: "system", Ask: sysAsk(), Task: "Write a plan.", Question: "Write the response plan.", MaxTokens: 100}); err == nil {
		t.Fatal("the shared budget is used up")
	}
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true}`, 200, "")
	if _, err := a.svc.RunJob(a.ctx(), ai.JobSpec{Job: ai.JobResponsePlan, Actor: "system", Ask: sysAsk(), Task: "Write a plan.", Question: "Write the response plan.", MaxTokens: 100}); err == nil {
		t.Fatal("the profile budget is used up")
	}
	if n := a.logBuf.count("scheduled AI jobs stop"); n != 2 {
		t.Fatalf("log lines = %d, want one per reason", n)
	}
	a.facts.mu.Lock()
	a.facts.assets["CVE-2022-27593"][0].Name = "NAS-2" // a cache miss
	a.facts.mu.Unlock()
	a.explain("CVE-2022-27593", 429, "budget_reached")
	if len(a.activity()) != rows+1 {
		t.Fatalf("a person's call keeps its capped row: rows %d -> %d", rows, len(a.activity()))
	}
}

// A scheduled plan whose profile is used up goes to its free fallback like any call (a row on the fallback, no 429); when the
// fallback is only held by calls in flight it is busy, not used up: 429 rate_limited and no "used up" log line.
func TestScheduledJobsUseTheFallbackOfAUsedUpProfile(t *testing.T) {
	a := newAPI(t)
	small := func(name, key string) string {
		return strings.Replace(cloudBody(name, key), `"monthly_budget":60000`, `"monthly_budget":1000`, 1)
	}
	p1 := a.addProfile(small("Claude", keyA))["id"].(string)
	p2 := a.addProfile(small("Backup", keyB))["id"].(string)
	a.fake.setAnswer(goodExplain)
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"response-plan": {p1, p2}, "explain-finding": {p1, ""}}), 200, "")
	a.fake.setUsage(1200, 300) // the primary passes its own budget
	a.explain("CVE-2022-27593", 200, "")
	plan := func() error {
		_, err := a.svc.RunJob(a.ctx(), ai.JobSpec{Job: ai.JobResponsePlan, Actor: "system", Ask: sysAsk(), Task: "Write a plan.", Question: "Write the response plan.", MaxTokens: 100})
		return err
	}
	release := a.svc.HoldProfileBudget(p2, 1000, 1200)
	err := plan()
	if e, ok := apierr.As(err); !ok || e.Code != "rate_limited" {
		t.Fatalf("fallback held by calls in flight: %v", err)
	}
	release()
	rows := len(a.activity())
	if err := plan(); err != nil {
		t.Fatalf("the free fallback should answer: %v", err)
	}
	if act := a.activity(); len(act) != rows+1 || act[len(act)-1].Profile != "Backup" {
		t.Fatalf("want one new row on the fallback, got %d -> %d", rows, len(act))
	}
	if n := a.logBuf.count("scheduled AI jobs stop"); n != 0 {
		t.Fatalf("a busy or answered plan logged a budget stop %d times", n)
	}
}

// Review of #688: with the alert channels off (notify off) the budget watch is not an error every 5 minutes; it sends the notice once
// they are on again.
func TestBudgetWatchWaitsQuietlyWhileAlertsAreOff(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":10000,"redact_pii":true}`, 200, "")
	a.fake.setUsage(4000, 4500)
	a.explain("CVE-2022-27593", 200, "")
	off, sent := true, 0
	svc, err := ai.New(a.ctx(), ai.Config{DB: a.db, Secrets: a.sec, Audit: audit.New(a.clock.Now), Log: slog.New(slog.DiscardHandler), Clock: a.clock.Now,
		Alert: func(context.Context, string, string, string, bool) error {
			if off {
				return fmt.Errorf("%w: notify: the module is off", ai.ErrAlertOff)
			}
			sent++
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	var run func(context.Context) error
	for _, j := range svc.Jobs() {
		if j.Name == "budget-watch" {
			run = j.Run
		}
	}
	if err := run(a.ctx()); err != nil || sent != 0 {
		t.Fatalf("notify off: %v, sent %d", err, sent)
	}
	off = false
	if err := run(a.ctx()); err != nil || sent != 1 {
		t.Fatalf("notify on again: %v, sent %d", err, sent)
	}
}

// A profile's own monthly limit is a second, lower limit: when it stops the AI, raising the box's budget (what an administrator tries
// first) does not help, so the refusal names the model's own limit and says it is not the box's budget. Removing the own limit, or
// raising it, lets the next call go at once, without a restart. A new profile has no own limit unless one is set.
func TestTheBudgetThatStopsTheAIIsTheOneNamedAndRaised(t *testing.T) {
	a := newAPI(t)
	body := strings.Replace(cloudBody("Claude", keyA), `"monthly_budget":60000`, `"monthly_budget":1000`, 1)
	id := a.addProfile(body)["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"explain-finding": {id, ""}}), 200, "")
	a.fake.setAnswer(goodExplain)
	a.fake.setUsage(1200, 300) // the first call passes the model's own limit of 1,000; the box's 6,000,000 is far off
	a.explain("CVE-2022-27593", 200, "")
	nextCVE := func() { // a cache miss, so the next explain asks the AI again
		a.facts.mu.Lock()
		a.facts.assets["CVE-2022-27593"][0].Name += "+"
		a.facts.mu.Unlock()
	}
	stopped := func(when string) {
		t.Helper()
		nextCVE()
		m := a.explain("CVE-2022-27593", 429, "budget_reached")
		msg, _ := m["error"].(map[string]any)["message"].(string)
		for _, want := range []string{"The AI model Claude has used its own monthly limit of 1,000 tokens", "not the box's monthly AI budget", "raise or remove it in Settings, AI, AI models (Edit)"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("%s: the refusal does not say %q: %s", when, want, msg)
			}
		}
	}
	stopped("own limit used up")
	// What the administrator tries first: raise the box's budget. The profile's own limit still stops it, and the text says so.
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":20000000,"redact_pii":true}`, 200, "")
	stopped("after raising the box's budget")
	var p map[string]any
	for _, it := range a.want("GET", "/ai/profiles", "viewer", "", 200, "")["items"].([]any) {
		if it.(map[string]any)["id"] == id {
			p = it.(map[string]any)
		}
	}
	if p["monthly_budget"] != float64(1000) {
		t.Fatalf("own limit = %v, want 1000", p["monthly_budget"])
	}
	// Removing the own limit (null) lets the next call go at once: the box's budget alone limits the profile now.
	a.want("PUT", "/ai/profiles/"+id, "admin", strings.Replace(noKey(body), `"monthly_budget":1000`, `"monthly_budget":null`, 1), 200, "")
	nextCVE()
	a.explain("CVE-2022-27593", 200, "")
	for _, it := range a.want("GET", "/ai/profiles", "viewer", "", 200, "")["items"].([]any) {
		if m := it.(map[string]any); m["id"] == id && m["monthly_budget"] != nil {
			t.Fatalf("own limit after removing it = %v, want null", m["monthly_budget"])
		}
	}
	// A new profile without a limit in the request has none; an own limit of 0 is refused (none is null).
	added := a.addProfile(strings.Replace(internalBody("Local"), `,"monthly_budget":300000`, ``, 1))
	if added["monthly_budget"] != nil {
		t.Fatalf("a new profile without a limit got %v", added["monthly_budget"])
	}
	a.want("POST", "/ai/profiles", "admin", strings.Replace(internalBody("Local 2"), `"monthly_budget":300000`, `"monthly_budget":0`, 1), 400, "invalid") // none is null
}

// An administrator sets any budget, however large, or none: an unlimited box stops and warns about nothing for its own budget (only
// the providers' limits apply), still counts every token, and lets the automatic research run on its daily number of calls alone. A
// profile's own limit still stops that profile's jobs on an unlimited box. The setting survives a restart and is stored so that a
// release before unlimited budgets reads a valid budget.
func TestAnyBudgetOrUnlimited(t *testing.T) {
	a := newAPI(t)
	huge := `{"tier":"med","monthly_budget":5000000000000,"redact_pii":true}` // five trillion tokens
	if got := a.want("PUT", "/ai/config", "admin", huge, 200, ""); got["monthly_budget"] != float64(5_000_000_000_000) {
		t.Fatalf("a very large budget = %v", got["monthly_budget"])
	}
	// the largest a browser keeps exact is taken, one more is not
	if got := a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":9007199254740991,"redact_pii":true}`, 200, ""); got["monthly_budget"] != float64(1<<53-1) {
		t.Fatalf("the largest budget = %v", got["monthly_budget"])
	}
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":9007199254740992,"redact_pii":true}`, 400, "")
	id := a.addProfile(strings.Replace(cloudBody("Claude", keyA), `"monthly_budget":60000`, `"monthly_budget":1000`, 1))["id"].(string)
	a.want("PUT", "/ai/assignments", "admin", assignBody(false, map[string][2]string{"explain-finding": {id, ""}}), 200, "")
	a.fake.setAnswer(goodExplain)
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":1000,"redact_pii":true}`, 200, "")
	a.fake.setUsage(1200, 300)
	a.explain("CVE-2022-27593", 200, "")
	// Unlimited: the box's budget is gone (null), the meter still counts the 1,500 tokens.
	got := a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":null,"redact_pii":true}`, 200, "")
	if got["monthly_budget"] != nil || got["month_used"] != float64(1500) {
		t.Fatalf("unlimited = %v, used %v", got["monthly_budget"], got["month_used"])
	}
	if u := a.want("GET", "/ai/usage", "viewer", "", 200, ""); u["monthly_budget"] != nil {
		t.Fatalf("usage budget = %v", u["monthly_budget"])
	}
	// ... the model's own limit of 1,000, spent, still stops its jobs, and says so
	a.facts.mu.Lock()
	a.facts.assets["CVE-2022-27593"][0].Name += "+"
	a.facts.mu.Unlock()
	m := a.explain("CVE-2022-27593", 429, "budget_reached")
	if msg, _ := m["error"].(map[string]any)["message"].(string); !strings.Contains(msg, "own monthly limit of 1,000 tokens") {
		t.Fatalf("the profile limit on an unlimited box: %s", msg)
	}
	// ... without it, nothing stops a call: the box is far past what any budget it had would allow
	a.want("PUT", "/ai/profiles/"+id, "admin", strings.Replace(noKey(cloudBody("Claude", keyA)), `"monthly_budget":60000`, `"monthly_budget":null`, 1), 200, "")
	a.fake.setUsage(50_000, 10_000)
	for i := range 3 {
		a.facts.mu.Lock()
		a.facts.assets["CVE-2022-27593"][0].Name += fmt.Sprint(i)
		a.facts.mu.Unlock()
		a.explain("CVE-2022-27593", 200, "")
	}
	// ... the budget watch has no box budget to warn about, and the research has no share to use up
	var alerts []sentAlert
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil || len(alerts) != 0 {
		t.Fatalf("alerts on an unlimited box = %v %v", alerts, err)
	}
	if a.svc.ResearchShareUsed(a.ctx()) {
		t.Fatal("the research share is used up on an unlimited box")
	}
	// ... and the setting survives a restart, stored with a budget an earlier release reads (150,000,000, its highest)
	if back := newAPIOver(a.env).want("GET", "/ai/config", "viewer", "", 200, ""); back["monthly_budget"] != nil {
		t.Fatalf("after restart = %v", back["monthly_budget"])
	}
	var raw string
	if err := a.db.Reader().QueryRowContext(a.ctx(), `SELECT value FROM ai_setting WHERE key = 'config'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"budget":0`) || !strings.Contains(raw, `"monthly_budget":150000000`) {
		t.Fatalf("stored config = %s", raw)
	}
}

// A stored setting is read over the defaults: "budget" when it is there (0 = unlimited), else "monthly_budget" of an earlier
// release, else the default stays.
func TestStoredBudgetIsReadOverTheDefault(t *testing.T) {
	for raw, want := range map[string]int{
		`{"tier":"med","redact_pii":true}`:                                                   ai.DefaultMonthlyBudget,
		`{"tier":"med","redact_pii":true,"monthly_budget":250000}`:                           250_000,
		`{"tier":"med","redact_pii":true,"monthly_budget":150000000,"budget":0}`:             0,
		`{"tier":"med","redact_pii":true,"monthly_budget":150000000,"budget":5000000000000}`: 5_000_000_000_000,
	} {
		s := ai.DefaultSettings()
		if err := json.Unmarshal([]byte(raw), &s); err != nil || s.MonthlyBudget != want {
			t.Errorf("%s: budget %d %v, want %d", raw, s.MonthlyBudget, err, want)
		}
	}
}
