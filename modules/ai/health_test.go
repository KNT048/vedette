package ai_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// alertingService is a second service over a's database and fake providers with Alert wired: its own requests are in its own health
// (kept in memory since it started), and its budget-watch job is returned.
// distinctItems is identifyItems with a version of its own, so the repeat limit of a background job (the same input many times a day)
// never holds a call back.
func distinctItems(n int) []ai.IdentifyItem {
	it := identifyItems()
	it[0].Version = fmt.Sprintf("8.2.1.%d", n)
	return it
}

func alertingService(t *testing.T, a *api, alerts *[]sentAlert) (*ai.Service, func(context.Context) error) {
	t.Helper()
	svc, err := ai.New(a.ctx(), ai.Config{DB: a.db, Secrets: a.sec, Audit: audit.New(a.clock.Now), Log: slog.New(slog.DiscardHandler), Clock: a.clock.Now,
		Factory: a.fake.factory, Sleep: a.clock.sleep,
		Alert: func(_ context.Context, id, title, text string, high bool) error {
			*alerts = append(*alerts, sentAlert{id, title, text, high})
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range svc.Jobs() {
		if j.Name == "budget-watch" {
			return svc, j.Run
		}
	}
	t.Fatal("no budget-watch job")
	return nil, nil
}

// A profile can pass its connection test and still fail every real call (a gateway that cuts a long answer): GET /ai/profiles says
// what its real calls of the last 24 hours did, the failed call's activity row names the profile, and the budget watch raises one
// notice (one id a day) when every background call of the last hour failed.
func TestProfileHealthTellsRealCallsAndAFailingProfileRaisesANotice(t *testing.T) {
	a := newAPI(t)
	id := a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":200}`, 200, "")
	a.fake.setAnswer(`{"items":[{"index":1,"choice":"c1","match":"exact","reason":"Same publisher and name."}]}`)
	if _, err := a.svc.IdentifyProducts(a.ctx(), "system", askItems(distinctItems(1))); err != nil {
		t.Fatal(err)
	}
	health := func() map[string]any {
		t.Helper()
		for _, p := range a.want("GET", "/ai/profiles", "viewer", "", 200, "")["items"].([]any) {
			if pm := p.(map[string]any); pm["id"] == id {
				h, _ := pm["health"].(map[string]any)
				return h
			}
		}
		t.Fatal("profile not listed")
		return nil
	}
	if h := health(); h["calls"] != 1.0 || h["failed"] != 0.0 || h["last_ok"] == nil || h["last_failure"] != nil {
		t.Fatalf("one answered call: %v", h)
	}
	var alerts []sentAlert
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrServer, Status: 524, Message: "the gateway in front of the provider stopped waiting for its answer (HTTP 524)"})
	// a minute apart (the pace of the automatic work), then past the hold a provider's refusal puts on the background calls
	for _, gap := range []time.Duration{61 * time.Second, 16 * time.Minute, 61 * time.Minute} {
		a.clock.Add(gap)
		if _, err := a.svc.IdentifyProducts(a.ctx(), "system", askItems(distinctItems(2))); err == nil {
			t.Fatal("the provider failed; the call must fail")
		}
	}
	h := health()
	lf, _ := h["last_failure"].(map[string]any)
	if h["calls"] != 4.0 || h["failed"] != 3.0 || lf == nil || !strings.Contains(lf["reason"].(string), "HTTP 524") || strings.HasPrefix(lf["reason"].(string), "No profile answered") {
		t.Fatalf("three failed calls after one answer: %v", h)
	}
	rows := a.activity()
	if last := rows[len(rows)-1]; last.Profile != "Claude" {
		t.Fatalf("the failed call's row must name the profile that failed: %+v", last)
	}
	// the notice: a service with Alert wired, its own requests (a restart starts the health empty: nothing to tell yet); a person's
	// calls, which the hold a provider's refusal puts on the background calls does not stop
	svc, watch := alertingService(t, a, &alerts)
	if err := watch(a.ctx()); err != nil || len(alerts) != 0 {
		t.Fatalf("no request since it started: no notice: %v %+v", err, alerts)
	}
	a.fake.failWith("Claude", nil)
	if _, err := svc.IdentifyProducts(a.ctx(), "ops@example.com", distinctItems(3)); err != nil {
		t.Fatal(err)
	}
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrServer, Status: 524})
	for range 3 {
		a.clock.Add(61 * time.Second)
		_, _ = svc.IdentifyProducts(a.ctx(), "ops@example.com", distinctItems(4))
	}
	if err := watch(a.ctx()); err != nil || len(alerts) != 0 {
		t.Fatalf("an answer in the last hour: no notice: %v %+v", err, alerts)
	}
	a.clock.Add(55 * time.Minute) // the answer leaves the hour
	for range 3 {
		a.clock.Add(61 * time.Second)
		_, _ = svc.IdentifyProducts(a.ctx(), "ops@example.com", distinctItems(5))
	}
	if err := watch(a.ctx()); err != nil || len(alerts) != 1 {
		t.Fatalf("every request of the hour failed: one notice: %v %+v", err, alerts)
	}
	n := alerts[0]
	if n.high || !strings.HasPrefix(n.id, "ai-profile-failing-") || !strings.HasSuffix(n.id, "-"+id) || !strings.Contains(n.title, `"Claude"`) ||
		!strings.Contains(n.text, "HTTP 524") || !strings.Contains(n.text, "Settings, AI") {
		t.Fatalf("notice %+v", n)
	}
	if err := watch(a.ctx()); err != nil || len(alerts) != 2 || alerts[1].id != n.id {
		t.Fatalf("the next watch sends the same id (notify keeps one a day): %+v", alerts)
	}
}
