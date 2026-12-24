package ai_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/health"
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
// what its real calls of the last 24 hours did, the failed call's activity row names the profile, and the system log has
// one problem when every call of the last hour failed.
func TestProfileHealthTellsRealCallsAndAFailingProfileIsAProblem(t *testing.T) {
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
	// Told as one problem, however often the watch runs: before, the watch sent a notice every 5 minutes, and notify sends a
	// system notice again once its first message has left.
	for range 2 {
		if err := watch(a.ctx()); err != nil || len(alerts) != 0 {
			t.Fatalf("no notice beside the system log: %v %+v", err, alerts)
		}
		a.clock.Add(5 * time.Minute)
	}
	p := checked(t, svc, "ai/models")
	if len(p) != 1 || p[0].Unknown || p[0].Object != "Claude" || !strings.Contains(p[0].Detail, "HTTP 524") {
		t.Fatalf("problem %+v", p)
	}
	a.clock.Add(2 * time.Hour) // nothing asked since: nothing says it works
	if p := checked(t, svc, "ai/models"); len(p) != 1 || !p[0].Unknown {
		t.Fatalf("a quiet hour: %+v", p)
	}
}

// checked runs one health check of the service.
func checked(t *testing.T, svc *ai.Service, name string) []health.Problem {
	t.Helper()
	reg := health.NewRegistry()
	for _, c := range svc.HealthChecks() {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range reg.Checks() {
		if c.Name == name {
			p, known, err := c.Run(t.Context())
			if err != nil || !known {
				t.Fatal(known, err)
			}
			return p
		}
	}
	t.Fatal("no check " + name)
	return nil
}
