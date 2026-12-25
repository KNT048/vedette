package ai_test

import (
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

// distinctItems is identifyItems with a version of its own, so the repeat limit of a background job (the same input many times a day)
// never holds a call back.
func distinctItems(n int) []ai.IdentifyItem {
	it := identifyItems()
	it[0].Version = fmt.Sprintf("8.2.1.%d", n)
	return it
}

// secondService is a second service over a's database and fake providers: its own requests are in its own health (kept in
// memory since it started).
func secondService(t *testing.T, a *api) *ai.Service {
	t.Helper()
	svc, err := ai.New(a.ctx(), ai.Config{DB: a.db, Secrets: a.sec, Audit: audit.New(a.clock.Now), Log: slog.New(slog.DiscardHandler), Clock: a.clock.Now,
		Factory: a.fake.factory, Sleep: a.clock.sleep})
	if err != nil {
		t.Fatal(err)
	}
	return svc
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
	// the problem: a service of its own requests (a restart starts the health empty: nothing to tell yet); a person's calls,
	// which the hold a provider's refusal puts on the background calls does not stop
	svc := secondService(t, a)
	a.fake.failWith("Claude", nil)
	if _, err := svc.IdentifyProducts(a.ctx(), "ops@example.com", distinctItems(3)); err != nil {
		t.Fatal(err)
	}
	a.fake.failWith("Claude", &provider.Error{Kind: provider.ErrServer, Status: 524})
	for range 3 {
		a.clock.Add(61 * time.Second)
		_, _ = svc.IdentifyProducts(a.ctx(), "ops@example.com", distinctItems(4))
	}
	if p := checked(t, svc, "ai/models"); len(p) != 0 && !p[0].Unknown {
		t.Fatalf("an answer in the last hour: %+v", p)
	}
	a.clock.Add(55 * time.Minute) // the answer leaves the hour
	for range 3 {
		a.clock.Add(61 * time.Second)
		_, _ = svc.IdentifyProducts(a.ctx(), "ops@example.com", distinctItems(5))
	}
	p := checked(t, svc, "ai/models")
	if len(p) != 1 || p[0].Unknown || p[0].Object != "Claude" || !strings.Contains(p[0].Detail, "HTTP 524") {
		t.Fatalf("problem %+v", p)
	}
	a.clock.Add(2 * time.Hour) // nothing asked since: nothing says it works
	if p := checked(t, svc, "ai/models"); len(p) != 1 || !p[0].Unknown {
		t.Fatalf("a quiet hour: %+v", p)
	}
	// A day with no request: nothing can answer any more, and what was open ends without saying it works.
	a.clock.Add(25 * time.Hour)
	for _, c := range a.svc.HealthChecks() {
		if c.Name != "ai/models" {
			continue
		}
		if got, known, err := c.Run(t.Context()); err != nil || !known || len(got) != 0 {
			t.Fatalf("a day with no request: %+v, %v, %v", got, known, err)
		}
		if r, err := c.Ended(t.Context(), "ai.failing", id); err != nil || r != "quiet" {
			t.Fatal(r, err)
		}
		if r, err := c.Ended(t.Context(), "ai.failing", "gone"); err != nil || r != "removed" {
			t.Fatal(r, err)
		}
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
