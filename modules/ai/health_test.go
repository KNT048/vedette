package ai_test

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

// A profile can pass its connection test and still fail every real call (a gateway that cuts a long answer): GET /ai/profiles says
// what its real calls of the last 24 hours did, the failed call's activity row names the profile, and the budget watch raises one
// notice (one id a day) when every background call of the last hour failed.
func TestProfileHealthTellsRealCallsAndAFailingProfileRaisesANotice(t *testing.T) {
	a := newAPI(t)
	id := a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":20}`, 200, "")
	a.fake.setAnswer(`{"items":[{"index":1,"choice":"c1","match":"exact","reason":"Same publisher and name."}]}`)
	if _, err := a.svc.IdentifyProducts(a.ctx(), "system", identifyItems()); err != nil {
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
	for range 3 {
		a.clock.Add(61 * time.Second) // a minute apart: the pace of the automatic work
		if _, err := a.svc.IdentifyProducts(a.ctx(), "system", identifyItems()); err == nil {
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
	// the last hour has one answer and three failures: no notice yet
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil || len(alerts) != 0 {
		t.Fatalf("an answer in the last hour: no notice: %v %+v", err, alerts)
	}
	a.clock.Add(50 * time.Minute) // the answer leaves the hour, the failures stay
	a.clock.Add(5 * time.Minute)
	for range 3 {
		a.clock.Add(61 * time.Second)
		_, _ = a.svc.IdentifyProducts(a.ctx(), "system", identifyItems())
	}
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil || len(alerts) != 1 {
		t.Fatalf("every background call of the hour failed: one notice: %v %+v", err, alerts)
	}
	n := alerts[0]
	if n.high || !strings.HasPrefix(n.id, "ai-profile-failing-") || !strings.HasSuffix(n.id, "-"+id) || !strings.Contains(n.title, `"Claude"`) ||
		!strings.Contains(n.text, "HTTP 524") || !strings.Contains(n.text, "Settings, AI") {
		t.Fatalf("notice %+v", n)
	}
	if err := budgetWatch(t, a, &alerts)(a.ctx()); err != nil || len(alerts) != 2 || alerts[1].id != n.id {
		t.Fatalf("the next watch sends the same id (notify keeps one a day): %+v", alerts)
	}
}
