package ai

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

// The call log counts what the provider did: an answer, or its failure (with the kind and the HTTP status, never its text). A refusal
// is an answer of the model, a cancelled call the caller's doing: neither counts. Requests older than the window drop out.
func TestCallLogCountsOnlyTheProvidersOutcome(t *testing.T) {
	var l callLog
	p := Profile{ID: "p1", Name: "Primary"}
	t0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	l.note(p, t0, nil)
	l.note(p, t0.Add(time.Minute), &provider.Error{Kind: provider.ErrServer, Status: 524, Message: "secret provider words"})
	l.note(p, t0.Add(2*time.Minute), &provider.Error{Kind: provider.ErrRefused, Category: "cyber"})
	l.note(p, t0.Add(3*time.Minute), context.Canceled)
	l.note(p, t0.Add(4*time.Minute), errors.New("a cap held the call"))
	h := l.health(t0.Add(-time.Hour))["p1"]
	if h == nil || h.Calls != 2 || h.Failed != 1 || h.LastOK == nil || h.LastFailure == nil ||
		h.LastFailure.Reason != "Primary: provider server error (HTTP 524)" {
		t.Fatalf("%+v %+v", h, h.LastFailure)
	}
	l.note(p, t0.Add(healthWindow+2*time.Minute), nil) // a day later: the first two leave the window
	if h := l.health(t0.Add(time.Hour))["p1"]; h.Calls != 1 || h.Failed != 0 || h.LastFailure != nil {
		t.Fatalf("after the window: %+v", h)
	}
}

// A primary that fails before its fallback answers is a failure of the primary: the router notes each request, not the call.
func TestRouterNotesThePrimarysFailureWhenTheFallbackAnswers(t *testing.T) {
	var l callLog
	prim := Profile{ID: "p1", Name: "Primary", Kind: "anthropic", BaseURL: "https://a.example", Model: "m", Location: LocationCloud, APIKey: provider.NewSecret("sk-test-primary-0123456789")}
	fall := Profile{ID: "p2", Name: "Fallback", Kind: "anthropic", BaseURL: "https://b.example", Model: "m", Location: LocationCloud, APIKey: provider.NewSecret("sk-test-fallback-0123456789")}
	meter, err := NewMeter(MeterConfig{Clock: time.Now, Location: time.UTC, Tier: TierMed})
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRouter(RouterConfig{Profiles: []Profile{prim, fall}, Assignments: Assignments{Jobs: map[Job]Slot{JobExplainFinding: {Primary: "p1", Fallback: "p2"}}},
		Meter: meter, Calls: &l, Factory: func(p Profile) (provider.Provider, error) {
			if p.ID == "p1" {
				return failing{&provider.Error{Kind: provider.ErrTimeout, Status: 524}}, nil
			}
			return answering{}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := r.Call(context.Background(), JobExplainFinding, provider.Request{Messages: []provider.Message{{Role: provider.RoleUser, Text: "hi"}}, MaxTokens: 10}); err != nil || !res.Fallback {
		t.Fatalf("%+v %v", res, err)
	}
	hs := l.health(time.Now().Add(-time.Hour))
	if hs["p1"] == nil || hs["p1"].Failed != 1 || hs["p2"] == nil || hs["p2"].Failed != 0 || hs["p2"].Calls != 1 {
		t.Fatalf("p1 %+v, p2 %+v", hs["p1"], hs["p2"])
	}
}

type failing struct{ err error }

func (f failing) Complete(context.Context, provider.Request) (provider.Response, error) {
	return provider.Response{}, f.err
}

type answering struct{}

func (answering) Complete(context.Context, provider.Request) (provider.Response, error) {
	return provider.Response{Text: "ok", Stop: provider.StopEnd, Usage: provider.Usage{InputTokens: 1, OutputTokens: 1}}, nil
}
