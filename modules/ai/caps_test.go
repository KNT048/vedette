package ai

import (
	"context"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

// A cut answer is asked again with twice the limit, up to a ceiling that depends on how the profile is called: a streamed provider
// (the OpenAI style) can take a long answer, a reasoning model's thinking included; a non-streamed one keeps the lower ceiling.
func TestTheRetryCeilingFollowsHowTheProfileIsCalled(t *testing.T) {
	cases := []struct {
		p    Profile
		n    int
		want int
	}{
		{Profile{Kind: "openai"}, 12000, 24000},
		{Profile{Kind: "custom", APIStyle: "openai"}, 16000, 32000},
		{Profile{Kind: "openai-compatible"}, 32000, 32000},
		{Profile{Kind: "anthropic"}, 12000, 16000},
		{Profile{Kind: "gemini"}, 16000, 16000},
		{Profile{Kind: "custom", APIStyle: "anthropic"}, 6000, 12000},
	}
	for _, c := range cases {
		if got := retryLimit(c.n, answerCeiling(c.p)); got != c.want {
			t.Errorf("%s/%s from %d: %d, want %d", c.p.Kind, c.p.APIStyle, c.n, got, c.want)
		}
	}
}

// cutTwice answers every request cut at its limit and records the timeout each request carried.
type cutTwice struct{ timeouts []time.Duration }

func (c *cutTwice) Complete(_ context.Context, r provider.Request) (provider.Response, error) {
	c.timeouts = append(c.timeouts, r.Timeout)
	return provider.Response{Text: "{", Stop: provider.StopMaxTokens, Usage: provider.Usage{InputTokens: 1, OutputTokens: r.MaxTokens}}, nil
}

// A request carries a wait that fits its output limit (the provider client bounds it by this, not by its own minute), and a cut answer
// of a streamed profile is asked again with twice the limit, the result saying which limit the second request had.
func TestARequestWaitsLongEnoughForItsLimit(t *testing.T) {
	p := Profile{ID: "p1", Name: "Gateway", Kind: "custom", APIStyle: "openai", BaseURL: "https://gw.example", Model: "m", Location: LocationCloud,
		APIKey: provider.NewSecret("sk-test-gateway-0123456789")}
	meter, err := NewMeter(MeterConfig{Clock: time.Now, Location: time.UTC, Tier: TierMed})
	if err != nil {
		t.Fatal(err)
	}
	fake := &cutTwice{}
	r, err := NewRouter(RouterConfig{Profiles: []Profile{p}, Assignments: Assignments{Jobs: map[Job]Slot{JobExplainFinding: {Primary: "p1"}}}, Meter: meter,
		Factory: func(Profile) (provider.Provider, error) { return fake, nil }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Call(context.Background(), JobExplainFinding, provider.Request{Messages: []provider.Message{{Role: provider.RoleUser, Text: "hi"}}, MaxTokens: 12000})
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.timeouts) != 2 || fake.timeouts[0] < 240*time.Second || fake.timeouts[1] < 480*time.Second {
		t.Fatalf("timeouts %v: 12,000 tokens at 50 a second need 240 s, the resend of 24,000 480 s", fake.timeouts)
	}
	if !res.Retried || res.Limit != 24000 {
		t.Fatalf("retried %v limit %d, want the resend's 24,000", res.Retried, res.Limit)
	}
}
