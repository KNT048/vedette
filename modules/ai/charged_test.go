package ai

import (
	"context"
	"testing"

	"github.com/knt048/vedette/modules/ai/provider"
)

// Charged tokens: input the provider read from its prompt cache counts one tenth, in every sum a limit or a page is made of.

func TestCachedInputIsChargedOneTenth(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, cached, want int }{
		{1000, 0, 1000},
		{1000, 1000, 100},
		{1000, 600, 460},
		{15, 9, 6},
	} {
		if got := chargedInput(provider.Usage{InputTokens: tc.in, CachedTokens: tc.cached}); got != tc.want {
			t.Errorf("%d of which %d cached: %d, want %d", tc.in, tc.cached, got, tc.want)
		}
	}
}

func TestEverySumCountsChargedTokens(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	ctx := context.Background()
	// 10,000 in of which 8,000 cached, and 500 out: 2,000 + 800 + 500
	const charged = 3300
	e.play(reply{text: "ok", in: 10_000, cached: 8_000, out: 500})
	res, err := e.RunJob(ctx, watchSpec())
	if err != nil {
		t.Fatal(err)
	}
	spec := watchSpec()
	spec.Job = JobResearchCVEs
	if _, err := e.RunJob(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if res.Charged != charged || res.TokensIn != 10_000 || res.TokensOut != 500 {
		t.Errorf("result: %+v", res)
	}
	if got := e.meter.Used(); got != 2*charged {
		t.Errorf("the meter: %d", got)
	}
	if n, err := e.lastHourTokens(ctx); err != nil || n != 2*charged {
		t.Errorf("the last hour: %d %v", n, err)
	}
	if n, err := e.ResearchUsedMonth(ctx); err != nil || n != charged {
		t.Errorf("research this month: %d %v", n, err)
	}
	u, err := e.Usage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// the page shows both: what was sent and written, and what the budget counts
	if want := (TokenSum{Input: 20_000, Output: 1_000, Total: 2 * charged}); u.Month != want || u.Today != want {
		t.Errorf("usage: month %+v today %+v", u.Month, u.Today)
	}
	if len(u.BySkill) != 2 || u.BySkill[0].Tokens != charged {
		t.Errorf("by job: %+v", u.BySkill)
	}
	// after a restart
	again, err := New(ctx, e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.meter.Used(); got != 2*charged {
		t.Errorf("the meter after a restart: %d", got)
	}
}

func TestTheRunLimitCountsChargedTokens(t *testing.T) {
	permitLogLines(t, JobLogDigest)
	e := newEngine(t)
	e.add("Claude", LocationCloud)
	cfg := e.snap.Load().cfg
	cfg.RunLimit = 20_000
	if _, err := e.SetConfig(context.Background(), "admin@acme.example", cfg); err != nil {
		t.Fatal(err)
	}
	// each turn sends 15,000 of which 14,000 cached: 2,400 charged, so five turns stay under 20,000
	turns := lookups(4, 1)
	for i := range turns {
		turns[i].in, turns[i].cached = 15_000, 14_000
	}
	e.play(turns...)
	var args map[string]any
	spec := watchSpec()
	spec.tools = linesSession(e, JobLogDigest, &args, "a line")
	if _, err := e.RunJob(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
}
