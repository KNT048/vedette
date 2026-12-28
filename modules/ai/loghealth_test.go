package ai

// The problem of the system log while the watch is wanted and does not look (S-AI-4).

import (
	"context"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
)

func watchCheck(t *testing.T, b *watchBox) health.Check {
	t.Helper()
	for _, c := range b.HealthChecks() {
		if c.Name == "ai/watch" {
			return c
		}
	}
	t.Fatal("no check of the watch")
	return health.Check{}
}

func TestAWatchThatIsWantedAndDoesNotLookIsAProblem(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	setAI := func(t *testing.T, b *watchBox, on bool) {
		cfg := b.snap.Load().cfg
		cfg.LogsAIOff = !on
		if _, err := b.SetConfig(ctx, "admin@acme.example", cfg); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		change  func(*testing.T, *watchBox)
		problem bool
		ended   health.EndReason
	}{
		"it looks":        {func(*testing.T, *watchBox) {}, false, health.EndRecovered},
		"switched off":    {func(t *testing.T, b *watchBox) { setAI(t, b, false) }, false, health.EndTurnedOff},
		"logs module off": {func(_ *testing.T, b *watchBox) { b.modules.off["logs"] = true }, false, health.EndTurnedOff},
		"skill off": {func(t *testing.T, b *watchBox) {
			if _, err := b.SetSkill(ctx, "admin@acme.example", "log-digest", false); err != nil {
				t.Fatal(err)
			}
		}, false, health.EndTurnedOff},
		"no source sends": {func(_ *testing.T, b *watchBox) { b.logs.Why = "No log source sends lines yet." }, false, health.EndRemoved},
		"no model": {func(t *testing.T, b *watchBox) {
			for _, p := range b.Profiles() {
				if _, err := b.DeleteProfile(ctx, "admin@acme.example", p.ID); err != nil {
					t.Fatal(err)
				}
			}
		}, false, health.EndRemoved},
		"a model too slow": {func(t *testing.T, b *watchBox) {
			b.news(20 * time.Minute)
			if err := b.logPass(ctx); err != nil {
				t.Fatal(err)
			}
			r, ok, err := b.claimLogRun(ctx, nil)
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			for range 2 {
				if _, err := b.retryLogRun(ctx, r.ID, causeTimeout); err != nil {
					t.Fatal(err)
				}
				b.advance(time.Hour)
				if _, ok, err := b.claimLogRun(ctx, nil); err != nil {
					t.Fatal(ok, err)
				}
			}
		}, true, health.EndRecovered},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWatchBox(t) //nolint:contextcheck // the box of a test makes its own
			tc.change(t, b)
			c := watchCheck(t, b)
			got, known, err := c.Run(ctx)
			if err != nil || !known || (len(got) == 1) != tc.problem {
				t.Fatalf("%+v %v %v", got, known, err)
			}
			if tc.problem {
				p := got[0]
				if p.Code != "ai.watch_off" || p.Detail == "" || p.Link != "/logs?view=ai" || p.Unknown {
					t.Fatalf("%+v", p)
				}
				return
			}
			if why, err := c.Ended(ctx, "ai.watch_off", ""); err != nil || why != tc.ended {
				t.Fatalf("ended %q %v", why, err)
			}
		})
	}
}
