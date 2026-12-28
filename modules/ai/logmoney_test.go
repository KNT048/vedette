package ai

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
)

// The money of the two log jobs: the watch may take 45 % of the month and the check 15 %, neither is held by the 80 % stop of the other
// automatic work, and that other work leaves them what they still have to come.

func TestDaysLeftOfTheMonthCountToday(t *testing.T) {
	t.Parallel()
	for day, want := range map[string][2]int{"2026-11-01": {30, 30}, "2026-11-16": {15, 30}, "2026-11-30": {1, 30}, "2028-02-01": {29, 29}} {
		at, err := time.Parse("2006-01-02", day)
		if err != nil {
			t.Fatal(err)
		}
		if left, days := monthDays(at.Add(23 * time.Hour)); left != want[0] || days != want[1] {
			t.Errorf("%s: %d of %d, want %v", day, left, days, want)
		}
	}
}

func TestLooksADayAreWhatTheShareLeaves(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ budget, used, daysLeft, avg, want int }{
		{12_000_000, 0, 30, 50_000, 3},         // 45 % is 5.4M, 180k a day
		{12_000_000, 0, 15, 50_000, 7},         // half the month left
		{40_000_000, 0, 30, 50_000, 8},         // never more than 8
		{12_000_000, 5_200_000, 30, 50_000, 1}, // never silence while the share lasts
		{100_000, 0, 30, 50_000, 1},
		{0, 0, 30, 50_000, 8},     // no limit
		{12_000_000, 0, 30, 0, 3}, // no look measured yet: the usual size
	} {
		if got := looksADay(tc.budget, tc.used, tc.daysLeft, tc.avg); got != tc.want {
			t.Errorf("%+v: %d", tc, got)
		}
	}
}

func TestThreeLooksOfADayAreKeptForTheNight(t *testing.T) {
	t.Parallel()
	for perDay, day := range map[int]int{1: 1, 2: 1, 3: 2, 4: 2, 5: 3, 6: 3, 7: 4, 8: 5} {
		if got := looksOpen(perDay, false); got != day {
			t.Errorf("%d a day: %d by day, want %d", perDay, got, day)
		}
		if got := looksOpen(perDay, true); got != perDay {
			t.Errorf("%d a day: %d by night", perDay, got)
		}
	}
	zone := time.FixedZone("x", 7*3600)
	at := func(day, hour int) time.Time { return time.Date(2026, 11, day, hour, 30, 0, 0, zone) }
	full := func(day, hour int) time.Time { return time.Date(2026, 11, day, hour, 0, 0, 0, zone) }
	for _, tc := range []struct {
		now          time.Time
		night        bool
		since, until time.Time
	}{
		{at(10, 7), false, full(10, 7), full(10, 20)},
		{at(10, 19), false, full(10, 7), full(10, 20)},
		{at(10, 20), true, full(10, 7), full(11, 7)},
		{at(11, 3), true, full(10, 7), full(11, 7)},
		{at(11, 6), true, full(10, 7), full(11, 7)},
	} {
		if night, since, until := lookDay(tc.now); night != tc.night || !since.Equal(tc.since) || !until.Equal(tc.until) {
			t.Errorf("%v: night %v since %v until %v", tc.now, night, since, until)
		}
	}
}

func TestOtherAutomaticWorkStopsAt80PercentLessWhatTheLogJobsStillNeed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		left, days int
		uses       []shareUse
		want       int // of a budget of 1,000,000
	}{
		{"nothing watches", 30, 30, nil, 800_000},
		{"first day", 30, 30, []shareUse{{watchSharePct, 0}, {checkSharePct, 0}}, 200_000},
		{"half the month", 15, 30, []shareUse{{watchSharePct, 0}, {checkSharePct, 0}}, 500_000},
		{"last day", 1, 30, []shareUse{{watchSharePct, 0}, {checkSharePct, 0}}, 780_000},
		{"the watch used most of its share", 30, 30, []shareUse{{watchSharePct, 420_000}, {checkSharePct, 0}}, 620_000},
		{"past its share", 30, 30, []shareUse{{watchSharePct, 600_000}}, 800_000},
		{"the watch alone", 30, 30, []shareUse{{watchSharePct, 0}}, 350_000},
	} {
		if got := otherStop(1_000_000, tc.left, tc.days, tc.uses); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// logBox is the logs of a test as far as the money asks: whether they can be read.
type logBox struct {
	LogBox
	why *string
}

func (b logBox) Ready(context.Context) (string, error) { return *b.why, nil }

// moneyEngine is a box with logs, one cloud model and a budget of budget tokens, on 10 November at 10:00.
func moneyEngine(t *testing.T, budget int) (*engine, *string) {
	t.Helper()
	why := new(string)
	e := newEngine(t, func(c *Config) { c.Logs = logBox{why: why} })
	e.add("Claude", LocationCloud)
	e.now = time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	e.budget(budget)
	return e, why
}

func (e *engine) budget(n int) {
	e.t.Helper()
	cfg := e.snap.Load().cfg
	cfg.MonthlyBudget = n
	if _, err := e.SetConfig(context.Background(), "admin@acme.example", cfg); err != nil {
		e.t.Fatal(err)
	}
}

// spend runs a call of job by actor that is charged n tokens.
func (e *engine) spend(job Job, actor string, logRun bool, n int) error {
	e.t.Helper()
	e.play(reply{text: "ok", in: n - 3})
	spec := watchSpec()
	spec.Job, spec.Actor, spec.LogRun = job, actor, logRun
	if actor == "system" && !logRun {
		e.spent++
		spec.Ask = []AskQuery{{Asked: Asked{Kind: AskSoftware, Item: fmt.Sprint(e.spent), Print: "p"}, Have: true}}
	}
	_, err := e.RunJob(context.Background(), spec)
	return err
}

func code(err error) string {
	if x, ok := apierr.As(err); ok {
		return x.Code
	}
	return fmt.Sprint(err)
}

func TestALogRunStopsAtItsShareNotAtTheStopOfScheduledWork(t *testing.T) {
	t.Parallel()
	e, _ := moneyEngine(t, 100_000)
	// other work by a person fills 85 % of the month: scheduled work is long paused, the watch goes on
	if err := e.spend(JobExplainFinding, "op@acme.example", false, 85_000); err != nil {
		t.Fatal(err)
	}
	if err := e.spend(JobExplainFinding, "system", false, 100); code(err) != "budget_reached" {
		t.Fatalf("other scheduled work: %v", err)
	}
	if err := e.spend(JobLogDigest, "system", true, 1_000); err != nil {
		t.Fatalf("the watch: %v", err)
	}
	if err := e.spend(JobLogInvestigate, "system", true, 1_000); err != nil {
		t.Fatalf("the check: %v", err)
	}
	e.budget(1_000_000)
	// past its share: the watch used 451,000 of 450,000
	if err := e.spend(JobLogDigest, "system", true, 450_000); err != nil {
		t.Fatal(err)
	}
	err := e.spend(JobLogDigest, "system", true, 100)
	if code(err) != "budget_reached" || !strings.Contains(err.Error(), "for the AI watch") || len(e.requests()) != 0 {
		t.Fatalf("past the share: %v", err)
	}
	if err := e.spend(JobLogInvestigate, "system", true, 100); err != nil {
		t.Fatalf("the check has its own share: %v", err)
	}
	// a person asks: not from the shares
	if err := e.spend(JobLogDigest, "op@acme.example", true, 100); err != nil {
		t.Fatalf("a person's look: %v", err)
	}
	// the month used up stops everything
	if err := e.spend(JobExplainFinding, "op@acme.example", false, 500_000); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"system", "op@acme.example"} {
		if err := e.spend(JobLogInvestigate, actor, true, 100); code(err) != "budget_reached" {
			t.Fatalf("%s past the month: %v", actor, err)
		}
	}
}

func TestOtherScheduledWorkLeavesTheLogJobsTheirSharesOnlyWhileTheyCanRun(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		off   func(e *engine, why *string)
		pause bool
	}{
		{"they watch", func(*engine, *string) {}, true},
		{"the logs cannot be read", func(_ *engine, why *string) { *why = "The logs module is off." }, false},
		{"switched off", func(e *engine, _ *string) {
			cfg := e.snap.Load().cfg
			cfg.LogsAIOff = true
			if _, err := e.SetConfig(context.Background(), "admin@acme.example", cfg); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, why := moneyEngine(t, 1_000_000)
			tc.off(e, why)
			// 10 November: 21 of 30 days left, so 420,000 are kept and other work stops at 380,000
			if err := e.spend(JobExplainFinding, "system", false, 379_000); err != nil {
				t.Fatal(err)
			}
			if err := e.spend(JobExplainFinding, "system", false, 1_500); err != nil {
				t.Fatal(err)
			}
			err := e.spend(JobExplainFinding, "system", false, 100)
			switch {
			case tc.pause && (code(err) != "budget_reached" || !strings.Contains(err.Error(), "pause at 38 % of this month's AI budget") || !strings.Contains(err.Error(), "watch over the logs")):
				t.Fatalf("want a pause at 38 %%: %v", err)
			case !tc.pause && err != nil:
				t.Fatalf("nothing is kept: %v", err)
			}
			if got := e.AutoReadState(context.Background()).Paused; got != tc.pause {
				t.Errorf("paused = %v", got)
			}
		})
	}
}

// looks puts n watch runs of the box, started at at, into the ledger.
func (e *engine) looks(n int, at time.Time, tokens int) {
	e.t.Helper()
	if err := e.cfg.DB.Write(context.Background(), func(tx *sql.Tx) error {
		for i := range n {
			e.spent++
			if _, err := tx.ExecContext(context.Background(), `INSERT INTO ai_log_run (id, kind, state, due_at, created_at, started_at, finished_at, tokens) VALUES (?, 'watch', 'done', ?, ?, ?, ?, ?)`,
				fmt.Sprintf("r%d-%d", e.spent, i), FormatTS(at), FormatTS(at), FormatTS(at), FormatTS(at), tokens); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

func TestTheAllowanceSaysWhetherARunMayStartAndWhyNot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	allow := func(e *engine, kind string, person bool) allowance {
		t.Helper()
		a, err := e.logAllowance(ctx, kind, person)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	// 12M, day 10 of 30, the usual look: 5.4M / 21 days / 50,000 = 5 a day, 3 of them by day
	e, _ := moneyEngine(t, 12_000_000)
	if a := allow(e, runWatch, false); a.Why != "" || a.LooksADay != 5 || a.LooksToday != 0 || a.TokensAMonth != 5*50_000*30 {
		t.Fatalf("%+v", a)
	}
	// measured looks replace the usual size
	e.looks(3, e.now.Add(-time.Hour), 100_000)
	if a := allow(e, runWatch, false); a.LooksADay != 2 || a.LooksToday != 3 || a.Why != whySpaced || !a.Next.Equal(time.Date(2026, 11, 10, 20, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", a)
	}
	// the check is not spaced
	if a := allow(e, runCheck, false); a.Why != "" {
		t.Fatalf("%+v", a)
	}
	// by night the kept looks open
	e, _ = moneyEngine(t, 12_000_000)
	e.now = time.Date(2026, 11, 10, 13, 0, 0, 0, time.UTC)
	e.looks(3, time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC), 50_000)
	if a := allow(e, runWatch, false); a.Why != whySpaced {
		t.Fatalf("by day: %+v", a)
	}
	e.now = time.Date(2026, 11, 11, 2, 0, 0, 0, time.UTC)
	if a := allow(e, runWatch, false); a.Why != "" || a.LooksToday != 3 {
		t.Fatalf("by night: %+v", a)
	}
	// six runs a person asked for in an hour, whatever the shares; a test of a model is not one of them
	if _, err := e.queueLogRun(ctx, logRun{Kind: runTest, Subject: "prof", AskedBy: "admin@acme.example"}); err != nil {
		t.Fatal(err)
	}
	for range personRunsAnHour {
		if a := allow(e, runCheck, true); a.Why != "" {
			t.Fatalf("%+v", a)
		}
		e.spent++
		if _, err := e.queueLogRun(ctx, logRun{Kind: runCheck, Subject: fmt.Sprint(e.spent), AskedBy: "op@acme.example"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{runCheck, runWatch} {
		if a := allow(e, kind, true); a.Why != whyAsked || !a.Next.Equal(e.now.Add(time.Hour)) {
			t.Fatalf("the seventh: %+v", a)
		}
	}
	e.now = e.now.Add(time.Hour + time.Second)
	if a := allow(e, runWatch, true); a.Why != "" {
		t.Fatalf("an hour later: %+v", a)
	}
	// the share used up, then the month
	e, _ = moneyEngine(t, 1_000_000)
	if err := e.spend(JobLogInvestigate, "system", true, 150_000); err != nil {
		t.Fatal(err)
	}
	renews := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, kind := range []string{runCheck, runConfirm} {
		if a := allow(e, kind, false); a.Why != whyBudget || !a.Next.Equal(renews) {
			t.Fatalf("%s: %+v", kind, a)
		}
	}
	for _, kind := range []string{runWatch, runTest} {
		if a := allow(e, kind, false); a.Why != "" {
			t.Fatalf("%s: %+v", kind, a)
		}
	}
	e.budget(100_000)
	if a := allow(e, runWatch, true); a.Why != whyBudget || !a.Next.Equal(renews) {
		t.Fatalf("the month is used up: %+v", a)
	}
}

func TestTheHourlyPauseHoldsTheLogJobs(t *testing.T) {
	t.Parallel()
	e, _ := moneyEngine(t, 0)
	cfg := e.snap.Load().cfg
	cfg.HourlyLimit = 1_000
	if _, err := e.SetConfig(context.Background(), "admin@acme.example", cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.spend(JobLogDigest, "system", true, 2_000); err != nil {
		t.Fatal(err)
	}
	if err := e.spend(JobLogDigest, "system", true, 100); code(err) != "ai_paused" {
		t.Fatalf("%v", err)
	}
	a, err := e.logAllowance(context.Background(), runWatch, false)
	if err != nil || a.Why != whyPaused {
		t.Fatalf("%+v %v", a, err)
	}
	// no monthly budget: as many looks as a day may have
	if a.LooksADay != maxLooksADay {
		t.Errorf("%+v", a)
	}
}
