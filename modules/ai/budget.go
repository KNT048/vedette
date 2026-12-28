package ai

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/store"
)

// The monthly AI budget. There is no daily cap: the box spends up to the budget the administrator set for the month, warns loudly at
// 80 % (Home and the alert channels) and stops every AI job at 100 % with a message that says why and how to go on. Automatic work stops
// sooner, so that what a person asks keeps the rest. The two log jobs have shares of the month of their own (logAllowance): the watch and
// the check run while their share lasts, whatever the other automatic work used, and that work leaves them what they still have to come.
// Against a loop there is a fuse: more than fuseCalls calls of one job in one minute is not a real workload, so the rest of that minute is
// refused and the trip is written to the audit log.

const (
	budgetWarnPct = 80 // the early warning
	// scheduledPausePct is where scheduled AI jobs (today the response plans, Actor "system") stop for the month, so one background
	// job cannot drain the budget: questions, explanations and the other jobs a person starts keep the last 20 % (review of #688). The
	// log jobs take what they still have to come off it (otherStop).
	scheduledPausePct = 80
	heldRetry         = 15 // seconds a call refused by the holds of calls in flight is told to wait (ErrBudgetHeld)
	fuseCalls         = 30 // calls of one job in one minute before the fuse trips: no person or schedule makes that many
	fuseSpan          = time.Minute
	// autoPerMinute is the pace of the automatic reading and identification (actor "system", explain-finding): they share the job's
	// fuse with a person's Explain, so they keep to two thirds of it and a person always has the rest of the minute.
	autoPerMinute = fuseCalls * 2 / 3
	autoGap       = fuseSpan / autoPerMinute // one automatic call every 3 s at most
)

// paceAuto waits for the next turn of an automatic call (autoGap after the one before it, on the job clock), so the background runs
// never use more than autoPerMinute of a minute's fuse, whatever the provider's speed. Two runs at once (reading and identification)
// share the pace. It returns ctx's error when the caller's time ends while it waits.
func (s *Service) paceAuto(ctx context.Context) error {
	now := s.cfg.Clock()
	s.fuseMu.Lock()
	slot := now
	if s.autoNext.After(now) && s.autoNext.Sub(now) <= fuseSpan { // further ahead: the clock was set back, start again from now
		slot = s.autoNext
	}
	s.autoNext = slot.Add(autoGap)
	s.fuseMu.Unlock()
	if wait := slot.Sub(now); wait > 0 {
		return s.cfg.Sleep(ctx, wait)
	}
	return ctx.Err()
}

// sleep waits d, or until ctx ends (its error then): the Sleep of the box.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// renewDay is the day the budget starts again, as people read it ("1 Dec 2026"): the first of next month in the zone of the meter.
func (s *Service) renewDay() string { return orgtime.Day(s.meter.Renews(), s.loc) }

// budgetStop is the sentence for the shared budget being used up; it starts with a lower-case letter so it can follow a clause.
func (s *Service) budgetStop() string {
	return fmt.Sprintf("this month's AI budget of %s tokens is used up, so AI jobs are stopped until it renews on %s. An administrator can raise the budget in Settings, AI.",
		number(s.snap.Load().cfg.MonthlyBudget), s.renewDay())
}

// budgetReached is the 429 of a budget that is used up (or of the scheduled-job pause), with retry_after: the seconds until it renews.
func (s *Service) budgetReached(msg string) error {
	wait := max(int(math.Ceil(s.meter.Renews().Sub(s.cfg.Clock()).Seconds())), 1)
	return apierr.New(http.StatusTooManyRequests, "budget_reached", msg).With("retry_after", wait)
}

// budgetHeld is the 429 of a call that the holds of other calls in flight refused: the budget is not used up, so it never says so. A
// non-empty lead is what happened first ("The AI's answer was cut off …"); it is followed by ", and".
func (s *Service) budgetHeld(lead string) error {
	msg := "Other AI calls running now are holding the rest of this month's AI budget, so nothing was sent. Try again in a few seconds."
	if lead != "" {
		msg = lead + ", and other AI calls running now are holding the rest of this month's AI budget, so it was not asked again. Try again in a few seconds."
	}
	return apierr.New(http.StatusTooManyRequests, "rate_limited", msg).With("retry_after", heldRetry)
}

// scheduledPause stops a scheduled call (Actor "system") before anything is done or recorded: when the shared budget is used up (one
// 429 budget_reached, no capped row every 5 minutes for the rest of the month) or past where the automatic work stops (autoStop). The
// first stop of a month writes one box log line; the rest are silent.
func (s *Service) scheduledPause(ctx context.Context, job Job) error {
	var msg, why string
	stop, kept := s.autoStop(ctx)
	switch {
	case s.meter.UsedUp():
		msg, why = capitalize(s.budgetStop()), "used up"
	case stop >= 0 && s.meter.Used() >= stop:
		rest := "questions and explanations keep the rest"
		if kept {
			rest = "questions, explanations and the watch over the logs keep the rest"
		}
		msg, why = fmt.Sprintf("Scheduled AI jobs such as response plans pause at %d %% of this month's AI budget, so %s. They start again when the budget renews on %s or an administrator raises it in Settings, AI.",
			BudgetView{Used: stop, Budget: s.snap.Load().cfg.MonthlyBudget}.pct(), rest, s.renewDay()), "paused"
	default:
		return nil
	}
	s.noteScheduledStop(ctx, job, why)
	return s.budgetReached(msg)
}

// scheduledPaused says scheduled jobs are held by this month's budget now (scheduledPause would stop them), without noting it.
func (s *Service) scheduledPaused(ctx context.Context) bool {
	stop, _ := s.autoStop(ctx)
	return s.meter.UsedUp() || stop >= 0 && s.meter.Used() >= stop
}

// autoStop is the tokens of the month at which the automatic work that is not of the log jobs stops, -1 with no monthly budget; kept says
// that something of it is kept for the log jobs.
func (s *Service) autoStop(ctx context.Context) (stop int, kept bool) {
	budget := s.snap.Load().cfg.MonthlyBudget
	if budget <= 0 {
		return -1, false
	}
	stop = shareOf(budget, scheduledPausePct)
	// below what would be left with both shares kept whole, nothing needs to be read
	if s.meter.Used() < stop-shareOf(budget, watchSharePct)-shareOf(budget, checkSharePct) {
		return stop, false
	}
	var uses []shareUse
	for _, l := range []struct {
		job Job
		pct int
	}{{JobLogDigest, watchSharePct}, {JobLogInvestigate, checkSharePct}} {
		if !s.logWatching(ctx, l.job) {
			continue
		}
		used, err := s.shareUsed(ctx, l.job)
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "ai: could not read what a log job used of its share", "job", string(l.job), "error", err)
		}
		uses = append(uses, shareUse{l.pct, used})
	}
	left, days := monthDays(s.cfg.Clock().In(s.loc))
	with := otherStop(budget, left, days, uses)
	return with, with < stop
}

// logWatching says job may run by itself on this box: the logs can be read, the AI may read them, a model is there for it, and that
// model passed or has not yet had its test. Nothing of the budget is kept for a job that cannot run.
func (s *Service) logWatching(ctx context.Context, job Job) bool {
	if s.cfg.Logs == nil || s.snap.Load().cfg.LogsAIOff || s.Ready(job) != nil || s.logJobTooSlow(ctx, job) {
		return false
	}
	if why, err := s.cfg.Logs.Ready(ctx); err != nil || why != "" {
		return false
	}
	cands, _ := s.router.Candidates(job)
	if len(cands) == 0 {
		return false
	}
	state, _, err := s.modelTest(ctx, cands[0].ID)
	return err != nil || state != TestFailed && state != TestTooSlow && state != TestReadsLess
}

// noteScheduledStop writes the one box log line a month per reason for a scheduled job that is stopped by a budget; the rest are silent.
func (s *Service) noteScheduledStop(ctx context.Context, job Job, why string) {
	month := s.cfg.Clock().In(s.loc).Format("2006-01")
	s.fuseMu.Lock()
	if s.pauseMonth != month || s.pauseNoted == nil {
		s.pauseMonth, s.pauseNoted = month, map[string]bool{}
	}
	note := !s.pauseNoted[why]
	s.pauseNoted[why] = true
	s.fuseMu.Unlock()
	if note {
		s.cfg.Log.InfoContext(ctx, "ai: scheduled AI jobs stop for this month's budget", "job", string(job), "reason", why)
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// fuseWindow counts the calls of one job in the current minute.
type fuseWindow struct {
	start time.Time
	n     int
	noted bool // the trip of this window is in the audit log
}

// checkFuse counts one call of the job and refuses it when the job has made fuseCalls calls in this minute already. The first refusal
// of a window writes one audit line (ai.fuse) and one log line; later ones of the same window only refuse. Nothing is sent and no
// activity row is written: no call was made.
func (s *Service) checkFuse(ctx context.Context, job Job) error {
	now := s.cfg.Clock()
	s.fuseMu.Lock()
	if s.fuse == nil {
		s.fuse = map[Job]*fuseWindow{}
	}
	w := s.fuse[job]
	if w == nil || now.Sub(w.start) >= fuseSpan || now.Before(w.start) {
		w = &fuseWindow{start: now}
		s.fuse[job] = w
	}
	if w.n < fuseCalls {
		w.n++
		s.fuseMu.Unlock()
		return nil
	}
	note := !w.noted
	w.noted = true
	wait := max(int(math.Ceil(w.start.Add(fuseSpan).Sub(now).Seconds())), 1)
	s.fuseMu.Unlock()
	msg := fmt.Sprintf("The AI job %s asked for the AI more than %d times in one minute, which looks like a loop, so Vedette stopped it for the rest of the minute. Nothing was sent. If it keeps happening, the audit log and the box log name the job.", job.Name(), fuseCalls)
	if note {
		s.cfg.Log.WarnContext(ctx, "ai: the runaway fuse stopped a job", "job", string(job), "calls_per_minute", fuseCalls)
		detail := fmt.Sprintf("More than %d calls of %s in one minute: the rest of the minute is refused (runaway fuse).", fuseCalls, job)
		wctx := store.Detach(ctx) // the caller may be gone; the trip is still recorded
		if err := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
			return s.auditTx(wctx, tx, "system", "ai.fuse", string(job), detail)
		}); err != nil {
			s.cfg.Log.WarnContext(ctx, "ai: could not write the audit line of the runaway fuse", "error", err)
		}
	}
	return apierr.New(http.StatusTooManyRequests, "rate_limited", msg).With("retry_after", wait)
}

// BudgetView is this month's use of one budget: the box's shared one or a profile's own.
type BudgetView struct {
	Scope  string `json:"scope"` // "box" or "profile"
	ID     string `json:"id"`    // the profile id; "" for the box
	Name   string `json:"name"`  // the profile name; "" for the box
	Used   int    `json:"used"`
	Budget int    `json:"budget"`
}

// pct is the share of the budget used, rounded down.
func (b BudgetView) pct() int {
	if b.Budget <= 0 {
		return 0
	}
	return int(min(int64(b.Used)*100/int64(b.Budget), 1000))
}

// budgets lists the box's budget and every profile's, with this month's use from the meter.
func (s *Service) budgets() []BudgetView {
	sn := s.snap.Load()
	var out []BudgetView
	if !sn.cfg.Unlimited() { // an unlimited box has no budget to warn about; its profiles' own limits still do
		out = append(out, BudgetView{Scope: "box", Used: s.meter.Used(), Budget: sn.cfg.MonthlyBudget})
	}
	for _, p := range sn.profiles {
		if p.MonthlyBudget <= 0 { // no own limit: the box's budget is the only one
			continue
		}
		out = append(out, BudgetView{Scope: "profile", ID: p.ID, Name: p.Name, Used: s.meter.ProfileUsed(p.ID), Budget: p.MonthlyBudget})
	}
	return out
}

// The shares of the month of the two log jobs, and the pace of the watch.
const (
	watchSharePct = 45 // the watch, and the test of its model
	checkSharePct = 15 // the check of incidents, and the second run of a finding
	maxLooksADay  = 8
	nightLooks    = 3 // of the looks of a day, kept for the night
	dayHour       = 7 // the day of looks starts at 07:00 of the box, its night at 20:00
	nightHour     = 20
	// personRunsAnHour is how many runs (Look now, Check now, Learn now) people may ask for in an hour; they are not of the shares.
	personRunsAnHour = 6
	// The box's own learn runs take at most learnPartOfShare of the watch's share, and none that would leave no room in it for a look;
	// learnRunTokens is what one is taken to cost.
	learnPartOfShare = 5
	learnRunTokens   = 25_000
	// defaultLookTokens is what a look is taken to cost until the box measured its own.
	defaultLookTokens = 50_000
)

// shareOf is pct percent of budget, whatever its size.
func shareOf(budget, pct int) int { return budget/100*pct + budget%100*pct/100 }

// shareUse is what one share of pct percent has been used.
type shareUse struct{ pct, used int }

// otherStop is the tokens of the month at which the automatic work that is not of the log jobs stops: scheduledPausePct of the budget,
// less what each share still has to come in the daysLeft of the days of the month, at most what is left of it.
func otherStop(budget, daysLeft, days int, uses []shareUse) int {
	stop := shareOf(budget, scheduledPausePct)
	for _, u := range uses {
		share := shareOf(budget, u.pct)
		stop -= max(0, min(share/days*daysLeft+share%days*daysLeft/days, share-u.used))
	}
	return max(stop, 0)
}

// monthDays is the days left of now's month, today counted, and the days of the month.
func monthDays(now time.Time) (left, days int) {
	y, m, d := now.Date()
	days = time.Date(y, m+1, 0, 12, 0, 0, 0, time.UTC).Day()
	return days - d + 1, days
}

// looksADay is how many looks a day the watch may make: what is left of its share, over the days left and the size of a look, at least
// one (fewer looks, never silence) and at most maxLooksADay. No monthly budget (0): maxLooksADay.
func looksADay(budget, used, daysLeft, avg int) int {
	if budget <= 0 {
		return maxLooksADay
	}
	if avg <= 0 {
		avg = defaultLookTokens
	}
	n := max(shareOf(budget, watchSharePct)-used, 0) / max(daysLeft, 1) / avg
	return min(max(n, 1), maxLooksADay)
}

// looksOpen is how many looks since 07:00 may have run before one more may start: by night all of the day's, by day all but those kept
// for the night (nightLooks, half of them when the day has few).
func looksOpen(perDay int, night bool) int {
	if night {
		return perDay
	}
	return perDay - min(nightLooks, perDay/2)
}

// lookDay says whether now is the night of looks, when the day of looks began (07:00) and when its part ends.
func lookDay(now time.Time) (night bool, since, until time.Time) {
	y, m, d := now.Date()
	at := func(day, hour int) time.Time { return time.Date(y, m, day, hour, 0, 0, 0, now.Location()) }
	switch h := now.Hour(); {
	case h < dayHour:
		return true, at(d-1, dayHour), at(d, dayHour)
	case h < nightHour:
		return false, at(d, dayHour), at(d, nightHour)
	}
	return true, at(d, dayHour), at(d+1, dayHour)
}

// allowance is what the month leaves a log job now.
type allowance struct {
	LooksADay    int       // of the watch: how many a day the budget allows now
	LooksToday   int       // the box's own looks since 07:00
	TokensAMonth int       // what watching takes a month at this pace
	Why          string    // "": a run of the kind may start now; else why not
	Next         time.Time // when it may; zero: unknown
}

// Why a run may not start.
const (
	whyBudget = "budget"      // the month's budget, or the share of the kind, is used up
	whyPaused = "paused"      // background jobs are paused by the hourly limit
	whySpaced = "spaced"      // the looks of this part of the day are made
	whyAsked  = "asked_limit" // people asked for personRunsAnHour runs in the last hour
)

// logAllowance says how many looks a day the watch has now, and whether a run of kind may start: one the box starts is held by the
// share of its job (watch and test: the watch's; check and confirm: the check's), the month, the hourly pause and, for a look, the pace
// of the day; one a person asks for only by personRunsAnHour and the month.
func (s *Service) logAllowance(ctx context.Context, kind string, byPerson bool) (allowance, error) {
	var a allowance
	now := s.cfg.Clock().In(s.loc)
	budget := s.snap.Load().cfg.MonthlyBudget
	job := jobOfRun(kind)
	left, days := monthDays(now)
	watched, err := s.shareUsed(ctx, JobLogDigest)
	if err != nil {
		return a, err
	}
	var avg float64
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT ifnull(avg(tokens), 0) FROM (SELECT tokens FROM ai_log_run WHERE kind = 'watch' AND state = 'done' AND tokens > 0 ORDER BY finished_at DESC LIMIT 20)`).Scan(&avg); err != nil {
		return a, fmt.Errorf("ai: read the size of a look: %w", err)
	}
	look := int(avg)
	if look <= 0 {
		look = defaultLookTokens
	}
	a.LooksADay = looksADay(budget, watched, left, look)
	a.TokensAMonth = a.LooksADay * look * days
	night, since, until := lookDay(now)
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM ai_log_run WHERE kind = 'watch' AND asked_by = '' AND state <> 'waiting' AND started_at >= ?`, FormatTS(since)).Scan(&a.LooksToday); err != nil {
		return a, fmt.Errorf("ai: count the looks of the day: %w", err)
	}
	if byPerson {
		var n int
		var first sql.NullString
		if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*), min(created_at) FROM ai_log_run WHERE asked_by <> '' AND kind IN ('watch', 'check', 'learn') AND created_at > ?`, FormatTS(now.Add(-time.Hour))).Scan(&n, &first); err != nil {
			return a, fmt.Errorf("ai: count the runs people asked for: %w", err)
		}
		if n >= personRunsAnHour {
			a.Why, a.Next = whyAsked, parseTS(first.String).Add(time.Hour)
			return a, nil
		}
	}
	if s.meter.UsedUp() {
		a.Why, a.Next = whyBudget, s.meter.Renews()
		return a, nil
	}
	if byPerson {
		return a, nil
	}
	used := watched
	if job != JobLogDigest {
		if used, err = s.shareUsed(ctx, job); err != nil {
			return a, err
		}
	}
	share := shareOf(budget, sharePct(job))
	full := budget > 0 && used >= share
	if budget > 0 && !full && kind == runLearn {
		var learned int
		if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT ifnull(sum(tokens), 0) FROM ai_log_run WHERE kind = 'learn' AND asked_by = '' AND created_at >= ?`,
			FormatTS(MonthStart(s.cfg.Clock(), s.loc))).Scan(&learned); err != nil {
			return a, fmt.Errorf("ai: read what learning used this month: %w", err)
		}
		full = learned >= share/learnPartOfShare || used+learnRunTokens+look > share
	}
	if full {
		a.Why, a.Next = whyBudget, s.meter.Renews()
		return a, nil
	}
	p, err := s.pause(ctx)
	if err != nil {
		return a, err
	}
	switch {
	case p != nil:
		a.Why = whyPaused
	case kind == runWatch && a.LooksToday >= looksOpen(a.LooksADay, night):
		a.Why, a.Next = whySpaced, until
	}
	return a, nil
}

func sharePct(job Job) int {
	if job == JobLogInvestigate {
		return checkSharePct
	}
	return watchSharePct
}

// shareUsed is the tokens the box's own runs of a log job used this month; what people asked for is not of the share.
func (s *Service) shareUsed(ctx context.Context, job Job) (int, error) {
	var n int
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT ifnull(sum(`+chargedSQL+`), 0) FROM ai_activity WHERE job = ? AND ts >= ? AND trigger = 'system:schedule'`,
		string(job), FormatTS(MonthStart(s.cfg.Clock(), s.loc))).Scan(&n); err != nil {
		return 0, fmt.Errorf("ai: read what %s used this month: %w", job, err)
	}
	return n, nil
}

// logPause stops a run of a log job the box starts itself before anything is done or recorded: when the month's budget is used up, or
// the job's share of it. The stop of the other scheduled work does not hold it.
func (s *Service) logPause(ctx context.Context, job Job) error {
	if s.meter.UsedUp() {
		s.noteScheduledStop(ctx, job, "used up")
		return s.budgetReached(capitalize(s.budgetStop()))
	}
	budget := s.snap.Load().cfg.MonthlyBudget
	if budget <= 0 {
		return nil
	}
	used, err := s.shareUsed(ctx, job)
	if err != nil {
		return err
	}
	share := shareOf(budget, sharePct(job))
	if used < share {
		return nil
	}
	s.noteScheduledStop(ctx, job, "share of "+string(job)+" used up")
	return s.budgetReached(fmt.Sprintf("The share of this month's AI budget for the %s (%s of %s tokens) is used up; it goes on when the budget renews on %s. An administrator can raise the budget in Settings, AI.",
		job.Name(), number(share), number(budget), s.renewDay()))
}
