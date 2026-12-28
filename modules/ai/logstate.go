package ai

// Why the AI watch or the AI check does not look at the logs now (LogStop of contract.ts), and the sentences a person reads about it:
// written by the box, never by a model, each saying what to do.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	stopOff           = "off"
	stopNoModel       = "no_model"
	stopInternalOnly  = "internal_only"
	stopSkillOff      = "skill_off"
	stopLogsOff       = "logs_off"
	stopNoSource      = "no_source"
	stopUntested      = "untested"
	stopNotGoodEnough = "not_good_enough"
	stopTooSlow       = "too_slow"
	stopReadsLess     = "reads_too_little"
	stopPaused        = "paused"
	stopBudget        = "budget"
	stopModelFailing  = "model_failing"
)

type logStop struct{ Code, Text string }

// holds says the stop keeps every run from starting, a person's too. The others hold only what the box starts by itself (a pause, a
// share of the month: logAllowance) or are only said (a model that fails is still tried).
func (st *logStop) holds() bool {
	return st != nil && st.Code != stopPaused && st.Code != stopBudget && st.Code != stopModelFailing
}

func stopf(code, format string, args ...any) *logStop {
	return &logStop{Code: code, Text: fmt.Sprintf(format, args...)}
}

const tooSlowText = "The model of the %s is too slow: twice it did not answer in time. The box tests it again by itself. If this stays, choose a faster model in Settings, AI."

// slowForRealText is said of a model that passes its test and does not answer real runs in time.
const slowForRealText = "The model of the %s is too slow: it passes its test, but %d times it did not answer a real run in time. Choose a faster model in Settings, AI, or press Test again there."

const readsLessText = "The model of the %s reads too little at once (at least 32,000 tokens are needed). Use a model with a larger context, or raise the context size of its server, then test it again."

// testStop is what the test of a job's model says about watching and checking with it; nil when it passed. said is the sentence of the
// test (what was missed).
func testStop(state, said string, job Job) *logStop {
	switch state {
	case TestPassed:
		return nil
	case TestFailed:
		if said == "" {
			said = fmt.Sprintf("The model of the %s did not pass its test. Choose a stronger model in Settings, AI.", job.Name())
		}
		return &logStop{Code: stopNotGoodEnough, Text: said}
	case TestTooSlow:
		return stopf(stopTooSlow, tooSlowText, job.Name())
	case TestReadsLess:
		return stopf(stopReadsLess, readsLessText, job.Name())
	}
	return stopf(stopUntested, "The model of the %s is not tested yet. The box tests it by itself; an administrator can also press Test again in Settings, AI.", job.Name())
}

// logStopped is why job (the watch, log-digest, or the check, log-investigate) does not look at the logs now; nil when it does. What
// a person switched comes first, then what is missing, then what went wrong.
func (s *Service) logStopped(ctx context.Context, job Job) (*logStop, error) {
	sn := s.snap.Load()
	if sn.cfg.LogsAIOff {
		return stopf(stopOff, "Reading the logs is switched off for the AI. An administrator switches it on in Settings, AI."), nil
	}
	cands, reasons := s.router.Candidates(job)
	if len(cands) == 0 {
		cloudOnly := sn.assign.InternalOnly && !slices.ContainsFunc(sn.profiles, func(p stored) bool { return p.Usable() && p.Location == LocationInternal }) &&
			slices.ContainsFunc(sn.profiles, func(p stored) bool { return p.Usable() })
		if cloudOnly || slices.ContainsFunc(reasons, func(r string) bool { return strings.Contains(r, "privacy rule") }) {
			return stopf(stopInternalOnly, "The privacy rule allows only AI models inside your network, and none is assigned to the %s. An administrator assigns one, or changes the rule, in Settings, AI.", job.Name()), nil
		}
		return stopf(stopNoModel, "No AI model is set up for the %s. An administrator adds or assigns one in Settings, AI.", job.Name()), nil
	}
	if s.skillOff(job) != nil {
		return stopf(stopSkillOff, "The %s is switched off as a skill. An administrator switches it on in Settings, AI, Skills.", job.Name()), nil
	}
	if s.cfg.Logs == nil || s.logsModuleOff() {
		return stopf(stopLogsOff, "The Logs module is off. An administrator switches it on in Settings, Modules."), nil
	}
	why, err := s.cfg.Logs.Ready(ctx)
	if err != nil {
		return nil, fmt.Errorf("ai: whether the logs can be read: %w", err)
	}
	if why != "" {
		return stopf(stopNoSource, "%s Check the sources on the Logs page.", why), nil
	}
	doubt, again, err := s.beingTestedAgain(ctx, cands[0].ID)
	if err != nil {
		return nil, err
	}
	if again {
		return stopf(stopUntested, "The model of the %s is being tested again%s. It goes on when the test has passed.", job.Name(), doubt), nil
	}
	state, said, err := s.modelTest(ctx, cands[0].ID)
	if err != nil {
		return nil, err
	}
	st := testStop(state, said, job)
	if st == nil && s.logJobTooSlow(ctx, job) {
		st = stopf(stopTooSlow, tooSlowText, job.Name())
	}
	if st != nil && st.Code == stopTooSlow {
		if p, ok := sn.find(cands[0].ID); ok {
			t, err := s.slowness(ctx, p.Profile, job)
			if err != nil {
				return nil, err
			}
			if t.real >= slowMost {
				st = stopf(stopTooSlow, slowForRealText, job.Name(), t.real)
			}
		}
	}
	if st != nil {
		return st, nil
	}
	return s.logHeld(ctx, job)
}

// logHeld is what holds the box's own runs of a job that could otherwise run: the budget, the hourly pause, a model that fails.
func (s *Service) logHeld(ctx context.Context, job Job) (*logStop, error) {
	if s.meter.UsedUp() {
		return &logStop{Code: stopBudget, Text: capitalize(s.budgetStop())}, nil
	}
	p, err := s.pause(ctx)
	if err != nil {
		return nil, err
	}
	if p != nil {
		return stopf(stopPaused, "Background AI jobs are paused by the hourly limit. An administrator resumes them in Settings, AI."), nil
	}
	if budget := s.snap.Load().cfg.MonthlyBudget; budget > 0 {
		used, err := s.shareUsed(ctx, job)
		if err != nil {
			return nil, err
		}
		if used >= shareOf(budget, sharePct(job)) {
			return stopf(stopBudget, "The share of this month's AI budget for the %s is used up. It goes on when the budget renews on %s; an administrator can raise the budget in Settings, AI.", job.Name(), s.renewDay()), nil
		}
	}
	failing, err := s.modelFailing(ctx, job)
	if err != nil || !failing {
		return nil, err
	}
	return stopf(stopModelFailing, "The AI model of the %s does not answer, or its answers cannot be used. Check it in Settings, AI, AI models.", job.Name()), nil
}

// failingTries is how many tries a run that still waits has to have failed before its model is said to fail.
const failingTries = 3

// modelFailing says the job's newest run that was tried gave up, or has failed several times and waits for another try.
func (s *Service) modelFailing(ctx context.Context, job Job) (bool, error) {
	a, b, c := jobKinds(job)
	var state, reason string
	var tries int
	m := s.modelNow(job)
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT state, reason, tries FROM ai_log_run WHERE kind IN (?, ?, ?) AND (state = 'done' AND (kind <> 'learn' OR model <> '') OR (state = 'failed' OR state = 'waiting' AND tries > 0) AND profile = ? AND model = ?) ORDER BY rowid DESC LIMIT 1`,
		a, b, c, m.profile, m.model).Scan(&state, &reason, &tries)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("ai: read the last run of %s: %w", job, err)
	}
	model := slices.Contains([]string{causeTransient, causeTimeout, causeBadAnswer, causeReadsLess}, reason)
	return model && (state == runFailed || state == runWaiting && tries >= failingTries), nil
}

// stopSetting is ai_setting key `ai_logs_stop`: since when the watch has not looked, and why, as the pass saw it.
const stopSetting = "ai_logs_stop"

type stopNote struct {
	Code  string `json:"code"`
	Since string `json:"since"`
}

func (s *Service) stopNoted(ctx context.Context) (stopNote, error) {
	var raw string
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT value FROM ai_setting WHERE key = ?`, stopSetting).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return stopNote{}, nil
	}
	if err != nil {
		return stopNote{}, fmt.Errorf("ai: read since when the watch is stopped: %w", err)
	}
	var n stopNote
	if json.Unmarshal([]byte(raw), &n) != nil {
		return stopNote{}, nil // a value that cannot be read is written again by the next pass
	}
	return n, nil
}

// noteStop keeps since when the watch has had this reason not to look. It writes only when the reason changes.
func (s *Service) noteStop(ctx context.Context, st *logStop) error {
	was, err := s.stopNoted(ctx)
	if err != nil {
		return err
	}
	code := ""
	if st != nil {
		code = st.Code
	}
	if code == was.Code {
		return nil
	}
	now := s.cfg.Clock()
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { //nolint:wrapcheck // wrapped by upsertSetting, or the store's own error
		if code == "" {
			_, err := tx.ExecContext(ctx, `DELETE FROM ai_setting WHERE key = ?`, stopSetting)
			return err
		}
		return upsertSetting(ctx, tx, stopSetting, stopNote{Code: code, Since: FormatTS(now)}, now, "system")
	})
}

// Why a run failed, as its row says it, in a sentence for a person.
func runReasonText(reason string, job Job) string {
	switch reason {
	case "":
		return ""
	case reasonTooSlow:
		return fmt.Sprintf(tooSlowText, job.Name())
	case causeReadsLess:
		return "The model did not read all of what it was sent, so its answer was not used. If this keeps happening, raise the context size of its server or choose another model in Settings, AI."
	case causeBadAnswer:
		return "The model's answer could not be used twice. Try again, or choose a stronger model in Settings, AI."
	case causeTimeout:
		return "The model did not answer in time. Try again, or choose a faster model in Settings, AI."
	case causeTransient:
		return "The model could not be reached. Check it in Settings, AI, AI models, and try again."
	case reasonRestart:
		return "The box stopped twice while this ran. Try again."
	case stopBudget:
		return "This month's AI budget was used up before this could run. An administrator can raise it in Settings, AI."
	case stopOff, stopNoModel, stopInternalOnly, stopSkillOff, stopLogsOff, stopNoSource, stopUntested, stopNotGoodEnough:
		return "The AI could not look at the logs when this was to run. Try again."
	}
	return "This could not run. Try again."
}

// retryReasonText is why a run that waits for another try got no answer.
func retryReasonText(reason string) string {
	switch reason {
	case causeTimeout:
		return "The model did not answer in time."
	case causeBadAnswer:
		return "The model's answer could not be used."
	case causeNotSent:
		return "Nothing was sent: a limit on AI use held it back."
	case reasonRestart:
		return "The box stopped while this ran."
	}
	return "The model could not be reached. Check it in Settings, AI, AI models."
}

// ago is how long before now t was; a time after now (the clock was set back) is long ago.
func ago(now, t time.Time) time.Duration {
	if t.IsZero() || t.After(now) {
		return 1 << 62
	}
	return now.Sub(t)
}
