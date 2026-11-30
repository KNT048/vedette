package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// Safety limits against AI spending that never stops (Settings.RunLimit, RepeatLimit, HourlyLimit). The monthly budget is the
// administrator's choice and may be unlimited; these hold whatever it is, so a loop cannot spend for ever:
//
//   - one run of a job (every turn of a question, every tool call, a cut answer asked again, every layer request of a research) stops
//     once it has used RunLimit tokens: the router refuses its next request (ErrRunLimit) and the run says why;
//   - a background job (actor "system") that runs on exactly the same input more than RepeatLimit times a day is refused for the rest
//     of the day: that is a retry, a restart or a scheduler going round, not new work (counted in ai_run_key, so a restart does not
//     reset it);
//   - the questions of one Ask conversation together stop at ConversationLimit tokens: a follow-up past it is refused, and one that
//     would pass it is cut by its run meter (the smaller of the run limit and what the conversation has left);
//   - when the whole box used more than HourlyLimit tokens in the last hour, background jobs pause until an administrator resumes
//     them, and the alert channels say so once; what a person asks still runs, within the run limit.
//
// The defaults stay well above what real boxes use, so a valid run is never cut: on the test box (27 to 30 Nov 2026) one explanation
// used at most 18,048 tokens (p99 13,599), one research layer, which is one run, at most 396,991 (p99 243,402), every layer and line of
// one CVE in a day at most 711,034, and the busiest hour 2,467,018 tokens. The run limit, 2,000,000, is five times the largest run and
// still above a whole CVE's day: a research that reads more pages has room, and a loop stops.
const (
	DefaultRunLimit    = 2_000_000
	DefaultRepeatLimit = 5
	DefaultHourlyLimit = 5_000_000
	// DefaultConversationLimit is the tokens of one Ask conversation's questions together: a few questions with tools each, well
	// above what a conversation of AskTurns ordinary questions uses, and a bound on one that is long and heavy.
	DefaultConversationLimit = 3_000_000
	maxRepeatLimit           = 1_000
)

// ErrRunLimit means a run of a job reached the most tokens one run may use: nothing more is sent for it.
var ErrRunLimit = errors.New("ai: this run used the most tokens one run may use")

// runMeter counts the tokens of one run, across every request it sends.
type runMeter struct {
	mu       sync.Mutex
	limit    int
	spent    int
	spentIn  int
	spentOut int
}

type runMeterKey struct{}

// withRunMeter gives ctx the meter of one run limited to limit tokens; limit 0 (off) gives none. A run inside a run keeps the outer one.
func withRunMeter(ctx context.Context, limit int) context.Context {
	if limit <= 0 || runMeterOf(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, runMeterKey{}, &runMeter{limit: limit})
}

func runMeterOf(ctx context.Context) *runMeter {
	m, _ := ctx.Value(runMeterKey{}).(*runMeter)
	return m
}

// allow refuses a request once the run has used its limit, or when this request, as estimated, would take it past the limit. The first
// request of a run always goes: its size is bounded by the job's own limits.
func (m *runMeter) allow(estimate int) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.spent >= m.limit || (m.spent > 0 && satAdd(m.spent, max(estimate, 0)) > m.limit) {
		return fmt.Errorf("%w (%s tokens)", ErrRunLimit, number(m.limit))
	}
	return nil
}

func (m *runMeter) add(tokensIn, tokensOut int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.spent = satAdd(m.spent, satAdd(max(tokensIn, 0), max(tokensOut, 0)))
	m.spentIn, m.spentOut = satAdd(m.spentIn, max(tokensIn, 0)), satAdd(m.spentOut, max(tokensOut, 0))
	m.mu.Unlock()
}

// runLimitStop is the 409 of a run the run limit stopped, after spent tokens.
func runLimitStop(limit, spent int) error {
	return apierr.New(http.StatusConflict, "run_limit", fmt.Sprintf("The AI did not finish: this run used %s tokens, and one run may use at most %s, so Vedette stopped it and sent nothing more. This protects against an AI call that never ends. Try a narrower request, or an administrator can raise the limit in Settings, AI assistant, Safety limits.",
		number(spent), number(limit)))
}

// runKey is the fingerprint of a run's input: the job, its instructions and its data as the caller gave them (before the per-call
// fence, which differs every time). The same key twice is the same work.
func runKey(spec JobSpec) string {
	var b strings.Builder
	b.WriteString(string(spec.Job) + "\x00" + string(spec.Task) + "\x00" + string(spec.Question))
	for _, d := range spec.Data {
		b.WriteString("\x00" + string(d.Kind) + "\x00" + d.Source + "\x00" + d.Text)
	}
	return HashContent(b.String())
}

// checkRepeat counts one more background run of the job on this input today and refuses it past RepeatLimit, with one log and audit
// line per job, input and day. Nothing is sent and no activity row is written for a refused run.
func (s *Service) checkRepeat(ctx context.Context, spec JobSpec) error {
	limit := s.snap.Load().cfg.RepeatLimit
	if limit <= 0 {
		return nil
	}
	now := s.cfg.Clock().In(s.loc)
	day, key := now.Format("2006-01-02"), runKey(spec)
	var runs int
	if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ai_run_key WHERE day < ?`, now.AddDate(0, 0, -1).Format("2006-01-02")); err != nil {
			return err //nolint:wrapcheck // wrapped below
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO ai_run_key (day, job, key, runs) VALUES (?, ?, ?, 1)
			ON CONFLICT (day, job, key) DO UPDATE SET runs = runs + 1 RETURNING runs`, day, string(spec.Job), key).Scan(&runs); err != nil {
			return err //nolint:wrapcheck // wrapped below
		}
		if runs == limit+1 { // the first refusal of the day for this input: say it once
			detail := fmt.Sprintf("%s ran %d times today on the same input; the rest of the day is refused (repeat limit).", spec.Job, limit)
			return s.auditTx(ctx, tx, "system", "ai.repeat", string(spec.Job), detail)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ai: count the runs of the same input: %w", err)
	}
	if runs <= limit {
		return nil
	}
	if runs == limit+1 {
		s.cfg.Log.WarnContext(ctx, "ai: a background job keeps running on the same input; refused for the rest of the day", "job", string(spec.Job), "runs", limit)
	}
	return apierr.New(http.StatusTooManyRequests, "repeat_limit", fmt.Sprintf("The background AI job %s already ran %d times today on exactly the same input, which looks like a loop, so Vedette stopped it for the rest of the day. Nothing was sent. An administrator can change the limit in Settings, AI assistant, Safety limits.",
		spec.Job.Name(), limit)).With("retry_after", max(int(time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, s.loc).Sub(now).Seconds()), 1)) // the count starts again at local midnight
}

// pauseState is what ai_setting key `ai_pause` keeps while background jobs are paused by the hourly limit.
type pauseState struct {
	At     string `json:"at"`     // when it paused
	Tokens int    `json:"tokens"` // the tokens of the last hour then
	Limit  int    `json:"limit"`  // the hourly limit then
}

// PauseView is the pause of background jobs as the API shows it; nil while they run.
type PauseView struct {
	At     string `json:"at"`
	Tokens int    `json:"tokens"`
	Limit  int    `json:"limit"`
}

// lastHourTokens is the tokens every AI call of the box used in the last hour (ai_activity, so a restart forgets nothing), counted
// from the last resume when that is later: what paused the jobs does not pause them again at once.
func (s *Service) lastHourTokens(ctx context.Context) (int, error) {
	since := store.FormatTS(s.cfg.Clock().Add(-time.Hour))
	var raw string
	if s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT value FROM ai_setting WHERE key = 'ai_resumed'`).Scan(&raw) == nil {
		var r struct {
			At string `json:"at"`
		}
		if json.Unmarshal([]byte(raw), &r) == nil && r.At > since {
			since = r.At
		}
	}
	var n int
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT ifnull(sum(tokens_in + tokens_out), 0) FROM ai_activity WHERE ts >= ?`, since).Scan(&n)
	return n, err //nolint:wrapcheck // the caller wraps
}

// pause reads the pause of background jobs, nil while they run.
func (s *Service) pause(ctx context.Context) (*pauseState, error) {
	var raw string
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT value FROM ai_setting WHERE key = 'ai_pause'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ai: read the pause of background jobs: %w", err)
	}
	var p pauseState
	if json.Unmarshal([]byte(raw), &p) != nil || p.At == "" {
		return nil, nil // a value that cannot be read is no pause: the hourly check pauses again if it must
	}
	return &p, nil
}

// checkHourly holds background jobs: paused already, or the last hour's tokens reached HourlyLimit, which pauses them now (saved,
// one alert, one audit line) until an administrator resumes them.
func (s *Service) checkHourly(ctx context.Context, job Job) error {
	p, err := s.pause(ctx)
	if err != nil {
		return err
	}
	if p == nil {
		limit := s.snap.Load().cfg.HourlyLimit
		if limit <= 0 {
			return nil
		}
		used, err := s.lastHourTokens(ctx)
		if err != nil {
			return fmt.Errorf("ai: read the last hour's tokens: %w", err)
		}
		if used < limit {
			return nil
		}
		if p, err = s.startPause(ctx, job, used, limit); err != nil {
			return err
		}
	}
	return apierr.New(http.StatusTooManyRequests, "ai_paused", fmt.Sprintf("Background AI jobs are paused: the box used %s tokens in an hour, more than the hourly limit of %s, so Vedette stopped them in case something keeps calling the AI. Questions and explanations a person asks still run. An administrator can resume them in Settings, AI assistant, Safety limits.",
		number(p.Tokens), number(p.Limit))).With("retry_after", 3600)
}

// startPause saves the pause and says so once: the audit log, the box log and the alert channels (when they are on). Two background
// runs that pass the limit at the same moment pause once: only the one whose row goes in says so; the other reads the saved pause.
func (s *Service) startPause(ctx context.Context, job Job, used, limit int) (*pauseState, error) {
	now := s.cfg.Clock()
	p := &pauseState{At: FormatTS(now), Tokens: used, Limit: limit}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("ai: encode the pause: %w", err)
	}
	wctx := context.WithoutCancel(ctx)
	first := false
	if err := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(wctx, `INSERT INTO ai_setting (key, value, updated_at, updated_by) VALUES ('ai_pause', ?, ?, 'system') ON CONFLICT (key) DO NOTHING`,
			string(raw), store.FormatTS(now))
		if err != nil {
			return err //nolint:wrapcheck // wrapped below
		}
		if n, _ := r.RowsAffected(); n == 0 {
			return nil // paused already by another run
		}
		first = true
		return s.auditTx(wctx, tx, "system", "ai.pause", string(job), fmt.Sprintf("%d tokens in the last hour, hourly limit %d: background AI jobs paused.", used, limit))
	}); err != nil {
		return nil, fmt.Errorf("ai: pause background jobs: %w", err)
	}
	if !first {
		if cur, err := s.pause(ctx); err == nil && cur != nil {
			return cur, nil
		}
		return p, nil
	}
	s.cfg.Log.WarnContext(ctx, "ai: background AI jobs paused by the hourly limit", "tokens_last_hour", used, "hourly_limit", limit)
	if s.cfg.Alert != nil {
		text := fmt.Sprintf("The box used %s AI tokens in the last hour, more than the hourly limit of %s, so background AI jobs (research, automatic reading, response plans) are paused in case something keeps calling the AI. Questions a person asks still run. An administrator can check the AI activity log and resume them in Settings, AI assistant, Safety limits.", number(used), number(limit))
		if err := s.cfg.Alert(wctx, "ai-pause-"+p.At, "Background AI jobs are paused", text, true); err != nil && !errors.Is(err, ErrAlertOff) {
			s.cfg.Log.WarnContext(ctx, "ai: could not send the alert of the pause", "error", err)
		}
	}
	return p, nil
}

// ResumeBackground ends the pause of background jobs (POST /ai/pause/resume, admin, audited). The hourly check runs again from now:
// the hour that paused them counts again only for tokens spent after the resume.
func (s *Service) ResumeBackground(ctx context.Context, who string) error {
	now := s.cfg.Clock()
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { //nolint:wrapcheck // the store's own error
		r, err := tx.ExecContext(ctx, `DELETE FROM ai_setting WHERE key = 'ai_pause'`)
		if err != nil {
			return err //nolint:wrapcheck // the driver's own error
		}
		if n, _ := r.RowsAffected(); n == 0 {
			return apierr.New(http.StatusConflict, "not_paused", "Background AI jobs are not paused.")
		}
		if err := upsertSetting(ctx, tx, "ai_resumed", map[string]string{"at": FormatTS(now)}, now, who); err != nil {
			return err
		}
		return s.auditTx(ctx, tx, who, "ai.resume", "background", "Background AI jobs resumed.")
	})
}

// pauseView is the pause for GET /ai/config.
func (s *Service) pauseView(ctx context.Context) *PauseView {
	p, err := s.pause(ctx)
	if err != nil || p == nil {
		return nil
	}
	return &PauseView{At: p.At, Tokens: p.Tokens, Limit: p.Limit}
}
